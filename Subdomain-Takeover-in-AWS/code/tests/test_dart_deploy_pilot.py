"""Offline tests for the deployed-DART detection pilot, campaign, and analysis.

No network: a fake S3/DynamoDB/EventBridge drive the harness through a scripted
timeline using an injected clock.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from exposure_sim.dart_deploy_analysis import (
    collect_rows,
    detection_latencies,
    generate_outputs,
    summarize,
)
from exposure_sim.dart_deploy_campaign import build_configs
from exposure_sim.dart_deploy_pilot import (
    DartDeployConfig,
    bucket_exists,
    list_prefixed_buckets,
    lookup_observation,
    run_episode,
    sweep_and_audit,
)


def _absent_error() -> ClientError:
    return ClientError({"Error": {"Code": "404", "Message": "Not Found"}}, "HeadBucket")


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


class FakeS3:
    """Bucket exists after create; absent after delete; present again after reclaim_after."""

    def __init__(self, clock: FakeClock, reclaim_after_s: float, reclaim: bool = True) -> None:
        self.clock = clock
        self.reclaim_after_s = reclaim_after_s
        self.reclaim = reclaim
        self.created: list[str] = []
        self.deleted: list[str] = []
        self.delete_t: float | None = None

    def create_bucket(self, **kwargs: object) -> dict[str, object]:
        self.created.append(str(kwargs.get("Bucket")))
        self.delete_t = None
        return {}

    def delete_bucket(self, **kwargs: object) -> dict[str, object]:
        self.deleted.append(str(kwargs["Bucket"]))
        self.delete_t = self.clock.monotonic()
        return {}

    def head_bucket(self, **kwargs: object) -> dict[str, object]:
        if self.delete_t is None:
            return {}
        elapsed = self.clock.monotonic() - self.delete_t
        if self.reclaim and elapsed >= self.reclaim_after_s:
            return {}
        raise _absent_error()


class FakeTable:
    def __init__(self, items: list[dict[str, str]]) -> None:
        self._items = items

    def query(self, **_kwargs: object) -> dict[str, object]:
        return {"Items": self._items}


def _config(**overrides: object) -> DartDeployConfig:
    base = dict(
        trial_id="deploy-p001",
        poll_interval_s=5.0,
        delete_confirm_horizon_s=30.0,
        observation_horizon_s=100.0,
    )
    base.update(overrides)
    return DartDeployConfig(**base)  # type: ignore[arg-type]


def test_config_validation_rejects_bad_region_and_horizons() -> None:
    with pytest.raises(ValueError):
        _config(region="eu-west-1").validate()
    with pytest.raises(ValueError):
        _config(observation_horizon_s=10.0).validate()  # not > delete_confirm_horizon
    assert _config().bucket_name == "coll-dart-deploy-p001"


def test_bucket_exists_true_false_and_reraise() -> None:
    clock = FakeClock()
    s3 = FakeS3(clock, reclaim_after_s=1.0)
    s3.create_bucket(Bucket="coll-dart-x")
    assert bucket_exists(s3, "coll-dart-x") is True
    s3.delete_bucket(Bucket="coll-dart-x")
    assert bucket_exists(s3, "coll-dart-x") is False

    class Boom:
        def head_bucket(self, **_kwargs: object) -> dict[str, object]:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "HeadBucket")

    with pytest.raises(ClientError):
        bucket_exists(Boom(), "coll-dart-x")


def test_lookup_observation_matches_name() -> None:
    table = FakeTable([
        {"name": "coll-dart-other", "observed_d_seconds": "5.0"},
        {"name": "coll-dart-deploy-p001", "observed_d_seconds": "19.5"},
    ])
    assert lookup_observation(table, "us-east-1", "coll-dart-deploy-p001") == 19.5
    assert lookup_observation(table, "us-east-1", "coll-dart-missing") is None
    assert lookup_observation(None, "us-east-1", "coll-dart-x") is None


def test_run_episode_reclaim_observed(tmp_path: Path) -> None:
    clock = FakeClock()
    s3 = FakeS3(clock, reclaim_after_s=20.0, reclaim=True)
    table = FakeTable([{"name": "coll-dart-deploy-p001", "observed_d_seconds": "19.5"}])
    summary = run_episode(_config(), s3, table, tmp_path,
                          monotonic=clock.monotonic, sleeper=clock.sleep)

    assert summary.status == "reclaim_observed"
    assert summary.detection_latency_s == 19.5
    assert summary.censored is False
    assert summary.cleanup_status == "pending_sweep"
    assert summary.resource_class == "s3_bucket"
    assert summary.policy == "dart_deployed_pipeline"

    cross = (tmp_path / "deploy-p001" / "pipeline_cross_check.json").read_text()
    assert "19.5" in cross
    assert (tmp_path / "deploy-p001" / "episode.csv").exists()
    events = (tmp_path / "deploy-p001" / "events.jsonl").read_text()
    assert "reclaim_observed" in events
    assert "deletion_confirmed" in events


def test_run_episode_not_detected_is_censored_and_clean(tmp_path: Path) -> None:
    clock = FakeClock()
    s3 = FakeS3(clock, reclaim_after_s=999.0, reclaim=False)
    summary = run_episode(_config(), s3, None, tmp_path,
                          monotonic=clock.monotonic, sleeper=clock.sleep)
    assert summary.status == "not_detected"
    assert summary.detection_latency_s is None
    assert summary.censored is True
    assert summary.cleanup_status == "complete"


def test_run_episode_rejects_existing_trial(tmp_path: Path) -> None:
    clock = FakeClock()
    s3 = FakeS3(clock, reclaim_after_s=20.0)
    run_episode(_config(), s3, None, tmp_path,
                monotonic=clock.monotonic, sleeper=clock.sleep)
    with pytest.raises(FileExistsError):
        run_episode(_config(), FakeS3(FakeClock(), 20.0), None, tmp_path)


class FakeAdminS3:
    def __init__(self, names: list[str]) -> None:
        self._names = list(names)

    def list_buckets(self) -> dict[str, object]:
        return {"Buckets": [{"Name": n} for n in self._names]}

    def delete_bucket(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        if name in self._names:
            self._names.remove(name)
        return {}


class FakeEvents:
    def __init__(self) -> None:
        self.disabled: list[str] = []

    def disable_rule(self, **kwargs: object) -> dict[str, object]:
        self.disabled.append(str(kwargs["Name"]))
        return {}


def test_sweep_and_audit_disables_rule_and_clears_buckets() -> None:
    s3 = FakeAdminS3(["coll-dart-deploy-e001", "coll-dart-deploy-e002", "keep-me"])
    events = FakeEvents()
    result = sweep_and_audit(s3, events, "coll-dart-on-delete", sleeper=lambda _s: None)
    assert result["rule_disabled"] is True
    assert events.disabled == ["coll-dart-on-delete"]
    assert result["clean"] is True
    assert result["remaining"] == []
    assert list_prefixed_buckets(s3) == []
    # non-matching bucket is untouched
    assert s3.list_buckets()["Buckets"] == [{"Name": "keep-me"}]


def test_build_configs_ids_and_bounds() -> None:
    configs = build_configs(3, 5.0, 30.0, 100.0)
    assert [c.trial_id for c in configs] == ["deploy-e001", "deploy-e002", "deploy-e003"]
    assert configs[0].bucket_name == "coll-dart-deploy-e001"
    with pytest.raises(ValueError):
        build_configs(0, 5.0, 30.0, 100.0)
    with pytest.raises(ValueError):
        build_configs(31, 5.0, 30.0, 100.0)


def test_analysis_summary_and_outputs(tmp_path: Path) -> None:
    # Drive two real episodes with distinct latencies via injected clocks.
    results_aws = tmp_path / "aws"
    for index, latency in enumerate((20.0, 40.0), start=1):
        local_clock = FakeClock()
        s3 = FakeS3(local_clock, reclaim_after_s=latency, reclaim=True)
        run_episode(_config(trial_id=f"deploy-e{index:03d}"), s3, None, results_aws,
                    monotonic=local_clock.monotonic, sleeper=local_clock.sleep)

    rows = collect_rows(results_aws, prefix="deploy-e")
    assert len(rows) == 2
    assert sorted(detection_latencies(rows)) == [20.0, 40.0]
    stats = summarize(rows)
    assert stats["n"] == 2
    assert stats["reclaim_observed"] == 2
    assert stats["min_s"] == 20.0
    assert stats["max_s"] == 40.0

    observed = generate_outputs(results_aws, tmp_path / "out", prefix="deploy-e")
    assert observed == 2
    assert (tmp_path / "out" / "dart-deploy-episodes.csv").exists()
    table = (tmp_path / "out" / "dart-deploy-table.md").read_text()
    assert "detection-to-reclaim" in table
    assert "n=2" in table
