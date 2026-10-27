"""Offline tests for the live DART reclaim pilot (fake AWS clients)."""

from __future__ import annotations

import io
from pathlib import Path

from botocore.exceptions import ClientError

from exposure_sim.dart_live_pilot import DartLiveConfig, run_live


def _client_error(code: str, op: str) -> ClientError:
    return ClientError({"Error": {"Code": code}, "ResponseMetadata": {"RequestId": "r"}}, op)


class FakeS3:
    """Owner S3 whose deleted name stays busy for `busy_creates` reclaim attempts."""

    def __init__(self, busy_creates: int = 2) -> None:
        self.exists = False
        self.k = busy_creates
        self.busy = 0
        self.last_body = b""
        self.objects: set[str] = set()

    def create_bucket(self, **kwargs: object) -> dict[str, object]:
        if self.busy > 0:
            self.busy -= 1
            raise _client_error("OperationAborted", "CreateBucket")
        if self.exists:
            raise _client_error("BucketAlreadyOwnedByYou", "CreateBucket")
        self.exists = True
        return {"ResponseMetadata": {"RequestId": "r"}}

    def put_object(self, **kwargs: object) -> dict[str, object]:
        self.last_body = kwargs["Body"]  # type: ignore[assignment]
        self.objects.add(str(kwargs["Key"]))
        return {}

    def get_object(self, **kwargs: object) -> dict[str, object]:
        return {"Body": io.BytesIO(self.last_body)}

    def delete_object(self, **kwargs: object) -> dict[str, object]:
        self.objects.discard(str(kwargs["Key"]))
        return {}

    def delete_bucket(self, **kwargs: object) -> dict[str, object]:
        self.exists = False
        self.busy = self.k  # deletion makes the name busy for k reclaim attempts
        return {"ResponseMetadata": {"RequestId": "r"}}


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        self.t += 1.0
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def test_dart_secures_after_release(tmp_path: Path) -> None:
    s3, clock = FakeS3(busy_creates=3), FakeClock()
    config = DartLiveConfig(trial_id="live-t1", poll_interval_s=10.0, observation_horizon_s=10_000.0)
    summary = run_live(config, s3, tmp_path, monotonic=clock.monotonic, sleeper=clock.sleep)

    assert summary.status == "secured"
    assert summary.marker_verified is True
    assert summary.winning_actor == "defender"
    assert summary.cleanup_status == "complete"
    # First reclaim attempt failed (name busy) -> a static single attempt would lose.
    assert summary.defender_attempts == 4  # 3 busy + 1 success
    assert summary.release_upper_bound_s is not None  # time-to-secure recorded
    assert s3.exists is False  # cleaned up

    import json

    early = json.loads((tmp_path / "live-t1" / "early_attempt.json").read_text())
    assert early["early_attempt_secured"] is False
    assert early["defender_attempts"] == 4


def test_static_early_would_have_secured_when_name_free_immediately(tmp_path: Path) -> None:
    s3, clock = FakeS3(busy_creates=0), FakeClock()
    config = DartLiveConfig(trial_id="live-t2", poll_interval_s=10.0)
    summary = run_live(config, s3, tmp_path, monotonic=clock.monotonic, sleeper=clock.sleep)

    assert summary.status == "secured"
    assert summary.defender_attempts == 1

    import json

    early = json.loads((tmp_path / "live-t2" / "early_attempt.json").read_text())
    assert early["early_attempt_secured"] is True


def test_not_secured_within_horizon(tmp_path: Path) -> None:
    # Name never frees within a tiny horizon -> censored (not secured), clean.
    s3, clock = FakeS3(busy_creates=10_000), FakeClock()
    config = DartLiveConfig(trial_id="live-t3", poll_interval_s=5.0, observation_horizon_s=20.0)
    summary = run_live(config, s3, tmp_path, monotonic=clock.monotonic, sleeper=clock.sleep)

    assert summary.status == "not_secured"
    assert summary.marker_verified is False
    assert summary.censored is True
    assert summary.cleanup_status == "complete"


def test_region_guard() -> None:
    config = DartLiveConfig(trial_id="x", region="us-west-2")
    try:
        config.validate()
    except ValueError:
        return
    raise AssertionError("expected region guard to reject us-west-2")
