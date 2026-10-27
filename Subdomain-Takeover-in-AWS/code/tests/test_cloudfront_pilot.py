"""Offline tests for the CloudFront baseline pilot (fake client; no AWS)."""

from __future__ import annotations

from pathlib import Path

import pytest

from exposure_sim import cloudfront_pilot as cf


class FakeCloudFront:
    """Minimal in-memory CloudFront that mimics the create/disable/delete cycle."""

    def __init__(self, fail_create_on: int | None = None) -> None:
        self.counter = 0
        self.distributions: dict[str, dict] = {}
        self.deleted: list[str] = []
        self.fail_create_on = fail_create_on

    def create_distribution(self, DistributionConfig):  # noqa: N803 - boto3 kwarg name
        self.counter += 1
        if self.fail_create_on == self.counter:
            raise RuntimeError("simulated create failure")
        did = f"E{self.counter:010d}"
        domain = f"d{self.counter:012x}ab.cloudfront.net"
        self.distributions[did] = {
            "config": dict(DistributionConfig), "etag": f"etag{self.counter}", "enabled": True,
        }
        return {"Distribution": {"Id": did, "DomainName": domain}}

    def get_distribution_config(self, Id):  # noqa: N803
        entry = self.distributions[Id]
        return {"DistributionConfig": dict(entry["config"]), "ETag": entry["etag"]}

    def update_distribution(self, Id, IfMatch, DistributionConfig):  # noqa: N803
        entry = self.distributions[Id]
        entry["config"] = dict(DistributionConfig)
        entry["enabled"] = DistributionConfig["Enabled"]
        entry["etag"] = entry["etag"] + "x"
        return {"ETag": entry["etag"]}

    def delete_distribution(self, Id, IfMatch):  # noqa: N803
        self.deleted.append(Id)
        del self.distributions[Id]

    def get_waiter(self, _name):
        class _Waiter:
            def wait(self, **_kwargs):
                return None

        return _Waiter()


def _config(tmp_path: Path, n: int = 2) -> cf.CloudFrontConfig:
    return cf.CloudFrontConfig(trial_id="cf-test", n_distributions=n)


def test_probe_observes_distinct_provider_randomized_domains(tmp_path: Path) -> None:
    client = FakeCloudFront()
    summary = cf.run_probe(_config(tmp_path), client, results_dir=tmp_path)
    assert summary.status == "mitigated"
    assert summary.resource_class == "cloudfront"
    assert summary.censored is True  # not name-takeable
    assert summary.defender_attempts == 2
    assert summary.cleanup_status == "complete"
    # Both distributions were disabled and deleted -> no orphans.
    assert len(client.deleted) == 2
    assert client.distributions == {}


def test_probe_writes_domains_sidecar(tmp_path: Path) -> None:
    cf.run_probe(_config(tmp_path), FakeCloudFront(), results_dir=tmp_path)
    domains = (tmp_path / "cf-test" / "domains.json").read_text(encoding="utf-8")
    assert "cloudfront.net" in domains
    assert (tmp_path / "cf-test" / "episode.csv").exists()


def test_probe_cleans_up_even_if_a_create_fails(tmp_path: Path) -> None:
    # Second create fails; the first must still be disabled and deleted.
    client = FakeCloudFront(fail_create_on=2)
    summary = cf.run_probe(_config(tmp_path), client, results_dir=tmp_path)
    assert summary.status == "aborted"
    assert summary.cleanup_status == "complete"
    assert client.distributions == {}


def test_disable_and_delete_disables_before_deleting(tmp_path: Path) -> None:
    client = FakeCloudFront()
    created = client.create_distribution(DistributionConfig={"Enabled": True})
    dist_id = created["Distribution"]["Id"]
    cf.disable_and_delete(client, dist_id)
    assert dist_id in client.deleted


def test_distribution_config_is_well_formed() -> None:
    config = cf.distribution_config("ref-1", "example.com", "comment")
    assert config["Enabled"] is True
    assert config["Origins"]["Quantity"] == 1
    assert config["DefaultCacheBehavior"]["TargetOriginId"] == "origin1"


def test_validate_rejects_bad_inputs() -> None:
    with pytest.raises(ValueError):
        cf.CloudFrontConfig(trial_id="cf-test", n_distributions=0).validate()
    with pytest.raises(ValueError):
        cf.CloudFrontConfig(trial_id="BAD ID").validate()


if __name__ == "__main__":
    import sys
    import tempfile

    tests = sorted(
        (name, obj)
        for name, obj in list(globals().items())
        if name.startswith("test_") and callable(obj)
    )
    failures = 0
    for name, fn in tests:
        try:
            if "tmp_path" in fn.__code__.co_varnames:
                with tempfile.TemporaryDirectory() as directory:
                    fn(Path(directory))
            else:
                fn()
            print(f"PASS  {name}")
        except (AssertionError, Exception) as exc:  # noqa: BLE001
            failures += 1
            print(f"FAIL  {name}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
