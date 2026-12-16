"""Offline tests for the bounded S3 website alias A pilot."""

from __future__ import annotations

import io
import tempfile
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from exposure_sim.experiment_records import read_events
from exposure_sim.s3_alias_pilot import (
    AliasPilotConfig,
    change_alias_a,
    marker_html,
    run_pilot,
)


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def monotonic(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += seconds


class FakeS3Client:
    def __init__(self, failures_before_success: int = 0) -> None:
        self.failures_before_success = failures_before_success
        self.create_attempts = 0
        self.bucket_exists = False
        self.objects: dict[str, bytes] = {}

    def create_bucket(self, **kwargs: Any) -> dict[str, Any]:
        self.create_attempts += 1
        if self.create_attempts <= self.failures_before_success:
            raise ClientError(
                {
                    "Error": {"Code": "OperationAborted"},
                    "ResponseMetadata": {"RequestId": "failed-claim"},
                },
                "CreateBucket",
            )
        self.bucket_exists = True
        return {"ResponseMetadata": {"RequestId": "created"}}

    def put_public_access_block(self, **kwargs: Any) -> dict[str, Any]:
        return {}

    def put_bucket_website(self, **kwargs: Any) -> dict[str, Any]:
        return {}

    def put_bucket_policy(self, **kwargs: Any) -> dict[str, Any]:
        return {}

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.objects[str(kwargs["Key"])] = bytes(kwargs["Body"])
        return {}

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        return {"Body": io.BytesIO(self.objects[str(kwargs["Key"])])}

    def delete_object(self, **kwargs: Any) -> dict[str, Any]:
        self.objects.pop(str(kwargs["Key"]), None)
        return {}

    def delete_bucket(self, **kwargs: Any) -> dict[str, Any]:
        self.bucket_exists = False
        return {"ResponseMetadata": {"RequestId": "deleted"}}


class FakeRoute53Client:
    def __init__(self) -> None:
        self.actions: list[str] = []
        self.record_sets: list[dict[str, Any]] = []

    def change_resource_record_sets(self, **kwargs: Any) -> dict[str, Any]:
        change = kwargs["ChangeBatch"]["Changes"][0]
        action = str(change["Action"])
        self.actions.append(action)
        self.record_sets.append(change["ResourceRecordSet"])
        return {"ChangeInfo": {"Id": f"change-{action.lower()}"}}

    def get_change(self, **kwargs: Any) -> dict[str, Any]:
        return {"ChangeInfo": {"Id": kwargs["Id"], "Status": "INSYNC"}}


def test_alias_change_uses_s3_website_alias_target() -> None:
    route53 = FakeRoute53Client()
    config = AliasPilotConfig(
        trial_id="s3a-offline-000",
        hostname="s3a-offline-000.example-testbed.tld",
    )
    change_alias_a(route53, config, "CREATE")
    record_set = route53.record_sets[0]
    assert record_set["Type"] == "A"
    assert "TTL" not in record_set
    assert "ResourceRecords" not in record_set
    assert record_set["AliasTarget"]["DNSName"] == "s3-website-us-east-1.amazonaws.com"
    assert record_set["AliasTarget"]["HostedZoneId"] == "Z3AQBSTGFYJSTF"
    assert record_set["AliasTarget"]["EvaluateTargetHealth"] is False


def test_alias_claim_verifies_marker_and_cleans_up() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeS3Client()
    attacker = FakeS3Client(failures_before_success=1)
    route53 = FakeRoute53Client()
    config = AliasPilotConfig(
        trial_id="s3a-offline-001",
        hostname="s3a-offline-001.example-testbed.tld",
        attempt_interval_s=60.0,
        observation_horizon_s=600.0,
    )

    def fetcher(_hostname: str) -> tuple[int, bytes, str | None]:
        body = marker_html(
            config.trial_id,
            "controlled-attacker" if attacker.bucket_exists else "victim",
        )
        return 200, body, None

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: ["52.216.0.1", "54.231.0.2"],
        fetcher=fetcher,
    )

    assert summary.status == "dns_control_verified"
    assert summary.endpoint_form == "alias_a"
    assert summary.cell_id == "s3-alias-us-east-1"
    assert summary.release_lower_bound_s == 0.0
    assert summary.release_upper_bound_s == 60.0
    assert summary.marker_verified
    assert summary.dnssec == "not_enabled"
    assert summary.cleanup_status == "complete"
    assert route53.actions == ["CREATE", "DELETE"]
    assert not victim.bucket_exists
    assert not attacker.bucket_exists
    events = read_events(results_dir / config.trial_id / "events.jsonl")
    assert [event.sequence for event in events] == list(range(1, len(events) + 1))
    assert sum(event.event_type == "ground_truth" for event in events) == 2
    attacker_gt = next(
        event
        for event in events
        if event.event_type == "ground_truth" and event.actor == "attacker"
    )
    assert attacker_gt.details["http_probe"] == "verified"
    assert attacker_gt.details["alias_resolvable"] is True
    assert attacker_gt.details["marker_verified"] is True


def test_alias_blocked_http_does_not_block_ground_truth() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeS3Client()
    attacker = FakeS3Client(failures_before_success=1)
    route53 = FakeRoute53Client()
    config = AliasPilotConfig(
        trial_id="s3a-offline-002",
        hostname="s3a-offline-002.example-testbed.tld",
        attempt_interval_s=60.0,
        observation_horizon_s=600.0,
    )

    def blocked_fetcher(_hostname: str) -> tuple[int, bytes, str | None]:
        return 307, b"", "http://192.168.2.6:8090/v1/ips/block/webcat?cat=40"

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: ["52.216.0.1"],
        fetcher=blocked_fetcher,
    )

    assert summary.status == "dns_control_verified"
    assert summary.marker_verified
    assert summary.cleanup_status == "complete"
    events = read_events(results_dir / config.trial_id / "events.jsonl")
    attacker_gt = next(
        event
        for event in events
        if event.event_type == "ground_truth" and event.actor == "attacker"
    )
    assert attacker_gt.details["http_probe"] == "blocked"
    assert attacker_gt.details["marker_verified"] is True


def test_alias_hostname_outside_owned_zone_is_rejected() -> None:
    config = AliasPilotConfig(
        trial_id="s3a-offline-003",
        hostname="s3a-offline-003.example.com",
    )
    try:
        config.validate()
    except ValueError as error:
        assert "approved domain" in str(error)
    else:
        raise AssertionError("hostname outside the owned zone was accepted")
