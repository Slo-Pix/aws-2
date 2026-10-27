"""Offline tests for the bounded S3 resource-only pilot."""

from __future__ import annotations

import io
import tempfile
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from exposure_sim.experiment_records import read_events
from exposure_sim.s3_resource_pilot import PilotConfig, run_pilot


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
        self.objects: dict[str, bytes] = {}
        self.bucket_exists = False
        self.cleanup_count = 0

    def create_bucket(self, **kwargs: Any) -> dict[str, Any]:
        self.create_attempts += 1
        if self.create_attempts <= self.failures_before_success:
            raise ClientError(
                {
                    "Error": {"Code": "BucketAlreadyExists"},
                    "ResponseMetadata": {"RequestId": f"failed-{self.create_attempts}"},
                },
                "CreateBucket",
            )
        self.bucket_exists = True
        return {"ResponseMetadata": {"RequestId": "created"}}

    def put_object(self, **kwargs: Any) -> dict[str, Any]:
        self.objects[str(kwargs["Key"])] = bytes(kwargs["Body"])
        return {"ResponseMetadata": {"RequestId": "put"}}

    def get_object(self, **kwargs: Any) -> dict[str, Any]:
        return {"Body": io.BytesIO(self.objects[str(kwargs["Key"])])}

    def delete_object(self, **kwargs: Any) -> dict[str, Any]:
        self.objects.pop(str(kwargs["Key"]), None)
        return {"ResponseMetadata": {"RequestId": "delete-object"}}

    def delete_bucket(self, **kwargs: Any) -> dict[str, Any]:
        self.bucket_exists = False
        self.cleanup_count += 1
        return {"ResponseMetadata": {"RequestId": "delete-bucket"}}


def test_failed_then_successful_claim_is_interval_censored() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeS3Client()
    attacker = FakeS3Client(failures_before_success=1)
    config = PilotConfig(
        trial_id="offline-001",
        attempt_interval_s=60.0,
        observation_horizon_s=600.0,
    )

    summary = run_pilot(
        config,
        victim,
        attacker,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
    )

    assert summary.status == "attacker_reclaimed"
    assert summary.release_lower_bound_s == 0.0
    assert summary.release_upper_bound_s == 60.0
    assert summary.attacker_attempts == 2
    assert summary.marker_verified
    assert summary.cleanup_status == "complete"
    assert not victim.bucket_exists
    assert not attacker.bucket_exists
    assert (results_dir / "offline-001" / "episode.csv").exists()
    events = read_events(results_dir / "offline-001" / "events.jsonl")
    assert [event.sequence for event in events] == list(range(1, len(events) + 1))
    assert any(event.event_type == "ground_truth" for event in events)
    assert any(event.event_type == "cleanup" for event in events)


def test_invalid_bounds_are_rejected_before_api_calls() -> None:
    config = PilotConfig(
        trial_id="offline-002",
        attempt_interval_s=60.0,
        observation_horizon_s=30.0,
    )
    try:
        config.validate()
    except ValueError as error:
        assert "attempt interval" in str(error)
    else:
        raise AssertionError("invalid pilot bounds were accepted")


if __name__ == "__main__":
    test_failed_then_successful_claim_is_interval_censored()
    test_invalid_bounds_are_rejected_before_api_calls()
    print("2/2 passed")