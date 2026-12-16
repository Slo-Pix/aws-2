"""Offline tests for experiment result persistence."""

from __future__ import annotations

import csv
import tempfile
from pathlib import Path

from exposure_sim.experiment_records import (
    EpisodeRecord,
    EventRecord,
    append_event,
    read_events,
    write_episode_csv,
)


def test_event_jsonl_round_trip_preserves_order() -> None:
    output = Path(tempfile.mkdtemp()) / "events.jsonl"
    first = EventRecord(
        trial_id="s3-resource-001",
        sequence=1,
        timestamp_utc="2026-08-03T00:00:00Z",
        event_type="api_response",
        actor="victim",
        account_id="111111111111",
        service="s3",
        operation="DeleteBucket",
        outcome="success",
        elapsed_s=0.3,
        request_id="request-1",
        details={"region": "us-east-1"},
    )
    second = EventRecord(
        trial_id="s3-resource-001",
        sequence=2,
        timestamp_utc="2026-08-03T00:01:00Z",
        event_type="reclaim_attempt",
        actor="attacker",
        account_id="222222222222",
        service="s3",
        operation="CreateBucket",
        outcome="failure",
        elapsed_s=60.0,
        error_code="BucketAlreadyExists",
    )

    append_event(output, first)
    append_event(output, second)

    assert read_events(output) == [first, second]


def test_episode_csv_preserves_new_and_legacy_fields() -> None:
    output = Path(tempfile.mkdtemp()) / "episodes.csv"
    episode = EpisodeRecord(
        trial_id="s3-resource-001",
        cell_id="s3-resource-us-east-1",
        started_at_utc="2026-08-03T00:00:00Z",
        ended_at_utc="2026-08-03T00:02:00Z",
        status="secured",
        resource_class="s3_website",
        endpoint_form="resource_only",
        region="us-east-1",
        dns_zone="",
        dnssec="not_applicable",
        policy="attacker_probe",
        victim_account_id="111111111111",
        attacker_account_id="222222222222",
        resource_name="coll-s3-resource-001",
        marker_id="marker-001",
        attempt_interval_s=60.0,
        observation_horizon_s=600.0,
        attacker_attempts=2,
        defender_attempts=0,
        winning_actor="attacker",
        winning_account_id="222222222222",
        marker_verified=True,
        release_lower_bound_s=60.0,
        release_upper_bound_s=120.0,
        deletion_api_latency_s=0.3,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=0.2,
        detection_latency_s=None,
        containment_latency_s=0.2,
        censored=False,
        cleanup_status="complete",
        estimated_cost_usd=0.0,
        error_count=1,
        retry_count=1,
        legacy_w_t_min=5.0,
        legacy_alpha=0.0,
        legacy_tau_min=0.0,
        legacy_memory_pct=12.5,
        legacy_cpu_time_ms=4.2,
        legacy_network_bytes=1024,
    )

    write_episode_csv(output, [episode])

    with output.open(encoding="utf-8", newline="") as stream:
        row = next(csv.DictReader(stream))
    assert row["trial_id"] == "s3-resource-001"
    assert row["release_lower_bound_s"] == "60.0"
    assert row["release_upper_bound_s"] == "120.0"
    assert row["legacy_alpha"] == "0.0"
    assert row["legacy_network_bytes"] == "1024"


if __name__ == "__main__":
    test_event_jsonl_round_trip_preserves_order()
    test_episode_csv_preserves_new_and_legacy_fields()
    print("2/2 passed")