"""Offline tests for S3 campaign construction and analysis outputs."""

from __future__ import annotations

import csv
import tempfile
from pathlib import Path

from exposure_sim.experiment_records import EpisodeRecord, write_episode_csv
from exposure_sim.s3_release_analysis import generate_outputs, wilson_interval
from exposure_sim.s3_release_campaign import DEFAULT_PREFIX, build_configs


def episode(trial_id: str, censored: bool) -> EpisodeRecord:
    return EpisodeRecord(
        trial_id=trial_id,
        cell_id="s3-resource-us-east-1",
        started_at_utc="2026-08-03T00:00:00Z",
        ended_at_utc="2026-08-03T01:30:00Z",
        status="censored" if censored else "attacker_reclaimed",
        resource_class="s3_bucket",
        endpoint_form="resource_only",
        region="us-east-1",
        dns_zone="",
        dnssec="not_applicable",
        policy="attacker_probe",
        victim_account_id="111111111111",
        attacker_account_id="222222222222",
        resource_name=f"coll-s3-release-{trial_id}",
        marker_id=trial_id,
        attempt_interval_s=60.0,
        observation_horizon_s=5400.0,
        attacker_attempts=90,
        defender_attempts=0,
        winning_actor="none" if censored else "attacker",
        winning_account_id="" if censored else "222222222222",
        marker_verified=not censored,
        release_lower_bound_s=5340.0 if censored else 3600.0,
        release_upper_bound_s=None if censored else 3660.0,
        deletion_api_latency_s=0.5,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=None,
        censored=censored,
        cleanup_status="complete",
        estimated_cost_usd=0.01,
        error_count=90 if censored else 60,
        retry_count=90 if censored else 60,
    )


def test_campaign_requires_exactly_fifteen_episodes() -> None:
    configs = build_configs(15, "us-east-1", 60.0, 5400.0)
    assert len(configs) == 15
    assert len({config.trial_id for config in configs}) == 15
    try:
        build_configs(14, "us-east-1", 60.0, 5400.0)
    except ValueError as error:
        assert "exactly 15" in str(error)
    else:
        raise AssertionError("campaign accepted fewer than 15 episodes")


def test_wilson_interval_contains_observed_proportion() -> None:
    lower, upper = wilson_interval(3, 15)
    assert lower < 3 / 15 < upper


def test_analysis_generates_csv_table_and_graph() -> None:
    root = Path(tempfile.mkdtemp())
    results_dir = root / "aws"
    output_dir = root / "output"
    for index in range(1, 16):
        trial_id = f"{DEFAULT_PREFIX}{index:03d}"
        write_episode_csv(
            results_dir / trial_id / "episode.csv",
            [episode(trial_id, censored=index > 3)],
        )

    assert generate_outputs(results_dir, output_dir, DEFAULT_PREFIX) == 15
    aggregate = output_dir / "experiment-1-episodes.csv"
    table = output_dir / "experiment-1-table.md"
    graph = output_dir / "experiment-1-release-intervals.png"
    with aggregate.open(encoding="utf-8", newline="") as stream:
        assert len(list(csv.DictReader(stream))) == 15
    assert "| 15 | 3 | 12 |" in table.read_text(encoding="utf-8")
    assert graph.stat().st_size > 1000