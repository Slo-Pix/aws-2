"""One live DART reclaim episode against real AWS (owner account only).

The measured head-to-head (`measured_dart.py`) is a simulation parameterized by
the measured delay. This runs DART *for real*: the owner creates and deletes an
S3 bucket, then the DART defender retries `CreateBucket` at a dense attacker-safe
cadence until it re-secures the name, recording the actual time-to-secure. The
first attempt fires immediately after deletion, so the episode also records
whether an early single attempt (the static-wait baseline policy) would have failed.

Only the owner account is used; no attacker, no third-party names. The reclaim
primitive is exactly the one Experiments 1-3 measured cross-account, so the
time-to-secure here is the *owner's* deallocation delay for the same name.
"""

from __future__ import annotations

import argparse
import json
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import boto3
from botocore.exceptions import ClientError

from .experiment_records import EpisodeRecord, EventRecord, append_event, write_episode_csv
from .s3_resource_pilot import (
    DEFAULT_RESULTS_DIR,
    EXPECTED_VICTIM_ACCOUNT,
    EXPECTED_ATTACKER_ACCOUNT,
    MARKER_KEY,
    account_id,
    client_error_details,
    create_bucket_parameters,
    utc_now,
)

# Errors that mean "the name is not free yet" (retry), not a hard failure.
NAME_BUSY_CODES = {"BucketAlreadyExists", "BucketAlreadyOwnedByYou", "OperationAborted"}


@dataclass(frozen=True)
class DartLiveConfig:
    trial_id: str
    region: str = "us-east-1"
    poll_interval_s: float = 30.0
    observation_horizon_s: float = 5400.0
    victim_profile: str = "coll-controller-victim"

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]{1,32}", self.trial_id):
            raise ValueError("trial_id must contain 1-32 lowercase letters, digits, or -")
        if self.region != "us-east-1":
            raise ValueError("the live DART pilot is restricted to us-east-1")
        if self.poll_interval_s <= 0:
            raise ValueError("poll_interval_s must be positive")
        if self.observation_horizon_s <= 0:
            raise ValueError("observation_horizon_s must be positive")

    @property
    def bucket_name(self) -> str:
        return f"coll-dart-live-{self.trial_id}"


def _marker_bytes(trial_id: str) -> bytes:
    return json.dumps(
        {"trial_id": trial_id, "actor": "defender", "purpose": "owned-account DART reclaim"},
        sort_keys=True,
    ).encode("utf-8")


def run_live(
    config: DartLiveConfig,
    victim_s3: Any,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> EpisodeRecord:
    """Run one live DART reclaim episode and return its summary."""
    config.validate()
    episode_dir = results_dir / config.trial_id
    event_path = episode_dir / "events.jsonl"
    if event_path.exists():
        raise FileExistsError(f"trial already exists: {config.trial_id}")

    started_at_utc = utc_now()
    started_at = monotonic()
    sequence = 0
    defender_attempts = 0
    first_failed_elapsed: float | None = None
    last_failed_elapsed: float | None = None
    first_success_elapsed: float | None = None
    early_attempt_secured: bool | None = None
    deletion_completed_at: float | None = None
    secured = False
    marker_verified = False
    bucket_live = False
    cleanup_errors = 0
    status = "running"
    marker = _marker_bytes(config.trial_id)

    def record(event_type: str, operation: str, outcome: str, *, error_code: str = "",
               details: dict[str, Any] | None = None) -> None:
        nonlocal sequence
        sequence += 1
        append_event(
            event_path,
            EventRecord(
                trial_id=config.trial_id,
                sequence=sequence,
                timestamp_utc=utc_now(),
                event_type=event_type,
                actor="defender",
                account_id=EXPECTED_VICTIM_ACCOUNT,
                service="s3",
                operation=operation,
                outcome=outcome,
                elapsed_s=max(0.0, monotonic() - started_at),
                error_code=error_code,
                details=details or {},
            ),
        )

    try:
        victim_s3.create_bucket(**create_bucket_parameters(config.bucket_name, config.region))
        bucket_live = True
        victim_s3.put_object(Bucket=config.bucket_name, Key=MARKER_KEY, Body=marker,
                             ContentType="application/json")
        record("setup", "CreateBucket+PutObject", "success",
               details={"bucket": config.bucket_name})

        victim_s3.delete_object(Bucket=config.bucket_name, Key=MARKER_KEY)
        victim_s3.delete_bucket(Bucket=config.bucket_name)
        deletion_completed_at = monotonic()
        bucket_live = False
        record("deletion", "DeleteBucket", "success", details={"t0": True})

        # DART defender: retry CreateBucket at a dense cadence until the name is
        # free again. The FIRST attempt (t ~ 0) doubles as the static-early probe.
        while monotonic() - deletion_completed_at <= config.observation_horizon_s:
            defender_attempts += 1
            elapsed = monotonic() - deletion_completed_at
            try:
                victim_s3.create_bucket(**create_bucket_parameters(config.bucket_name, config.region))
                bucket_live = True
                secured = True
                first_success_elapsed = elapsed
                if defender_attempts == 1:
                    early_attempt_secured = True
                record("reclaim_attempt", "CreateBucket", "success",
                       details={"attempt": defender_attempts, "since_deletion_s": elapsed})
                break
            except ClientError as error:
                code, _ = client_error_details(error)
                if code not in NAME_BUSY_CODES:
                    raise
                if defender_attempts == 1:
                    early_attempt_secured = False
                if first_failed_elapsed is None:
                    first_failed_elapsed = elapsed
                last_failed_elapsed = elapsed
                record("reclaim_attempt", "CreateBucket", "name_busy", error_code=code,
                       details={"attempt": defender_attempts, "since_deletion_s": elapsed})
                remaining = config.observation_horizon_s - (monotonic() - deletion_completed_at)
                if remaining <= 0:
                    break
                sleeper(min(config.poll_interval_s, remaining))

        if secured:
            victim_s3.put_object(Bucket=config.bucket_name, Key=MARKER_KEY, Body=marker,
                                 ContentType="application/json")
            response = victim_s3.get_object(Bucket=config.bucket_name, Key=MARKER_KEY)
            marker_verified = response["Body"].read() == marker
            record("ground_truth", "GetObject", "success" if marker_verified else "mismatch",
                   details={"marker_verified": marker_verified,
                            "time_to_secure_s": first_success_elapsed,
                            "defender_attempts": defender_attempts})
            status = "secured" if marker_verified else "marker_mismatch"
        else:
            status = "not_secured"
    except Exception as error:  # noqa: BLE001 - recorded then re-summarized
        status = "aborted"
        record("fatal", type(error).__name__, "failure", details={"message": str(error)})
    finally:
        if bucket_live:
            try:
                victim_s3.delete_object(Bucket=config.bucket_name, Key=MARKER_KEY)
            except ClientError as error:
                code, _ = client_error_details(error)
                if code not in {"NoSuchKey", "NoSuchBucket"}:
                    cleanup_errors += 1
            try:
                victim_s3.delete_bucket(Bucket=config.bucket_name)
                record("cleanup", "DeleteBucket", "success")
            except ClientError as error:
                code, _ = client_error_details(error)
                if code != "NoSuchBucket":
                    cleanup_errors += 1
                    record("cleanup", "DeleteBucket", "failure", error_code=code)

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"dart-live-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="s3_bucket",
        endpoint_form="resource_only",
        region=config.region,
        dns_zone="",
        dnssec="not_applicable",
        policy="dart_live_reclaim",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=config.bucket_name,
        marker_id=config.trial_id,
        attempt_interval_s=config.poll_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=0,
        defender_attempts=defender_attempts,
        winning_actor="defender" if secured else "none",
        winning_account_id=EXPECTED_VICTIM_ACCOUNT if secured else "",
        marker_verified=marker_verified,
        release_lower_bound_s=last_failed_elapsed,
        release_upper_bound_s=first_success_elapsed,
        deletion_api_latency_s=None,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=first_success_elapsed,
        censored=not secured,
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        estimated_cost_usd=0.01,
        error_count=cleanup_errors,
        retry_count=max(0, defender_attempts - 1),
        legacy_w_t_min=None,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    # Stash the early-attempt outcome in a sidecar for the analysis narrative.
    (episode_dir / "early_attempt.json").write_text(
        json.dumps({"early_attempt_secured": early_attempt_secured,
                    "first_failed_elapsed_s": first_failed_elapsed,
                    "first_success_elapsed_s": first_success_elapsed,
                    "defender_attempts": defender_attempts}, sort_keys=True),
        encoding="utf-8",
    )
    return summary


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--trial-id", default=f"live-{uuid.uuid4().hex[:8]}")
    argument_parser.add_argument("--poll-interval-s", type=float, default=30.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=5400.0)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    config = DartLiveConfig(
        trial_id=arguments.trial_id,
        poll_interval_s=arguments.poll_interval_s,
        observation_horizon_s=arguments.observation_horizon_s,
    )
    config.validate()
    plan = {
        "experiment": "live DART reclaim (owner self-reclaim timing)",
        "trial_id": config.trial_id,
        "bucket": config.bucket_name,
        "poll_interval_s": config.poll_interval_s,
        "observation_horizon_s": config.observation_horizon_s,
        "estimated_upper_cost_usd": 0.01,
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0

    if account_id(config.victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("unexpected victim account")
    victim_s3 = boto3.Session(profile_name=config.victim_profile).client(
        "s3", region_name=config.region
    )
    summary = run_live(config=config, victim_s3=victim_s3, results_dir=arguments.results_dir)
    print(json.dumps({"trial_id": summary.trial_id, "status": summary.status,
                      "time_to_secure_s": summary.release_upper_bound_s,
                      "defender_attempts": summary.defender_attempts,
                      "cleanup_status": summary.cleanup_status}, sort_keys=True))
    return 0 if summary.status == "secured" and summary.cleanup_status == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
