"""Bounded, controlled S3 bucket-name release pilot.

The pilot uses only the two configured research accounts. It creates one private
bucket in the victim account, deletes it, probes the same name from the
controlled-attacker account, verifies an inert marker after a successful claim,
and cleans up. It does not create DNS records or scan third-party names.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Callable, Protocol

import boto3
from botocore.exceptions import ClientError

from .experiment_records import (
    EpisodeRecord,
    EventRecord,
    append_event,
    write_episode_csv,
)

# Account IDs are anonymized for double-blind review; set the environment
# variables below to run the harness against your own research accounts.
EXPECTED_VICTIM_ACCOUNT = os.environ.get("VICTIM_ACCOUNT_ID", "111111111111")
EXPECTED_ATTACKER_ACCOUNT = os.environ.get("ATTACKER_ACCOUNT_ID", "222222222222")
DEFAULT_RESULTS_DIR = Path(__file__).resolve().parents[2] / "results" / "aws"
MARKER_KEY = "ownership-marker.json"


class S3Client(Protocol):
    def create_bucket(self, **kwargs: Any) -> dict[str, Any]: ...

    def put_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def get_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def delete_object(self, **kwargs: Any) -> dict[str, Any]: ...

    def delete_bucket(self, **kwargs: Any) -> dict[str, Any]: ...


@dataclass(frozen=True)
class PilotConfig:
    trial_id: str
    region: str = "us-east-1"
    attempt_interval_s: float = 60.0
    observation_horizon_s: float = 7200.0
    victim_profile: str = "coll-controller-victim"
    attacker_profile: str = "coll-attacker"

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]{1,32}", self.trial_id):
            raise ValueError("trial_id must contain 1-32 lowercase letters, digits, or -")
        if self.attempt_interval_s <= 0:
            raise ValueError("attempt_interval_s must be positive")
        if self.observation_horizon_s <= 0:
            raise ValueError("observation_horizon_s must be positive")
        if self.attempt_interval_s > self.observation_horizon_s:
            raise ValueError("attempt interval cannot exceed observation horizon")

    @property
    def bucket_name(self) -> str:
        return f"coll-s3-release-{self.trial_id}"


def utc_now() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def create_bucket_parameters(bucket_name: str, region: str) -> dict[str, Any]:
    parameters: dict[str, Any] = {"Bucket": bucket_name}
    if region != "us-east-1":
        parameters["CreateBucketConfiguration"] = {
            "LocationConstraint": region
        }
    return parameters


def client_error_details(error: ClientError) -> tuple[str, str]:
    error_code = str(error.response.get("Error", {}).get("Code", "Unknown"))
    request_id = str(error.response.get("ResponseMetadata", {}).get("RequestId", ""))
    return error_code, request_id


def run_pilot(
    config: PilotConfig,
    victim_s3: S3Client,
    attacker_s3: S3Client,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> EpisodeRecord:
    """Run one bounded episode and return its analysis-ready summary."""
    config.validate()
    episode_dir = results_dir / config.trial_id
    event_path = episode_dir / "events.jsonl"
    if event_path.exists():
        raise FileExistsError(f"trial already exists: {config.trial_id}")

    started_at_utc = utc_now()
    started_at = monotonic()
    sequence = 0
    attacker_attempts = 0
    error_count = 0
    retry_count = 0
    last_failed_elapsed: float | None = None
    first_success_elapsed: float | None = None
    deletion_api_latency: float | None = None
    deletion_completed_at: float | None = None
    marker_verified = False
    winning_actor = "none"
    winning_account_id = ""
    status = "running"
    victim_bucket_exists = False
    attacker_bucket_exists = False
    cleanup_errors = 0
    marker = {
        "trial_id": config.trial_id,
        "purpose": "owned-account subdomain-takeover research",
        "actor": "controlled-attacker",
    }
    marker_bytes = json.dumps(marker, sort_keys=True).encode("utf-8")

    def record(
        event_type: str,
        actor: str,
        account_id: str,
        operation: str,
        outcome: str,
        *,
        request_id: str = "",
        error_code: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        nonlocal sequence
        sequence += 1
        append_event(
            event_path,
            EventRecord(
                trial_id=config.trial_id,
                sequence=sequence,
                timestamp_utc=utc_now(),
                event_type=event_type,
                actor=actor,
                account_id=account_id,
                service="s3",
                operation=operation,
                outcome=outcome,
                elapsed_s=max(0.0, monotonic() - started_at),
                request_id=request_id,
                error_code=error_code,
                details=details or {},
            ),
        )

    try:
        response = victim_s3.create_bucket(
            **create_bucket_parameters(config.bucket_name, config.region)
        )
        victim_bucket_exists = True
        record(
            "setup",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "CreateBucket",
            "success",
            request_id=str(response.get("ResponseMetadata", {}).get("RequestId", "")),
            details={"bucket": config.bucket_name, "region": config.region},
        )
        victim_s3.put_object(
            Bucket=config.bucket_name,
            Key=MARKER_KEY,
            Body=json.dumps({**marker, "actor": "victim"}).encode("utf-8"),
            ContentType="application/json",
        )
        record(
            "setup",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "PutObject",
            "success",
        )
        victim_s3.delete_object(Bucket=config.bucket_name, Key=MARKER_KEY)
        delete_started = monotonic()
        response = victim_s3.delete_bucket(Bucket=config.bucket_name)
        deletion_api_latency = monotonic() - delete_started
        deletion_completed_at = monotonic()
        victim_bucket_exists = False
        record(
            "deletion",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "DeleteBucket",
            "success",
            request_id=str(response.get("ResponseMetadata", {}).get("RequestId", "")),
        )

        while monotonic() - deletion_completed_at <= config.observation_horizon_s:
            attacker_attempts += 1
            try:
                response = attacker_s3.create_bucket(
                    **create_bucket_parameters(config.bucket_name, config.region)
                )
                attacker_bucket_exists = True
                first_success_elapsed = monotonic() - deletion_completed_at
                winning_actor = "attacker"
                winning_account_id = EXPECTED_ATTACKER_ACCOUNT
                record(
                    "reclaim_attempt",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "CreateBucket",
                    "success",
                    request_id=str(
                        response.get("ResponseMetadata", {}).get("RequestId", "")
                    ),
                    details={
                        "attempt": attacker_attempts,
                        "since_deletion_s": first_success_elapsed,
                    },
                )
                break
            except ClientError as error:
                error_code, request_id = client_error_details(error)
                if error_code not in {"BucketAlreadyExists", "OperationAborted"}:
                    raise
                error_count += 1
                retry_count += 1
                last_failed_elapsed = monotonic() - deletion_completed_at
                record(
                    "reclaim_attempt",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "CreateBucket",
                    "failure",
                    request_id=request_id,
                    error_code=error_code,
                    details={
                        "attempt": attacker_attempts,
                        "since_deletion_s": last_failed_elapsed,
                    },
                )
                remaining = config.observation_horizon_s - (
                    monotonic() - deletion_completed_at
                )
                if remaining <= 0:
                    break
                sleeper(min(config.attempt_interval_s, remaining))

        if attacker_bucket_exists:
            attacker_s3.put_object(
                Bucket=config.bucket_name,
                Key=MARKER_KEY,
                Body=marker_bytes,
                ContentType="application/json",
            )
            response = attacker_s3.get_object(
                Bucket=config.bucket_name, Key=MARKER_KEY
            )
            marker_verified = response["Body"].read() == marker_bytes
            record(
                "ground_truth",
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                "GetObject",
                "success" if marker_verified else "mismatch",
                details={"marker_verified": marker_verified},
            )
            status = "attacker_reclaimed" if marker_verified else "marker_mismatch"
        else:
            status = "censored"
    except Exception as error:
        error_count += 1
        status = "aborted"
        record(
            "fatal",
            "controller",
            EXPECTED_VICTIM_ACCOUNT,
            type(error).__name__,
            "failure",
            details={"message": str(error)},
        )
    finally:
        for actor, account_id, client, bucket_exists in (
            (
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                attacker_s3,
                attacker_bucket_exists,
            ),
            ("victim", EXPECTED_VICTIM_ACCOUNT, victim_s3, victim_bucket_exists),
        ):
            if not bucket_exists:
                continue
            try:
                client.delete_object(Bucket=config.bucket_name, Key=MARKER_KEY)
            except ClientError as error:
                error_code, _ = client_error_details(error)
                if error_code not in {"NoSuchKey", "NoSuchBucket"}:
                    cleanup_errors += 1
            try:
                response = client.delete_bucket(Bucket=config.bucket_name)
                record(
                    "cleanup",
                    actor,
                    account_id,
                    "DeleteBucket",
                    "success",
                    request_id=str(
                        response.get("ResponseMetadata", {}).get("RequestId", "")
                    ),
                )
            except ClientError as error:
                cleanup_errors += 1
                error_code, request_id = client_error_details(error)
                record(
                    "cleanup",
                    actor,
                    account_id,
                    "DeleteBucket",
                    "failure",
                    request_id=request_id,
                    error_code=error_code,
                )

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"s3-resource-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="s3_bucket",
        endpoint_form="resource_only",
        region=config.region,
        dns_zone="",
        dnssec="not_applicable",
        policy="attacker_probe",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=config.bucket_name,
        marker_id=config.trial_id,
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=attacker_attempts,
        defender_attempts=0,
        winning_actor=winning_actor,
        winning_account_id=winning_account_id,
        marker_verified=marker_verified,
        release_lower_bound_s=last_failed_elapsed,
        release_upper_bound_s=first_success_elapsed,
        deletion_api_latency_s=deletion_api_latency,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=(
            max(0.0, monotonic() - deletion_completed_at - first_success_elapsed)
            if first_success_elapsed is not None and deletion_completed_at is not None
            else None
        ),
        detection_latency_s=None,
        containment_latency_s=None,
        censored=status == "censored",
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        estimated_cost_usd=0.01,
        error_count=error_count + cleanup_errors,
        retry_count=retry_count,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    return summary


def account_id(profile: str) -> str:
    session = boto3.Session(profile_name=profile)
    return str(session.client("sts").get_caller_identity()["Account"])


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument(
        "--trial-id", default=f"pilot-{uuid.uuid4().hex[:12]}"
    )
    argument_parser.add_argument("--region", default="us-east-1")
    argument_parser.add_argument("--attempt-interval-s", type=float, default=60.0)
    argument_parser.add_argument(
        "--observation-horizon-s", type=float, default=7200.0
    )
    argument_parser.add_argument(
        "--results-dir", type=Path, default=DEFAULT_RESULTS_DIR
    )
    argument_parser.add_argument(
        "--execute",
        action="store_true",
        help="perform the approved create/delete/reclaim episode",
    )
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    config = PilotConfig(
        trial_id=arguments.trial_id,
        region=arguments.region,
        attempt_interval_s=arguments.attempt_interval_s,
        observation_horizon_s=arguments.observation_horizon_s,
    )
    config.validate()
    plan = {
        "trial_id": config.trial_id,
        "bucket": config.bucket_name,
        "region": config.region,
        "victim_profile": config.victim_profile,
        "attacker_profile": config.attacker_profile,
        "attempt_interval_s": config.attempt_interval_s,
        "observation_horizon_s": config.observation_horizon_s,
        "dns_records": 0,
        "public_resources": 0,
        "estimated_upper_cost_usd": 0.01,
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0

    victim_account = account_id(config.victim_profile)
    attacker_account = account_id(config.attacker_profile)
    if victim_account != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError(f"unexpected victim account: {victim_account}")
    if attacker_account != EXPECTED_ATTACKER_ACCOUNT:
        raise RuntimeError(f"unexpected attacker account: {attacker_account}")

    victim_s3 = boto3.Session(profile_name=config.victim_profile).client(
        "s3", region_name=config.region
    )
    attacker_s3 = boto3.Session(profile_name=config.attacker_profile).client(
        "s3", region_name=config.region
    )
    summary = run_pilot(
        config=config,
        victim_s3=victim_s3,
        attacker_s3=attacker_s3,
        results_dir=arguments.results_dir,
    )
    print(json.dumps(summary.__dict__, indent=2, sort_keys=True))
    successful_status = summary.status in {"attacker_reclaimed", "censored"}
    return 0 if successful_status and summary.cleanup_status == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())