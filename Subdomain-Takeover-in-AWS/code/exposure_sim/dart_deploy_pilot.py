"""One live episode against the DEPLOYED event-driven DART controller.

``dart_live_pilot`` runs the retry loop IN-PROCESS. This module instead measures
the DEPLOYED AWS pipeline in ``framework/``: the owner creates then deletes an S3
bucket, and the CloudTrail -> EventBridge -> Step Functions -> Lambda controller
detects the delete and re-secures the name on its own. The episode records the
end-to-end detection-to-reclaim latency -- the stage the latency decomposition
previously reported as *not deployed* -- cross-checked against the delay the
Lambda writes to DynamoDB.

Owner account only; no attacker and no third-party names. The reclaim is
performed by the deployed controller, not by this process. The deleted bucket
name is the reusable identifier the controller re-secures.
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
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    account_id,
    client_error_details,
    create_bucket_parameters,
    utc_now,
)

# HeadBucket error codes that mean "the bucket is not there".
BUCKET_ABSENT_CODES = {"404", "NoSuchBucket", "NotFound"}
BUCKET_PREFIX = "coll-dart-"
HISTORY_CLASS = "s3"
DEFAULT_RULE_NAME = "coll-dart-on-delete"
DEFAULT_HISTORY_TABLE = "coll-dart-d-history"


@dataclass(frozen=True)
class DartDeployConfig:
    trial_id: str
    region: str = "us-east-1"
    poll_interval_s: float = 5.0
    delete_confirm_horizon_s: float = 180.0
    observation_horizon_s: float = 1500.0
    history_table: str = DEFAULT_HISTORY_TABLE
    victim_profile: str = "coll-controller-victim"

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]{1,40}", self.trial_id):
            raise ValueError("trial_id must contain 1-40 lowercase letters, digits, or -")
        if self.region != "us-east-1":
            raise ValueError("the DART deploy pilot is restricted to us-east-1")
        if self.poll_interval_s <= 0:
            raise ValueError("poll_interval_s must be positive")
        if self.delete_confirm_horizon_s <= 0:
            raise ValueError("delete_confirm_horizon_s must be positive")
        if self.observation_horizon_s <= self.delete_confirm_horizon_s:
            raise ValueError("observation_horizon_s must exceed delete_confirm_horizon_s")

    @property
    def bucket_name(self) -> str:
        return f"{BUCKET_PREFIX}{self.trial_id}"


def bucket_exists(s3: Any, bucket: str) -> bool:
    """True if HeadBucket succeeds; False if the bucket is absent."""
    try:
        s3.head_bucket(Bucket=bucket)
        return True
    except ClientError as error:
        code, _ = client_error_details(error)
        if code in BUCKET_ABSENT_CODES:
            return False
        raise


def lookup_observation(table: Any, region: str, bucket: str) -> float | None:
    """Return the deployed controller's recorded delay for this name, if present."""
    if table is None:
        return None
    try:
        response = table.query(
            KeyConditionExpression="class_region = :k",
            ExpressionAttributeValues={":k": f"{HISTORY_CLASS}#{region}"},
            ScanIndexForward=False,
            Limit=200,
        )
    except ClientError:
        return None
    for item in response.get("Items", []):
        if item.get("name") == bucket:
            try:
                return float(item["observed_d_seconds"])
            except (KeyError, TypeError, ValueError):
                return None
    return None


def run_episode(
    config: DartDeployConfig,
    victim_s3: Any,
    dynamodb_table: Any,
    results_dir: Path,
    *,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> EpisodeRecord:
    """Run one deployed-pipeline detection episode and return its summary."""
    config.validate()
    episode_dir = results_dir / config.trial_id
    event_path = episode_dir / "events.jsonl"
    if event_path.exists():
        raise FileExistsError(f"trial already exists: {config.trial_id}")

    started_at_utc = utc_now()
    started_at = monotonic()
    sequence = 0
    deletion_confirmed = False
    detection_latency: float | None = None
    head_observed_latency: float | None = None
    pipeline_observed_d: float | None = None
    cleanup_errors = 0
    status = "running"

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
        record("setup", "CreateBucket", "success", details={"bucket": config.bucket_name})

        victim_s3.delete_bucket(Bucket=config.bucket_name)
        t0 = monotonic()
        record("deletion", "DeleteBucket", "success", details={"t0": True})

        # 1) Confirm our own delete propagated (bucket -> absent) before we start
        #    timing the reclaim, so a stale HeadBucket 200 cannot be misread as an
        #    instant reclaim.
        while monotonic() - t0 <= config.delete_confirm_horizon_s:
            if not bucket_exists(victim_s3, config.bucket_name):
                deletion_confirmed = True
                record("deletion_confirmed", "HeadBucket", "absent",
                       details={"since_delete_s": round(monotonic() - t0, 3)})
                break
            sleeper(config.poll_interval_s)

        if not deletion_confirmed:
            status = "delete_unconfirmed"
            record("delete_unconfirmed", "HeadBucket", "present",
                   details={"horizon_s": config.delete_confirm_horizon_s})
        else:
            # 2) Wait for the DEPLOYED controller to re-secure the name.
            reclaim_at: float | None = None
            while monotonic() - t0 <= config.observation_horizon_s:
                if bucket_exists(victim_s3, config.bucket_name):
                    reclaim_at = monotonic()
                    break
                sleeper(config.poll_interval_s)
            if reclaim_at is not None:
                head_observed_latency = reclaim_at - t0
                status = "reclaim_observed"
                record("reclaim_observed", "HeadBucket", "exists",
                       details={"head_observed_s": round(head_observed_latency, 3)})
            else:
                status = "not_detected"
                record("not_detected", "HeadBucket", "absent",
                       details={"horizon_s": config.observation_horizon_s})

        # 3) Cross-check against the Lambda's DynamoDB observation for this name.
        #    That record (reclaim time - event time) is the precise pipeline
        #    latency, free of the HeadBucket poll quantization, so it is the
        #    authoritative detection-to-reclaim measurement when present.
        if status == "reclaim_observed":
            for _ in range(3):
                pipeline_observed_d = lookup_observation(
                    dynamodb_table, config.region, config.bucket_name)
                if pipeline_observed_d is not None:
                    break
                sleeper(config.poll_interval_s)
            if pipeline_observed_d is not None:
                record("cross_check", "Query", "found",
                       details={"pipeline_observed_d_s": pipeline_observed_d})
            detection_latency = (
                pipeline_observed_d if pipeline_observed_d is not None
                else head_observed_latency
            )
    except Exception as error:  # noqa: BLE001 - recorded then re-summarized
        status = "aborted"
        record("fatal", type(error).__name__, "failure", details={"message": str(error)})
    finally:
        # A controller-reclaimed bucket is left in place for the rule-disabled
        # campaign sweep (deleting it here would re-trigger the pipeline). Only a
        # setup bucket leaked by an early abort is deleted directly.
        if status == "aborted" and not deletion_confirmed:
            try:
                if bucket_exists(victim_s3, config.bucket_name):
                    victim_s3.delete_bucket(Bucket=config.bucket_name)
                    record("cleanup", "DeleteBucket", "success")
            except ClientError as error:
                code, _ = client_error_details(error)
                if code not in BUCKET_ABSENT_CODES:
                    cleanup_errors += 1
                    record("cleanup", "DeleteBucket", "failure", error_code=code)

    try:
        remaining = bucket_exists(victim_s3, config.bucket_name)
    except ClientError:
        remaining = False
    cleanup_status = "pending_sweep" if remaining else "complete"
    if cleanup_errors:
        cleanup_status = "incomplete"

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"dart-deploy-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="s3_bucket",
        endpoint_form="resource_only",
        region=config.region,
        dns_zone="",
        dnssec="not_applicable",
        policy="dart_deployed_pipeline",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=config.bucket_name,
        marker_id=config.trial_id,
        attempt_interval_s=config.poll_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=0,
        defender_attempts=1 if status == "reclaim_observed" else 0,
        winning_actor="defender" if status == "reclaim_observed" else "none",
        winning_account_id=EXPECTED_VICTIM_ACCOUNT if status == "reclaim_observed" else "",
        marker_verified=False,
        release_lower_bound_s=None,
        release_upper_bound_s=None,
        deletion_api_latency_s=None,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=detection_latency,
        containment_latency_s=None,
        censored=status != "reclaim_observed",
        cleanup_status=cleanup_status,
        estimated_cost_usd=0.01,
        error_count=cleanup_errors,
        retry_count=0,
        legacy_w_t_min=None,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    (episode_dir / "pipeline_cross_check.json").write_text(
        json.dumps(
            {
                "detection_latency_s": detection_latency,
                "pipeline_observed_d_s": pipeline_observed_d,
                "head_observed_s": head_observed_latency,
                "deletion_confirmed": deletion_confirmed,
                "status": status,
            },
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    return summary


def list_prefixed_buckets(s3: Any, prefix: str = BUCKET_PREFIX) -> list[str]:
    """Owned bucket names beginning with ``prefix``."""
    response = s3.list_buckets()
    return sorted(
        b["Name"] for b in response.get("Buckets", []) if b["Name"].startswith(prefix)
    )


def sweep_and_audit(
    admin_s3: Any,
    admin_events: Any,
    rule_name: str = DEFAULT_RULE_NAME,
    prefix: str = BUCKET_PREFIX,
    *,
    settle_s: float = 45.0,
    passes: int = 3,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Disable the trigger, delete all ``prefix`` buckets, confirm none remain.

    Disabling the EventBridge rule first prevents a deletion from re-triggering
    the controller. A short settle lets any in-flight Step Functions execution
    finish before the sweep.
    """
    rule_disabled = False
    if admin_events is not None and rule_name:
        admin_events.disable_rule(Name=rule_name)
        rule_disabled = True
        sleeper(settle_s)

    deleted: list[str] = []
    for _ in range(max(1, passes)):
        buckets = list_prefixed_buckets(admin_s3, prefix)
        if not buckets:
            break
        for name in buckets:
            try:
                admin_s3.delete_bucket(Bucket=name)
                deleted.append(name)
            except ClientError as error:
                code, _ = client_error_details(error)
                if code not in BUCKET_ABSENT_CODES:
                    raise
        sleeper(min(10.0, settle_s))

    remaining = list_prefixed_buckets(admin_s3, prefix)
    return {
        "rule_disabled": rule_disabled,
        "deleted": sorted(set(deleted)),
        "remaining": remaining,
        "clean": not remaining,
    }


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--trial-id", default=f"deploy-p{uuid.uuid4().hex[:6]}")
    argument_parser.add_argument("--poll-interval-s", type=float, default=5.0)
    argument_parser.add_argument("--delete-confirm-horizon-s", type=float, default=180.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=1500.0)
    argument_parser.add_argument("--history-table", default=DEFAULT_HISTORY_TABLE)
    argument_parser.add_argument("--rule-name", default=DEFAULT_RULE_NAME)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--no-sweep", action="store_true",
                                 help="skip the rule-disable teardown (leave buckets for a batch sweep)")
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    config = DartDeployConfig(
        trial_id=arguments.trial_id,
        poll_interval_s=arguments.poll_interval_s,
        delete_confirm_horizon_s=arguments.delete_confirm_horizon_s,
        observation_horizon_s=arguments.observation_horizon_s,
        history_table=arguments.history_table,
    )
    config.validate()
    plan = {
        "experiment": "deployed event-driven DART detection latency",
        "trial_id": config.trial_id,
        "bucket": config.bucket_name,
        "poll_interval_s": config.poll_interval_s,
        "delete_confirm_horizon_s": config.delete_confirm_horizon_s,
        "observation_horizon_s": config.observation_horizon_s,
        "history_table": config.history_table,
        "estimated_upper_cost_usd": 0.01,
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0

    if account_id(config.victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("unexpected victim account")
    session = boto3.Session(profile_name=config.victim_profile)
    victim_s3 = session.client("s3", region_name=config.region)
    table = session.resource("dynamodb", region_name=config.region).Table(config.history_table)

    summary = run_episode(config, victim_s3, table, arguments.results_dir)
    print(json.dumps({"trial_id": summary.trial_id, "status": summary.status,
                      "detection_latency_s": summary.detection_latency_s,
                      "cleanup_status": summary.cleanup_status}, sort_keys=True))

    if not arguments.no_sweep:
        events = session.client("events", region_name=config.region)
        audit = sweep_and_audit(victim_s3, events, arguments.rule_name)
        print(json.dumps({"sweep": audit}, sort_keys=True))
        if not audit["clean"]:
            return 2

    return 0 if summary.status == "reclaim_observed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
