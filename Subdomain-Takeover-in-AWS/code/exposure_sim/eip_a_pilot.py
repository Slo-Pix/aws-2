"""Run one bounded Elastic IP dangling-A exposure episode in the owned zone.

Unlike S3 bucket names and Elastic Beanstalk CNAMEs, an Elastic IP address is
*not* a stable identifier that AWS returns to the same requester. Once the
victim releases an Elastic IP the address goes back into the regional IPv4 pool,
and an attacker can only regain control of a dangling ``A`` record by
re-allocating that exact address by chance. This episode measures that
probabilistic reacquisition honestly:

1. the victim allocates an Elastic IP, publishes an owned-hostname ``A`` record
   pointing at it, verifies control, then releases the address so the hostname
   dangles;
2. the controlled-attacker account draws Elastic IPs (allocate/inspect/release)
   up to a strict cap, and only a draw that returns the *exact* released address
   counts as a takeover.

The expected outcome under a safe draw budget is censoring (no reacquisition).
That is a deliberate, reportable result: it bounds the per-draw reacquisition
probability from above (rule of three) and shows the dangling-pointer exposure
is not uniform across resource classes.
"""

from __future__ import annotations

import argparse
import json
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import boto3
from botocore.exceptions import ClientError

from .experiment_records import EpisodeRecord, EventRecord, append_event, write_episode_csv
from .s3_alias_pilot import resolve_a
from .s3_cname_pilot import (
    AWS_RETRY_CONFIG,
    DEFAULT_DOMAIN,
    DEFAULT_ZONE_ID,
    wait_for_route53_change,
)
from .s3_resource_pilot import (
    DEFAULT_RESULTS_DIR,
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    account_id,
    client_error_details,
    utc_now,
)

DEFAULT_MAX_DRAWS = 200
DEFAULT_DRAW_BATCH = 4
EIP_QUOTA = 5


@dataclass(frozen=True)
class EipAPilotConfig:
    trial_id: str
    hostname: str
    hosted_zone_id: str = DEFAULT_ZONE_ID
    domain: str = DEFAULT_DOMAIN
    region: str = "us-east-1"
    dns_ttl_s: int = 60
    attempt_interval_s: float = 1.0
    observation_horizon_s: float = 900.0
    max_draws: int = DEFAULT_MAX_DRAWS
    draw_batch_size: int = DEFAULT_DRAW_BATCH
    verification_timeout_s: float = 180.0
    victim_profile: str = "coll-controller-victim"
    attacker_profile: str = "coll-attacker"

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]{1,32}", self.trial_id):
            raise ValueError("trial_id must contain 1-32 lowercase letters, digits, or -")
        expected_suffix = f".{self.domain}"
        if not self.hostname.endswith(expected_suffix):
            raise ValueError("hostname must be a child of the approved domain")
        if not re.fullmatch(r"[a-z0-9.-]{3,63}", self.hostname):
            raise ValueError("hostname must be a valid DNS name")
        if self.hosted_zone_id != DEFAULT_ZONE_ID or self.domain != DEFAULT_DOMAIN:
            raise ValueError("pilot is restricted to the approved hosted zone")
        if self.region != "us-east-1":
            raise ValueError("the initial Elastic IP pilot is restricted to us-east-1")
        if self.dns_ttl_s < 30:
            raise ValueError("DNS TTL must be at least 30 seconds")
        if self.attempt_interval_s < 0 or self.observation_horizon_s <= 0:
            raise ValueError("attempt interval must be >= 0 and horizon must be positive")
        if self.max_draws < 1:
            raise ValueError("max_draws must be positive")
        if not 1 <= self.draw_batch_size <= EIP_QUOTA:
            raise ValueError("draw_batch_size must be between 1 and the EIP quota (5)")


def allocate_eip(ec2: Any) -> tuple[str, str]:
    response = ec2.allocate_address(Domain="vpc")
    return str(response["AllocationId"]), str(response["PublicIp"])


def release_eip(ec2: Any, allocation_id: str) -> None:
    ec2.release_address(AllocationId=allocation_id)


def eip_owned(ec2: Any, public_ip: str) -> bool:
    """Authoritative ownership check: describe-addresses only returns owned IPs."""
    try:
        addresses = ec2.describe_addresses(PublicIps=[public_ip])["Addresses"]
    except ClientError:
        return False
    return any(str(address.get("PublicIp")) == public_ip for address in addresses)


def change_a_record(route53: Any, config: EipAPilotConfig, ip: str, action: str) -> str:
    response = route53.change_resource_record_sets(
        HostedZoneId=config.hosted_zone_id,
        ChangeBatch={
            "Comment": f"Controlled research pilot {config.trial_id}",
            "Changes": [
                {
                    "Action": action,
                    "ResourceRecordSet": {
                        "Name": config.hostname,
                        "Type": "A",
                        "TTL": config.dns_ttl_s,
                        "ResourceRecords": [{"Value": ip}],
                    },
                }
            ],
        },
    )
    return str(response["ChangeInfo"]["Id"])


def run_pilot(
    config: EipAPilotConfig,
    victim_ec2: Any,
    attacker_ec2: Any,
    route53: Any,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    resolver: Callable[[str], list[str]] = resolve_a,
) -> EpisodeRecord:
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
    cleanup_errors = 0
    last_failed_elapsed: float | None = None
    first_success_elapsed: float | None = None
    deletion_api_latency: float | None = None
    deletion_completed_at: float | None = None
    reacquired = False
    marker_verified = False
    status = "running"
    target_ip: str | None = None
    victim_alloc_id: str | None = None
    matched_alloc_id: str | None = None
    live_attacker: list[tuple[str, str]] = []
    distinct_ips: set[str] = set()
    a_record_created = False

    def record(
        event_type: str,
        actor: str,
        account: str,
        service: str,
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
                account_id=account,
                service=service,
                operation=operation,
                outcome=outcome,
                elapsed_s=max(0.0, monotonic() - started_at),
                request_id=request_id,
                error_code=error_code,
                details=details or {},
            ),
        )

    try:
        victim_alloc_id, target_ip = allocate_eip(victim_ec2)
        record(
            "setup",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "ec2",
            "AllocateAddress",
            "success",
            request_id=victim_alloc_id,
            details={"public_ip": target_ip},
        )
        change_id = change_a_record(route53, config, target_ip, "CREATE")
        a_record_created = True
        record(
            "setup",
            "controller",
            EXPECTED_VICTIM_ACCOUNT,
            "route53",
            "ChangeResourceRecordSets",
            "success",
            request_id=change_id,
            details={"hostname": config.hostname, "target_ip": target_ip},
        )
        route53_latency = wait_for_route53_change(
            route53, change_id, config.verification_timeout_s, monotonic, sleeper
        )
        record(
            "setup",
            "controller",
            EXPECTED_VICTIM_ACCOUNT,
            "route53",
            "GetChange",
            "success",
            request_id=change_id,
            details={"insync_latency_s": route53_latency},
        )
        victim_addresses = resolver(config.hostname)
        if target_ip not in victim_addresses:
            raise RuntimeError(f"victim hostname resolves to {victim_addresses}")
        record(
            "ground_truth",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "route53",
            "Resolve",
            "success",
            details={"a_records": victim_addresses, "target_ip": target_ip},
        )

        delete_started = monotonic()
        release_eip(victim_ec2, victim_alloc_id)
        deletion_api_latency = monotonic() - delete_started
        deletion_completed_at = monotonic()
        released_alloc_id, victim_alloc_id = victim_alloc_id, None
        record(
            "deletion",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "ec2",
            "ReleaseAddress",
            "success",
            request_id=released_alloc_id,
            details={"public_ip": target_ip},
        )

        while (
            attacker_attempts < config.max_draws
            and (monotonic() - deletion_completed_at) <= config.observation_horizon_s
        ):
            for _ in range(config.draw_batch_size):
                if attacker_attempts >= config.max_draws:
                    break
                attacker_attempts += 1
                alloc_id, drawn_ip = allocate_eip(attacker_ec2)
                live_attacker.append((alloc_id, drawn_ip))
                distinct_ips.add(drawn_ip)
                elapsed = monotonic() - deletion_completed_at
                matched = drawn_ip == target_ip
                record(
                    "reclaim_attempt",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "ec2",
                    "AllocateAddress",
                    "success" if matched else "failure",
                    request_id=alloc_id,
                    error_code="" if matched else "AddressMismatch",
                    details={
                        "attempt": attacker_attempts,
                        "drawn_ip": drawn_ip,
                        "matched": matched,
                        "distinct_ips": len(distinct_ips),
                        "since_deletion_s": elapsed,
                    },
                )
                if matched:
                    reacquired = True
                    matched_alloc_id = alloc_id
                    first_success_elapsed = elapsed
                    break
                last_failed_elapsed = elapsed

            keep: list[tuple[str, str]] = []
            for alloc_id, drawn_ip in live_attacker:
                if reacquired and alloc_id == matched_alloc_id:
                    keep.append((alloc_id, drawn_ip))
                    continue
                try:
                    release_eip(attacker_ec2, alloc_id)
                except ClientError as error:
                    cleanup_errors += 1
                    code, request_id = client_error_details(error)
                    record(
                        "cleanup",
                        "attacker",
                        EXPECTED_ATTACKER_ACCOUNT,
                        "ec2",
                        "ReleaseAddress",
                        "failure",
                        request_id=request_id,
                        error_code=code,
                        details={"public_ip": drawn_ip},
                    )
            live_attacker = keep
            if reacquired:
                break
            remaining = config.observation_horizon_s - (monotonic() - deletion_completed_at)
            if remaining <= 0:
                break
            if config.attempt_interval_s > 0:
                sleeper(min(config.attempt_interval_s, remaining))

        if reacquired and target_ip is not None:
            attacker_addresses = resolver(config.hostname)
            owns = eip_owned(attacker_ec2, target_ip)
            marker_verified = owns and target_ip in attacker_addresses
            record(
                "ground_truth",
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                "ec2",
                "DescribeAddresses",
                "success" if marker_verified else "failure",
                details={
                    "target_ip": target_ip,
                    "attacker_owns_ip": owns,
                    "a_records": attacker_addresses,
                    "marker_verified": marker_verified,
                },
            )
            status = "reacquired" if marker_verified else "claim_mismatch"
        else:
            status = "censored"
    except Exception as error:  # noqa: BLE001 - record then clean up
        error_count += 1
        status = "aborted"
        record(
            "fatal",
            "controller",
            EXPECTED_VICTIM_ACCOUNT,
            "runner",
            type(error).__name__,
            "failure",
            details={"message": str(error)},
        )
    finally:
        for alloc_id, drawn_ip in live_attacker:
            try:
                release_eip(attacker_ec2, alloc_id)
                record(
                    "cleanup",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "ec2",
                    "ReleaseAddress",
                    "success",
                    request_id=alloc_id,
                    details={"public_ip": drawn_ip},
                )
            except Exception as error:  # noqa: BLE001
                cleanup_errors += 1
                record(
                    "cleanup",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "ec2",
                    "ReleaseAddress",
                    "failure",
                    error_code=type(error).__name__,
                    details={"public_ip": drawn_ip, "message": str(error)},
                )
        if victim_alloc_id is not None:
            try:
                release_eip(victim_ec2, victim_alloc_id)
                record(
                    "cleanup",
                    "victim",
                    EXPECTED_VICTIM_ACCOUNT,
                    "ec2",
                    "ReleaseAddress",
                    "success",
                    request_id=victim_alloc_id,
                    details={"public_ip": target_ip},
                )
            except Exception as error:  # noqa: BLE001
                cleanup_errors += 1
                record(
                    "cleanup",
                    "victim",
                    EXPECTED_VICTIM_ACCOUNT,
                    "ec2",
                    "ReleaseAddress",
                    "failure",
                    error_code=type(error).__name__,
                    details={"message": str(error)},
                )
        if a_record_created and target_ip is not None:
            try:
                change_id = change_a_record(route53, config, target_ip, "DELETE")
                record(
                    "cleanup",
                    "controller",
                    EXPECTED_VICTIM_ACCOUNT,
                    "route53",
                    "ChangeResourceRecordSets",
                    "success",
                    request_id=change_id,
                )
            except ClientError as error:
                code, request_id = client_error_details(error)
                if code != "InvalidChangeBatch":
                    cleanup_errors += 1
                    record(
                        "cleanup",
                        "controller",
                        EXPECTED_VICTIM_ACCOUNT,
                        "route53",
                        "ChangeResourceRecordSets",
                        "failure",
                        request_id=request_id,
                        error_code=code,
                        details={"message": str(error)},
                    )

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"eip-a-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="elastic_ip",
        endpoint_form="a_record",
        region=config.region,
        dns_zone=config.domain,
        dnssec="not_enabled",
        policy="attacker_ip_lottery",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=target_ip or "",
        marker_id=config.trial_id,
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=attacker_attempts,
        defender_attempts=0,
        winning_actor="attacker" if reacquired else "none",
        winning_account_id=EXPECTED_ATTACKER_ACCOUNT if reacquired else "",
        marker_verified=marker_verified,
        release_lower_bound_s=last_failed_elapsed,
        release_upper_bound_s=first_success_elapsed,
        deletion_api_latency_s=deletion_api_latency,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=None,
        censored=status == "censored",
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        estimated_cost_usd=0.02,
        error_count=error_count + cleanup_errors,
        retry_count=0,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    return summary


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--trial-id", default="eip-use1-p001")
    argument_parser.add_argument("--hostname", default="eip-p001.example-testbed.tld")
    argument_parser.add_argument("--attempt-interval-s", type=float, default=1.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=900.0)
    argument_parser.add_argument("--max-draws", type=int, default=DEFAULT_MAX_DRAWS)
    argument_parser.add_argument("--draw-batch-size", type=int, default=DEFAULT_DRAW_BATCH)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    config = EipAPilotConfig(
        trial_id=arguments.trial_id,
        hostname=arguments.hostname,
        attempt_interval_s=arguments.attempt_interval_s,
        observation_horizon_s=arguments.observation_horizon_s,
        max_draws=arguments.max_draws,
        draw_batch_size=arguments.draw_batch_size,
    )
    config.validate()
    plan = {
        "experiment": "Elastic IP dangling-A reacquisition",
        "trial_id": config.trial_id,
        "hostname": config.hostname,
        "region": config.region,
        "max_draws": config.max_draws,
        "draw_batch_size": config.draw_batch_size,
        "observation_horizon_s": config.observation_horizon_s,
        "ground_truth": "attacker re-allocates the exact released IP (probabilistic)",
        "expected_outcome": "censored under a safe draw budget; bounds reacquisition probability",
        "cleanup": "release every attacker and victim Elastic IP, delete the A record",
        "estimated_upper_cost_usd": 0.02,
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute to perform the controlled episode.")
        return 0
    if account_id(config.victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("victim profile resolved to the wrong account")
    if account_id(config.attacker_profile) != EXPECTED_ATTACKER_ACCOUNT:
        raise RuntimeError("attacker profile resolved to the wrong account")
    victim_session = boto3.Session(profile_name=config.victim_profile)
    attacker_session = boto3.Session(profile_name=config.attacker_profile)
    summary = run_pilot(
        config,
        victim_session.client("ec2", region_name=config.region, config=AWS_RETRY_CONFIG),
        attacker_session.client("ec2", region_name=config.region, config=AWS_RETRY_CONFIG),
        victim_session.client("route53", config=AWS_RETRY_CONFIG),
        arguments.results_dir,
    )
    print(json.dumps({"trial_id": summary.trial_id, "status": summary.status, "attacker_attempts": summary.attacker_attempts, "cleanup_status": summary.cleanup_status}, sort_keys=True))
    return 0 if summary.status in {"reacquired", "censored"} and summary.cleanup_status == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
