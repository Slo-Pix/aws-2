"""Run one bounded S3 website alias A exposure pilot in the owned zone.

This mirrors the CNAME pilot but publishes a Route 53 *alias* A record that
targets the regional S3 website endpoint. The alias hosted-zone ID for
``s3-website-us-east-1.amazonaws.com`` is ``Z3AQBSTGFYJSTF`` (AWS General
Reference, "Amazon S3 website endpoints and HostedZone IDs"). Because S3 website
routing is keyed on the Host header (which must equal the bucket name), owning
the bucket name fixes which account serves the aliased hostname.
"""

from __future__ import annotations

import argparse
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import boto3
import dns.resolver

from .experiment_records import EpisodeRecord, EventRecord, append_event, write_episode_csv
from .s3_cname_pilot import (
    AWS_RETRY_CONFIG,
    DEFAULT_DOMAIN,
    DEFAULT_ZONE_ID,
    MARKER_KEY,
    configure_website,
    fetch_marker,
    marker_html,
    probe_http_marker,
    verify_marker_via_s3,
    wait_for_route53_change,
)
from .s3_resource_pilot import (
    DEFAULT_RESULTS_DIR,
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    account_id,
    client_error_details,
    create_bucket_parameters,
    utc_now,
)

# us-east-1 S3 website endpoint and its Route 53 alias hosted-zone ID.
S3_WEBSITE_REGIONAL_ENDPOINT = "s3-website-us-east-1.amazonaws.com"
S3_WEBSITE_ZONE_ID = "Z3AQBSTGFYJSTF"


@dataclass(frozen=True)
class AliasPilotConfig:
    trial_id: str
    hostname: str
    hosted_zone_id: str = DEFAULT_ZONE_ID
    domain: str = DEFAULT_DOMAIN
    region: str = "us-east-1"
    attempt_interval_s: float = 60.0
    observation_horizon_s: float = 4500.0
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
            raise ValueError("hostname must also be a valid S3 bucket name")
        if self.hosted_zone_id != DEFAULT_ZONE_ID or self.domain != DEFAULT_DOMAIN:
            raise ValueError("pilot is restricted to the approved hosted zone")
        if self.region != "us-east-1":
            raise ValueError("the initial alias A pilot is restricted to us-east-1")
        if self.attempt_interval_s <= 0 or self.observation_horizon_s <= 0:
            raise ValueError("attempt interval and observation horizon must be positive")
        if self.attempt_interval_s > self.observation_horizon_s:
            raise ValueError("attempt interval cannot exceed observation horizon")

    @property
    def bucket_name(self) -> str:
        return self.hostname

    @property
    def alias_dns_name(self) -> str:
        return S3_WEBSITE_REGIONAL_ENDPOINT

    @property
    def alias_zone_id(self) -> str:
        return S3_WEBSITE_ZONE_ID


def change_alias_a(route53: Any, config: AliasPilotConfig, action: str) -> str:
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
                        "AliasTarget": {
                            "HostedZoneId": config.alias_zone_id,
                            "DNSName": config.alias_dns_name,
                            "EvaluateTargetHealth": False,
                        },
                    },
                }
            ],
        },
    )
    return str(response["ChangeInfo"]["Id"])


def resolve_a(hostname: str) -> list[str]:
    """Resolve the aliased hostname to its A records (S3 website fleet IPs)."""
    answers = dns.resolver.resolve(hostname, "A", lifetime=10.0)
    return sorted(str(item) for item in answers)


def run_pilot(
    config: AliasPilotConfig,
    victim_s3: Any,
    attacker_s3: Any,
    route53: Any,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    resolver: Callable[[str], list[str]] = resolve_a,
    fetcher: Callable[[str], tuple[int, bytes, str | None]] = fetch_marker,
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
    retry_count = 0
    cleanup_errors = 0
    last_failed_elapsed: float | None = None
    first_success_elapsed: float | None = None
    deletion_api_latency: float | None = None
    deletion_completed_at: float | None = None
    dns_observation_latency: float | None = None
    marker_verified = False
    status = "running"
    victim_bucket_exists = False
    attacker_bucket_exists = False
    alias_exists = False

    from botocore.exceptions import ClientError

    def record(
        event_type: str,
        actor: str,
        account_id: str,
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
                account_id=account_id,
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
        response = victim_s3.create_bucket(
            **create_bucket_parameters(config.bucket_name, config.region)
        )
        victim_bucket_exists = True
        record("setup", "victim", EXPECTED_VICTIM_ACCOUNT, "s3", "CreateBucket", "success", request_id=str(response.get("ResponseMetadata", {}).get("RequestId", "")))
        victim_body = marker_html(config.trial_id, "victim")
        configure_website(victim_s3, config.bucket_name, victim_body)
        change_id = change_alias_a(route53, config, "CREATE")
        alias_exists = True
        record("setup", "controller", EXPECTED_VICTIM_ACCOUNT, "route53", "ChangeResourceRecordSets", "success", request_id=change_id, details={"hostname": config.hostname, "alias_target": config.alias_dns_name, "alias_zone_id": config.alias_zone_id})
        route53_latency = wait_for_route53_change(
            route53,
            change_id,
            config.verification_timeout_s,
            monotonic,
            sleeper,
        )
        record("setup", "controller", EXPECTED_VICTIM_ACCOUNT, "route53", "GetChange", "success", request_id=change_id, details={"insync_latency_s": route53_latency})
        verified = verify_marker_via_s3(victim_s3, config.bucket_name, victim_body)
        victim_addresses = resolver(config.hostname)
        if not verified:
            raise RuntimeError("victim marker not retrievable via S3 API")
        if not victim_addresses:
            raise RuntimeError("victim alias A record did not resolve")
        victim_http, victim_http_detail = probe_http_marker(config.hostname, victim_body, fetcher)
        record("ground_truth", "victim", EXPECTED_VICTIM_ACCOUNT, "s3", "GetObject", "success", details={"alias_addresses": victim_addresses, "alias_resolvable": True, "http_probe": victim_http, "http_detail": victim_http_detail})

        victim_s3.delete_object(Bucket=config.bucket_name, Key=MARKER_KEY)
        delete_started = monotonic()
        response = victim_s3.delete_bucket(Bucket=config.bucket_name)
        deletion_api_latency = monotonic() - delete_started
        deletion_completed_at = monotonic()
        victim_bucket_exists = False
        record("deletion", "victim", EXPECTED_VICTIM_ACCOUNT, "s3", "DeleteBucket", "success", request_id=str(response.get("ResponseMetadata", {}).get("RequestId", "")))

        while monotonic() - deletion_completed_at <= config.observation_horizon_s:
            attacker_attempts += 1
            try:
                response = attacker_s3.create_bucket(
                    **create_bucket_parameters(config.bucket_name, config.region)
                )
                attacker_bucket_exists = True
                first_success_elapsed = monotonic() - deletion_completed_at
                record("reclaim_attempt", "attacker", EXPECTED_ATTACKER_ACCOUNT, "s3", "CreateBucket", "success", request_id=str(response.get("ResponseMetadata", {}).get("RequestId", "")), details={"attempt": attacker_attempts, "since_deletion_s": first_success_elapsed})
                break
            except ClientError as error:
                error_code, request_id = client_error_details(error)
                if error_code not in {"BucketAlreadyExists", "OperationAborted"}:
                    raise
                error_count += 1
                retry_count += 1
                last_failed_elapsed = monotonic() - deletion_completed_at
                record("reclaim_attempt", "attacker", EXPECTED_ATTACKER_ACCOUNT, "s3", "CreateBucket", "failure", request_id=request_id, error_code=error_code, details={"attempt": attacker_attempts, "since_deletion_s": last_failed_elapsed})
                remaining = config.observation_horizon_s - (monotonic() - deletion_completed_at)
                if remaining <= 0:
                    break
                sleeper(min(config.attempt_interval_s, remaining))

        if attacker_bucket_exists:
            attacker_body = marker_html(config.trial_id, "controlled-attacker")
            configure_website(attacker_s3, config.bucket_name, attacker_body)
            marker_verified = verify_marker_via_s3(attacker_s3, config.bucket_name, attacker_body)
            dns_start = monotonic()
            attacker_addresses = resolver(config.hostname)
            dns_observation_latency = monotonic() - dns_start
            alias_ok = bool(attacker_addresses)
            attacker_http, attacker_http_detail = probe_http_marker(config.hostname, attacker_body, fetcher)
            record("ground_truth", "attacker", EXPECTED_ATTACKER_ACCOUNT, "s3", "GetObject", "success" if marker_verified else "failure", details={"alias_addresses": attacker_addresses, "alias_resolvable": alias_ok, "marker_verified": marker_verified, "http_probe": attacker_http, "http_detail": attacker_http_detail})
            status = "dns_control_verified" if (marker_verified and alias_ok) else "marker_mismatch"
        else:
            status = "censored"
    except Exception as error:
        error_count += 1
        status = "aborted"
        record("fatal", "controller", EXPECTED_VICTIM_ACCOUNT, "runner", type(error).__name__, "failure", details={"message": str(error)})
    finally:
        for actor, account_id, client, bucket_exists in (("attacker", EXPECTED_ATTACKER_ACCOUNT, attacker_s3, attacker_bucket_exists), ("victim", EXPECTED_VICTIM_ACCOUNT, victim_s3, victim_bucket_exists)):
            if not bucket_exists:
                continue
            try:
                client.delete_object(Bucket=config.bucket_name, Key=MARKER_KEY)
            except Exception as error:
                cleanup_errors += 1
                record("cleanup", actor, account_id, "s3", "DeleteObject", "failure", error_code=type(error).__name__, details={"message": str(error)})
            try:
                response = client.delete_bucket(Bucket=config.bucket_name)
                record("cleanup", actor, account_id, "s3", "DeleteBucket", "success", request_id=str(response.get("ResponseMetadata", {}).get("RequestId", "")))
            except Exception as error:
                cleanup_errors += 1
                if isinstance(error, ClientError):
                    error_code, request_id = client_error_details(error)
                else:
                    error_code, request_id = type(error).__name__, ""
                record("cleanup", actor, account_id, "s3", "DeleteBucket", "failure", request_id=request_id, error_code=error_code, details={"message": str(error)})
        if alias_exists:
            try:
                change_id = change_alias_a(route53, config, "DELETE")
                record("cleanup", "controller", EXPECTED_VICTIM_ACCOUNT, "route53", "ChangeResourceRecordSets", "success", request_id=change_id)
            except Exception as error:
                cleanup_errors += 1
                if isinstance(error, ClientError):
                    error_code, request_id = client_error_details(error)
                else:
                    error_code, request_id = type(error).__name__, ""
                record("cleanup", "controller", EXPECTED_VICTIM_ACCOUNT, "route53", "ChangeResourceRecordSets", "failure", request_id=request_id, error_code=error_code, details={"message": str(error)})

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"s3-alias-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="s3_website",
        endpoint_form="alias_a",
        region=config.region,
        dns_zone=config.domain,
        dnssec="not_enabled",
        policy="attacker_probe",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=config.bucket_name,
        marker_id=config.trial_id,
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=attacker_attempts,
        defender_attempts=0,
        winning_actor="attacker" if marker_verified else "none",
        winning_account_id=EXPECTED_ATTACKER_ACCOUNT if marker_verified else "",
        marker_verified=marker_verified,
        release_lower_bound_s=last_failed_elapsed,
        release_upper_bound_s=first_success_elapsed,
        deletion_api_latency_s=deletion_api_latency,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=dns_observation_latency,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=None,
        censored=status == "censored",
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        estimated_cost_usd=0.02,
        error_count=error_count + cleanup_errors,
        retry_count=retry_count,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    return summary


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--trial-id", default="s3a-use1-p001")
    argument_parser.add_argument("--hostname", default="s3a-p001.example-testbed.tld")
    argument_parser.add_argument("--attempt-interval-s", type=float, default=60.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=4500.0)
    argument_parser.add_argument("--verification-timeout-s", type=float, default=180.0)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    import json

    arguments = parser().parse_args()
    config = AliasPilotConfig(
        trial_id=arguments.trial_id,
        hostname=arguments.hostname,
        attempt_interval_s=arguments.attempt_interval_s,
        observation_horizon_s=arguments.observation_horizon_s,
        verification_timeout_s=arguments.verification_timeout_s,
    )
    config.validate()
    plan = {
        "trial_id": config.trial_id,
        "hostname_and_bucket": config.hostname,
        "alias_target": config.alias_dns_name,
        "alias_zone_id": config.alias_zone_id,
        "hosted_zone_id": config.hosted_zone_id,
        "region": config.region,
        "attempt_interval_s": config.attempt_interval_s,
        "observation_horizon_s": config.observation_horizon_s,
        "dns_records": 1,
        "public_resources": 1,
        "maximum_runtime_minutes": (config.observation_horizon_s + config.verification_timeout_s + 120) / 60,
        "estimated_upper_cost_usd": 0.02,
        "cleanup": "delete marker, bucket, and alias A record",
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after review.")
        return 0
    if account_id(config.victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("victim profile resolved to the wrong account")
    if account_id(config.attacker_profile) != EXPECTED_ATTACKER_ACCOUNT:
        raise RuntimeError("attacker profile resolved to the wrong account")
    victim_session = boto3.Session(profile_name=config.victim_profile)
    summary = run_pilot(
        config,
        victim_session.client("s3", region_name=config.region, config=AWS_RETRY_CONFIG),
        boto3.Session(profile_name=config.attacker_profile).client(
            "s3", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        victim_session.client("route53", config=AWS_RETRY_CONFIG),
        arguments.results_dir,
    )
    from dataclasses import asdict

    print(json.dumps(asdict(summary), indent=2, sort_keys=True))
    return 0 if summary.status in {"dns_control_verified", "censored"} else 2


if __name__ == "__main__":
    raise SystemExit(main())
