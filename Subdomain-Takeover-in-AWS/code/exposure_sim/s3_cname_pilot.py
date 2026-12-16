"""Run one bounded S3 website CNAME exposure pilot in the owned zone."""

from __future__ import annotations

import argparse
import http.client
import json
import os
import re
import time
import urllib.parse
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import boto3
import dns.resolver
from botocore.config import Config
from botocore.exceptions import ClientError

from .experiment_records import EpisodeRecord, EventRecord, append_event, write_episode_csv
from .s3_resource_pilot import (
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    account_id,
    client_error_details,
    create_bucket_parameters,
    utc_now,
)

DEFAULT_RESULTS_DIR = Path(__file__).resolve().parents[2] / "results" / "aws"
DEFAULT_ZONE_ID = os.environ.get("HOSTED_ZONE_ID", "Z045903426ZKGQDW93H9U")
DEFAULT_DOMAIN = os.environ.get("TEST_DOMAIN", "example-testbed.tld")
MARKER_KEY = "index.html"
AWS_RETRY_CONFIG = Config(retries={"mode": "standard", "max_attempts": 10})


@dataclass(frozen=True)
class CnamePilotConfig:
    trial_id: str
    hostname: str
    hosted_zone_id: str = DEFAULT_ZONE_ID
    domain: str = DEFAULT_DOMAIN
    region: str = "us-east-1"
    dns_ttl_s: int = 60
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
            raise ValueError("the initial CNAME pilot is restricted to us-east-1")
        if self.dns_ttl_s < 30:
            raise ValueError("DNS TTL must be at least 30 seconds")
        if self.attempt_interval_s <= 0 or self.observation_horizon_s <= 0:
            raise ValueError("attempt interval and observation horizon must be positive")
        if self.attempt_interval_s > self.observation_horizon_s:
            raise ValueError("attempt interval cannot exceed observation horizon")

    @property
    def bucket_name(self) -> str:
        return self.hostname

    @property
    def website_endpoint(self) -> str:
        return f"{self.bucket_name}.s3-website-us-east-1.amazonaws.com"


def marker_html(trial_id: str, actor: str) -> bytes:
    payload = json.dumps(
        {"trial_id": trial_id, "actor": actor, "purpose": "owned-account research"},
        sort_keys=True,
    )
    return f"<!doctype html><html><body><pre>{payload}</pre></body></html>".encode()


def public_read_policy(bucket_name: str) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "PublicReadMarker",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket_name}/*",
                }
            ],
        },
        separators=(",", ":"),
        sort_keys=True,
    )


def configure_website(s3: Any, bucket_name: str, body: bytes) -> None:
    s3.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": False,
            "IgnorePublicAcls": False,
            "BlockPublicPolicy": False,
            "RestrictPublicBuckets": False,
        },
    )
    s3.put_bucket_website(
        Bucket=bucket_name,
        WebsiteConfiguration={"IndexDocument": {"Suffix": MARKER_KEY}},
    )
    s3.put_bucket_policy(Bucket=bucket_name, Policy=public_read_policy(bucket_name))
    s3.put_object(
        Bucket=bucket_name,
        Key=MARKER_KEY,
        Body=body,
        ContentType="text/html; charset=utf-8",
    )


def change_cname(route53: Any, config: CnamePilotConfig, action: str) -> str:
    response = route53.change_resource_record_sets(
        HostedZoneId=config.hosted_zone_id,
        ChangeBatch={
            "Comment": f"Controlled research pilot {config.trial_id}",
            "Changes": [
                {
                    "Action": action,
                    "ResourceRecordSet": {
                        "Name": config.hostname,
                        "Type": "CNAME",
                        "TTL": config.dns_ttl_s,
                        "ResourceRecords": [{"Value": config.website_endpoint}],
                    },
                }
            ],
        },
    )
    return str(response["ChangeInfo"]["Id"])


def wait_for_route53_change(
    route53: Any,
    change_id: str,
    timeout_s: float,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
) -> float:
    """Wait until Route 53 reports the change on all authoritative servers."""
    started = monotonic()
    while monotonic() - started <= timeout_s:
        response = route53.get_change(Id=change_id)
        if response["ChangeInfo"]["Status"] == "INSYNC":
            return monotonic() - started
        remaining = timeout_s - (monotonic() - started)
        if remaining <= 0:
            break
        sleeper(min(5.0, remaining))
    raise TimeoutError(f"Route 53 change did not reach INSYNC: {change_id}")


def resolve_cname(hostname: str) -> str:
    answers = dns.resolver.resolve(hostname, "CNAME", lifetime=10.0)
    return str(answers[0].target).rstrip(".")


def fetch_marker(hostname: str, timeout_s: float = 15.0) -> tuple[int, bytes, str | None]:
    # Resolve with dnspython and connect by IP with an explicit Host header. The
    # local systemd-resolved stub applies search domains and mDNS, making
    # getaddrinfo slow enough that concurrent verifications time out.
    answers = dns.resolver.resolve(hostname, "A", lifetime=10.0)
    address = str(answers[0])
    connection = http.client.HTTPConnection(address, 80, timeout=timeout_s)
    try:
        connection.request(
            "GET",
            f"/{MARKER_KEY}",
            headers={"Host": hostname, "User-Agent": "coll-research/1.0"},
        )
        response = connection.getresponse()
        return response.status, response.read(), response.getheader("Location")
    finally:
        connection.close()


def probe_http_marker(
    hostname: str,
    expected_body: bytes,
    fetcher: Callable[[str], tuple[int, bytes, str | None]],
) -> tuple[str, str]:
    """Best-effort HTTP observation, never authoritative.

    A local network content filter may intercept port 80 and return a block-page
    redirect, so this only annotates whether the served page was directly
    observable from this network. It never fails the episode.
    """
    try:
        status, body, location = fetcher(hostname)
    except (dns.exception.DNSException, OSError, http.client.HTTPException) as error:
        return "error", f"{type(error).__name__}: {error}"
    if status == 200 and body == expected_body:
        return "verified", "http 200 marker match"
    if status in {301, 302, 303, 307, 308} and location:
        host = urllib.parse.urlsplit(location).hostname or ""
        if not host.endswith("amazonaws.com"):
            return "blocked", f"local redirect to {host}"
    return "unverified", f"http status {status}"


def verify_marker_via_s3(client: Any, bucket: str, expected_body: bytes) -> bool:
    """Authoritative ground truth: retrieve the marker through the S3 API."""
    response = client.get_object(Bucket=bucket, Key=MARKER_KEY)
    return bool(response["Body"].read() == expected_body)


def run_pilot(
    config: CnamePilotConfig,
    victim_s3: Any,
    attacker_s3: Any,
    route53: Any,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    resolver: Callable[[str], str] = resolve_cname,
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
    cname_exists = False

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
        change_id = change_cname(route53, config, "CREATE")
        cname_exists = True
        record("setup", "controller", EXPECTED_VICTIM_ACCOUNT, "route53", "ChangeResourceRecordSets", "success", request_id=change_id, details={"hostname": config.hostname, "target": config.website_endpoint})
        route53_latency = wait_for_route53_change(
            route53,
            change_id,
            config.verification_timeout_s,
            monotonic,
            sleeper,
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
        verified = verify_marker_via_s3(victim_s3, config.bucket_name, victim_body)
        victim_cname = resolver(config.hostname)
        if not verified:
            raise RuntimeError("victim marker not retrievable via S3 API")
        if victim_cname != config.website_endpoint:
            raise RuntimeError(f"victim CNAME resolves to {victim_cname}")
        victim_http, victim_http_detail = probe_http_marker(config.hostname, victim_body, fetcher)
        record("ground_truth", "victim", EXPECTED_VICTIM_ACCOUNT, "s3", "GetObject", "success", details={"cname_target": victim_cname, "http_probe": victim_http, "http_detail": victim_http_detail})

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
            attacker_cname = resolver(config.hostname)
            dns_observation_latency = monotonic() - dns_start
            cname_ok = attacker_cname == config.website_endpoint
            attacker_http, attacker_http_detail = probe_http_marker(config.hostname, attacker_body, fetcher)
            record("ground_truth", "attacker", EXPECTED_ATTACKER_ACCOUNT, "s3", "GetObject", "success" if marker_verified else "failure", details={"cname_target": attacker_cname, "cname_points_to_attacker_endpoint": cname_ok, "http_probe": attacker_http, "http_detail": attacker_http_detail, "marker_verified": marker_verified})
            status = "dns_control_verified" if (marker_verified and cname_ok) else "marker_mismatch"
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
        if cname_exists:
            try:
                change_id = change_cname(route53, config, "DELETE")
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
        cell_id=f"s3-cname-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="s3_website",
        endpoint_form="cname",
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
    argument_parser.add_argument("--trial-id", default="s3c-use1-p001")
    argument_parser.add_argument("--hostname", default="s3c-p001.example-testbed.tld")
    argument_parser.add_argument("--attempt-interval-s", type=float, default=60.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=4500.0)
    argument_parser.add_argument("--verification-timeout-s", type=float, default=180.0)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    config = CnamePilotConfig(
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
        "cname_target": config.website_endpoint,
        "hosted_zone_id": config.hosted_zone_id,
        "region": config.region,
        "attempt_interval_s": config.attempt_interval_s,
        "observation_horizon_s": config.observation_horizon_s,
        "maximum_runtime_minutes": (config.observation_horizon_s + 2 * config.verification_timeout_s) / 60,
        "dns_records": 1,
        "public_resources": 1,
        "estimated_upper_cost_usd": 0.02,
        "cleanup": "delete marker, bucket, and CNAME",
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0
    if account_id(config.victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("victim profile resolved to the wrong account")
    if account_id(config.attacker_profile) != EXPECTED_ATTACKER_ACCOUNT:
        raise RuntimeError("attacker profile resolved to the wrong account")
    victim_session = boto3.Session(profile_name=config.victim_profile)
    summary = run_pilot(
        config,
        victim_session.client(
            "s3", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        boto3.Session(profile_name=config.attacker_profile).client(
            "s3", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        victim_session.client("route53", config=AWS_RETRY_CONFIG),
        arguments.results_dir,
    )
    print(json.dumps(summary.__dict__, indent=2, sort_keys=True))
    return 0 if summary.status in {"dns_control_verified", "censored"} and summary.cleanup_status == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())