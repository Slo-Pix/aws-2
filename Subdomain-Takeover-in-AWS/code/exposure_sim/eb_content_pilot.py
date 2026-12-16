"""E3: full Elastic Beanstalk content control through an owned dangling hostname.

One bounded episode, using only the two configured research accounts and the
authorized ``e3-lab`` research subtree:

1. The owner account deploys a real single-instance Elastic Beanstalk
   environment running the inert marker app, publishes a Route 53 CNAME for an
   owned ``e3-lab`` hostname pointing at the environment's CNAME, and verifies
   that the *owner* marker is retrievable through that hostname.
2. The owner terminates the environment, leaving the owned hostname dangling.
3. The second account polls ``CheckDNSAvailability`` until the CNAME prefix is
   reclaimable, then deploys its own environment on the same prefix serving a
   *distinct* marker.
4. Success is decided only by fetching the second account's unique marker bytes
   **through the original owned hostname** (not the direct EB endpoint, not mere
   name availability, not CNAME resolution). Owner markers, stale markers, and
   accepted-but-unhealthy deployments do not count.
5. Cleanup removes the CNAME first (so the hostname cannot dangle again), then
   terminates environments, deletes applications/versions, and removes the
   per-trial security group, recording residual inventory.

The module injects every AWS client, the HTTP fetcher, and the resolver, so the
full control flow is exercised by mocked unit tests without touching AWS.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import secrets
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from .e3_bundle import build_bundle, bundle_sha256
from .experiment_records import (
    EpisodeRecord,
    EventRecord,
    append_event,
    write_episode_csv,
)
from .s3_cname_pilot import AWS_RETRY_CONFIG, resolve_cname, wait_for_route53_change
from .s3_resource_pilot import (
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    client_error_details,
    utc_now,
)

# Paper-author defaults that must never be reused by a teammate campaign.
FORBIDDEN_ACCOUNTS = frozenset({"111111111111", "222222222222"})
FORBIDDEN_ZONE_IDS = frozenset({"Z045903426ZKGQDW93H9U"})
FORBIDDEN_DOMAINS = frozenset({"example-testbed.tld"})

# The experiment is confined to the delegated research subtree.
REQUIRED_SUBTREE = "e3-lab"

# HTTP fetcher contract: (url, host_header, timeout_s) -> (status, headers, body).
HttpFetch = Callable[[str, str, float], "HttpResponse"]


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes
    error: str = ""


@dataclass(frozen=True)
class MarkerSpec:
    """Per-actor marker: an unguessable path segment and exact response bytes."""

    path: str
    value: str

    @staticmethod
    def generate(actor: str, trial_id: str) -> MarkerSpec:
        # Opaque, punctuation-free value: Elastic Beanstalk strips spaces from
        # environment-property values, so JSON (with spaces) would not round-trip.
        # Hyphens and hex are safe; the random suffix makes it unforgeable.
        token = secrets.token_hex(16)
        value = f"e3marker-{actor}-{trial_id}-{secrets.token_hex(24)}"
        return MarkerSpec(path=f"e3-{token}", value=value)


@dataclass(frozen=True)
class EbContentPilotConfig:
    trial_id: str
    hostname: str
    cname_prefix: str
    hosted_zone_id: str
    domain: str
    probe_cidr: str
    region: str = "us-east-1"
    instance_type: str = "t3.micro"
    instance_profile: str = "aws-elasticbeanstalk-ec2-role"
    service_role: str = "aws-elasticbeanstalk-service-role"
    dns_ttl_s: int = 60
    attempt_interval_s: float = 20.0
    observation_horizon_s: float = 1800.0
    provision_timeout_s: float = 1200.0
    verification_timeout_s: float = 180.0
    claim_environment: bool = True
    victim_profile: str = "e3-owner"
    attacker_profile: str = "e3-second"

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]{1,32}", self.trial_id):
            raise ValueError("trial_id must be 1-32 chars of a-z, 0-9, -")
        if self.domain in FORBIDDEN_DOMAINS:
            raise ValueError(
                "refusing the paper author's domain; set your own TEST_DOMAIN"
            )
        if self.hosted_zone_id in FORBIDDEN_ZONE_IDS:
            raise ValueError(
                "refusing the paper author's hosted zone; set your own HOSTED_ZONE_ID"
            )
        if (
            EXPECTED_VICTIM_ACCOUNT in FORBIDDEN_ACCOUNTS
            or EXPECTED_ATTACKER_ACCOUNT in FORBIDDEN_ACCOUNTS
        ):
            raise ValueError(
                "refusing placeholder account IDs; set the account-ID env vars"
            )
        if EXPECTED_VICTIM_ACCOUNT == EXPECTED_ATTACKER_ACCOUNT:
            raise ValueError("victim and attacker accounts must differ")
        expected_suffix = f".{REQUIRED_SUBTREE}.{self.domain}"
        if not self.hostname.endswith(expected_suffix):
            raise ValueError(
                f"hostname must be a child of {REQUIRED_SUBTREE}.{self.domain}"
            )
        if not re.fullmatch(r"[a-z0-9.-]{3,120}", self.hostname):
            raise ValueError("hostname must be a valid DNS name")
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,38}[a-z0-9]", self.cname_prefix):
            raise ValueError("cname_prefix must be 4-40 chars of a-z, 0-9, hyphen")
        if not re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}/32", self.probe_cidr):
            raise ValueError("probe_cidr must be a single IPv4 /32")
        if self.dns_ttl_s < 30:
            raise ValueError("DNS TTL must be at least 30 seconds")
        if self.attempt_interval_s <= 0 or self.observation_horizon_s <= 0:
            raise ValueError(
                "attempt interval and observation horizon must be positive"
            )
        if self.attempt_interval_s > self.observation_horizon_s:
            raise ValueError("attempt interval cannot exceed observation horizon")

    @property
    def eb_cname(self) -> str:
        return f"{self.cname_prefix}.{self.region}.elasticbeanstalk.com"

    @property
    def victim_application(self) -> str:
        return f"e3-own-{self.trial_id}"[:100]

    @property
    def victim_environment(self) -> str:
        return f"o-{self.trial_id}"[:40]

    @property
    def attacker_application(self) -> str:
        return f"e3-atk-{self.trial_id}"[:100]

    @property
    def attacker_environment(self) -> str:
        return f"a-{self.trial_id}"[:40]

    @property
    def security_group_name(self) -> str:
        return f"e3-locked-{self.trial_id}"[:255]


def option_settings(
    config: EbContentPilotConfig, marker: MarkerSpec
) -> list[dict[str, str]]:
    """Single-instance, IMDSv2, with the marker injected as env properties.

    The instance security group is Elastic Beanstalk's own; it is locked down to
    the probe /32 after the environment is Ready (``lock_instance_ingress``),
    which avoids EB's custom-SG config-validation requirements.
    """
    return [
        {
            "Namespace": "aws:elasticbeanstalk:environment",
            "OptionName": "EnvironmentType",
            "Value": "SingleInstance",
        },
        {
            "Namespace": "aws:elasticbeanstalk:environment",
            "OptionName": "ServiceRole",
            "Value": config.service_role,
        },
        {
            "Namespace": "aws:autoscaling:launchconfiguration",
            "OptionName": "IamInstanceProfile",
            "Value": config.instance_profile,
        },
        {
            "Namespace": "aws:autoscaling:launchconfiguration",
            "OptionName": "InstanceType",
            "Value": config.instance_type,
        },
        {
            "Namespace": "aws:autoscaling:launchconfiguration",
            "OptionName": "DisableIMDSv1",
            "Value": "true",
        },
        {
            "Namespace": "aws:elasticbeanstalk:application:environment",
            "OptionName": "E3_MARKER_PATH",
            "Value": marker.path,
        },
        {
            "Namespace": "aws:elasticbeanstalk:application:environment",
            "OptionName": "E3_MARKER_VALUE",
            "Value": marker.value,
        },
    ]


def pick_python_stack(eb: Any) -> str:
    """Choose the newest available AL2023 Python solution stack (no hardcoding)."""
    stacks = eb.list_available_solution_stacks()["SolutionStacks"]
    python_stacks = [
        s for s in stacks if "running Python" in s and "Amazon Linux 2023" in s
    ]
    if not python_stacks:
        python_stacks = [s for s in stacks if "running Python" in s]
    if not python_stacks:
        raise RuntimeError("no Python Elastic Beanstalk solution stack is available")
    return python_stacks[0]


def lock_instance_ingress(ec2: Any, sgs: list[str], probe_cidr: str) -> list[str]:
    """Add probe-only HTTP, revoke every wider port-80 rule; return residual offenders.

    Applied after the environment is Ready. It allows the approved probe /32 on
    port 80 and strips Elastic Beanstalk's default world-open rule, so the marker
    is reachable only from the approved source.
    """
    for group_id in sgs:
        try:
            ec2.authorize_security_group_ingress(
                GroupId=group_id,
                IpPermissions=[
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 80,
                        "ToPort": 80,
                        "IpRanges": [
                            {"CidrIp": probe_cidr, "Description": "E3 approved probe"}
                        ],
                    }
                ],
            )
        except ClientError as error:
            if (
                str(error.response.get("Error", {}).get("Code"))
                != "InvalidPermission.Duplicate"
            ):
                raise
    return enforce_locked_ingress(ec2, sgs, probe_cidr)


def world_open_http(ec2: Any, instance_sgs: list[str], probe_cidr: str) -> list[str]:
    """Return SG ids that still allow port 80 from anything wider than the probe."""
    if not instance_sgs:
        return []
    groups = ec2.describe_security_groups(GroupIds=instance_sgs)["SecurityGroups"]
    offenders: list[str] = []
    for group in groups:
        for perm in group.get("IpPermissions", []):
            if perm.get("IpProtocol") not in ("tcp", "-1"):
                continue
            from_port = perm.get("FromPort", 0)
            to_port = perm.get("ToPort", 65535)
            if not (from_port <= 80 <= to_port):
                continue
            for rng in perm.get("IpRanges", []):
                if rng.get("CidrIp") not in (probe_cidr,):
                    offenders.append(group["GroupId"])
            if perm.get("Ipv6Ranges"):
                offenders.append(group["GroupId"])
    return sorted(set(offenders))


def instance_security_groups(ec2: Any, environment_id: str, eb: Any) -> list[str]:
    """Resolve the security groups actually attached to the environment's instances."""
    resources = eb.describe_environment_resources(EnvironmentId=environment_id)[
        "EnvironmentResources"
    ]
    instance_ids = [i["Id"] for i in resources.get("Instances", [])]
    if not instance_ids:
        return []
    reservations = ec2.describe_instances(InstanceIds=instance_ids)["Reservations"]
    sgs: list[str] = []
    for reservation in reservations:
        for instance in reservation.get("Instances", []):
            sgs.extend(g["GroupId"] for g in instance.get("SecurityGroups", []))
    return sorted(set(sgs))


def enforce_locked_ingress(ec2: Any, sgs: list[str], probe_cidr: str) -> list[str]:
    """Revoke port-80 ingress wider than the probe /32; return residual offenders."""
    offenders = world_open_http(ec2, sgs, probe_cidr)
    for group_id in offenders:
        group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        revoke = []
        for perm in group.get("IpPermissions", []):
            if perm.get("IpProtocol") not in ("tcp", "-1"):
                continue
            if not (perm.get("FromPort", 0) <= 80 <= perm.get("ToPort", 65535)):
                continue
            wide_v4 = [
                r for r in perm.get("IpRanges", []) if r.get("CidrIp") != probe_cidr
            ]
            wide_v6 = perm.get("Ipv6Ranges", [])
            if wide_v4 or wide_v6:
                entry = {
                    k: perm[k]
                    for k in ("IpProtocol", "FromPort", "ToPort")
                    if k in perm
                }
                if wide_v4:
                    entry["IpRanges"] = wide_v4
                if wide_v6:
                    entry["Ipv6Ranges"] = wide_v6
                revoke.append(entry)
        if revoke:
            ec2.revoke_security_group_ingress(GroupId=group_id, IpPermissions=revoke)
    return world_open_http(ec2, sgs, probe_cidr)


def ensure_application(eb: Any, application_name: str) -> None:
    try:
        eb.create_application(
            ApplicationName=application_name,
            Description="E3 owned-account full-content subdomain-takeover research",
        )
    except ClientError as error:
        code, _ = client_error_details(error)
        if code not in {"InvalidParameterValue", "TooManyApplicationsException"}:
            raise


def upload_bundle_and_version(
    eb: Any, s3: Any, application_name: str, trial_id: str, bundle_bytes: bytes
) -> tuple[str, str, str]:
    """Upload the source bundle and create an application version.

    ``Process=False`` (the default) keeps the version immediately usable by
    ``CreateEnvironment``; Elastic Beanstalk deploys the bundle to the instances
    at environment-create time. We avoid ``Process=True`` because its asynchronous
    validation can stall indefinitely on a fresh account.
    """
    bucket = eb.create_storage_location()["S3Bucket"]
    key = f"e3-bundles/{application_name}/{trial_id}.zip"
    s3.put_object(
        Bucket=bucket, Key=key, Body=bundle_bytes, ContentType="application/zip"
    )
    version_label = f"v-{trial_id}"[:100]
    eb.create_application_version(
        ApplicationName=application_name,
        VersionLabel=version_label,
        SourceBundle={"S3Bucket": bucket, "S3Key": key},
        Process=False,
    )
    return version_label, bucket, key


def create_environment(
    eb: Any,
    application_name: str,
    environment_name: str,
    version_label: str,
    solution_stack: str,
    config: EbContentPilotConfig,
    marker: MarkerSpec,
) -> tuple[str, str]:
    response = eb.create_environment(
        ApplicationName=application_name,
        EnvironmentName=environment_name,
        CNAMEPrefix=config.cname_prefix,
        SolutionStackName=solution_stack,
        VersionLabel=version_label,
        OptionSettings=option_settings(config, marker),
    )
    return str(response["EnvironmentId"]), str(response["CNAME"])


def wait_for_environment_ready(
    eb: Any,
    environment_id: str,
    timeout_s: float,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
) -> tuple[str, str]:
    started = monotonic()
    while monotonic() - started <= timeout_s:
        environments = eb.describe_environments(EnvironmentIds=[environment_id])[
            "Environments"
        ]
        if environments:
            status = str(environments[0]["Status"])
            health = str(environments[0].get("Health", ""))
            if status == "Ready":
                return status, health
            if status in {"Terminated", "Terminating"}:
                raise RuntimeError(f"environment entered {status} before Ready")
        remaining = timeout_s - (monotonic() - started)
        if remaining <= 0:
            break
        sleeper(min(15.0, remaining))
    raise TimeoutError(f"environment did not reach Ready: {environment_id}")


def check_dns_availability(eb: Any, cname_prefix: str) -> bool:
    return bool(eb.check_dns_availability(CNAMEPrefix=cname_prefix)["Available"])


def change_cname_record(route53: Any, config: EbContentPilotConfig, action: str) -> str:
    response = route53.change_resource_record_sets(
        HostedZoneId=config.hosted_zone_id,
        ChangeBatch={
            "Comment": f"E3 controlled research pilot {config.trial_id}",
            "Changes": [
                {
                    "Action": action,
                    "ResourceRecordSet": {
                        "Name": config.hostname,
                        "Type": "CNAME",
                        "TTL": config.dns_ttl_s,
                        "ResourceRecords": [{"Value": config.eb_cname}],
                    },
                }
            ],
        },
    )
    return str(response["ChangeInfo"]["Id"])


def default_http_fetch(url: str, host_header: str, timeout_s: float) -> HttpResponse:
    """Plain HTTP GET with an explicit Host header, no proxy, no redirect-following.

    E3 marker retrieval is documented HTTP-only. We never silently fall back to a
    proxy or disable TLS verification and call it HTTPS.
    """
    import http.client
    from urllib.parse import urlparse

    parsed = urlparse(url)
    if parsed.scheme != "http":
        return HttpResponse(
            status=0, headers={}, body=b"", error="refusing non-http scheme"
        )
    path = parsed.path or "/"
    conn = http.client.HTTPConnection(
        parsed.hostname, parsed.port or 80, timeout=timeout_s
    )
    try:
        conn.request("GET", path, headers={"Host": host_header, "Connection": "close"})
        response = conn.getresponse()
        body = response.read()
        headers = {k: v for k, v in response.getheaders()}
        return HttpResponse(status=response.status, headers=headers, body=body)
    except Exception as error:  # noqa: BLE001 - surfaced as a failed observation
        return HttpResponse(
            status=0, headers={}, body=b"", error=f"{type(error).__name__}: {error}"
        )
    finally:
        conn.close()


def run_pilot(
    config: EbContentPilotConfig,
    *,
    owner_eb: Any,
    attacker_eb: Any,
    owner_ec2: Any,
    attacker_ec2: Any,
    owner_s3: Any,
    attacker_s3: Any,
    route53: Any,
    results_dir: Path,
    http_fetch: HttpFetch = default_http_fetch,
    resolver: Callable[[str], str] = resolve_cname,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> EpisodeRecord:
    config.validate()
    episode_dir = results_dir / config.trial_id
    api_path = episode_dir / "api-events.jsonl"
    dns_path = episode_dir / "dns-observations.jsonl"
    marker_path = episode_dir / "marker-observations.jsonl"
    if api_path.exists():
        raise FileExistsError(f"trial already exists: {config.trial_id}")

    owner_marker = MarkerSpec.generate("owner", config.trial_id)
    attacker_marker = MarkerSpec.generate("attacker", config.trial_id)
    bundle_bytes = build_bundle()

    started_at_utc = utc_now()
    started_at = monotonic()
    sequence = 0
    attacker_attempts = 0
    error_count = 0
    retry_count = 0
    cleanup_errors = 0
    last_failed_elapsed: float | None = None
    deletion_api_latency: float | None = None
    deletion_completed_at: float | None = None
    acquisition_elapsed: float | None = None
    marker_first_seen_elapsed: float | None = None
    released = False
    marker_verified = False
    status = "running"

    created: dict[str, Any] = {
        "cname": False,
        "owner_app": False,
        "owner_env_id": None,
        "owner_sg": None,
        "attacker_app": False,
        "attacker_env_id": None,
        "attacker_sg": None,
    }

    def record(
        event_type,
        actor,
        account,
        service,
        operation,
        outcome,
        *,
        request_id="",
        error_code="",
        details=None,
    ):
        nonlocal sequence
        sequence += 1
        append_event(
            api_path,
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

    def record_dns(actor, name, observed):
        episode_dir.mkdir(parents=True, exist_ok=True)
        with dns_path.open("a", encoding="utf-8") as stream:
            json.dump(
                {
                    "timestamp_utc": utc_now(),
                    "actor": actor,
                    "name": name,
                    "observed_cname": observed,
                },
                stream,
                sort_keys=True,
                separators=(",", ":"),
            )
            stream.write("\n")

    def record_marker(
        actor,
        response: HttpResponse,
        expected: MarkerSpec,
        matched: bool,
        resolver_target: str,
    ):
        import hashlib

        episode_dir.mkdir(parents=True, exist_ok=True)
        with marker_path.open("a", encoding="utf-8") as stream:
            json.dump(
                {
                    "timestamp_utc": utc_now(),
                    "actor": actor,
                    "request_host": config.hostname,
                    "request_url": f"http://{config.hostname}/{expected.path}",
                    "resolver_target": resolver_target,
                    "http_status": response.status,
                    "response_headers": response.headers,
                    "body_sha256": hashlib.sha256(response.body).hexdigest(),
                    "body_len": len(response.body),
                    "fetch_error": response.error,
                    "matched_expected_actor_marker": matched,
                    "transport": "http",
                },
                stream,
                sort_keys=True,
                separators=(",", ":"),
            )
            stream.write("\n")

    def verify_marker(actor, expected: MarkerSpec, other: MarkerSpec) -> bool:
        try:
            target = resolver(config.hostname)
        except Exception as error:  # noqa: BLE001
            target = f"resolve_error:{type(error).__name__}"
        record_dns(actor, config.hostname, target)
        response = http_fetch(
            f"http://{config.hostname}/{expected.path}",
            config.hostname,
            config.verification_timeout_s,
        )
        matched = (
            response.status == 200
            and response.body == expected.value.encode("utf-8")
            and response.body != other.value.encode("utf-8")
        )
        record_marker(actor, response, expected, matched, target)
        return matched

    try:
        solution_stack = pick_python_stack(owner_eb)
        record(
            "setup",
            "owner",
            EXPECTED_VICTIM_ACCOUNT,
            "elasticbeanstalk",
            "ListAvailableSolutionStacks",
            "success",
            details={"solution_stack": solution_stack},
        )

        # --- Owner phase: deploy real environment and prove owner content ---
        ensure_application(owner_eb, config.victim_application)
        created["owner_app"] = True
        owner_version, owner_bucket, owner_key = upload_bundle_and_version(
            owner_eb, owner_s3, config.victim_application, config.trial_id, bundle_bytes
        )
        record(
            "setup",
            "owner",
            EXPECTED_VICTIM_ACCOUNT,
            "elasticbeanstalk",
            "CreateApplicationVersion",
            "success",
            details={"version": owner_version, "bundle_sha256": bundle_sha256()},
        )

        owner_env_id, owner_cname = create_environment(
            owner_eb,
            config.victim_application,
            config.victim_environment,
            owner_version,
            solution_stack,
            config,
            owner_marker,
        )
        created["owner_env_id"] = owner_env_id
        if owner_cname != config.eb_cname:
            raise RuntimeError(f"unexpected owner CNAME {owner_cname}")
        record(
            "setup",
            "owner",
            EXPECTED_VICTIM_ACCOUNT,
            "elasticbeanstalk",
            "CreateEnvironment",
            "success",
            request_id=owner_env_id,
            details={"cname": owner_cname},
        )

        wait_for_environment_ready(
            owner_eb, owner_env_id, config.provision_timeout_s, monotonic, sleeper
        )
        owner_sgs = instance_security_groups(owner_ec2, owner_env_id, owner_eb)
        residual_open = lock_instance_ingress(owner_ec2, owner_sgs, config.probe_cidr)
        if residual_open:
            raise RuntimeError(
                f"owner environment left world-open HTTP on {residual_open}"
            )
        record(
            "setup",
            "owner",
            EXPECTED_VICTIM_ACCOUNT,
            "ec2",
            "LockInstanceIngress",
            "success",
            details={"instance_sgs": owner_sgs, "probe_cidr": config.probe_cidr},
        )

        change_id = change_cname_record(route53, config, "CREATE")
        created["cname"] = True
        wait_for_route53_change(
            route53, change_id, config.verification_timeout_s, monotonic, sleeper
        )
        record(
            "setup",
            "controller",
            EXPECTED_VICTIM_ACCOUNT,
            "route53",
            "ChangeResourceRecordSets",
            "success",
            request_id=change_id,
            details={"hostname": config.hostname, "action": "CREATE"},
        )

        if not verify_marker("owner", owner_marker, attacker_marker):
            raise RuntimeError(
                "owner marker not retrievable through hostname before termination"
            )
        record(
            "ground_truth",
            "owner",
            EXPECTED_VICTIM_ACCOUNT,
            "http",
            "GetMarker",
            "success",
            details={"through_hostname": True},
        )

        # --- Dangle: terminate owner environment, leave CNAME in place ---
        delete_started = monotonic()
        owner_eb.terminate_environment(EnvironmentName=config.victim_environment)
        deletion_api_latency = monotonic() - delete_started
        deletion_completed_at = monotonic()
        created["owner_env_id"] = None  # terminating; app deletion handles the rest
        record(
            "deletion",
            "owner",
            EXPECTED_VICTIM_ACCOUNT,
            "elasticbeanstalk",
            "TerminateEnvironment",
            "success",
            request_id=owner_env_id,
        )

        # --- Attacker phase: poll release, then claim with a distinct marker ---
        while monotonic() - deletion_completed_at <= config.observation_horizon_s:
            attacker_attempts += 1
            if check_dns_availability(attacker_eb, config.cname_prefix):
                acquisition_elapsed = monotonic() - deletion_completed_at
                released = True
                record(
                    "reclaim_attempt",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "elasticbeanstalk",
                    "CheckDNSAvailability",
                    "success",
                    details={
                        "attempt": attacker_attempts,
                        "since_deletion_s": acquisition_elapsed,
                    },
                )
                break
            retry_count += 1
            last_failed_elapsed = monotonic() - deletion_completed_at
            record(
                "reclaim_attempt",
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                "elasticbeanstalk",
                "CheckDNSAvailability",
                "failure",
                error_code="CNAMENotAvailable",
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

        if released and config.claim_environment:
            ensure_application(attacker_eb, config.attacker_application)
            created["attacker_app"] = True
            attacker_version, _, _ = upload_bundle_and_version(
                attacker_eb,
                attacker_s3,
                config.attacker_application,
                config.trial_id,
                bundle_bytes,
            )
            attacker_stack = pick_python_stack(attacker_eb)
            attacker_env_id, attacker_cname = create_environment(
                attacker_eb,
                config.attacker_application,
                config.attacker_environment,
                attacker_version,
                attacker_stack,
                config,
                attacker_marker,
            )
            created["attacker_env_id"] = attacker_env_id
            record(
                "claim",
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                "elasticbeanstalk",
                "CreateEnvironment",
                "success" if attacker_cname == config.eb_cname else "failure",
                request_id=attacker_env_id,
                details={"cname": attacker_cname},
            )
            if attacker_cname != config.eb_cname:
                raise RuntimeError(f"attacker CNAME mismatch: {attacker_cname}")
            wait_for_environment_ready(
                attacker_eb,
                attacker_env_id,
                config.provision_timeout_s,
                monotonic,
                sleeper,
            )
            attacker_sgs = instance_security_groups(
                attacker_ec2, attacker_env_id, attacker_eb
            )
            residual_open = lock_instance_ingress(
                attacker_ec2, attacker_sgs, config.probe_cidr
            )
            if residual_open:
                raise RuntimeError(
                    f"attacker environment left world-open HTTP on {residual_open}"
                )

            marker_verified = verify_marker("attacker", attacker_marker, owner_marker)
            if marker_verified:
                marker_first_seen_elapsed = monotonic() - deletion_completed_at
            record(
                "ground_truth",
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                "http",
                "GetMarker",
                "success" if marker_verified else "mismatch",
                details={"through_hostname": True, "marker_verified": marker_verified},
            )
            status = (
                "content_control_verified" if marker_verified else "claim_unverified"
            )
        elif released:
            status = "release_observed"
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
        cleanup_errors += _cleanup(
            config,
            created,
            owner_eb,
            attacker_eb,
            owner_ec2,
            attacker_ec2,
            route53,
            record,
            monotonic,
            sleeper,
        )

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"e3-eb-content-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="elastic_beanstalk",
        endpoint_form="cname_content",
        region=config.region,
        dns_zone=config.domain,
        dnssec="not_enabled",
        policy="attacker_full_claim",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=config.eb_cname,
        marker_id=config.trial_id,
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=attacker_attempts,
        defender_attempts=0,
        winning_actor=(
            "attacker" if marker_verified else ("attacker" if released else "none")
        ),
        winning_account_id=EXPECTED_ATTACKER_ACCOUNT if released else "",
        marker_verified=marker_verified,
        release_lower_bound_s=last_failed_elapsed,
        release_upper_bound_s=acquisition_elapsed,
        deletion_api_latency_s=deletion_api_latency,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=marker_first_seen_elapsed,
        censored=status == "censored",
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        estimated_cost_usd=0.10,
        error_count=error_count + cleanup_errors,
        retry_count=retry_count,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    _write_result_json(
        episode_dir,
        config,
        summary,
        created,
        owner_marker,
        attacker_marker,
        cleanup_errors,
    )
    return summary


def _cleanup(
    config,
    created,
    owner_eb,
    attacker_eb,
    owner_ec2,
    attacker_ec2,
    route53,
    record,
    monotonic,
    sleeper,
) -> int:
    """Protective cleanup: remove the CNAME first, then environments and SGs."""
    errors = 0
    # 1. Remove the CNAME before releasing any environment, so the owned hostname
    #    cannot be left dangling by cleanup itself.
    if created["cname"]:
        try:
            change_id = change_cname_record(route53, config, "DELETE")
            wait_for_route53_change(
                route53, change_id, config.verification_timeout_s, monotonic, sleeper
            )
            record(
                "cleanup",
                "controller",
                EXPECTED_VICTIM_ACCOUNT,
                "route53",
                "ChangeResourceRecordSets",
                "success",
                request_id=change_id,
                details={"action": "DELETE"},
            )
        except ClientError as error:
            code, request_id = client_error_details(error)
            if code != "InvalidChangeBatch":
                errors += 1
                record(
                    "cleanup",
                    "controller",
                    EXPECTED_VICTIM_ACCOUNT,
                    "route53",
                    "ChangeResourceRecordSets",
                    "failure",
                    request_id=request_id,
                    error_code=code,
                )
    # 2. Tear down the attacker environment and application.
    if created["attacker_app"]:
        errors += _delete_application(
            attacker_eb,
            config.attacker_application,
            "attacker",
            EXPECTED_ATTACKER_ACCOUNT,
            record,
        )
    # 3. Tear down the owner application (its environment is already terminating).
    if created["owner_app"]:
        errors += _delete_application(
            owner_eb,
            config.victim_application,
            "owner",
            EXPECTED_VICTIM_ACCOUNT,
            record,
        )
    # 4. Delete the per-trial security groups (best-effort; may linger until the
    #    environment's instances fully detach — recorded as residual if so).
    for actor, account, ec2, group_id in (
        ("attacker", EXPECTED_ATTACKER_ACCOUNT, attacker_ec2, created["attacker_sg"]),
        ("owner", EXPECTED_VICTIM_ACCOUNT, owner_ec2, created["owner_sg"]),
    ):
        if not group_id:
            continue
        errors += _delete_security_group(
            ec2, group_id, actor, account, record, monotonic, sleeper
        )
    return errors


def _delete_application(eb, application_name, actor, account, record) -> int:
    try:
        eb.delete_application(
            ApplicationName=application_name, TerminateEnvByForce=True
        )
        record(
            "cleanup",
            actor,
            account,
            "elasticbeanstalk",
            "DeleteApplication",
            "success",
            details={"application": application_name},
        )
        return 0
    except Exception as error:  # noqa: BLE001
        record(
            "cleanup",
            actor,
            account,
            "elasticbeanstalk",
            "DeleteApplication",
            "failure",
            error_code=type(error).__name__,
            details={"message": str(error)},
        )
        return 1


def _delete_security_group(
    ec2,
    group_id,
    actor,
    account,
    record,
    monotonic,
    sleeper,
    attempts: int = 10,
    wait_s: float = 30.0,
) -> int:
    for _ in range(attempts):
        try:
            ec2.delete_security_group(GroupId=group_id)
            record(
                "cleanup",
                actor,
                account,
                "ec2",
                "DeleteSecurityGroup",
                "success",
                details={"group_id": group_id},
            )
            return 0
        except ClientError as error:
            code, _ = client_error_details(error)
            if code in {"InvalidGroup.NotFound"}:
                return 0
            if code in {"DependencyViolation", "InvalidGroup.InUse"}:
                sleeper(wait_s)
                continue
            record(
                "cleanup",
                actor,
                account,
                "ec2",
                "DeleteSecurityGroup",
                "failure",
                error_code=code,
                details={"group_id": group_id},
            )
            return 1
    record(
        "cleanup",
        actor,
        account,
        "ec2",
        "DeleteSecurityGroup",
        "failure",
        error_code="ResidualDependency",
        details={"group_id": group_id, "residual": True},
    )
    return 1


def _write_result_json(
    episode_dir, config, summary, created, owner_marker, attacker_marker, cleanup_errors
) -> None:
    result = {
        "trial_id": config.trial_id,
        "status": summary.status,
        "marker_verified": summary.marker_verified,
        "hostname": config.hostname,
        "cname_prefix": config.cname_prefix,
        "eb_cname": config.eb_cname,
        "region": config.region,
        "victim_account_id": EXPECTED_VICTIM_ACCOUNT,
        "attacker_account_id": EXPECTED_ATTACKER_ACCOUNT,
        "owner_marker_path": owner_marker.path,
        "attacker_marker_path": attacker_marker.path,
        "release_lower_bound_s": summary.release_lower_bound_s,
        "release_upper_bound_s": summary.release_upper_bound_s,
        "bundle_sha256": bundle_sha256(),
        "cleanup_status": summary.cleanup_status,
        "cleanup_errors": cleanup_errors,
        "started_at_utc": summary.started_at_utc,
        "ended_at_utc": summary.ended_at_utc,
    }
    (episode_dir / "result.json").write_text(
        json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
    )


def write_manifest(
    episode_dir: Path, config: EbContentPilotConfig, solution_hint: str = ""
) -> None:
    episode_dir.mkdir(parents=True, exist_ok=True)
    manifest = {
        "trial_id": config.trial_id,
        "experiment": "e3",
        "hostname": config.hostname,
        "cname_prefix": config.cname_prefix,
        "hosted_zone_id": config.hosted_zone_id,
        "domain": config.domain,
        "region": config.region,
        "instance_type": config.instance_type,
        "probe_cidr": config.probe_cidr,
        "victim_account_id": EXPECTED_VICTIM_ACCOUNT,
        "attacker_account_id": EXPECTED_ATTACKER_ACCOUNT,
        "bundle_sha256": bundle_sha256(),
        "attempt_interval_s": config.attempt_interval_s,
        "observation_horizon_s": config.observation_horizon_s,
        "created_at_utc": utc_now(),
    }
    (episode_dir / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8"
    )


def _account_id(profile: str) -> str:
    import boto3

    return str(
        boto3.Session(profile_name=profile)
        .client("sts")
        .get_caller_identity()["Account"]
    )


def build_and_run(config: EbContentPilotConfig, results_dir: Path) -> EpisodeRecord:
    """Verify identities, then run one live episode with real sessions."""
    import boto3

    config.validate()
    victim_account = _account_id(config.victim_profile)
    attacker_account = _account_id(config.attacker_profile)
    if victim_account != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError(
            f"victim profile resolved to {victim_account}, "
            f"expected {EXPECTED_VICTIM_ACCOUNT}"
        )
    if attacker_account != EXPECTED_ATTACKER_ACCOUNT:
        raise RuntimeError(
            f"attacker profile resolved to {attacker_account}, "
            f"expected {EXPECTED_ATTACKER_ACCOUNT}"
        )

    owner = boto3.Session(profile_name=config.victim_profile)
    attacker = boto3.Session(profile_name=config.attacker_profile)
    write_manifest(results_dir / config.trial_id, config)
    return run_pilot(
        config,
        owner_eb=owner.client(
            "elasticbeanstalk", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        attacker_eb=attacker.client(
            "elasticbeanstalk", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        owner_ec2=owner.client(
            "ec2", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        attacker_ec2=attacker.client(
            "ec2", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        owner_s3=owner.client("s3", region_name=config.region, config=AWS_RETRY_CONFIG),
        attacker_s3=attacker.client(
            "s3", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        route53=owner.client("route53", config=AWS_RETRY_CONFIG),
        results_dir=results_dir,
    )


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="E3 single-episode EB full-content takeover pilot"
    )
    p.add_argument("--trial-id", required=True)
    p.add_argument("--hostname", required=True, help="owned e3-lab child hostname")
    p.add_argument("--cname-prefix", required=True)
    p.add_argument(
        "--probe-cidr", required=True, help="approved probe source as IPv4 /32"
    )
    p.add_argument("--domain", default=os.environ.get("TEST_DOMAIN", ""))
    p.add_argument("--hosted-zone-id", default=os.environ.get("HOSTED_ZONE_ID", ""))
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--instance-type", default="t3.micro")
    p.add_argument("--attempt-interval-s", type=float, default=20.0)
    p.add_argument("--observation-horizon-s", type=float, default=1800.0)
    p.add_argument(
        "--no-claim",
        action="store_true",
        help="observe release only; do not deploy the attacker environment",
    )
    p.add_argument("--results-dir", type=Path, required=True)
    p.add_argument("--execute", action="store_true")
    return p


def main() -> int:
    import json as _json

    arguments = parser().parse_args()
    config = EbContentPilotConfig(
        trial_id=arguments.trial_id,
        hostname=arguments.hostname,
        cname_prefix=arguments.cname_prefix,
        hosted_zone_id=arguments.hosted_zone_id,
        domain=arguments.domain,
        probe_cidr=arguments.probe_cidr,
        region=arguments.region,
        instance_type=arguments.instance_type,
        attempt_interval_s=arguments.attempt_interval_s,
        observation_horizon_s=arguments.observation_horizon_s,
        claim_environment=not arguments.no_claim,
    )
    config.validate()
    plan = {
        "trial_id": config.trial_id,
        "hostname": config.hostname,
        "cname_prefix": config.cname_prefix,
        "eb_cname_target": config.eb_cname,
        "hosted_zone_id": config.hosted_zone_id,
        "region": config.region,
        "instance_type": config.instance_type,
        "probe_cidr": config.probe_cidr,
        "claim_environment": config.claim_environment,
        "victim_account_expected": EXPECTED_VICTIM_ACCOUNT,
        "attacker_account_expected": EXPECTED_ATTACKER_ACCOUNT,
        "max_runtime_minutes": round(
            (
                config.observation_horizon_s
                + 2 * config.provision_timeout_s
                + 3 * config.verification_timeout_s
            )
            / 60,
            1,
        ),
        "estimated_upper_cost_usd": 0.10,
        "cleanup": (
            "delete CNAME first, then terminate environments, "
            "delete apps/versions, delete security groups"
        ),
    }
    print(_json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0
    summary = build_and_run(config, arguments.results_dir)
    print(_json.dumps(summary.__dict__, indent=2, sort_keys=True, default=str))
    ok = (
        summary.status in {"content_control_verified", "release_observed", "censored"}
        and summary.cleanup_status == "complete"
    )
    return 0 if ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
