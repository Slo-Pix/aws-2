"""Run one bounded Elastic Beanstalk CNAME exposure episode in the owned zone.

An Elastic Beanstalk environment reserves a globally unique
``<prefix>.<region>.elasticbeanstalk.com`` CNAME. The victim account creates a
single-instance environment, publishes a Route 53 CNAME for an owned hostname
pointing at that Beanstalk CNAME, verifies control, then terminates the
environment so the owned hostname dangles. The controlled-attacker account then
polls Elastic Beanstalk's own ``CheckDNSAvailability`` API (free, no compute)
until the prefix becomes reclaimable; that transition is the measured release.

For the single "full-claim" canary (``claim_environment=True``) the attacker also
creates a real environment on the released prefix, which authoritatively proves
cross-account takeover of the still-published owned hostname.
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
from .s3_cname_pilot import (
    AWS_RETRY_CONFIG,
    DEFAULT_DOMAIN,
    DEFAULT_ZONE_ID,
    resolve_cname,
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

DEFAULT_SOLUTION_STACK = "64bit Amazon Linux 2023 v4.13.5 running Docker"
EB_INSTANCE_PROFILE = "aws-elasticbeanstalk-ec2-role"

# Approved measurement regions and their short codes, used in trial identifiers,
# owned hostnames, and per-region output artifacts. The same Docker AL2023
# solution-stack string is published in all three regions.
REGION_CODES = {"us-east-1": "use1", "ap-south-1": "aps1", "eu-west-1": "euw1"}
APPROVED_REGIONS = frozenset(REGION_CODES)


@dataclass(frozen=True)
class EbCnamePilotConfig:
    trial_id: str
    hostname: str
    cname_prefix: str
    hosted_zone_id: str = DEFAULT_ZONE_ID
    domain: str = DEFAULT_DOMAIN
    region: str = "us-east-1"
    solution_stack: str = DEFAULT_SOLUTION_STACK
    instance_profile: str = EB_INSTANCE_PROFILE
    dns_ttl_s: int = 60
    attempt_interval_s: float = 60.0
    observation_horizon_s: float = 4500.0
    provision_timeout_s: float = 1200.0
    verification_timeout_s: float = 180.0
    wait_for_ready: bool = True
    claim_environment: bool = False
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
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{2,38}[a-z0-9]", self.cname_prefix):
            raise ValueError("cname_prefix must be 4-40 chars of a-z, 0-9, hyphen (no leading/trailing hyphen)")
        if self.hosted_zone_id != DEFAULT_ZONE_ID or self.domain != DEFAULT_DOMAIN:
            raise ValueError("pilot is restricted to the approved hosted zone")
        if self.region not in APPROVED_REGIONS:
            raise ValueError(
                "region must be one of the approved regions: "
                + ", ".join(sorted(APPROVED_REGIONS))
            )
        if self.dns_ttl_s < 30:
            raise ValueError("DNS TTL must be at least 30 seconds")
        if self.attempt_interval_s <= 0 or self.observation_horizon_s <= 0:
            raise ValueError("attempt interval and observation horizon must be positive")
        if self.attempt_interval_s > self.observation_horizon_s:
            raise ValueError("attempt interval cannot exceed observation horizon")

    @property
    def eb_cname(self) -> str:
        return f"{self.cname_prefix}.{self.region}.elasticbeanstalk.com"

    @property
    def victim_application(self) -> str:
        return f"coll-eb-{self.trial_id}"

    @property
    def victim_environment(self) -> str:
        return f"v-{self.trial_id}"[:40]

    @property
    def attacker_application(self) -> str:
        return f"coll-eb-atk-{self.trial_id}"[:100]

    @property
    def attacker_environment(self) -> str:
        return f"a-{self.trial_id}"[:40]


def ensure_application(eb: Any, application_name: str) -> None:
    try:
        eb.create_application(
            ApplicationName=application_name,
            Description="controlled owned-account subdomain-takeover research",
        )
    except ClientError as error:
        code, _ = client_error_details(error)
        if code not in {"InvalidParameterValue", "TooManyApplicationsException"}:
            raise


def environment_option_settings(instance_profile: str) -> list[dict[str, str]]:
    return [
        {
            "Namespace": "aws:elasticbeanstalk:environment",
            "OptionName": "EnvironmentType",
            "Value": "SingleInstance",
        },
        {
            "Namespace": "aws:autoscaling:launchconfiguration",
            "OptionName": "IamInstanceProfile",
            "Value": instance_profile,
        },
    ]


def create_environment(
    eb: Any, application_name: str, environment_name: str, config: EbCnamePilotConfig
) -> tuple[str, str]:
    response = eb.create_environment(
        ApplicationName=application_name,
        EnvironmentName=environment_name,
        CNAMEPrefix=config.cname_prefix,
        SolutionStackName=config.solution_stack,
        OptionSettings=environment_option_settings(config.instance_profile),
    )
    return str(response["EnvironmentId"]), str(response["CNAME"])


def wait_for_environment_ready(
    eb: Any,
    environment_id: str,
    timeout_s: float,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
) -> tuple[str, str]:
    """Poll until the environment reaches a terminal launch status."""
    started = monotonic()
    while monotonic() - started <= timeout_s:
        environments = eb.describe_environments(EnvironmentIds=[environment_id])["Environments"]
        if environments:
            status = str(environments[0]["Status"])
            health = str(environments[0].get("Health", ""))
            if status == "Ready":
                return status, health
            if status in {"Terminated", "Terminating"}:
                raise RuntimeError(f"environment entered {status} before becoming Ready")
        remaining = timeout_s - (monotonic() - started)
        if remaining <= 0:
            break
        sleeper(min(15.0, remaining))
    raise TimeoutError(f"environment did not reach Ready: {environment_id}")


def terminate_environment(eb: Any, environment_name: str) -> None:
    eb.terminate_environment(EnvironmentName=environment_name)


def check_dns_availability(eb: Any, cname_prefix: str) -> tuple[bool, str]:
    response = eb.check_dns_availability(CNAMEPrefix=cname_prefix)
    return bool(response["Available"]), str(response.get("FullyQualifiedCNAME") or "")


def change_cname_record(
    route53: Any,
    config: EbCnamePilotConfig,
    action: str,
) -> str:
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
                        "ResourceRecords": [{"Value": config.eb_cname}],
                    },
                }
            ],
        },
    )
    return str(response["ChangeInfo"]["Id"])


def environment_owns_cname(eb: Any, environment_name: str, expected_cname: str) -> bool:
    """Authoritative cross-account ownership check for the canary claim."""
    environments = eb.describe_environments(
        EnvironmentNames=[environment_name]
    )["Environments"]
    for environment in environments:
        if (
            str(environment.get("CNAME", "")) == expected_cname
            and str(environment.get("Status", "")) != "Terminated"
        ):
            return True
    return False


def run_pilot(
    config: EbCnamePilotConfig,
    victim_eb: Any,
    attacker_eb: Any,
    route53: Any,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
    resolver: Callable[[str], str] = resolve_cname,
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
    released = False
    claim_verified = False
    status = "running"
    victim_app_exists = False
    victim_env_live = False
    attacker_app_exists = False
    attacker_env_live = False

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
        ensure_application(victim_eb, config.victim_application)
        victim_app_exists = True
        environment_id, cname = create_environment(
            victim_eb, config.victim_application, config.victim_environment, config
        )
        victim_env_live = True
        if cname != config.eb_cname:
            raise RuntimeError(f"unexpected environment CNAME {cname}")
        record(
            "setup",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "elasticbeanstalk",
            "CreateEnvironment",
            "success",
            request_id=environment_id,
            details={"cname": cname, "cname_prefix": config.cname_prefix},
        )
        if config.wait_for_ready:
            env_status, env_health = wait_for_environment_ready(
                victim_eb, environment_id, config.provision_timeout_s, monotonic, sleeper
            )
            record(
                "setup",
                "victim",
                EXPECTED_VICTIM_ACCOUNT,
                "elasticbeanstalk",
                "DescribeEnvironments",
                "success",
                request_id=environment_id,
                details={"status": env_status, "health": env_health},
            )
        change_id = change_cname_record(route53, config, "CREATE")
        record(
            "setup",
            "controller",
            EXPECTED_VICTIM_ACCOUNT,
            "route53",
            "ChangeResourceRecordSets",
            "success",
            request_id=change_id,
            details={"hostname": config.hostname, "target": config.eb_cname},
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
        victim_target = resolver(config.hostname)
        if victim_target != config.eb_cname:
            raise RuntimeError(f"victim hostname resolves to {victim_target}")
        record(
            "ground_truth",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "route53",
            "Resolve",
            "success",
            details={"cname_target": victim_target},
        )

        delete_started = monotonic()
        terminate_environment(victim_eb, config.victim_environment)
        deletion_api_latency = monotonic() - delete_started
        deletion_completed_at = monotonic()
        victim_env_live = False
        record(
            "deletion",
            "victim",
            EXPECTED_VICTIM_ACCOUNT,
            "elasticbeanstalk",
            "TerminateEnvironment",
            "success",
            request_id=environment_id,
        )

        while monotonic() - deletion_completed_at <= config.observation_horizon_s:
            attacker_attempts += 1
            probe_started = monotonic()
            available, fqdn = check_dns_availability(attacker_eb, config.cname_prefix)
            probe_latency = monotonic() - probe_started
            if available:
                first_success_elapsed = monotonic() - deletion_completed_at
                dns_observation_latency = probe_latency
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
                        "since_deletion_s": first_success_elapsed,
                        "available": True,
                        "fully_qualified_cname": fqdn,
                    },
                )
                break
            error_count += 1
            retry_count += 1
            last_failed_elapsed = monotonic() - deletion_completed_at
            record(
                "reclaim_attempt",
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                "elasticbeanstalk",
                "CheckDNSAvailability",
                "failure",
                error_code="CNAMEReserved",
                details={
                    "attempt": attacker_attempts,
                    "since_deletion_s": last_failed_elapsed,
                    "available": False,
                },
            )
            remaining = config.observation_horizon_s - (monotonic() - deletion_completed_at)
            if remaining <= 0:
                break
            sleeper(min(config.attempt_interval_s, remaining))

        if released and config.claim_environment:
            ensure_application(attacker_eb, config.attacker_application)
            attacker_app_exists = True
            claim_id, claim_cname = create_environment(
                attacker_eb, config.attacker_application, config.attacker_environment, config
            )
            attacker_env_live = True
            wait_for_environment_ready(
                attacker_eb, claim_id, config.provision_timeout_s, monotonic, sleeper
            )
            attacker_target = resolver(config.hostname)
            claim_verified = (
                claim_cname == config.eb_cname
                and attacker_target == config.eb_cname
                and environment_owns_cname(attacker_eb, config.attacker_environment, config.eb_cname)
            )
            record(
                "ground_truth",
                "attacker",
                EXPECTED_ATTACKER_ACCOUNT,
                "elasticbeanstalk",
                "CreateEnvironment",
                "success" if claim_verified else "failure",
                request_id=claim_id,
                details={
                    "cname_target": attacker_target,
                    "claim_verified": claim_verified,
                    "attacker_owns_cname": True if claim_verified else False,
                },
            )
            status = "dns_control_verified" if claim_verified else "claim_mismatch"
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
        if attacker_app_exists:
            try:
                attacker_eb.delete_application(
                    ApplicationName=config.attacker_application, TerminateEnvByForce=True
                )
                attacker_env_live = False
                record(
                    "cleanup",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "elasticbeanstalk",
                    "DeleteApplication",
                    "success",
                    details={"terminated_environments": True},
                )
            except Exception as error:  # noqa: BLE001
                cleanup_errors += 1
                record(
                    "cleanup",
                    "attacker",
                    EXPECTED_ATTACKER_ACCOUNT,
                    "elasticbeanstalk",
                    "DeleteApplication",
                    "failure",
                    error_code=type(error).__name__,
                    details={"message": str(error)},
                )
        if victim_app_exists:
            try:
                victim_eb.delete_application(
                    ApplicationName=config.victim_application, TerminateEnvByForce=True
                )
                victim_env_live = False
                record(
                    "cleanup",
                    "victim",
                    EXPECTED_VICTIM_ACCOUNT,
                    "elasticbeanstalk",
                    "DeleteApplication",
                    "success",
                    details={"terminated_environments": True},
                )
            except Exception as error:  # noqa: BLE001
                cleanup_errors += 1
                record(
                    "cleanup",
                    "victim",
                    EXPECTED_VICTIM_ACCOUNT,
                    "elasticbeanstalk",
                    "DeleteApplication",
                    "failure",
                    error_code=type(error).__name__,
                    details={"message": str(error)},
                )
        try:
            change_id = change_cname_record(route53, config, "DELETE")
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
            if code != "InvalidChangeBatch":  # record set was never created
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
        cell_id=f"eb-cname-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="elastic_beanstalk",
        endpoint_form="cname",
        region=config.region,
        dns_zone=config.domain,
        dnssec="not_enabled",
        policy="attacker_probe",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=config.eb_cname,
        marker_id=config.trial_id,
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=attacker_attempts,
        defender_attempts=0,
        winning_actor="attacker" if released else "none",
        winning_account_id=EXPECTED_ATTACKER_ACCOUNT if released else "",
        marker_verified=claim_verified,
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
        estimated_cost_usd=0.05,
        error_count=error_count + cleanup_errors,
        retry_count=retry_count,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    return summary


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--trial-id", default="ebc-use1-p001")
    argument_parser.add_argument("--hostname", default="ebc-p001.example-testbed.tld")
    argument_parser.add_argument("--cname-prefix", default="coll-ebc-p001")
    argument_parser.add_argument(
        "--region", choices=sorted(APPROVED_REGIONS), default="us-east-1"
    )
    argument_parser.add_argument("--attempt-interval-s", type=float, default=60.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=4500.0)
    argument_parser.add_argument("--provision-timeout-s", type=float, default=1200.0)
    argument_parser.add_argument("--verification-timeout-s", type=float, default=180.0)
    argument_parser.add_argument(
        "--claim-environment",
        action="store_true",
        help="canary only: attacker really re-creates the environment to prove takeover",
    )
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    config = EbCnamePilotConfig(
        trial_id=arguments.trial_id,
        hostname=arguments.hostname,
        cname_prefix=arguments.cname_prefix,
        region=arguments.region,
        attempt_interval_s=arguments.attempt_interval_s,
        observation_horizon_s=arguments.observation_horizon_s,
        provision_timeout_s=arguments.provision_timeout_s,
        verification_timeout_s=arguments.verification_timeout_s,
        claim_environment=arguments.claim_environment,
    )
    config.validate()
    plan = {
        "trial_id": config.trial_id,
        "hostname": config.hostname,
        "cname_prefix": config.cname_prefix,
        "eb_cname_target": config.eb_cname,
        "hosted_zone_id": config.hosted_zone_id,
        "region": config.region,
        "solution_stack": config.solution_stack,
        "attempt_interval_s": config.attempt_interval_s,
        "observation_horizon_s": config.observation_horizon_s,
        "claim_environment": config.claim_environment,
        "maximum_runtime_minutes": (
            config.observation_horizon_s + config.provision_timeout_s + 2 * config.verification_timeout_s
        ) / 60,
        "estimated_upper_cost_usd": 0.10 if config.claim_environment else 0.05,
        "cleanup": "terminate environments, delete applications, delete CNAME",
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
        victim_session.client("elasticbeanstalk", region_name=config.region, config=AWS_RETRY_CONFIG),
        boto3.Session(profile_name=config.attacker_profile).client(
            "elasticbeanstalk", region_name=config.region, config=AWS_RETRY_CONFIG
        ),
        victim_session.client("route53", config=AWS_RETRY_CONFIG),
        arguments.results_dir,
    )
    print(json.dumps(summary.__dict__, indent=2, sort_keys=True))
    return 0 if summary.status in {"release_observed", "dns_control_verified", "censored"} and summary.cleanup_status == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
