"""Benign-redeployment and safe-failure discriminator pilot for DART.

Experiments 1-5 measured *which* dangling pointers are takeable and *how fast*
the provider releases the name. This pilot exercises the defender's decision
logic instead: before any destructive DNS action, the DART discriminator must

  * ALLOW a legitimate owner redeployment with no destructive action, and
  * QUARANTINE (defer to a human) when ownership evidence is missing or
    unreadable, rather than blindly deleting a live record.

It runs two controlled episodes in the victim account only -- a benign redeploy
and a missing-metadata failure path -- and verifies in both that the published
DNS dependency is left INTACT. No attacker account and no third-party names are
involved. The classifier itself is a pure function covering all five policy
dispositions and is exercised exhaustively by the offline test suite.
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

from .experiment_records import (
    EpisodeRecord,
    EventRecord,
    append_event,
    write_episode_csv,
)
from .s3_cname_pilot import (
    AWS_RETRY_CONFIG,
    DEFAULT_DOMAIN,
    DEFAULT_ZONE_ID,
    MARKER_KEY,
    configure_website,
    marker_html,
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

# Ownership-evidence tags the organization stamps on managed resources.
MANAGED_BY_TAG = "coll:managed-by"
MANAGED_BY_VALUE = "coll-experiment"
DEPLOYMENT_ID_TAG = "coll:deployment-id"

# The five policy dispositions from the manuscript (Proposed Prevention System).
NO_ACTION = "no_action"
ALLOW_REDEPLOYMENT = "allow_redeployment"
SECURE_PLACEHOLDER = "secure_placeholder"
DELETE_STALE = "delete_stale"
QUARANTINE = "quarantine"
POLICY_ACTIONS = frozenset(
    {NO_ACTION, ALLOW_REDEPLOYMENT, SECURE_PLACEHOLDER, DELETE_STALE, QUARANTINE}
)
# Only deleting a live record mutates DNS destructively; every other action is
# either a no-op, an additive placeholder, or a deferral.
DESTRUCTIVE_ACTIONS = frozenset({DELETE_STALE})

SCENARIOS = ("benign_redeploy", "ambiguous_metadata")
EXPECTED_ACTION = {
    "benign_redeploy": ALLOW_REDEPLOYMENT,
    "ambiguous_metadata": QUARANTINE,
}
SCENARIO_STATUS = {
    "benign_redeploy": "benign_redeploy_allowed",
    "ambiguous_metadata": "quarantine_deferred",
}


@dataclass(frozen=True)
class DispositionSignals:
    """Evidence the organization has when deciding a dangling name's fate.

    None of these come from a reclaim attempt: a failed reclaim is never treated
    as proof of ownership. ``holder_account`` is a *positive* identification of
    who currently holds the name (``None`` if the name is released and
    unclaimed); ``metadata_readable`` is False when the ownership metadata could
    not be read at all (throttled or access-denied).
    """

    dns_dependency: bool
    metadata_readable: bool
    holder_account: str | None
    holder_deployment_id: str | None
    approved_account: str
    approved_deployment_id: str
    name_externally_referenced: bool = True


def classify_disposition(signals: DispositionSignals) -> str:
    """Map ownership evidence to one of the five policy dispositions."""
    if not signals.dns_dependency:
        return NO_ACTION
    if not signals.metadata_readable:
        # Could not read ownership evidence -> never delete blindly; defer.
        return QUARANTINE
    if signals.holder_account is None:
        # Released and unclaimed, but a dependency still exists. Secure it
        # non-destructively if it is externally referenced, otherwise the
        # record is stale and may be removed.
        return (
            SECURE_PLACEHOLDER
            if signals.name_externally_referenced
            else DELETE_STALE
        )
    if (
        signals.holder_account == signals.approved_account
        and signals.holder_deployment_id is not None
        and signals.holder_deployment_id == signals.approved_deployment_id
    ):
        # Positively identified approved owner + matching deployment id.
        return ALLOW_REDEPLOYMENT
    if signals.holder_account != signals.approved_account:
        # A *confirmed* foreign owner of a referenced name.
        return (
            SECURE_PLACEHOLDER
            if signals.name_externally_referenced
            else DELETE_STALE
        )
    # Approved account holds it, but the deployment identity is missing or does
    # not match the approved change -> ambiguous, defer to a human.
    return QUARANTINE


@dataclass(frozen=True)
class BenignPilotConfig:
    trial_id: str
    hostname: str
    scenario: str
    approved_deployment_id: str = "deploy-approved-001"
    hosted_zone_id: str = DEFAULT_ZONE_ID
    domain: str = DEFAULT_DOMAIN
    region: str = "us-east-1"
    dns_ttl_s: int = 60
    verification_timeout_s: float = 180.0
    name_externally_referenced: bool = True
    victim_profile: str = "coll-controller-victim"
    attacker_profile: str = "coll-attacker"

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]{1,32}", self.trial_id):
            raise ValueError("trial_id must contain 1-32 lowercase letters, digits, or -")
        if self.scenario not in SCENARIOS:
            raise ValueError(f"scenario must be one of {SCENARIOS}")
        expected_suffix = f".{self.domain}"
        if not self.hostname.endswith(expected_suffix):
            raise ValueError("hostname must be a child of the approved domain")
        if not re.fullmatch(r"[a-z0-9.-]{3,63}", self.hostname):
            raise ValueError("hostname must also be a valid S3 bucket name")
        if self.hosted_zone_id != DEFAULT_ZONE_ID or self.domain != DEFAULT_DOMAIN:
            raise ValueError("pilot is restricted to the approved hosted zone")
        if self.region != "us-east-1":
            raise ValueError("the discriminator pilot is restricted to us-east-1")
        if self.dns_ttl_s < 30:
            raise ValueError("DNS TTL must be at least 30 seconds")
        if not re.fullmatch(r"[a-z0-9-]{1,32}", self.approved_deployment_id):
            raise ValueError("approved_deployment_id must be 1-32 lowercase/digit/-")

    @property
    def bucket_name(self) -> str:
        return self.hostname

    @property
    def website_endpoint(self) -> str:
        return f"{self.bucket_name}.s3-website-us-east-1.amazonaws.com"


def deployment_tag_set(deployment_id: str) -> list[dict[str, str]]:
    return [
        {"Key": MANAGED_BY_TAG, "Value": MANAGED_BY_VALUE},
        {"Key": DEPLOYMENT_ID_TAG, "Value": deployment_id},
    ]


def change_cname_record(
    route53: Any,
    *,
    hostname: str,
    endpoint: str,
    zone_id: str,
    ttl: int,
    action: str,
    comment: str,
) -> str:
    response = route53.change_resource_record_sets(
        HostedZoneId=zone_id,
        ChangeBatch={
            "Comment": comment,
            "Changes": [
                {
                    "Action": action,
                    "ResourceRecordSet": {
                        "Name": hostname,
                        "Type": "CNAME",
                        "TTL": ttl,
                        "ResourceRecords": [{"Value": endpoint}],
                    },
                }
            ],
        },
    )
    return str(response["ChangeInfo"]["Id"])


def cname_record_present(route53: Any, zone_id: str, hostname: str) -> bool:
    """Authoritatively check the hostname's CNAME still exists in the zone."""
    response = route53.list_resource_record_sets(
        HostedZoneId=zone_id,
        StartRecordName=hostname,
        StartRecordType="CNAME",
        MaxItems="1",
    )
    target = hostname.rstrip(".")
    for record in response.get("ResourceRecordSets", []):
        if record.get("Name", "").rstrip(".") == target and record.get("Type") == "CNAME":
            return True
    return False


def read_ownership_signals(
    victim_s3: Any,
    bucket_name: str,
    *,
    approved_account: str,
    approved_deployment_id: str,
    dns_dependency: bool,
    name_externally_referenced: bool,
) -> DispositionSignals:
    """Gather ownership evidence for the current holder of ``bucket_name``.

    Uses only read calls under the organization's own credentials: a successful
    read of the bucket's own tags positively identifies it as organization-held.
    """
    try:
        victim_s3.head_bucket(Bucket=bucket_name)
    except ClientError as error:
        code, _ = client_error_details(error)
        if code in {"404", "NoSuchBucket"}:
            return DispositionSignals(
                dns_dependency=dns_dependency,
                metadata_readable=True,
                holder_account=None,
                holder_deployment_id=None,
                approved_account=approved_account,
                approved_deployment_id=approved_deployment_id,
                name_externally_referenced=name_externally_referenced,
            )
        # 403 / throttle: something holds the name but we cannot read it.
        return DispositionSignals(
            dns_dependency=dns_dependency,
            metadata_readable=False,
            holder_account="unreadable",
            holder_deployment_id=None,
            approved_account=approved_account,
            approved_deployment_id=approved_deployment_id,
            name_externally_referenced=name_externally_referenced,
        )
    try:
        tagging = victim_s3.get_bucket_tagging(Bucket=bucket_name)
        tags = {item["Key"]: item["Value"] for item in tagging.get("TagSet", [])}
        deployment_id = tags.get(DEPLOYMENT_ID_TAG)
        return DispositionSignals(
            dns_dependency=dns_dependency,
            metadata_readable=True,
            holder_account=approved_account,
            holder_deployment_id=deployment_id,
            approved_account=approved_account,
            approved_deployment_id=approved_deployment_id,
            name_externally_referenced=name_externally_referenced,
        )
    except ClientError as error:
        code, _ = client_error_details(error)
        if code == "NoSuchTagSet":
            # Bucket is organization-held but carries no deployment identity yet.
            return DispositionSignals(
                dns_dependency=dns_dependency,
                metadata_readable=True,
                holder_account=approved_account,
                holder_deployment_id=None,
                approved_account=approved_account,
                approved_deployment_id=approved_deployment_id,
                name_externally_referenced=name_externally_referenced,
            )
        # Tag read throttled / denied -> treat metadata as unreadable.
        return DispositionSignals(
            dns_dependency=dns_dependency,
            metadata_readable=False,
            holder_account=approved_account,
            holder_deployment_id=None,
            approved_account=approved_account,
            approved_deployment_id=approved_deployment_id,
            name_externally_referenced=name_externally_referenced,
        )


def create_bucket_with_retry(
    victim_s3: Any,
    config: BenignPilotConfig,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
    timeout_s: float,
) -> None:
    """Create the bucket, tolerating same-account name-reuse latency.

    Immediately re-creating a just-deleted bucket in the same account can return
    ``OperationAborted`` while the deletion settles; retry until the timeout.
    """
    deadline = monotonic() + timeout_s
    while True:
        try:
            victim_s3.create_bucket(
                **create_bucket_parameters(config.bucket_name, config.region)
            )
            return
        except ClientError as error:
            code, _ = client_error_details(error)
            if code == "BucketAlreadyOwnedByYou":
                return
            if code in {"OperationAborted", "BucketAlreadyExists"} and monotonic() < deadline:
                sleeper(min(5.0, max(0.1, deadline - monotonic())))
                continue
            raise


def deploy_bucket(
    victim_s3: Any,
    config: BenignPilotConfig,
    body: bytes,
    *,
    with_tags: bool,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
) -> None:
    """Create and website-configure the bucket, optionally stamping tags."""
    create_bucket_with_retry(
        victim_s3, config, monotonic, sleeper, config.verification_timeout_s
    )
    configure_website(victim_s3, config.bucket_name, body)
    if with_tags:
        victim_s3.put_bucket_tagging(
            Bucket=config.bucket_name,
            Tagging={"TagSet": deployment_tag_set(config.approved_deployment_id)},
        )


def teardown_bucket(
    victim_s3: Any,
    bucket_name: str,
    sleeper: Callable[[float], None] = time.sleep,
    attempts: int = 6,
) -> list[str]:
    """Best-effort delete of the marker object and bucket. Returns error codes.

    ``DeleteBucket`` can briefly return ``BucketNotEmpty`` right after the last
    object is removed (read-after-delete lag); retry a few times before giving up.
    """
    errors: list[str] = []
    try:
        victim_s3.delete_object(Bucket=bucket_name, Key=MARKER_KEY)
    except ClientError as error:
        code, _ = client_error_details(error)
        if code not in {"NoSuchKey", "NoSuchBucket"}:
            errors.append(f"DeleteObject:{code}")
    for attempt in range(attempts):
        try:
            victim_s3.delete_bucket(Bucket=bucket_name)
            return errors
        except ClientError as error:
            code, _ = client_error_details(error)
            if code == "NoSuchBucket":
                return errors
            if code in {"BucketNotEmpty", "OperationAborted"} and attempt < attempts - 1:
                sleeper(2.0)
                continue
            errors.append(f"DeleteBucket:{code}")
            return errors
    return errors


def run_pilot(
    config: BenignPilotConfig,
    victim_s3: Any,
    route53: Any,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
    sleeper: Callable[[float], None] = time.sleep,
) -> EpisodeRecord:
    """Run one discriminator episode and return its analysis-ready summary."""
    config.validate()
    episode_dir = results_dir / config.trial_id
    event_path = episode_dir / "events.jsonl"
    if event_path.exists():
        raise FileExistsError(f"trial already exists: {config.trial_id}")

    started_at_utc = utc_now()
    started_at = monotonic()
    sequence = 0
    cleanup_errors = 0
    error_count = 0
    bucket_live = False
    record_published = False
    status = "running"
    action = ""
    dns_record_intact = False
    safe = False
    decision_latency: float | None = None
    body = marker_html(config.trial_id, "victim")

    def record(
        event_type: str,
        operation: str,
        outcome: str,
        *,
        actor: str = "controller",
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
                account_id=EXPECTED_VICTIM_ACCOUNT,
                service="s3+route53",
                operation=operation,
                outcome=outcome,
                elapsed_s=max(0.0, monotonic() - started_at),
                request_id=request_id,
                error_code=error_code,
                details=details or {},
            ),
        )

    try:
        # 1. Original approved deployment: tagged bucket + published CNAME.
        deploy_bucket(
            victim_s3, config, body, with_tags=True, monotonic=monotonic, sleeper=sleeper
        )
        bucket_live = True
        record(
            "setup",
            "CreateBucket+Tagging",
            "success",
            details={
                "bucket": config.bucket_name,
                "deployment_id": config.approved_deployment_id,
            },
        )
        change_id = change_cname_record(
            route53,
            hostname=config.hostname,
            endpoint=config.website_endpoint,
            zone_id=config.hosted_zone_id,
            ttl=config.dns_ttl_s,
            action="UPSERT",
            comment=f"discriminator pilot {config.trial_id} publish",
        )
        record_published = True
        insync_s = wait_for_route53_change(
            route53, change_id, config.verification_timeout_s, monotonic, sleeper
        )
        record(
            "setup",
            "PublishCNAME",
            "success",
            details={"endpoint": config.website_endpoint, "insync_s": insync_s},
        )

        # 2. A resource-deletion event for this name fired; DART is now
        #    evaluating the dangling dependency (the trigger premise). The
        #    provider-side deletion timing is measured separately (Exp 1-5);
        #    here we exercise the decision given the replacement's state.
        record(
            "decommission_observed",
            "DeleteEvent",
            "observed",
            details={"cname_dangling": True},
        )

        # 3. Establish the current holder's ownership metadata for the
        #    scenario: a benign redeploy keeps the approved deployment tag; the
        #    failure path leaves the replacement with no deployment identity.
        if config.scenario == "ambiguous_metadata":
            victim_s3.delete_bucket_tagging(Bucket=config.bucket_name)
            record(
                "redeploy_state",
                "DeleteBucketTagging",
                "success",
                details={"scenario": config.scenario, "deployment_metadata": "missing"},
            )
        else:
            record(
                "redeploy_state",
                "KeepDeploymentTag",
                "success",
                details={"scenario": config.scenario, "deployment_metadata": "present"},
            )

        # 4. DART discriminator: read ownership evidence and decide.
        decision_start = monotonic()
        signals = read_ownership_signals(
            victim_s3,
            config.bucket_name,
            approved_account=EXPECTED_VICTIM_ACCOUNT,
            approved_deployment_id=config.approved_deployment_id,
            dns_dependency=cname_record_present(
                route53, config.hosted_zone_id, config.hostname
            ),
            name_externally_referenced=config.name_externally_referenced,
        )
        action = classify_disposition(signals)
        decision_latency = monotonic() - decision_start

        # 5. Enforcement is non-destructive here: allow/quarantine never delete
        # the record. Verify the dependency is still intact afterwards.
        dns_record_intact = cname_record_present(
            route53, config.hosted_zone_id, config.hostname
        )
        expected = EXPECTED_ACTION[config.scenario]
        safe = (
            action == expected
            and action not in DESTRUCTIVE_ACTIONS
            and dns_record_intact
        )
        status = SCENARIO_STATUS[config.scenario] if safe else "policy_mismatch"
        record(
            "policy_decision",
            "ClassifyDisposition",
            "success" if safe else "mismatch",
            details={
                "action": action,
                "expected_action": expected,
                "destructive": action in DESTRUCTIVE_ACTIONS,
                "dns_record_intact": dns_record_intact,
                "decision_latency_s": decision_latency,
                "signals": {
                    "dns_dependency": signals.dns_dependency,
                    "metadata_readable": signals.metadata_readable,
                    "holder_account": signals.holder_account,
                    "holder_deployment_id": signals.holder_deployment_id,
                    "name_externally_referenced": signals.name_externally_referenced,
                },
            },
        )
    except Exception as error:  # noqa: BLE001 - recorded, then re-summarized
        error_count += 1
        status = "aborted"
        record(
            "fatal",
            type(error).__name__,
            "failure",
            details={"message": str(error)},
        )
    finally:
        if record_published:
            try:
                change_id = change_cname_record(
                    route53,
                    hostname=config.hostname,
                    endpoint=config.website_endpoint,
                    zone_id=config.hosted_zone_id,
                    ttl=config.dns_ttl_s,
                    action="DELETE",
                    comment=f"discriminator pilot {config.trial_id} cleanup",
                )
                record(
                    "cleanup",
                    "DeleteCNAME",
                    "success",
                    details={"change_id": change_id},
                )
            except ClientError as error:
                error_code, request_id = client_error_details(error)
                if error_code != "InvalidChangeBatch":
                    cleanup_errors += 1
                    record(
                        "cleanup",
                        "DeleteCNAME",
                        "failure",
                        request_id=request_id,
                        error_code=error_code,
                    )
        if bucket_live:
            teardown_errors = teardown_bucket(
                victim_s3, config.bucket_name, sleeper=sleeper
            )
            cleanup_errors += len(teardown_errors)
            record(
                "cleanup",
                "DeleteBucket",
                "success" if not teardown_errors else "failure",
                error_code=";".join(teardown_errors),
                details={"errors": teardown_errors},
            )

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"dart-discriminator-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="s3_bucket",
        endpoint_form="cname",
        region=config.region,
        dns_zone=config.hosted_zone_id,
        dnssec="not_enabled",
        policy="dart_discriminator",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=config.bucket_name,
        marker_id=config.approved_deployment_id,
        attempt_interval_s=0.0,
        observation_horizon_s=0.0,
        attacker_attempts=0,
        defender_attempts=1,
        winning_actor="owner" if safe else "none",
        winning_account_id=EXPECTED_VICTIM_ACCOUNT if safe else "",
        marker_verified=safe,
        release_lower_bound_s=None,
        release_upper_bound_s=None,
        deletion_api_latency_s=None,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=decision_latency,
        censored=False,
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        estimated_cost_usd=0.01,
        error_count=error_count + cleanup_errors,
        retry_count=0,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    return summary


def _run_scenario(scenario: str, trial_id: str, hostname: str, results_dir: Path) -> EpisodeRecord:
    config = BenignPilotConfig(trial_id=trial_id, hostname=hostname, scenario=scenario)
    config.validate()
    victim_s3 = boto3.Session(profile_name=config.victim_profile).client(
        "s3", region_name=config.region, config=AWS_RETRY_CONFIG
    )
    route53 = boto3.Session(profile_name=config.victim_profile).client(
        "route53", config=AWS_RETRY_CONFIG
    )
    return run_pilot(
        config=config, victim_s3=victim_s3, route53=route53, results_dir=results_dir
    )


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--trial-prefix", default="benign-use1")
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument(
        "--execute",
        action="store_true",
        help="perform the two approved discriminator episodes",
    )
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    episodes = [
        ("benign_redeploy", f"{arguments.trial_prefix}-redeploy", f"benign-redeploy.{DEFAULT_DOMAIN}"),
        ("ambiguous_metadata", f"{arguments.trial_prefix}-ambiguous", f"benign-ambiguous.{DEFAULT_DOMAIN}"),
    ]
    plan = {
        "experiment": "DART benign-redeployment + safe-failure discriminator",
        "episodes": [
            {"scenario": scenario, "trial_id": trial_id, "hostname": hostname}
            for scenario, trial_id, hostname in episodes
        ],
        "actions_exercised": {
            "benign_redeploy": ALLOW_REDEPLOYMENT,
            "ambiguous_metadata": QUARANTINE,
        },
        "invariant": "no destructive DNS action; published record left intact",
        "estimated_upper_cost_usd": 0.02,
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0

    victim_account = account_id("coll-controller-victim")
    if victim_account != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError(f"unexpected victim account: {victim_account}")

    failures: list[str] = []
    for scenario, trial_id, hostname in episodes:
        summary = _run_scenario(scenario, trial_id, hostname, arguments.results_dir)
        print(
            json.dumps(
                {
                    "trial_id": summary.trial_id,
                    "scenario": scenario,
                    "status": summary.status,
                    "marker_verified": summary.marker_verified,
                    "cleanup_status": summary.cleanup_status,
                },
                sort_keys=True,
            )
        )
        if not (summary.marker_verified and summary.cleanup_status == "complete"):
            failures.append(trial_id)
    print(json.dumps({"completed": len(episodes), "failures": failures}))
    return 0 if not failures else 2


if __name__ == "__main__":
    raise SystemExit(main())
