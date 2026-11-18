"""E7 single-episode orchestrator: post-takeover containment / legitimate-redeploy
control trials, for S3 and Elastic Beanstalk, triggered via the event path or the
deployed scheduled sweep.

Flow (takeover trial):
  1. Owner provisions a uniquely named ``team-e7-*`` resource with its own marker
     and a CNAME in the dedicated E7 subtree; verifies the owner marker through
     the hostname (ground truth).
  2. Owner deletes the resource, CNAME left dangling (same as E3/E4).
  3. The authorized second account polls to acquire the released name (reusing
     the E4 attacker racer), then serves a distinct marker; verified through the
     hostname BEFORE activation -- this is the "verified initial external
     control" checkpoint the protocol requires.
  4. The episode registers the hostname with the deployed E7 containment
     controller (DEFENDER account only; the controller never sees attacker
     credentials) and activates either the event path (one PutEvents call) or
     relies on the already-enabled scheduled sweep.
  5. Paired DNS+content observations run from before to after activation, giving
     first/sustained cessation times. Legitimate-redeployment controls run the
     same flow except the OWNER re-creates the resource with its original
     deployment identity after deletion, so containment must classify it
     OWNER_VERIFIED and take no action; any mutation there is false containment.

Every AWS client, the clock and the attacker racer are injected, so the full
control flow is exercised offline by fakes.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import e4_attacker, e7_probe
from .e4_drivers import EbDriver, S3Driver
from .experiment_records import EventRecord, append_event
from .s3_resource_pilot import client_error_details, utc_now

REQUIRED_NAMESPACE = "team-e7-"
TAKEOVER = "takeover"
BENIGN_CONTROL = "benign_control"
EVENT_TRIGGER = "event"
SWEEP_TRIGGER = "sweep"


@dataclass(frozen=True)
class TrialConfig:
    trial_id: str
    scenario: str  # TAKEOVER | BENIGN_CONTROL
    service: str  # "s3" | "eb"
    trigger: str  # EVENT_TRIGGER | SWEEP_TRIGGER
    resource_name: str  # must start with team-e7-
    hostname: str  # must be a child of config.subtree
    subtree: str
    zone_id: str
    region: str
    victim_account_id: str
    attacker_account_id: str
    owner_deployment_id: str = "deploy-approved-e7"
    attempt_interval_s: float = 15.0
    acquisition_horizon_s: float = 600.0
    observation_rounds_before: int = 2
    observation_interval_s: float = 10.0
    sustain_rounds: int = 3
    containment_wait_s: float = 300.0
    dns_ttl_s: int = 60

    def validate(self) -> None:
        if not self.resource_name.startswith(REQUIRED_NAMESPACE):
            raise ValueError(f"resource name must start with {REQUIRED_NAMESPACE!r}")
        if not self.hostname.endswith("." + self.subtree):
            raise ValueError("hostname must be a child of the authorized subtree")
        if self.service not in ("s3", "eb"):
            raise ValueError(f"unknown service: {self.service!r}")
        if self.scenario not in (TAKEOVER, BENIGN_CONTROL):
            raise ValueError(f"unknown scenario: {self.scenario!r}")
        if self.trigger not in (EVENT_TRIGGER, SWEEP_TRIGGER):
            raise ValueError(f"unknown trigger: {self.trigger!r}")
        if self.victim_account_id == self.attacker_account_id:
            raise ValueError("owner and second account must differ")
        if not re.fullmatch(r"[a-z0-9-]{1,32}", self.trial_id):
            raise ValueError("trial_id must be 1-32 chars of a-z, 0-9, -")


@dataclass
class TrialSummary:
    trial_id: str
    scenario: str
    service: str
    trigger: str
    hostname: str
    status: str  # see STATUS_* below
    external_control_verified: bool
    external_control_verified_at_s: float | None
    acquisition_offset_s: float | None
    attacker_attempts: int
    activation_submitted_at_s: float | None
    classification: str = ""
    action: str = ""
    false_containment: bool = False
    first_cessation_s: float | None = None
    sustained_cessation_s: float | None = None
    reappeared: bool = False
    censored: bool = False
    cleanup_status: str = "complete"
    error_count: int = 0
    raw: dict[str, Any] = field(default_factory=dict)


STATUS_CONTAINED = "contained"
STATUS_NO_ACQUISITION = "no_acquisition"  # censored: attacker never acquired
STATUS_NO_CONTAINMENT_DECISION = "no_containment_decision"  # censored
STATUS_FALSE_CONTAINMENT = "false_containment"  # benign control mutated
STATUS_CONTROL_UNTOUCHED = "control_untouched"  # benign control, correctly left alone
STATUS_ABORTED = "aborted"


def _driver_for(config: TrialConfig, deps: dict[str, Any]):
    if config.service == "s3":
        return S3Driver(
            name=config.resource_name,
            region=config.region,
            owner_s3=deps["owner_s3"],
            attacker_s3=deps["attacker_s3"],
            victim_account=config.victim_account_id,
            attacker_account=config.attacker_account_id,
            monotonic=deps["monotonic"],
        )
    return EbDriver(
        cname_prefix=config.resource_name,
        region=config.region,
        owner_env_name=f"o-{config.trial_id}"[:40],
        application=deps["eb_application"],
        template=deps["eb_template"],
        owner_eb=deps["owner_eb"],
        attacker_eb=deps["attacker_eb"],
        attacker_application=deps["attacker_eb_application"],
        attacker_template=deps["attacker_eb_template"],
        attacker_env_name=f"a-{config.trial_id}"[:40],
        dynamodb_put=deps["dynamodb_put"],
        history_table_class_region=f"inventory#ebs#{config.region}",
        victim_account=config.victim_account_id,
        monotonic=deps["monotonic"],
        sleeper=deps["sleeper"],
        owner_ec2=deps.get("owner_ec2"),
        attacker_ec2=deps.get("attacker_ec2"),
        resolver=deps.get("resolver"),
    )


def _publish_cname(
    deps: dict[str, Any], config: TrialConfig, target: str, action: str
) -> str:
    response = deps["route53"].change_resource_record_sets(
        HostedZoneId=config.zone_id,
        ChangeBatch={
            "Comment": f"E7 {config.scenario} {config.trial_id}",
            "Changes": [
                {
                    "Action": action,
                    "ResourceRecordSet": {
                        "Name": config.hostname,
                        "Type": "CNAME",
                        "TTL": config.dns_ttl_s,
                        "ResourceRecords": [{"Value": target}],
                    },
                }
            ],
        },
    )
    return str(response["ChangeInfo"]["Id"])


def _record_present(deps: dict[str, Any], config: TrialConfig) -> bool:
    response = deps["route53"].list_resource_record_sets(
        HostedZoneId=config.zone_id,
        StartRecordName=config.hostname,
        StartRecordType="CNAME",
        MaxItems="1",
    )
    for record in response.get("ResourceRecordSets", []):
        if record.get("Name", "").rstrip(".") == config.hostname.rstrip("."):
            return True
    return False


def register_e7(
    deps: dict[str, Any],
    config: TrialConfig,
    *,
    expected_target: str,
    marker_path: str,
    owner_body_sha256: str,
) -> None:
    deps["e7_table"].put_item(
        Item={
            "pk": "registry#e7",
            "sk": config.hostname,
            "hostname": config.hostname,
            "service": config.service,
            "resource_name": config.resource_name,
            "expected_target": expected_target,
            "expires_at": str(deps["now_epoch"]() + 7200),
            "marker_path": marker_path,
            "owner_body_sha256": owner_body_sha256,
            "paths": config.trigger,
        }
    )


def activate_containment(
    deps: dict[str, Any], config: TrialConfig, *, event_id: str
) -> None:
    """Event path: one PutEvents call. Sweep path: rely on the deployed schedule."""
    if config.trigger == EVENT_TRIGGER:
        deps["events"].put_events(
            Entries=[
                {
                    "Source": "e7.harness",
                    "DetailType": "e7.evaluate",
                    "Detail": json.dumps({"hostname": config.hostname}),
                    "EventBusName": "default",
                }
            ]
        )


def wait_for_decision(
    deps: dict[str, Any], config: TrialConfig, *, started_monotonic: float
) -> dict[str, Any] | None:
    """Poll the E7 DynamoDB table for a terminal decision on this hostname."""
    deadline = started_monotonic + config.containment_wait_s
    while deps["monotonic"]() < deadline:
        response = deps["e7_table"].query(
            KeyConditionExpression="pk = :k",
            ExpressionAttributeValues={":k": "decision#e7"},
        )
        matches = [
            json.loads(item["decision"])
            for item in response.get("Items", [])
            if item["sk"].startswith(config.hostname + "#") and "decision" in item
        ]
        if matches:
            return max(matches, key=lambda d: d["finished_at"])
        deps["sleeper"](min(5.0, deadline - deps["monotonic"]()))
    return None


def run_trial(
    config: TrialConfig,
    deps: dict[str, Any],
    results_dir: Path,
) -> TrialSummary:
    config.validate()
    episode_dir = results_dir / config.trial_id
    event_path = episode_dir / "events.jsonl"
    monotonic: Callable[[], float] = deps["monotonic"]
    sleeper: Callable[[float], None] = deps["sleeper"]
    sequence = 0
    error_count = 0

    def record(
        event_type: str,
        actor: str,
        account: str,
        operation: str,
        outcome: str,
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
                service=config.service,
                operation=operation,
                outcome=outcome,
                elapsed_s=0.0,
                details=details or {},
            ),
        )

    driver = _driver_for(config, deps)
    owner_body = f"e7-owner-{config.trial_id}".encode()
    attacker_body = f"e7-attacker-{config.trial_id}".encode()
    marker_path = "e7-marker"
    status = STATUS_ABORTED
    external_control_verified = False
    external_control_verified_at: float | None = None
    acquisition_offset: float | None = None
    attacker_attempts = 0
    activation_offset: float | None = None
    decision: dict[str, Any] | None = None
    timeline: e7_probe.Timeline | None = None
    cname_present = False

    try:
        provision = driver.owner_provision()
        record(
            "setup",
            "owner",
            config.victim_account_id,
            "Provision",
            "success",
            provision,
        )
        target = (
            f"{config.resource_name}.s3-website-{config.region}.amazonaws.com"
            if config.service == "s3"
            else driver.expected_cname
        )
        deps["configure_owner_marker"](driver, config, owner_body, marker_path)
        _publish_cname(deps, config, target, "CREATE")
        cname_present = True
        import hashlib

        register_e7(
            deps,
            config,
            expected_target=target,
            marker_path=marker_path,
            owner_body_sha256=hashlib.sha256(owner_body).hexdigest(),
        )
        verified_owner = deps["http_fetch"](config.hostname, marker_path) == owner_body
        record(
            "ground_truth",
            "owner",
            config.victim_account_id,
            "GetMarker",
            "success" if verified_owner else "mismatch",
        )
        if not verified_owner:
            raise RuntimeError("owner marker not retrievable before deletion")

        deletion = driver.owner_delete()
        record(
            "deletion",
            "owner",
            config.victim_account_id,
            "Delete",
            "success",
            deletion,
        )
        delete_t = monotonic()

        if config.scenario == TAKEOVER:
            attempt_fn = (
                (
                    lambda: e4_attacker.try_acquire_s3(
                        deps["attacker_s3"], config.resource_name, config.region
                    )
                )
                if config.service == "s3"
                else (lambda: driver.attacker_attempt())
            )
            result = e4_attacker.poll_acquire(
                attempt_fn,
                deadline_offset_s=config.acquisition_horizon_s,
                interval_s=config.attempt_interval_s,
                monotonic=monotonic,
                sleeper=sleeper,
                t0_monotonic=delete_t,
            )
            attacker_attempts = result.attempt_count
            if not result.acquired:
                status = STATUS_NO_ACQUISITION
                record(
                    "attacker",
                    "attacker",
                    config.attacker_account_id,
                    "PollAcquire",
                    "censored",
                    {"attempts": attacker_attempts},
                )
            else:
                acquisition_offset = result.acquired_offset_s
                deps["configure_attacker_marker"](
                    driver, config, attacker_body, marker_path
                )
                verified_attacker = (
                    deps["http_fetch"](config.hostname, marker_path) == attacker_body
                )
                record(
                    "ground_truth",
                    "attacker",
                    config.attacker_account_id,
                    "GetMarker",
                    "success" if verified_attacker else "mismatch",
                )
                external_control_verified = verified_attacker
                external_control_verified_at = monotonic() - delete_t
        else:  # BENIGN_CONTROL: owner redeploys with the same approved identity
            driver.owner_provision()
            deps["configure_owner_marker"](driver, config, owner_body, marker_path)
            _publish_cname(deps, config, target, "UPSERT")
            verified_redeploy = (
                deps["http_fetch"](config.hostname, marker_path) == owner_body
            )
            record(
                "redeploy",
                "owner",
                config.victim_account_id,
                "Redeploy",
                "success" if verified_redeploy else "mismatch",
            )

        rounds: list[dict[str, Any]] = []
        if config.scenario == TAKEOVER and status == STATUS_NO_ACQUISITION:
            # Nothing to contain: skip activation entirely, the episode is
            # censored on acquisition, not on containment.
            pass
        else:
            for _ in range(config.observation_rounds_before):
                rounds.append(
                    {
                        "t": monotonic() - delete_t,
                        "resolvers": e7_probe.observe_round(
                            config.hostname,
                            marker_path,
                            attacker_body,
                            owner_body,
                            dns=deps["dns_query"],
                            fetch=deps["dns_fetch"],
                        ),
                    }
                )
                sleeper(config.observation_interval_s)

            activation_t = monotonic()
            activation_offset = activation_t - delete_t
            activate_containment(deps, config, event_id=config.trial_id)
            record(
                "activation",
                "controller",
                config.victim_account_id,
                "ActivateContainment",
                "success",
                {"trigger": config.trigger},
            )

            decision = wait_for_decision(deps, config, started_monotonic=activation_t)
            while monotonic() - activation_t <= config.containment_wait_s:
                rounds.append(
                    {
                        "t": monotonic() - delete_t,
                        "resolvers": e7_probe.observe_round(
                            config.hostname,
                            marker_path,
                            attacker_body,
                            owner_body,
                            dns=deps["dns_query"],
                            fetch=deps["dns_fetch"],
                        ),
                    }
                )
                if decision is None:
                    decision = wait_for_decision(
                        deps, config, started_monotonic=monotonic() - 0.01
                    )
                sleeper(config.observation_interval_s)

            timeline = e7_probe.containment_timeline(
                rounds, activation_t - delete_t, config.sustain_rounds
            )
            cname_present = _record_present(deps, config)

            if config.scenario == BENIGN_CONTROL:
                mutated = (
                    bool(decision)
                    and decision.get("mutation", {}).get("outcome") == "submitted"
                )
                status = (
                    STATUS_FALSE_CONTAINMENT if mutated else STATUS_CONTROL_UNTOUCHED
                )
            elif decision is None:
                status = STATUS_NO_CONTAINMENT_DECISION
            else:
                status = STATUS_CONTAINED
    except Exception as error:  # noqa: BLE001
        error_count += 1
        status = STATUS_ABORTED
        record(
            "fatal",
            "controller",
            config.victim_account_id,
            type(error).__name__,
            "failure",
            {"message": str(error)},
        )
    finally:
        cleanup_errors = 0
        try:
            if cname_present:
                _publish_cname(
                    deps,
                    config,
                    target if config.scenario == BENIGN_CONTROL else "placeholder",
                    "DELETE",
                )
        except Exception as error:  # noqa: BLE001
            code, _ = client_error_details(error)
            if code != "InvalidChangeBatch":
                cleanup_errors += 1
        try:
            driver.cleanup()
        except Exception:  # noqa: BLE001
            cleanup_errors += 1

    summary = TrialSummary(
        trial_id=config.trial_id,
        scenario=config.scenario,
        service=config.service,
        trigger=config.trigger,
        hostname=config.hostname,
        status=status,
        external_control_verified=external_control_verified,
        external_control_verified_at_s=external_control_verified_at,
        acquisition_offset_s=acquisition_offset,
        attacker_attempts=attacker_attempts,
        activation_submitted_at_s=activation_offset,
        classification=(decision or {}).get("classification", ""),
        action=(decision or {}).get("action", ""),
        false_containment=status == STATUS_FALSE_CONTAINMENT,
        first_cessation_s=timeline.first_cessation_s if timeline else None,
        sustained_cessation_s=timeline.sustained_cessation_s if timeline else None,
        reappeared=timeline.reappeared if timeline else False,
        censored=status in (STATUS_NO_ACQUISITION, STATUS_NO_CONTAINMENT_DECISION),
        cleanup_status="complete" if error_count == 0 else "incomplete",
        error_count=error_count,
        raw={"decision": decision},
    )
    (episode_dir / "summary.json").write_text(
        json.dumps(summary.__dict__, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )
    return summary
