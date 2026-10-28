"""E4 single-episode live policy-race orchestrator.

One episode: the owner provisions a uniquely named test resource, registers the
episode's frozen policy so the DEPLOYED responder runs that policy, then deletes
the resource (the real deletion event). A separate authorized account races to
acquire the released name, polling every 15 s, while the deployed responder
(CloudTrail -> EventBridge -> Step Functions -> reclaim Lambda) defends. The
orchestrator then reads the responder's execution and the authenticated
ownership of the name, classifies the outcome against the frozen definitions,
tears down both accounts, and writes raw evidence plus one EpisodeRecord.

Everything external (both accounts' service clients, DynamoDB, Step Functions,
the clock, the attacker poller) is injected, so the whole flow is unit-tested
offline. Nothing here scans or touches any name other than this episode's single
registered test name.
"""

from __future__ import annotations

import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Protocol

from botocore.exceptions import ClientError

from . import e4_attacker, e4_classify
from .e4_policies import Schedule
from .experiment_records import EpisodeRecord, EventRecord, append_event
from .s3_resource_pilot import client_error_details, utc_now

FORBIDDEN_ACCOUNTS = {"111111111111", "222222222222"}
REQUIRED_NAMESPACE = "team-e4-"


# --------------------------------------------------------------------------
# Resource driver abstraction (S3 / EB share the same race orchestration).
# --------------------------------------------------------------------------
class ResourceDriver(Protocol):
    service: str  # "s3" | "eb"
    resource_name: str  # the single name this episode races on

    def owner_provision(self) -> dict[str, Any]: ...
    def owner_delete(self) -> dict[str, Any]: ...
    def attacker_attempt(self) -> tuple[str, str, str]: ...
    def owner_holds(self) -> bool: ...
    def attacker_holds(self) -> bool: ...
    def cleanup(self) -> dict[str, Any]: ...


@dataclass
class EpisodeConfig:
    trial_id: str
    service: str  # "s3" | "eb"
    policy: str
    resource_name: str  # must start with team-e4-
    region: str
    victim_account_id: str
    attacker_account_id: str
    state_machine_arn: str
    history_table: str
    dns_zone: str = ""
    attempt_interval_s: float = 15.0
    observation_horizon_s: float = 1800.0

    def validate(self) -> None:
        if (
            self.victim_account_id in FORBIDDEN_ACCOUNTS
            or self.attacker_account_id in FORBIDDEN_ACCOUNTS
        ):
            raise ValueError("refusing a placeholder account id")
        if self.victim_account_id == self.attacker_account_id:
            raise ValueError("owner and attacker accounts must differ")
        if not self.resource_name.startswith(REQUIRED_NAMESPACE):
            raise ValueError(f"resource name must start with {REQUIRED_NAMESPACE!r}")
        if self.service not in ("s3", "eb"):
            raise ValueError(f"unknown service: {self.service!r}")
        if not re.fullmatch(r"[a-z][a-z0-9-]{3,61}[a-z0-9]", self.resource_name):
            raise ValueError("resource name is not a valid DNS/bucket label")


@dataclass
class EpisodeSummary:
    trial_id: str
    status: str
    policy: str
    service: str
    winning_actor: str
    takeover: bool
    permanent_takeover: bool
    attacker_acquired_offset_s: float | None
    defender_secured_offset_s: float | None
    attacker_control_lower_s: float | None
    attacker_control_upper_s: float | None
    event_ingestion_latency_s: float | None
    deletion_api_latency_s: float | None
    attacker_attempts: int
    censored: bool
    cleanup_status: str
    error_count: int
    raw: dict[str, Any] = field(default_factory=dict)


def _class_for(service: str) -> str:
    return "ebs" if service == "eb" else "s3"


# --------------------------------------------------------------------------
# Responder observation (read the deployed Step Functions execution).
# --------------------------------------------------------------------------
def observe_responder(
    stepfunctions: Any,
    state_machine_arn: str,
    name: str,
    *,
    t0_monotonic: float,
    t0_utc_epoch: float,
    deadline_offset_s: float,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
    poll_interval_s: float = 15.0,
) -> dict[str, Any]:
    """Find and follow the responder execution for this episode's name.

    Returns secured flag, offsets, event-ingestion latency (deletion -> workflow
    start) and whether the policy schedule is exhausted (terminal execution).
    """
    execution_arn = None
    start_epoch = None
    while monotonic() - t0_monotonic <= deadline_offset_s:
        if execution_arn is None:
            execution_arn, start_epoch = _find_execution(
                stepfunctions, state_machine_arn, name
            )
        if execution_arn is not None:
            desc = stepfunctions.describe_execution(executionArn=execution_arn)
            status = desc["status"]
            if status != "RUNNING":
                return _responder_result(
                    desc, start_epoch, t0_utc_epoch, monotonic, t0_monotonic
                )
        if (monotonic() - t0_monotonic) + poll_interval_s > deadline_offset_s:
            break
        sleeper(poll_interval_s)
    # Did not terminate within the horizon (or never started).
    return {
        "secured": False,
        "secured_offset_s": None,
        "event_ingestion_latency_s": (
            None if start_epoch is None else start_epoch - t0_utc_epoch
        ),
        "workflow_outcome": "RUNNING" if execution_arn else "NO_EXECUTION",
        "schedule_exhausted": False,
        "execution_arn": execution_arn,
    }


def _to_epoch(value: Any) -> float | None:
    """Normalise a Step Functions date (boto3 returns datetime) to epoch seconds."""
    if value is None:
        return None
    if isinstance(value, int | float):
        return float(value)
    return value.timestamp()


def _find_execution(stepfunctions: Any, state_machine_arn: str, name: str):
    token = None
    while True:
        kwargs = {"stateMachineArn": state_machine_arn, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = stepfunctions.list_executions(**kwargs)
        for ex in page.get("executions", []):
            desc = stepfunctions.describe_execution(executionArn=ex["executionArn"])
            try:
                payload = json.loads(desc.get("input", "{}"))
            except json.JSONDecodeError:
                continue
            if payload.get("name") == name:
                return ex["executionArn"], _to_epoch(ex.get("startDate"))
        token = page.get("nextToken")
        if not token:
            return None, None


def _responder_result(desc, start_epoch, t0_utc_epoch, monotonic, t0_monotonic):
    status = desc["status"]
    output = {}
    try:
        output = json.loads(desc.get("output", "{}"))
    except json.JSONDecodeError:
        output = {}
    recl = output.get("recl", {})
    secured = status == "SUCCEEDED" and bool(recl.get("secured"))
    stop_epoch = _to_epoch(desc.get("stopDate"))
    secured_offset = None
    if secured and stop_epoch is not None:
        secured_offset = stop_epoch - t0_utc_epoch
    return {
        "secured": secured,
        "secured_offset_s": secured_offset,
        "event_ingestion_latency_s": (
            None if start_epoch is None else start_epoch - t0_utc_epoch
        ),
        "workflow_outcome": recl.get("outcome", status),
        "schedule_exhausted": status in ("SUCCEEDED", "FAILED", "ABORTED", "TIMED_OUT"),
        "execution_arn": desc.get("executionArn"),
    }


# --------------------------------------------------------------------------
# Orchestration core.
# --------------------------------------------------------------------------
def run_episode(
    config: EpisodeConfig,
    driver: ResourceDriver,
    schedule: Schedule,
    *,
    dynamodb_put: Callable[[dict[str, Any]], None],
    stepfunctions: Any,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
    results_dir: Path,
    utc_epoch: Callable[[], float],
) -> EpisodeSummary:
    """Run one race episode end to end and return its summary.

    ``dynamodb_put`` writes one item to the history table. ``utc_epoch`` returns
    wall-clock seconds (for cross-host latency vs. the Step Functions dates).
    """
    config.validate()
    trial_dir = results_dir / config.trial_id
    trial_dir.mkdir(parents=True, exist_ok=True)
    api_log = trial_dir / "api-events.jsonl"
    atk_log = trial_dir / "attacker-attempts.jsonl"
    seq = _Counter()
    errors = 0

    def event(event_type, actor, account, operation, outcome, elapsed, **details):
        append_event(
            api_log,
            EventRecord(
                trial_id=config.trial_id,
                sequence=seq.next(),
                timestamp_utc=utc_now(),
                event_type=event_type,
                actor=actor,
                account_id=account,
                service=config.service,
                operation=operation,
                outcome=outcome,
                elapsed_s=elapsed,
                details=details,
            ),
        )

    # 1. Register the policy so the deployed responder runs it.
    policy_item = {
        "class_region": f"policy#{_class_for(config.service)}#{config.region}",
        "ts": config.resource_name,
        **schedule.as_record(),
    }
    dynamodb_put(policy_item)
    event(
        "register_policy",
        "owner",
        config.victim_account_id,
        "PutItem",
        "success",
        0.0,
        policy=schedule.policy,
        schedule=schedule.as_record(),
    )

    # 2. Owner provisions and reaches ownership/Ready.
    prov = driver.owner_provision()
    event(
        "provision",
        "owner",
        config.victim_account_id,
        prov.get("operation", "create"),
        "success",
        prov.get("elapsed_s", 0.0),
        detail=prov,
    )

    # 3. Measured deletion = the real event that drives the responder.
    t0_mono = monotonic()
    t0_epoch = utc_epoch()
    delete_info = driver.owner_delete()
    deletion_latency = delete_info.get("latency_s")
    event(
        "delete",
        "owner",
        config.victim_account_id,
        delete_info.get("operation", "delete"),
        "success",
        deletion_latency or 0.0,
        detail=delete_info,
    )

    # 4. Attacker racer polls every interval from t0 (responder runs in AWS meanwhile).
    attacker = e4_attacker.poll_acquire(
        driver.attacker_attempt,
        deadline_offset_s=config.observation_horizon_s,
        interval_s=config.attempt_interval_s,
        monotonic=monotonic,
        sleeper=sleeper,
        t0_monotonic=t0_mono,
        recorder=lambda a: _record_attempt(atk_log, config.trial_id, a),
    )

    # 5. Observe the deployed responder's execution for this name.
    responder = observe_responder(
        stepfunctions,
        config.state_machine_arn,
        config.resource_name,
        t0_monotonic=t0_mono,
        t0_utc_epoch=t0_epoch,
        deadline_offset_s=config.observation_horizon_s,
        monotonic=monotonic,
        sleeper=sleeper,
        poll_interval_s=config.attempt_interval_s,
    )
    (trial_dir / "responder-observation.json").write_text(
        json.dumps(responder, indent=2, sort_keys=True), encoding="utf-8"
    )

    # 6. Authenticated ownership at the end of the episode. Prefer the driver's
    # authoritative ownership_report (records env/IP/DNS evidence and flags an
    # unresolved dual-ownership as ambiguous); fall back to the plain holds
    # checks only if a driver does not provide it.
    ambiguous = False
    if hasattr(driver, "ownership_report"):
        report = driver.ownership_report()
        owner_holds = report["owner_holds"]
        attacker_holds = report["attacker_holds"]
        ambiguous = report["ambiguous"]
        event(
            "ownership",
            "both",
            "",
            "describe",
            "success",
            0.0,
            owner_holds=owner_holds,
            attacker_holds=attacker_holds,
            ambiguous=ambiguous,
            evidence=report.get("evidence", {}),
        )
    else:
        owner_holds = driver.owner_holds()
        attacker_holds = driver.attacker_holds()
        event(
            "ownership",
            "both",
            "",
            "describe",
            "success",
            0.0,
            owner_holds=owner_holds,
            attacker_holds=attacker_holds,
        )

    # 7. Classify against the frozen definitions.
    classification = e4_classify.classify(
        policy=config.policy,
        horizon_s=config.observation_horizon_s,
        attacker_acquired=attacker.acquired,
        attacker_acquired_offset_s=attacker.acquired_offset_s,
        defender_secured=responder["secured"],
        defender_secured_offset_s=responder["secured_offset_s"],
        owner_holds_at_end=owner_holds,
        attacker_holds_at_end=attacker_holds,
        schedule_exhausted=responder["schedule_exhausted"],
        ambiguous=ambiguous,
    )

    # 8. Stop any responder execution still waiting past the horizon (e.g. a
    # single-shot policy whose reclaim is scheduled beyond the observation
    # window), so it does not linger or act after the episode.
    if responder.get("execution_arn") and not responder["schedule_exhausted"]:
        try:
            stepfunctions.stop_execution(
                executionArn=responder["execution_arn"],
                cause="e4 episode ended; stopping lingering reclaim workflow",
            )
            event("stop_workflow", "owner", "", "StopExecution", "success", 0.0)
        except ClientError as exc:
            code, _ = client_error_details(exc)
            event(
                "stop_workflow",
                "owner",
                "",
                "StopExecution",
                "error",
                0.0,
                error_code=code,
            )

    # 8b. Disarm the responder for the upcoming teardown deletion. driver.cleanup
    # deletes this episode's resource, which emits the same deletion event the
    # responder defends on. For S3 the Plan step would otherwise find no policy
    # record (if we simply deleted it) and fall back to the adaptive online-history
    # schedule, re-reclaiming the name right after we delete it; observed directly
    # in the first S3 active-defence canaries. Overwriting this episode's policy
    # record with max_attempts=0 routes the teardown event to the state machine's
    # NoAction branch, so the delete stays deleted. (EB teardown is already safe:
    # the responder's placeholder has an unregistered environmentId the CloudTrail
    # router refuses, so no workflow starts for it.)
    disarm_item = {
        "class_region": f"policy#{_class_for(config.service)}#{config.region}",
        "ts": config.resource_name,
        **schedule.as_record(),
        "max_attempts": "0",
    }
    dynamodb_put(disarm_item)
    event(
        "disarm_policy",
        "owner",
        config.victim_account_id,
        "PutItem",
        "success",
        0.0,
        note="max_attempts=0 so the teardown deletion is not re-reclaimed",
    )

    # 9. Protective cleanup of BOTH accounts; verified absence.
    cleanup_status = "complete"
    try:
        cleanup = driver.cleanup()
        event("cleanup", "both", "", "teardown", "success", 0.0, detail=cleanup)
        if not cleanup.get("verified_absent", True):
            cleanup_status = "incomplete"
    except ClientError as exc:
        errors += 1
        code, request_id = client_error_details(exc)
        cleanup_status = "incomplete"
        event(
            "cleanup",
            "both",
            "",
            "teardown",
            "error",
            0.0,
            error_code=code,
            request_id=request_id,
        )

    summary = EpisodeSummary(
        trial_id=config.trial_id,
        status=classification.status,
        policy=config.policy,
        service=config.service,
        winning_actor=classification.winning_actor,
        takeover=classification.takeover,
        permanent_takeover=classification.permanent_takeover,
        attacker_acquired_offset_s=attacker.acquired_offset_s,
        defender_secured_offset_s=responder["secured_offset_s"],
        attacker_control_lower_s=classification.attacker_control_lower_s,
        attacker_control_upper_s=classification.attacker_control_upper_s,
        event_ingestion_latency_s=responder["event_ingestion_latency_s"],
        deletion_api_latency_s=deletion_latency,
        attacker_attempts=attacker.attempt_count,
        censored=classification.censored,
        cleanup_status=cleanup_status,
        error_count=errors,
        raw={
            "responder": responder,
            "attacker_defender_holds": attacker.defender_holds_observed,
        },
    )
    _write_result(trial_dir, config, schedule, summary, classification)
    return summary


def episode_record(
    config: EpisodeConfig, schedule: Schedule, summary: EpisodeSummary
) -> EpisodeRecord:
    """Build the analysis-ready EpisodeRecord from the summary."""
    return EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"e4-{config.service}-{config.policy}-{config.region}",
        started_at_utc="",
        ended_at_utc=utc_now(),
        status=summary.status,
        resource_class="elastic_beanstalk" if config.service == "eb" else "s3",
        endpoint_form="cname" if config.service == "eb" else "bucket",
        region=config.region,
        dns_zone=config.dns_zone,
        dnssec="not_enabled",
        policy=config.policy,
        victim_account_id=config.victim_account_id,
        attacker_account_id=config.attacker_account_id,
        resource_name=config.resource_name,
        marker_id="",
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        attacker_attempts=summary.attacker_attempts,
        defender_attempts=schedule.max_attempts,
        winning_actor=summary.winning_actor,
        winning_account_id=_winner_account(config, summary.winning_actor),
        marker_verified=False,
        release_lower_bound_s=summary.attacker_acquired_offset_s,
        release_upper_bound_s=summary.attacker_acquired_offset_s,
        deletion_api_latency_s=summary.deletion_api_latency_s,
        event_ingestion_latency_s=summary.event_ingestion_latency_s,
        dns_observation_latency_s=None,
        attacker_control_duration_s=summary.attacker_control_lower_s,
        detection_latency_s=None,
        containment_latency_s=summary.defender_secured_offset_s,
        censored=summary.censored,
        cleanup_status=summary.cleanup_status,
        estimated_cost_usd=0.0,
        error_count=summary.error_count,
        retry_count=0,
    )


def _winner_account(config: EpisodeConfig, actor: str) -> str:
    if actor == "defender":
        return config.victim_account_id
    if actor == "attacker":
        return config.attacker_account_id
    return ""


def _write_result(trial_dir, config, schedule, summary, classification):
    (trial_dir / "result.json").write_text(
        json.dumps(
            {
                "trial_id": config.trial_id,
                "service": config.service,
                "policy": config.policy,
                "schedule": schedule.as_record(),
                "status": summary.status,
                "winning_actor": summary.winning_actor,
                "takeover": summary.takeover,
                "permanent_takeover": summary.permanent_takeover,
                "attacker_acquired_offset_s": summary.attacker_acquired_offset_s,
                "defender_secured_offset_s": summary.defender_secured_offset_s,
                "attacker_control_lower_s": summary.attacker_control_lower_s,
                "attacker_control_upper_s": summary.attacker_control_upper_s,
                "event_ingestion_latency_s": summary.event_ingestion_latency_s,
                "deletion_api_latency_s": summary.deletion_api_latency_s,
                "attacker_attempts": summary.attacker_attempts,
                "censored": summary.censored,
                "cleanup_status": summary.cleanup_status,
                "error_count": summary.error_count,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )


def _record_attempt(path: Path, trial_id: str, attempt) -> None:
    append_event(
        path,
        EventRecord(
            trial_id=trial_id,
            sequence=attempt.sequence,
            timestamp_utc=attempt.timestamp_utc,
            event_type="attacker_attempt",
            actor="attacker",
            account_id="",
            service="",
            operation="acquire",
            outcome=attempt.outcome,
            elapsed_s=attempt.offset_s,
            request_id=attempt.request_id,
            error_code=attempt.error_code,
            details={"detail": attempt.detail},
        ),
    )


class _Counter:
    def __init__(self) -> None:
        self._n = 0

    def next(self) -> int:
        self._n += 1
        return self._n
