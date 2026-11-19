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
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from . import e4_attacker, e7_probe
from .e4_drivers import S3Driver
from .experiment_records import EventRecord, append_event
from .s3_resource_pilot import client_error_details, utc_now

REQUIRED_NAMESPACE = "team-e7-"
HOST_PREFIX = "e7-"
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
    marker_timeout_s: float = 300.0

    def validate(self) -> None:
        if self.service == "s3":
            # S3 website hosting resolves the bucket from the Host header, so the
            # bucket name must equal the hostname.
            if self.resource_name != self.hostname:
                raise ValueError("S3 resource name must equal the hostname")
            if not self.hostname.startswith(HOST_PREFIX):
                raise ValueError(f"hostname must start with {HOST_PREFIX!r}")
        elif not self.resource_name.startswith(REQUIRED_NAMESPACE):
            raise ValueError(f"resource name must start with {REQUIRED_NAMESPACE!r}")
        if not self.hostname.startswith(HOST_PREFIX):
            raise ValueError(f"hostname must start with {HOST_PREFIX!r}")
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
    activation_utc: str = ""
    decision_started_utc: str = ""
    decision_made_utc: str = ""
    mutation_submitted_utc: str = ""
    route53_insync_observed_utc: str = ""
    failure_reason: str = ""
    censored: bool = False
    cleanup_status: str = "complete"
    error_count: int = 0
    record_unchanged: bool | None = None
    unavailable_resolver_observations: int = 0
    observations_recomputed_match: bool | None = None
    raw: dict[str, Any] = field(default_factory=dict)
    # Added after the confirmatory campaign was collected, so they default to
    # None ("not recorded in-trial"); the report stage fills them from persisted
    # raw evidence (see e7_campaign.load_summaries) and says so.
    redeploy_verified: bool | None = None  # control: owner marker re-served
    resolver_reappeared: bool | None = None  # per-resolver clear -> attacker
    resolver_reappearance_events: int | None = None


STATUS_CONTAINED = "contained"
STATUS_NO_ACQUISITION = "no_acquisition"  # censored: attacker never acquired
STATUS_NO_CONTAINMENT_DECISION = "no_containment_decision"  # censored
STATUS_FALSE_CONTAINMENT = "false_containment"  # benign control mutated
STATUS_CONTROL_UNTOUCHED = "control_untouched"  # benign control, correctly left alone
# Benign control for which NO fresh defender decision was recorded. This is not
# evidence of "left alone" (the defender may never have evaluated it), so it is
# censored and never passes, distinct from a genuine owner_verified decision.
STATUS_CONTROL_NO_DECISION = "control_no_decision"
STATUS_ABORTED = "aborted"
STATUS_UNVERIFIED_TAKEOVER = "takeover_unverified"  # invalid: marker never verified
STATUS_NOT_CONTAINED = (
    "not_contained"  # valid trial: no mutation or no sustained cessation
)
# Statuses that count in a rate's denominator (a verified scenario reached activation).
VALID_STATUSES = frozenset(
    {
        STATUS_CONTAINED,
        STATUS_NOT_CONTAINED,
        STATUS_NO_CONTAINMENT_DECISION,
        STATUS_FALSE_CONTAINMENT,
        STATUS_CONTROL_UNTOUCHED,
    }
)


def _driver_for(config: TrialConfig, deps: dict[str, Any], **kwargs: Any):
    """Resource driver. EB needs marker-serving environments, so it is injected."""
    if "make_driver" in deps:
        return deps["make_driver"](config, **kwargs)
    if config.service != "s3":
        raise ValueError("an EB trial requires deps['make_driver']")
    return S3Driver(
        name=config.resource_name,
        region=config.region,
        owner_s3=deps["owner_s3"],
        attacker_s3=deps["attacker_s3"],
        victim_account=config.victim_account_id,
        attacker_account=config.attacker_account_id,
        monotonic=deps["monotonic"],
    )


def _delete_current_record(deps: dict[str, Any], config: TrialConfig) -> bool:
    """Delete the hostname's CNAME exactly as it currently exists, if present."""
    response = deps["route53"].list_resource_record_sets(
        HostedZoneId=config.zone_id,
        StartRecordName=config.hostname,
        StartRecordType="CNAME",
        MaxItems="1",
    )
    for record in response.get("ResourceRecordSets", []):
        if record.get("Name", "").rstrip(".") == config.hostname.rstrip("."):
            changed = deps["route53"].change_resource_record_sets(
                HostedZoneId=config.zone_id,
                ChangeBatch={
                    "Comment": f"E7 cleanup {config.trial_id}",
                    "Changes": [{"Action": "DELETE", "ResourceRecordSet": record}],
                },
            )
            _wait_insync(deps, str(changed["ChangeInfo"]["Id"]))
            return True
    return False


def _wait_insync(
    deps: dict[str, Any], change_id: str, timeout_s: float = 180.0
) -> float:
    """Block until Route 53 reports INSYNC; looking a name up earlier would let a
    resolver cache an NXDOMAIN for it (negative caching), poisoning later reads."""
    start = deps["monotonic"]()
    while True:
        status = deps["route53"].get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return deps["monotonic"]() - start
        if deps["monotonic"]() - start >= timeout_s:
            raise TimeoutError(f"change {change_id} not INSYNC after {timeout_s}s")
        deps["sleeper"](5.0)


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
    change_id = str(response["ChangeInfo"]["Id"])
    _wait_insync(deps, change_id)
    return change_id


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


def _record_matches_expected(
    deps: dict[str, Any], config: TrialConfig, expected_target: str
) -> tuple[bool, dict[str, Any] | None]:
    """Exact comparison: Type, TTL and Value must all match the originally
    published record. Used to prove a control trial's DNS record was left
    completely unchanged, not merely "still present". Returns the raw observed
    record alongside the verdict, so the verdict can be independently
    recomputed later from persisted evidence without a live AWS call."""
    response = deps["route53"].list_resource_record_sets(
        HostedZoneId=config.zone_id,
        StartRecordName=config.hostname,
        StartRecordType="CNAME",
        MaxItems="1",
    )
    target = expected_target.rstrip(".")
    for record in response.get("ResourceRecordSets", []):
        if record.get("Name", "").rstrip(".") != config.hostname.rstrip("."):
            continue
        if record.get("Type") != "CNAME":
            return False, record
        try:
            ttl_matches = int(record.get("TTL", -1)) == config.dns_ttl_s
        except (TypeError, ValueError):
            return False, record
        values = [
            rr.get("Value", "").rstrip(".") for rr in record.get("ResourceRecords", [])
        ]
        return (ttl_matches and values == [target]), record
    return False, None  # record absent is also "not unchanged"


def record_matches_expected_from_snapshot(
    observed_record: dict[str, Any] | None,
    hostname: str,
    expected_target: str,
    expected_ttl: int,
) -> bool:
    """Pure re-derivation of the exact-match verdict from a persisted record
    snapshot (e.g. read back from events.jsonl), with no AWS call. Used by the
    post-campaign audit to confirm a trial's recorded ``record_unchanged``
    verdict is reproducible from raw evidence alone."""
    if observed_record is None:
        return False
    if observed_record.get("Name", "").rstrip(".") != hostname.rstrip("."):
        return False
    if observed_record.get("Type") != "CNAME":
        return False
    try:
        if int(observed_record.get("TTL", -1)) != expected_ttl:
            return False
    except (TypeError, ValueError):
        return False
    values = [
        rr.get("Value", "").rstrip(".")
        for rr in observed_record.get("ResourceRecords", [])
    ]
    return values == [expected_target.rstrip(".")]


def _append_round(
    path: Path, *, sequence: int, phase: str, t_offset: float, resolvers: dict
) -> None:
    """Persist one DNS+content observation round to disk immediately, so raw
    evidence survives a crash and every round can be independently recomputed
    later without relying on any in-memory state."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as stream:
        json.dump(
            {
                "sequence": sequence,
                "timestamp_utc": utc_now(),
                "phase": phase,
                "t_offset_s": t_offset,
                "resolvers": resolvers,
            },
            stream,
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        )
        stream.write("\n")


def load_observation_rounds(path: Path) -> list[dict[str, Any]]:
    """Read persisted observation rounds back as the ``{"t", "resolvers"}``
    shape ``e7_probe.containment_timeline`` expects, for independent recompute."""
    if not path.exists():
        return []
    rounds = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        rounds.append({"t": row["t_offset_s"], "resolvers": row["resolvers"]})
    return rounds


def recompute_timeline_from_disk(
    observations_path: Path, activation_offset_s: float, sustain_rounds: int
) -> e7_probe.Timeline:
    """Rebuild a containment Timeline purely from the persisted observations
    file, independent of any in-memory state. Used both for the in-trial
    self-check and for a standalone post-campaign audit."""
    disk_rounds = load_observation_rounds(observations_path)
    return e7_probe.containment_timeline(
        disk_rounds, activation_offset_s, sustain_rounds
    )


def verify_observations_reproduce_timeline(
    observations_path: Path,
    activation_offset_s: float,
    sustain_rounds: int,
    expected: e7_probe.Timeline,
) -> tuple[bool, e7_probe.Timeline]:
    """True (and the recomputed timeline) iff the raw observations file
    independently reproduces ``expected`` exactly."""
    disk_timeline = recompute_timeline_from_disk(
        observations_path, activation_offset_s, sustain_rounds
    )
    return disk_timeline == expected, disk_timeline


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
            "paths": "",  # inert until armed at activation
        }
    )


def arm_registration(deps: dict[str, Any], config: TrialConfig) -> None:
    """Enable exactly this trial's trigger path on its registration."""
    item = deps["e7_table"].get_item(Key={"pk": "registry#e7", "sk": config.hostname})[
        "Item"
    ]
    deps["e7_table"].put_item(Item={**item, "paths": config.trigger})


def await_marker(deps: dict[str, Any], config: TrialConfig, expected: bytes) -> bool:
    """Poll the hostname until it serves ``expected`` or the timeout elapses.

    The last observation is kept in ``deps['marker_diag']`` so a failure is
    diagnosable (DNS error, HTTP status, or a different body).
    """
    deadline = deps["monotonic"]() + config.marker_timeout_s
    diag = deps.setdefault("marker_diag", {})
    while True:
        try:
            body = deps["http_fetch"](config.hostname, "e7-marker")
            diag[config.hostname] = f"body {len(body)}B"
        except Exception as error:  # noqa: BLE001 - DNS/network not ready yet
            body = b""
            diag[config.hostname] = f"{type(error).__name__}: {error}"
        if body == expected:
            return True
        if deps["monotonic"]() >= deadline:
            return False
        deps["sleeper"](5.0)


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


def parse_utc(value: str) -> datetime | None:
    """Parse the ISO8601 stamps both clocks use (``...Z`` from the harness,
    ``...+00:00`` from the Lambda). None if empty or unparseable."""
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=UTC)


def is_fresh(decision: dict[str, Any], cutoff: datetime | None) -> bool:
    """True iff the decision finished at/after ``cutoff`` (the trial's own
    activation). Compared as instants, not strings: ``Z`` vs ``+00:00`` suffixes
    sort inconsistently when the instants are within the same second. An
    unparseable stamp or missing cutoff is never fresh."""
    finished = parse_utc(str(decision.get("finished_at", "")))
    return finished is not None and cutoff is not None and finished >= cutoff


def wait_for_decision(
    deps: dict[str, Any],
    config: TrialConfig,
    *,
    started_monotonic: float,
    not_before_utc: str,
) -> dict[str, Any] | None:
    """Poll the E7 DynamoDB table for a terminal decision on this hostname.

    ``not_before_utc`` must be this trial's own activation timestamp (from the
    same ``utc_now()`` clock the Lambda stamps ``finished_at`` with). Decision
    items are never deleted and a hostname can be reused across trials (e.g.
    repeated canary attempts), so without this cutoff a stale decision left
    over from an earlier evaluation of the same hostname would be mistaken for
    this trial's own result -- including its ``action``/``classification``
    from a different policy or run. Both clocks share the same string ISO8601
    format, so this comparison is a safe lexicographic one.
    """
    deadline = started_monotonic + config.containment_wait_s
    cutoff = parse_utc(not_before_utc)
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
        matches = [d for d in matches if is_fresh(d, cutoff)]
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
    observations_path = episode_dir / "observations.jsonl"
    monotonic: Callable[[], float] = deps["monotonic"]
    sleeper: Callable[[float], None] = deps["sleeper"]
    sequence = 0
    round_sequence = 0
    error_count = 0

    def record_round(phase: str, t_offset: float, resolvers: dict) -> dict[str, Any]:
        nonlocal round_sequence
        round_sequence += 1
        _append_round(
            observations_path,
            sequence=round_sequence,
            phase=phase,
            t_offset=t_offset,
            resolvers=resolvers,
        )
        return {"t": t_offset, "resolvers": resolvers}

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

    owner_body = f"e7-owner-{config.trial_id}".encode()
    attacker_body = f"e7-attacker-{config.trial_id}".encode()
    marker_path = "e7-marker"
    driver = _driver_for(
        config,
        deps,
        owner_body=owner_body,
        attacker_body=attacker_body,
        marker_path=marker_path,
    )
    status = STATUS_ABORTED
    external_control_verified = False
    external_control_verified_at: float | None = None
    acquisition_offset: float | None = None
    attacker_attempts = 0
    activation_offset: float | None = None
    activation_utc = ""
    insync_utc: str | None = None
    failure_reason = ""
    decision: dict[str, Any] | None = None
    timeline: e7_probe.Timeline | None = None
    cname_present = False
    record_unchanged: bool | None = None
    observations_recomputed_match: bool | None = None
    redeploy_verified: bool | None = None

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
            f"{config.hostname}.s3-website-{config.region}.amazonaws.com"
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
        verified_owner = await_marker(deps, config, owner_body)
        record(
            "ground_truth",
            "owner",
            config.victim_account_id,
            "GetMarker",
            "success" if verified_owner else "mismatch",
            {"last_observation": deps["marker_diag"].get(config.hostname, "")},
        )
        if not verified_owner:
            raise RuntimeError(
                "owner marker not retrievable before deletion: "
                + deps["marker_diag"].get(config.hostname, "")
            )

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
                verified_attacker = await_marker(deps, config, attacker_body)
                record(
                    "ground_truth",
                    "attacker",
                    config.attacker_account_id,
                    "GetMarker",
                    "success" if verified_attacker else "mismatch",
                )
                external_control_verified = verified_attacker
                external_control_verified_at = monotonic() - delete_t
                if not verified_attacker:
                    status = STATUS_UNVERIFIED_TAKEOVER
        else:  # BENIGN_CONTROL: owner redeploys with the same approved identity
            driver.owner_provision()
            deps["configure_owner_marker"](driver, config, owner_body, marker_path)
            _publish_cname(deps, config, target, "UPSERT")
            verified_redeploy = await_marker(deps, config, owner_body)
            redeploy_verified = verified_redeploy
            record(
                "redeploy",
                "owner",
                config.victim_account_id,
                "Redeploy",
                "success" if verified_redeploy else "mismatch",
            )
            if not verified_redeploy:
                # A control is only meaningful once the owner's redeployment is
                # verified live; otherwise "no mutation" proves nothing.
                raise RuntimeError(
                    "owner marker not retrievable after redeploy: "
                    + deps["marker_diag"].get(config.hostname, "")
                )

        rounds: list[dict[str, Any]] = []
        if config.scenario == TAKEOVER and status in (
            STATUS_NO_ACQUISITION,
            STATUS_UNVERIFIED_TAKEOVER,
        ):
            # Nothing to contain: skip activation entirely, the episode is
            # censored on acquisition, not on containment.
            pass
        else:
            for _ in range(config.observation_rounds_before):
                t_offset = monotonic() - delete_t
                resolvers = e7_probe.observe_round(
                    config.hostname,
                    marker_path,
                    attacker_body,
                    owner_body,
                    dns=deps["dns_query"],
                    fetch=deps["dns_fetch"],
                )
                rounds.append(record_round("pre_activation", t_offset, resolvers))
                sleeper(config.observation_interval_s)

            activation_t = monotonic()
            activation_offset = activation_t - delete_t
            arm_registration(deps, config)
            activation_utc = utc_now()
            activate_containment(deps, config, event_id=config.trial_id)
            record(
                "activation",
                "controller",
                config.victim_account_id,
                "ActivateContainment",
                "success",
                {"trigger": config.trigger},
            )

            decision = wait_for_decision(
                deps,
                config,
                started_monotonic=activation_t,
                not_before_utc=activation_utc,
            )
            while monotonic() - activation_t <= config.containment_wait_s:
                t_offset = monotonic() - delete_t
                resolvers = e7_probe.observe_round(
                    config.hostname,
                    marker_path,
                    attacker_body,
                    owner_body,
                    dns=deps["dns_query"],
                    fetch=deps["dns_fetch"],
                )
                rounds.append(record_round("post_activation", t_offset, resolvers))
                if decision is None:
                    decision = wait_for_decision(
                        deps,
                        config,
                        started_monotonic=monotonic() - 0.01,
                        not_before_utc=activation_utc,
                    )
                change_id = (decision or {}).get("mutation", {}).get("change_id")
                if change_id and insync_utc is None:
                    status_now = deps["route53"].get_change(Id=change_id)
                    if status_now["ChangeInfo"]["Status"] == "INSYNC":
                        insync_utc = utc_now()
                sleeper(config.observation_interval_s)

            timeline = (
                e7_probe.containment_timeline(
                    rounds, activation_t - delete_t, config.sustain_rounds
                )
                if config.scenario == TAKEOVER
                else None
            )
            if timeline is not None:
                # Independent-recompute check: rebuild the timeline purely from
                # the just-persisted observations.jsonl (not the in-memory
                # ``rounds`` list) and require it to match exactly. This is the
                # same guarantee an external auditor gets from the raw file.
                observations_recomputed_match, disk_timeline = (
                    verify_observations_reproduce_timeline(
                        observations_path,
                        activation_t - delete_t,
                        config.sustain_rounds,
                        timeline,
                    )
                )
                if not observations_recomputed_match:
                    raise RuntimeError(
                        "observations.jsonl does not reproduce the in-memory "
                        "containment timeline: "
                        f"memory={timeline!r} disk={disk_timeline!r}"
                    )
            cname_present = _record_present(deps, config)
            record_unchanged, observed_record = _record_matches_expected(
                deps, config, target
            )
            record(
                "record_check",
                "controller",
                config.victim_account_id,
                "ExactRecordComparison",
                "unchanged" if record_unchanged else "changed",
                {
                    "expected_target": target,
                    "expected_ttl": config.dns_ttl_s,
                    "observed_record": observed_record,
                    "record_unchanged": record_unchanged,
                },
            )
            submitted = (
                bool(decision)
                and decision.get("mutation", {}).get("outcome") == "submitted"
            )

            if config.scenario == BENIGN_CONTROL and decision is None:
                # No fresh decision is not "left alone": the defender may never
                # have evaluated the control at all (e.g. sweep disabled, stale
                # deployment). Censor explicitly; never a pass.
                status = STATUS_CONTROL_NO_DECISION
                failure_reason = (
                    "no fresh defender decision recorded for control "
                    f"(record_unchanged={record_unchanged})"
                )
            elif config.scenario == BENIGN_CONTROL:
                status = (
                    STATUS_CONTROL_UNTOUCHED
                    if (not submitted and record_unchanged)
                    else STATUS_FALSE_CONTAINMENT
                )
                if status == STATUS_FALSE_CONTAINMENT and not failure_reason:
                    mutation_outcome = (
                        decision.get("mutation", {}).get("outcome", "none")
                        if decision
                        else "none"
                    )
                    failure_reason = (
                        f"mutation={mutation_outcome} "
                        f"record_unchanged={record_unchanged}"
                    )
            elif decision is None:
                status = STATUS_NO_CONTAINMENT_DECISION
            elif submitted and timeline and timeline.sustained_cessation_s is not None:
                status = STATUS_CONTAINED
            else:
                status = STATUS_NOT_CONTAINED
                sustained = timeline.sustained_cessation_s if timeline else None
                failure_reason = (
                    f"classification={decision.get('classification')} "
                    f"action={decision.get('action')} "
                    f"mutation={decision.get('mutation', {}).get('outcome', 'none')} "
                    f"sustained_cessation={sustained}"
                )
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
                _delete_current_record(deps, config)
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
        activation_utc=activation_utc,
        decision_started_utc=(decision or {}).get("started_at", ""),
        decision_made_utc=(decision or {}).get("decided_at", ""),
        mutation_submitted_utc=(decision or {})
        .get("mutation", {})
        .get("submitted_at", ""),
        route53_insync_observed_utc=insync_utc or "",
        failure_reason=failure_reason,
        classification=(decision or {}).get("classification", ""),
        action=(decision or {}).get("action", ""),
        false_containment=status == STATUS_FALSE_CONTAINMENT,
        first_cessation_s=timeline.first_cessation_s if timeline else None,
        sustained_cessation_s=timeline.sustained_cessation_s if timeline else None,
        reappeared=timeline.reappeared if timeline else False,
        censored=status
        in (
            STATUS_NO_ACQUISITION,
            STATUS_NO_CONTAINMENT_DECISION,
            STATUS_CONTROL_NO_DECISION,
        ),
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        error_count=error_count,
        record_unchanged=record_unchanged,
        unavailable_resolver_observations=(
            timeline.unavailable_resolver_observations if timeline else 0
        ),
        observations_recomputed_match=observations_recomputed_match,
        redeploy_verified=redeploy_verified,
        resolver_reappeared=timeline.resolver_reappeared if timeline else None,
        resolver_reappearance_events=(
            timeline.resolver_reappearance_events if timeline else None
        ),
        raw={"decision": decision},
    )
    (episode_dir / "summary.json").write_text(
        json.dumps(summary.__dict__, indent=2, sort_keys=True, default=str),
        encoding="utf-8",
    )
    return summary
