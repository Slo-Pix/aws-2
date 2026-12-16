"""E7 campaign driver: post-takeover containment + legitimate-redeployment
controls, for S3 and Elastic Beanstalk, each split across the event and
scheduled-sweep trigger paths.

Frozen matrix (see protocol.md): 15 valid takeover trials per service, split
8 event + 7 sweep; 15 legitimate-redeployment controls total, split EB 8 / S3 7
(by trigger: EB 4+4, S3 4+3); one excluded canary per (service, scenario,
trigger) combination (8 canaries total). Cells run sequentially with a canary
gate each; the S3 takeover trials are the exception (see ``run_campaign``)
because cross-account S3 name release takes over an hour. A budget ceiling and
wall-clock cap stop new work early; every episode cleans up both accounts
regardless.
"""

from __future__ import annotations

import csv
import json
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path

from . import e7_probe
from .e7_pilot import (
    BENIGN_CONTROL,
    EVENT_TRIGGER,
    STATUS_CONTAINED,
    STATUS_CONTROL_NO_DECISION,
    STATUS_CONTROL_UNTOUCHED,
    STATUS_FALSE_CONTAINMENT,
    STATUS_NO_ACQUISITION,
    SWEEP_TRIGGER,
    TAKEOVER,
    VALID_STATUSES,
    TrialConfig,
    TrialSummary,
    is_fresh,
    parse_utc,
    recompute_timeline_from_disk,
)
from .s3_resource_pilot import utc_now

SERVICES = ("eb", "s3")
TRIGGERS = (EVENT_TRIGGER, SWEEP_TRIGGER)

# service -> trigger -> confirmatory count (takeover: 15/service, 8 event + 7 sweep)
TAKEOVER_PLAN = {
    "eb": {EVENT_TRIGGER: 8, SWEEP_TRIGGER: 7},
    "s3": {EVENT_TRIGGER: 8, SWEEP_TRIGGER: 7},
}
# control: 15 total, EB 8 / S3 7; within service: EB 4+4, S3 4+3
CONTROL_PLAN = {
    "eb": {EVENT_TRIGGER: 4, SWEEP_TRIGGER: 4},
    "s3": {EVENT_TRIGGER: 4, SWEEP_TRIGGER: 3},
}


@dataclass(frozen=True)
class CampaignConfig:
    campaign: str
    results_root: Path
    subtree: str
    zone_id: str
    region: str = "us-east-1"
    victim_account_id: str = ""
    attacker_account_id: str = ""
    budget_ceiling_usd: float = 25.0
    runtime_cap_s: float = 12 * 3600.0
    victim_profile: str = "e3-owner"
    attacker_profile: str = "e3-second"
    per_trial_cost_usd: float = 0.10
    acquisition_horizon_s: float = 600.0
    attempt_interval_s: float = 15.0
    # S3 cross-account release exceeded 1 h in E4 calibration: long horizon, slow poll.
    s3_acquisition_horizon_s: float = 4 * 3600.0
    s3_attempt_interval_s: float = 60.0
    observation_interval_s: float = 10.0
    observation_rounds_before: int = 2
    sustain_rounds: int = 3
    containment_wait_s: float = 300.0
    # The policy the controller stack is intended to run for the confirmatory
    # campaign. A canary only gates a cell if its own decision was made under
    # this policy (a decision from an earlier deployment/policy never counts).
    expected_policy: str = "delete_record"

    @property
    def campaign_dir(self) -> Path:
        return self.results_root / self.campaign

    @property
    def raw_dir(self) -> Path:
        return self.campaign_dir / "raw"


def _resource_name(service: str, trial_id: str, hostname: str) -> str:
    """S3 website hosting needs bucket == hostname; EB uses a team-e7 CNAME prefix."""
    if service == "s3":
        return hostname
    return f"team-e7-eb-{trial_id}".replace("_", "-")[:62]


def build_plan(config: CampaignConfig) -> list[TrialConfig]:
    """Canary first for every (service, scenario, trigger), then confirmatory."""
    specs: list[TrialConfig] = []
    for service in SERVICES:
        for scenario, plan in (
            (TAKEOVER, TAKEOVER_PLAN),
            (BENIGN_CONTROL, CONTROL_PLAN),
        ):
            for trigger in TRIGGERS:
                n = plan[service][trigger]
                tag = f"{service}-{scenario}-{trigger}".replace("_", "-")
                canary_id = f"canary-{tag}"
                specs.append(
                    _spec(config, canary_id, scenario, service, trigger, is_canary=True)
                )
                for i in range(1, n + 1):
                    trial_id = f"{tag}-{i:03d}"
                    specs.append(_spec(config, trial_id, scenario, service, trigger))
    return specs


def _spec(
    config: CampaignConfig,
    trial_id: str,
    scenario: str,
    service: str,
    trigger: str,
    *,
    is_canary: bool = False,
) -> TrialConfig:
    hostname = f"e7-{trial_id}.{config.subtree}"
    return TrialConfig(
        trial_id=trial_id,
        scenario=scenario,
        service=service,
        trigger=trigger,
        resource_name=_resource_name(service, trial_id, hostname),
        hostname=hostname,
        subtree=config.subtree,
        zone_id=config.zone_id,
        region=config.region,
        victim_account_id=config.victim_account_id,
        attacker_account_id=config.attacker_account_id,
        acquisition_horizon_s=(
            config.s3_acquisition_horizon_s
            if service == "s3"
            else config.acquisition_horizon_s
        ),
        attempt_interval_s=(
            config.s3_attempt_interval_s
            if service == "s3"
            else config.attempt_interval_s
        ),
        observation_rounds_before=config.observation_rounds_before,
        observation_interval_s=config.observation_interval_s,
        sustain_rounds=config.sustain_rounds,
        containment_wait_s=config.containment_wait_s,
    )


def canary_gate_failures(
    scenario: str, summary: TrialSummary, expected_policy: str = "delete_record"
) -> list[str]:
    """Reasons a canary must NOT gate its cell (empty list = it passes).

    Beyond a clean run and the expected status, a canary must carry a FRESH
    defender decision (finished at/after this canary's own activation) made
    under the intended trigger AND the intended policy. A decision-less or
    stale-policy canary never passes. A control canary additionally needs the
    owner redeployment verified live, an ``owner_verified`` classification, no
    submitted mutation and an exactly unchanged Route 53 record.
    """
    failures: list[str] = []
    if summary.cleanup_status != "complete":
        failures.append(f"cleanup_status={summary.cleanup_status}")
    if summary.error_count:
        failures.append(f"error_count={summary.error_count}")
    expected_status = (
        STATUS_CONTAINED if scenario == TAKEOVER else STATUS_CONTROL_UNTOUCHED
    )
    if summary.status != expected_status:
        failures.append(f"status={summary.status} (expected {expected_status})")
    decision = (summary.raw or {}).get("decision")
    if not decision:
        failures.append("no defender decision recorded")
    else:
        if not is_fresh(decision, parse_utc(summary.activation_utc)):
            failures.append("decision is not fresh (finished before activation)")
        if decision.get("trigger") != summary.trigger:
            failures.append(
                f"decision trigger={decision.get('trigger')!r} "
                f"(expected {summary.trigger!r})"
            )
        if decision.get("policy") != expected_policy:
            failures.append(
                f"decision policy={decision.get('policy')!r} "
                f"(expected {expected_policy!r})"
            )
        submitted = (decision.get("mutation") or {}).get("outcome") == "submitted"
        if scenario == TAKEOVER and not submitted:
            failures.append("no submitted DNS mutation on a takeover canary")
        if scenario != TAKEOVER:
            if decision.get("classification") != "owner_verified":
                failures.append(
                    f"classification={decision.get('classification')!r} "
                    "(expected 'owner_verified')"
                )
            if submitted:
                failures.append("control canary had a submitted DNS mutation")
    if scenario != TAKEOVER:
        if summary.redeploy_verified is not True:
            failures.append(f"redeploy_verified={summary.redeploy_verified}")
        if summary.record_unchanged is not True:
            failures.append(f"record_unchanged={summary.record_unchanged}")
    return failures


def canary_passed(
    scenario: str, summary: TrialSummary, expected_policy: str = "delete_record"
) -> bool:
    return not canary_gate_failures(scenario, summary, expected_policy)


def _log(config: CampaignConfig, message: str) -> None:
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    with (config.campaign_dir / "campaign.log").open("a", encoding="utf-8") as stream:
        stream.write(f"{utc_now()} {message}\n")


def _cell_tag(spec: TrialConfig) -> str:
    return f"{spec.service}-{spec.scenario}-{spec.trigger}".replace("_", "-")


def run_campaign(
    config: CampaignConfig,
    *,
    runner: Callable[[TrialConfig, Path], TrialSummary],
    identity_check: Callable[[CampaignConfig], None] = lambda _c: None,
    monotonic: Callable[[], float] = time.monotonic,
    canary_only: bool = False,
    only_service: str | None = None,
    only_cells: set[str] | None = None,
    s3_takeover_parallelism: int = 8,
) -> list[TrialSummary]:
    """Run the frozen matrix.

    Cells run sequentially with a canary gate each (a failed canary skips only
    that cell). The one exception is S3 *takeover*: cross-account S3 name release
    is measured to exceed one hour, so those trials run as one concurrent batch
    (canaries included, no gate) alongside the sequential Elastic Beanstalk
    cells; the S3 control canaries run first and validate the shared S3 code path.
    """
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    plan = [
        s
        for s in build_plan(config)
        if (only_service is None or s.service == only_service)
        and (only_cells is None or _cell_tag(s) in only_cells)
        and (not canary_only or s.trial_id.startswith("canary-"))
    ]
    results: list[TrialSummary] = []
    lock = threading.Lock()
    state = {"spent": 0.0}
    started = monotonic()

    def run_one(spec: TrialConfig) -> TrialSummary | None:
        done = config.raw_dir / spec.trial_id / "summary.json"
        if done.exists():  # resume: a completed trial is never rerun
            _log(config, f"{spec.trial_id}: already completed, reusing")
            summary = load_summary(done.parent, config.sustain_rounds)
            with lock:
                results.append(summary)
            return summary
        with lock:
            if monotonic() - started > config.runtime_cap_s:
                _log(config, f"runtime cap reached before {spec.trial_id}; skipping")
                return None
            if state["spent"] >= config.budget_ceiling_usd:
                _log(config, f"budget ceiling reached before {spec.trial_id}; skipping")
                return None
            state["spent"] += config.per_trial_cost_usd
        identity_check(config)
        _log(config, f"starting {spec.trial_id}")
        summary = runner(spec, config.raw_dir)
        with lock:
            results.append(summary)
        _log(
            config,
            f"{spec.trial_id}: status={summary.status} "
            f"classification={summary.classification} cleanup={summary.cleanup_status}",
        )
        return summary

    def run_cell(cell: list[TrialConfig]) -> None:
        for spec in cell:
            summary = run_one(spec)
            if summary is None:
                return
            if spec.trial_id.startswith("canary-"):
                failures = canary_gate_failures(
                    spec.scenario, summary, config.expected_policy
                )
                if failures:
                    # Also reached when a stale/decision-less canary is REUSED on
                    # resume: it cannot silently gate confirmatory trials.
                    _log(
                        config,
                        f"canary FAILED for {_cell_tag(spec)} "
                        f"({'; '.join(failures)}); skipping cell",
                    )
                    return

    cells: dict[str, list[TrialConfig]] = {}
    for spec in plan:
        cells.setdefault(_cell_tag(spec), []).append(spec)
    s3_takeover = [
        s for tag, c in cells.items() if tag.startswith("s3-takeover") for s in c
    ]
    sequential = [c for tag, c in cells.items() if not tag.startswith("s3-takeover")]
    # Fast S3 control cells first: they validate the shared S3 path cheaply.
    sequential.sort(
        key=lambda c: (c[0].service != "s3", c[0].scenario != BENIGN_CONTROL)
    )

    with ThreadPoolExecutor(max_workers=max(1, s3_takeover_parallelism) + 1) as pool:
        batch_started = False
        futures = []
        for cell in sequential:
            if not batch_started and s3_takeover and cell[0].service == "eb":
                # Start the long S3 batch once the S3 control canaries have passed.
                futures = [pool.submit(run_one, s) for s in s3_takeover]
                batch_started = True
            run_cell(cell)
        if s3_takeover and not batch_started:
            futures = [pool.submit(run_one, s) for s in s3_takeover]
        for future in futures:
            future.result()

    results.sort(key=lambda r: r.trial_id)
    write_trials_csv(config.campaign_dir / "trials.csv", results)
    return results


def load_summary(trial_dir: Path, sustain_rounds: int = 3) -> TrialSummary:
    """One trial's summary.json, with fields added after the confirmatory
    campaign filled in from that trial's OWN persisted raw evidence (never by
    editing the raw files). In-trial values, when present, always win."""
    data = json.loads((trial_dir / "summary.json").read_text(encoding="utf-8"))
    summary = TrialSummary(**data)
    if summary.scenario == BENIGN_CONTROL and summary.redeploy_verified is None:
        events = trial_dir / "events.jsonl"
        if events.exists():
            outcomes = [
                row.get("outcome")
                for row in (
                    json.loads(line)
                    for line in events.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                )
                if row.get("event_type") == "redeploy"
            ]
            if outcomes:
                summary.redeploy_verified = outcomes[-1] == "success"
    observations = trial_dir / "observations.jsonl"
    if (
        summary.scenario == TAKEOVER
        and summary.resolver_reappeared is None
        and summary.activation_submitted_at_s is not None
        and observations.exists()
    ):
        timeline = recompute_timeline_from_disk(
            observations, summary.activation_submitted_at_s, sustain_rounds
        )
        summary.resolver_reappeared = timeline.resolver_reappeared
        summary.resolver_reappearance_events = timeline.resolver_reappearance_events
    return summary


def load_summaries(raw_dir: Path, sustain_rounds: int = 3) -> list[TrialSummary]:
    """Rebuild every trial summary from its per-trial summary.json (source of truth)."""
    return [
        load_summary(path.parent, sustain_rounds)
        for path in sorted(raw_dir.glob("*/summary.json"))
    ]


def write_trials_csv(path: Path, summaries: list[TrialSummary]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    columns = [
        "trial_id",
        "scenario",
        "service",
        "trigger",
        "hostname",
        "status",
        "external_control_verified",
        "external_control_verified_at_s",
        "acquisition_offset_s",
        "attacker_attempts",
        "activation_submitted_at_s",
        "activation_utc",
        "decision_started_utc",
        "decision_made_utc",
        "mutation_submitted_utc",
        "route53_insync_observed_utc",
        "failure_reason",
        "classification",
        "action",
        "false_containment",
        "first_cessation_s",
        "sustained_cessation_s",
        "reappeared",
        "censored",
        "cleanup_status",
        "error_count",
        "record_unchanged",
        "unavailable_resolver_observations",
        "observations_recomputed_match",
        "redeploy_verified",
        "resolver_reappeared",
        "resolver_reappearance_events",
    ]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, lineterminator="\n")
        writer.writeheader()
        for summary in summaries:
            row = {k: v for k, v in asdict(summary).items() if k in columns}
            writer.writerow(row)


def summarize(config: CampaignConfig, results: list[TrialSummary]) -> dict:
    cells: dict[str, dict] = {}
    for service in SERVICES:
        for scenario in (TAKEOVER, BENIGN_CONTROL):
            for trigger in TRIGGERS:
                confirmatory = [
                    r
                    for r in results
                    if r.service == service
                    and r.scenario == scenario
                    and r.trigger == trigger
                    and not r.trial_id.startswith("canary-")
                ]
                if not confirmatory:
                    continue
                cells[f"{service}-{scenario}-{trigger}"] = _summarize_cell(
                    scenario, confirmatory
                )
    pooled: dict[str, dict] = {}
    for scenario in (TAKEOVER, BENIGN_CONTROL):
        for service in SERVICES:
            confirmatory = [
                r
                for r in results
                if r.service == service
                and r.scenario == scenario
                and not r.trial_id.startswith("canary-")
            ]
            if confirmatory:
                pooled[f"{service}-{scenario}-pooled"] = _summarize_cell(
                    scenario, confirmatory
                )
    plan_ids = {spec.trial_id for spec in build_plan(config)}
    canary_ids = {i for i in plan_ids if i.startswith("canary-")}
    canaries = [r for r in results if r.trial_id in canary_ids]
    superseded = [
        r
        for r in results
        if r.trial_id.startswith("canary-") and r.trial_id not in plan_ids
    ]
    confirmatory_all = [r for r in results if not r.trial_id.startswith("canary-")]
    takeover_with_timeline = [
        r
        for r in confirmatory_all
        if r.scenario == TAKEOVER and r.observations_recomputed_match is not None
    ]
    return {
        "campaign": config.campaign,
        "region": config.region,
        "cells": cells,
        "pooled_by_service": pooled,
        "canaries": [
            {
                "trial_id": r.trial_id,
                "scenario": r.scenario,
                "service": r.service,
                "trigger": r.trigger,
                "status": r.status,
                "passed_final_policy_gate": canary_passed(
                    r.scenario, r, config.expected_policy
                ),
                "gate_failures": canary_gate_failures(
                    r.scenario, r, config.expected_policy
                ),
            }
            for r in sorted(canaries, key=lambda r: r.trial_id)
        ],
        "superseded_attempts": sorted(r.trial_id for r in superseded),
        "record_accounting": {
            "confirmatory": len(confirmatory_all),
            "retained_canaries": len(canaries),
            "superseded_preserved_attempts": len(superseded),
            "total_records": len(results),
        },
        "total_attempted": len(results),
        "reappearance_metrics": {
            "reappeared": (
                "frozen total-relapse flag: after the first round with a clear "
                "resolver, a later round had NO clear resolver"
            ),
            "resolver_reappeared": (
                "per-resolver: a single resolver went clear -> attacker content "
                "after having been clear; recomputed offline from raw "
                "observations.jsonl for this campaign (not frozen in-trial)"
            ),
        },
        "reproducibility_audit": {
            "takeover_trials_checked": len(takeover_with_timeline),
            "all_observations_reproduced": all(
                r.observations_recomputed_match for r in takeover_with_timeline
            ),
            "mismatched_trials": [
                r.trial_id
                for r in takeover_with_timeline
                if not r.observations_recomputed_match
            ],
        },
    }


def _summarize_cell(scenario: str, records: list[TrialSummary]) -> dict:
    n = len(records)
    valid = [r for r in records if r.status in VALID_STATUSES]
    # Censored = the scenario never reached a verified takeover within the horizon;
    # invalid = setup failures, unverified markers or aborts (kept, not counted).
    censored = sum(
        1
        for r in records
        if r.status in (STATUS_NO_ACQUISITION, STATUS_CONTROL_NO_DECISION)
    )
    invalid = n - len(valid) - censored
    if scenario == TAKEOVER:
        contained = sum(1 for r in valid if r.status == STATUS_CONTAINED)
        lo, hi = e7_probe.wilson_interval(contained, len(valid))
        first = [r.first_cessation_s for r in valid if r.first_cessation_s is not None]
        sustained = [
            r.sustained_cessation_s
            for r in valid
            if r.sustained_cessation_s is not None
        ]
        return {
            "attempted": n,
            "valid": len(valid),
            "censored": censored,
            "invalid": invalid,
            "contained": contained,
            "containment_rate": (contained / len(valid)) if valid else None,
            "containment_wilson95": [lo, hi],
            "first_cessation_s": e7_probe.distribution(first),
            "sustained_cessation_s": e7_probe.distribution(sustained),
            "reappeared": sum(1 for r in valid if r.reappeared),
            "resolver_reappeared": sum(1 for r in valid if r.resolver_reappeared),
            "resolver_reappearance_events": sum(
                r.resolver_reappearance_events or 0 for r in valid
            ),
            "unavailable_resolver_observations": sum(
                r.unavailable_resolver_observations for r in valid
            ),
        }
    false_contained = sum(1 for r in valid if r.status == STATUS_FALSE_CONTAINMENT)
    lo, hi = e7_probe.wilson_interval(false_contained, len(valid))
    return {
        "attempted": n,
        "valid": len(valid),
        "censored": censored,
        "invalid": invalid,
        "false_contained": false_contained,
        "false_containment_rate": (false_contained / len(valid)) if valid else None,
        "false_containment_wilson95": [lo, hi],
        "untouched": sum(1 for r in valid if r.status == STATUS_CONTROL_UNTOUCHED),
        "unavailable_resolver_observations": sum(
            r.unavailable_resolver_observations for r in valid
        ),
    }


def source_version() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "unknown"


def write_campaign_artifacts(
    config: CampaignConfig, results: list[TrialSummary]
) -> dict:
    """Write the DERIVED reports (trials.csv, summary.json). ``configuration.json``
    and ``source-version.txt`` record the run-time provenance, so they are
    written once and never overwritten by a later report regeneration (which
    would otherwise stamp a different commit / config onto an old campaign).
    summary.json carries no wall-clock stamp, so regenerating it is
    deterministic."""
    write_trials_csv(config.campaign_dir / "trials.csv", results)
    summary = summarize(config, results)
    (config.campaign_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    configuration = config.campaign_dir / "configuration.json"
    if not configuration.exists():
        configuration.write_text(
            json.dumps(
                {
                    k: (str(v) if isinstance(v, Path) else v)
                    for k, v in asdict(config).items()
                },
                indent=2,
                sort_keys=True,
            ),
            encoding="utf-8",
        )
    version = config.campaign_dir / "source-version.txt"
    if not version.exists():
        version.write_text(source_version() + "\n", encoding="utf-8")
    return summary
