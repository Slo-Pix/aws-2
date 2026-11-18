"""E7 campaign driver: post-takeover containment + legitimate-redeployment
controls, for S3 and Elastic Beanstalk, each split across the event and
scheduled-sweep trigger paths.

Frozen matrix (see protocol.md): 15 valid takeover trials per service, split
8 event + 7 sweep; 15 legitimate-redeployment controls total, split EB 8 / S3 7
(by trigger: EB 4+4, S3 4+3); one excluded canary per (service, scenario,
trigger) combination (8 canaries total). Episodes run strictly sequentially --
EB quota and cross-account coordination make concurrent trials unsafe here,
unlike E4's frozen-schedule race. A budget ceiling and wall-clock cap stop new
work early; every episode cleans up both accounts regardless.
"""

from __future__ import annotations

import csv
import json
import subprocess
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from . import e7_probe
from .e7_pilot import (
    BENIGN_CONTROL,
    EVENT_TRIGGER,
    STATUS_CONTAINED,
    STATUS_CONTROL_UNTOUCHED,
    STATUS_FALSE_CONTAINMENT,
    SWEEP_TRIGGER,
    TAKEOVER,
    TrialConfig,
    TrialSummary,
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
    observation_interval_s: float = 10.0
    observation_rounds_before: int = 2
    sustain_rounds: int = 3
    containment_wait_s: float = 300.0

    @property
    def campaign_dir(self) -> Path:
        return self.results_root / self.campaign

    @property
    def raw_dir(self) -> Path:
        return self.campaign_dir / "raw"


def _resource_name(service: str, tag: str) -> str:
    return f"team-e7-{service}-{tag}".replace("_", "-")[:62]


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
    return TrialConfig(
        trial_id=trial_id,
        scenario=scenario,
        service=service,
        trigger=trigger,
        resource_name=_resource_name(service, trial_id),
        hostname=f"{trial_id}.{config.subtree}",
        subtree=config.subtree,
        zone_id=config.zone_id,
        region=config.region,
        victim_account_id=config.victim_account_id,
        attacker_account_id=config.attacker_account_id,
        acquisition_horizon_s=config.acquisition_horizon_s,
        attempt_interval_s=config.attempt_interval_s,
        observation_rounds_before=config.observation_rounds_before,
        observation_interval_s=config.observation_interval_s,
        sustain_rounds=config.sustain_rounds,
        containment_wait_s=config.containment_wait_s,
    )


def canary_passed(scenario: str, summary: TrialSummary) -> bool:
    if summary.cleanup_status != "complete" or summary.error_count:
        return False
    if scenario == TAKEOVER:
        return summary.status == STATUS_CONTAINED
    return summary.status == STATUS_CONTROL_UNTOUCHED


def _log(config: CampaignConfig, message: str) -> None:
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    with (config.campaign_dir / "campaign.log").open("a", encoding="utf-8") as stream:
        stream.write(f"{utc_now()} {message}\n")


def run_campaign(
    config: CampaignConfig,
    *,
    runner: Callable[[TrialConfig, Path], TrialSummary],
    identity_check: Callable[[CampaignConfig], None] = lambda _c: None,
    monotonic: Callable[[], float] = time.monotonic,
) -> list[TrialSummary]:
    """Canary gate per (service, scenario, trigger), then its confirmatory run."""
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    plan = build_plan(config)
    results: list[TrialSummary] = []
    spent = 0.0
    started = monotonic()
    skip_prefixes: set[str] = set()

    for spec in plan:
        if monotonic() - started > config.runtime_cap_s:
            _log(config, f"runtime cap reached before {spec.trial_id}; stopping")
            break
        if spent >= config.budget_ceiling_usd:
            _log(config, f"budget ceiling reached before {spec.trial_id}; stopping")
            break
        tag = f"{spec.service}-{spec.scenario}-{spec.trigger}"
        if tag in skip_prefixes:
            continue
        identity_check(config)
        is_canary = spec.trial_id.startswith("canary-")
        _log(config, f"starting {spec.trial_id}")
        summary = runner(spec, config.raw_dir)
        results.append(summary)
        spent += config.per_trial_cost_usd
        _log(
            config,
            f"{spec.trial_id}: status={summary.status} "
            f"classification={summary.classification} cleanup={summary.cleanup_status}",
        )
        if is_canary and not canary_passed(spec.scenario, summary):
            _log(config, f"canary FAILED for {tag}; skipping remaining trials")
            skip_prefixes.add(tag)

    write_trials_csv(config.campaign_dir / "trials.csv", results)
    return results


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
        "classification",
        "action",
        "false_containment",
        "first_cessation_s",
        "sustained_cessation_s",
        "reappeared",
        "censored",
        "cleanup_status",
        "error_count",
    ]
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns)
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
    canaries = [r for r in results if r.trial_id.startswith("canary-")]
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
                "passed": canary_passed(r.scenario, r),
            }
            for r in canaries
        ],
        "total_attempted": len(results),
        "generated_at_utc": utc_now(),
    }


def _summarize_cell(scenario: str, records: list[TrialSummary]) -> dict:
    n = len(records)
    valid = [r for r in records if not r.censored]
    censored = n - len(valid)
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
            "contained": contained,
            "containment_rate": (contained / len(valid)) if valid else None,
            "containment_wilson95": [lo, hi],
            "first_cessation_s": e7_probe.distribution(first),
            "sustained_cessation_s": e7_probe.distribution(sustained),
            "reappeared": sum(1 for r in valid if r.reappeared),
        }
    false_contained = sum(1 for r in valid if r.status == STATUS_FALSE_CONTAINMENT)
    lo, hi = e7_probe.wilson_interval(false_contained, len(valid))
    return {
        "attempted": n,
        "valid": len(valid),
        "censored": censored,
        "false_contained": false_contained,
        "false_containment_rate": (false_contained / len(valid)) if valid else None,
        "false_containment_wilson95": [lo, hi],
        "untouched": sum(1 for r in valid if r.status == STATUS_CONTROL_UNTOUCHED),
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
    write_trials_csv(config.campaign_dir / "trials.csv", results)
    summary = summarize(config, results)
    (config.campaign_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    (config.campaign_dir / "configuration.json").write_text(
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
    (config.campaign_dir / "source-version.txt").write_text(
        source_version() + "\n", encoding="utf-8"
    )
    return summary
