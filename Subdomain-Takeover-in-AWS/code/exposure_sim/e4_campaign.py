"""E4 campaign driver: five policies x {EB, S3}, one canary per cell then N trials.

Episodes run strictly sequentially. For each policy/service cell the driver runs
one excluded canary that must validate the harness end to end (a valid classified
outcome with complete cleanup) before any confirmatory trial of that cell starts.
Invalid, censored and failed episodes are retained in ``trials.csv`` and never
dropped. A budget ceiling and a wall-clock cap stop new work early; every episode
cleans up both accounts regardless. Per cell we report takeover / permanent-
takeover / defender-secured rates with 95% Wilson intervals and interval-censored
attacker-control time. The deployed responder does the defending; this driver
only orchestrates owner/attacker lifecycles and the measurement.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import threading
import time
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from pathlib import Path

from . import e4_classify as clf
from .e4_policies import POLICIES, Schedule, schedule_for
from .experiment_records import EpisodeRecord, write_episode_csv
from .s3_resource_pilot import utc_now

# Rough per-episode cost guard for the parallel submit loop (budget ceiling only).
EB_EPISODE_COST_GUARD = 0.03

VALID_STATUSES = {
    clf.DEFENDER_SECURED,
    clf.TAKEOVER,
    clf.PERMANENT_TAKEOVER,
    clf.NO_RELEASE,
}
SERVICE_ORDER = ("eb", "s3")


@dataclass(frozen=True)
class CampaignConfig:
    campaign: str
    results_root: Path
    region: str = "us-east-1"
    episodes_per_cell: int = 15
    attempt_interval_s: float = 15.0
    # A released EB name is claimed once and the winner's environment persists, so
    # the race is decided within ~1 D_cross + a few polls; a 600 s operational
    # horizon captures the outcome (invariant beyond the settle point) and bounds
    # both the attacker poll and a losing responder's retries. Documented in
    # protocol.md.
    observation_horizon_s: float = 600.0
    # S3 cross-account reuse is infeasible in-horizon (measured D_cross >> 600 s),
    # so S3 uses the same short horizon; the one-sided result holds for any horizon
    # well below D_cross.
    s3_observation_horizon_s: float = 600.0
    budget_ceiling_usd: float = 100.0
    runtime_cap_s: float = 24 * 3600.0
    victim_profile: str = "e3-owner"
    attacker_profile: str = "e3-second"
    services: tuple[str, ...] = SERVICE_ORDER

    def horizon_for(self, service: str) -> float:
        return (
            self.s3_observation_horizon_s
            if service == "s3"
            else self.observation_horizon_s
        )

    @property
    def campaign_dir(self) -> Path:
        return self.results_root / self.campaign

    @property
    def raw_dir(self) -> Path:
        return self.campaign_dir / "raw"


@dataclass
class EpisodeSpec:
    trial_id: str
    service: str
    policy: str
    resource_name: str
    schedule: Schedule
    is_canary: bool = False


def load_timing_inputs(campaign_dir: Path) -> dict:
    return json.loads((campaign_dir / "timing-inputs.json").read_text(encoding="utf-8"))


def cell_specs(
    config: CampaignConfig,
    timing_inputs: dict,
    service: str,
    policy: str,
    *,
    confirmatory: int | None = None,
) -> list[EpisodeSpec]:
    """Build [canary, e001..eNNN] specs for one policy/service cell."""
    n = config.episodes_per_cell if confirmatory is None else confirmatory
    schedule = schedule_for(policy, service, timing_inputs, config.horizon_for(service))
    specs: list[EpisodeSpec] = []
    tag = f"{service}-{policy}"
    canary_name = _resource_name(service, f"{tag}-canary")
    specs.append(
        EpisodeSpec(
            f"canary-{tag}", service, policy, canary_name, schedule, is_canary=True
        )
    )
    for i in range(1, n + 1):
        tid = f"{tag}-{i:03d}"
        specs.append(
            EpisodeSpec(tid, service, policy, _resource_name(service, tid), schedule)
        )
    return specs


def _resource_name(service: str, tag: str) -> str:
    base = f"team-e4-{service}-{tag.replace('_', '-')}"
    return base[:62]


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    phat = k / n
    denom = 1 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def canary_passed(record: EpisodeRecord) -> bool:
    """A canary validates the harness: a valid classified outcome, cleaned up."""
    return (
        record.status in VALID_STATUSES
        and record.cleanup_status == "complete"
        and record.error_count == 0
    )


def run_campaign(
    config: CampaignConfig,
    *,
    runner: Callable[[EpisodeSpec, Path], EpisodeRecord],
    timing_inputs: dict,
    identity_check: Callable[[CampaignConfig], None] = lambda _c: None,
    monotonic: Callable[[], float] = time.monotonic,
    policies: tuple[str, ...] = POLICIES,
    parallelism: int = 1,
) -> list[EpisodeRecord]:
    """Run every cell: one sequential canary gate, then confirmatory episodes.

    Canaries run sequentially so the gate decision for each cell is clean. The
    confirmatory episodes of all passing cells then run through a bounded thread
    pool (``parallelism`` concurrent). Parallelism is safe here: every policy
    schedule is frozen (no shared online state), each episode uses a unique name
    and Step Functions execution, and raw evidence is per-trial. All records are
    retained. Budget/runtime caps stop submitting new work.
    """
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    log_lock = threading.Lock()

    def log(message: str) -> None:
        with log_lock:
            _log(config, message)

    records: list[EpisodeRecord] = []
    pending: list[EpisodeSpec] = []

    # Phase A: canary gate per cell (sequential).
    for service in config.services:
        for policy in policies:
            specs = cell_specs(config, timing_inputs, service, policy)
            canary, confirmatory = specs[0], specs[1:]
            identity_check(config)
            log(f"canary {canary.trial_id} (policy={policy} service={service})")
            canary_record = runner(canary, config.raw_dir)
            records.append(canary_record)
            if canary_passed(canary_record):
                pending.extend(confirmatory)
            else:
                log(f"canary FAILED for {service}/{policy}; skipping cell")

    # Phase B: confirmatory episodes of passing cells (bounded parallel).
    spent = sum(r.estimated_cost_usd for r in records)
    started = monotonic()

    def run_one(spec: EpisodeSpec) -> EpisodeRecord:
        identity_check(config)
        log(f"starting {spec.trial_id}")
        record = runner(spec, config.raw_dir)
        log(
            f"{spec.trial_id}: status={record.status} "
            f"winner={record.winning_actor} cleanup={record.cleanup_status}"
        )
        return record

    if parallelism <= 1:
        for spec in pending:
            if (
                monotonic() - started > config.runtime_cap_s
                or spent >= config.budget_ceiling_usd
            ):
                log(f"cap reached before {spec.trial_id}; stopping")
                break
            record = run_one(spec)
            records.append(record)
            spent += record.estimated_cost_usd
    else:
        with ThreadPoolExecutor(max_workers=parallelism) as pool:
            futures = {}
            submitted = 0
            for spec in pending:
                if (
                    monotonic() - started > config.runtime_cap_s
                    or spent >= config.budget_ceiling_usd
                ):
                    log(f"cap reached before {spec.trial_id}; not submitting rest")
                    break
                futures[pool.submit(run_one, spec)] = spec
                submitted += 1
                # Rough budget guard: assume each in-flight episode may cost up to
                # the EB estimate; stop submitting as the ceiling approaches.
                spent += EB_EPISODE_COST_GUARD
            for fut in as_completed(futures):
                records.append(fut.result())

    write_episode_csv(config.campaign_dir / "trials.csv", records, lineterminator="\n")
    return records


def summarize_cell(records: list[EpisodeRecord]) -> dict:
    """Per-cell rates (confirmatory only; canaries excluded upstream)."""
    valid = [r for r in records if r.status in VALID_STATUSES]
    n = len(valid)
    takeover = sum(
        1 for r in valid if r.status in (clf.TAKEOVER, clf.PERMANENT_TAKEOVER)
    )
    permanent = sum(1 for r in valid if r.status == clf.PERMANENT_TAKEOVER)
    secured = sum(1 for r in valid if r.status == clf.DEFENDER_SECURED)
    no_release = sum(1 for r in valid if r.status == clf.NO_RELEASE)
    invalid = sum(1 for r in records if r.status == clf.INVALID)
    control = [
        r.attacker_control_duration_s
        for r in valid
        if r.attacker_control_duration_s is not None
    ]
    t_lo, t_hi = wilson_interval(takeover, n)
    p_lo, p_hi = wilson_interval(permanent, n)
    return {
        "attempted": len(records),
        "valid": n,
        "invalid": invalid,
        "takeover": takeover,
        "permanent_takeover": permanent,
        "defender_secured": secured,
        "no_release": no_release,
        "takeover_rate": (takeover / n) if n else None,
        "takeover_wilson95": [t_lo, t_hi],
        "permanent_takeover_rate": (permanent / n) if n else None,
        "permanent_wilson95": [p_lo, p_hi],
        "attacker_control_lower_min_s": min(control) if control else None,
        "attacker_control_lower_max_s": max(control) if control else None,
    }


def summarize(config: CampaignConfig, records: list[EpisodeRecord]) -> dict:
    """Overall summary keyed by cell (policy/service), confirmatory only."""
    cells: dict[str, dict] = {}
    for service in config.services:
        for policy in POLICIES:
            cell_id = f"e4-{service}-{policy}-{config.region}"
            cell_records = [
                r
                for r in records
                if r.cell_id == cell_id and not r.trial_id.startswith("canary-")
            ]
            if cell_records:
                cells[cell_id] = summarize_cell(cell_records)
    return {
        "campaign": config.campaign,
        "region": config.region,
        "episodes_per_cell": config.episodes_per_cell,
        "cells": cells,
        "total_attempted": len(records),
        "generated_at_utc": utc_now(),
    }


def source_version() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "unknown"


def write_campaign_artifacts(
    config: CampaignConfig, records: list[EpisodeRecord], timing_inputs: dict
) -> dict:
    write_episode_csv(config.campaign_dir / "trials.csv", records, lineterminator="\n")
    summary = summarize(config, records)
    (config.campaign_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    (config.campaign_dir / "configuration.json").write_text(
        json.dumps(
            {
                "campaign": config.campaign,
                "region": config.region,
                "episodes_per_cell": config.episodes_per_cell,
                "attempt_interval_s": config.attempt_interval_s,
                "observation_horizon_s": config.observation_horizon_s,
                "budget_ceiling_usd": config.budget_ceiling_usd,
                "services": list(config.services),
                "victim_profile": config.victim_profile,
                "attacker_profile": config.attacker_profile,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    # Run-time provenance: write once so a later report regeneration never
    # stamps a different commit onto an old campaign.
    version = config.campaign_dir / "source-version.txt"
    if not version.exists():
        version.write_text(source_version() + "\n", encoding="utf-8")
    _write_findings(config, summary)
    return summary


def _write_findings(config: CampaignConfig, summary: dict) -> None:
    lines = [
        f"# E4 findings - {config.campaign}",
        "",
        "Live policy race: five deployed defender policies vs. an authorized",
        "second-account process, for EB and S3. Success/failure is decided by the",
        "DEPLOYED responder and authenticated ownership, not simulation. Takeover",
        "and permanent-takeover are defined in protocol.md; permanent-takeover is",
        f"relative to a {config.observation_horizon_s:.0f}s observation horizon.",
        "",
        "| Cell | n | takeover | 95% Wilson | permanent | 95% Wilson | secured |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for cell_id, cell in summary["cells"].items():
        tlo, thi = cell["takeover_wilson95"]
        plo, phi = cell["permanent_wilson95"]
        lines.append(
            f"| {cell_id} | {cell['valid']} | {cell['takeover']} | "
            f"{tlo:.3f}-{thi:.3f} | {cell['permanent_takeover']} | "
            f"{plo:.3f}-{phi:.3f} | {cell['defender_secured']} |"
        )
    lines += [
        "",
        "Scope: one region, two accounts, sequential isolated episodes against the",
        "deployed responder. This supports A2/RQ2/RQ3. It does not establish",
        "all-region behavior, simulator agreement (E5), latency breakdown (E6), or",
        "containment of already-held names beyond the stated horizon (E7).",
    ]
    (config.campaign_dir / "findings.md").write_text(
        "\n".join(lines) + "\n", encoding="utf-8"
    )


def _log(config: CampaignConfig, message: str) -> None:
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    line = f"{utc_now()} {message}"
    with (config.campaign_dir / "campaign.log").open("a", encoding="utf-8") as stream:
        stream.write(line + "\n")
    print(line)


def main() -> int:  # pragma: no cover - CLI wiring exercised live, not in tests
    parser = argparse.ArgumentParser(description="E4 live policy race campaign")
    parser.add_argument("--campaign", required=True)
    parser.add_argument("--results-root", type=Path, required=True)
    parser.add_argument("--region", default="us-east-1")
    parser.add_argument("--episodes", type=int, default=15)
    parser.add_argument("--budget-ceiling-usd", type=float, default=100.0)
    parser.add_argument("--observation-horizon-s", type=float, default=1800.0)
    parser.add_argument("--services", nargs="+", default=list(SERVICE_ORDER))
    parser.add_argument("--execute", action="store_true", help="required to run live")
    args = parser.parse_args()

    config = CampaignConfig(
        campaign=args.campaign,
        results_root=args.results_root,
        region=args.region,
        episodes_per_cell=args.episodes,
        budget_ceiling_usd=args.budget_ceiling_usd,
        observation_horizon_s=args.observation_horizon_s,
        services=tuple(args.services),
    )
    if not args.execute:
        print("Dry run. Cells to run (service x policy):")
        for service in config.services:
            for policy in POLICIES:
                print(f"  {service}/{policy}: 1 canary + {config.episodes_per_cell}")
        return 0
    # Live wiring (build_and_run_episode) is provided separately to keep the
    # account/deployment bindings out of this module's import path.
    from .e4_live import build_and_run_episode, verify_identities

    timing_inputs = load_timing_inputs(config.campaign_dir)
    records = run_campaign(
        config,
        runner=lambda spec, raw: build_and_run_episode(config, spec, raw),
        timing_inputs=timing_inputs,
        identity_check=verify_identities,
    )
    write_campaign_artifacts(config, records, timing_inputs)
    return 0


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
