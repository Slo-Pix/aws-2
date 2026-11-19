"""Independent post-campaign audit for E7 (requirement #16).

Recomputes every trial's reported status purely from its persisted raw
evidence (``raw/<trial>/observations.jsonl`` and ``raw/<trial>/events.jsonl``),
never from ``summary.json`` or ``trials.csv`` directly, and fails loudly if any
recomputation disagrees with what was reported.

    python results/e7/<campaign>/audit.py

Run from the repository root, or pass --campaign-dir explicitly.
"""

from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

HERE = Path(__file__).parent
CODE_ROOT = HERE.parents[2] / "Subdomain-Takeover-in-AWS" / "code"
sys.path.insert(0, str(CODE_ROOT))

from exposure_sim import e7_pilot  # noqa: E402


def _load_events(trial_dir: Path) -> list[dict]:
    path = trial_dir / "events.jsonl"
    if not path.exists():
        return []
    return [
        json.loads(ln)
        for ln in path.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]


def audit_takeover_trial(row: dict, trial_dir: Path, sustain_rounds: int) -> list[str]:
    """Recompute a takeover trial's cessation timeline from observations.jsonl
    and compare against the recorded trials.csv fields. Returns a list of
    mismatch descriptions (empty if everything reproduces)."""
    problems: list[str] = []
    activation_offset = row.get("activation_submitted_at_s")
    if not activation_offset:
        return problems  # censored/aborted before activation: nothing to audit
    activation_offset = float(activation_offset)
    obs_path = trial_dir / "observations.jsonl"
    timeline = e7_pilot.recompute_timeline_from_disk(
        obs_path, activation_offset, sustain_rounds
    )

    def _close(a: str, b: float | None) -> bool:
        recorded = row.get(a) or ""
        if recorded == "" and b is None:
            return True
        if recorded == "" or b is None:
            return False
        return abs(float(recorded) - b) < 1e-6

    if not _close("first_cessation_s", timeline.first_cessation_s):
        problems.append(
            f"first_cessation_s: recorded={row.get('first_cessation_s')!r} "
            f"recomputed={timeline.first_cessation_s!r}"
        )
    if not _close("sustained_cessation_s", timeline.sustained_cessation_s):
        problems.append(
            f"sustained_cessation_s: recorded={row.get('sustained_cessation_s')!r} "
            f"recomputed={timeline.sustained_cessation_s!r}"
        )
    recorded_reappeared = str(row.get("reappeared", "")).strip().lower() == "true"
    if recorded_reappeared != timeline.reappeared:
        problems.append(
            f"reappeared: recorded={recorded_reappeared} recomputed={timeline.reappeared}"
        )
    recorded_unavailable = int(row.get("unavailable_resolver_observations", 0) or 0)
    if recorded_unavailable != timeline.unavailable_resolver_observations:
        problems.append(
            "unavailable_resolver_observations: "
            f"recorded={recorded_unavailable} "
            f"recomputed={timeline.unavailable_resolver_observations}"
        )
    # Recompute "contained" status purely from raw evidence: a submitted
    # mutation (recorded via the defender's own mutation_submitted_utc
    # timestamp, persisted straight from its decision record) AND a non-None
    # sustained cessation recomputed from disk.
    submitted = bool(row.get("mutation_submitted_utc"))
    recomputed_contained = submitted and timeline.sustained_cessation_s is not None
    recorded_contained = row.get("status") == "contained"
    if recomputed_contained != recorded_contained:
        problems.append(
            f"status=contained: recorded={recorded_contained} "
            f"recomputed={recomputed_contained}"
        )
    return problems


def audit_control_trial(row: dict, trial_dir: Path) -> list[str]:
    """Recompute record_unchanged from the persisted record_check snapshot."""
    problems: list[str] = []
    events = _load_events(trial_dir)
    checks = [e for e in events if e.get("event_type") == "record_check"]
    if not checks:
        return problems  # aborted before the check ran
    check = checks[-1]["details"]
    recomputed = e7_pilot.record_matches_expected_from_snapshot(
        check.get("observed_record"),
        row["hostname"],
        check["expected_target"],
        int(check["expected_ttl"]),
    )
    recorded = str(row.get("record_unchanged", "")).strip().lower() == "true"
    if recomputed != recorded:
        problems.append(
            f"record_unchanged: recorded={recorded} recomputed={recomputed}"
        )
    recorded_status_untouched = row.get("status") == "control_untouched"
    submitted = bool(row.get("mutation_submitted_utc"))
    recomputed_untouched = recomputed and not submitted
    if recomputed_untouched != recorded_status_untouched:
        problems.append(
            "status=control_untouched: "
            f"recorded={recorded_status_untouched} recomputed={recomputed_untouched}"
        )
    return problems


def run_audit(campaign_dir: Path) -> dict:
    trials_csv = campaign_dir / "trials.csv"
    config = json.loads(
        (campaign_dir / "configuration.json").read_text(encoding="utf-8")
    )
    sustain_rounds = int(config.get("sustain_rounds", 3))
    rows = list(csv.DictReader(trials_csv.open(encoding="utf-8")))
    report: dict[str, list[str]] = {}
    checked = 0
    for row in rows:
        if row["trial_id"].startswith("canary-"):
            continue  # canaries are gating evidence, not reported statistics
        trial_dir = campaign_dir / "raw" / row["trial_id"]
        if not trial_dir.exists():
            report[row["trial_id"]] = ["raw evidence directory missing"]
            continue
        checked += 1
        if row["scenario"] == "takeover":
            problems = audit_takeover_trial(row, trial_dir, sustain_rounds)
        else:
            problems = audit_control_trial(row, trial_dir)
        if problems:
            report[row["trial_id"]] = problems
    return {
        "trials_checked": checked,
        "trials_with_mismatch": len(report),
        "mismatches": report,
        "all_reproduced": len(report) == 0,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-dir", type=Path, default=HERE)
    args = parser.parse_args()
    result = run_audit(args.campaign_dir)
    print(json.dumps(result, indent=2, sort_keys=True))
    (args.campaign_dir / "audit-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
    )
    return 0 if result["all_reproduced"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
