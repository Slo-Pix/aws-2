"""Reproducible E4 analysis: regenerate summary.json from trials.csv.

Deterministic and read-only on trials.csv. Encodes the declared trial-selection
rules, recomputes per-cell counts and Wilson 95% intervals, records provenance
(source revision, input hashes, selection rules), and prints the 10-cell table.

Run from the repository root:

    python results/e4/e4-use1-20261028/analyze.py

Selection rules (declared, final):
  * A cell's reported confirmatory trials are the 8 trials whose trial_id starts
    with "<service>-<policy>-" (zero-padded 001..008), excluding canaries.
  * For the adaptive EB cell the reported trials are the re-run confirmatory
    eb-adaptive-rerun-001..008 (authoritative DNS+instance-IP ownership check).
    The superseded originals eb-adaptive-001..008 are retained in trials.csv but
    excluded from the reported cell.
  * Canaries (trial_id starts with "canary-" or ends with "-canary") are the
    per-cell gate only and are never in the reported statistics.
  * VALID outcomes for rate denominators: defender_secured, takeover,
    permanent_takeover, no_release. `ambiguous` and `invalid` are excluded from
    the denominator and never counted as takeover/permanent/secured.
"""

import csv
import hashlib
import json
import math
import subprocess
from pathlib import Path

CAMPDIR = Path(__file__).resolve().parent
TRIALS = CAMPDIR / "trials.csv"
REGION = "us-east-1"
ADAPTIVE_EB = f"e4-eb-adaptive-{REGION}"
VALID = {"defender_secured", "takeover", "permanent_takeover", "no_release"}
CELL_ORDER = [
    f"e4-{s}-{p}-{REGION}"
    for s in ("eb", "s3")
    for p in ("no_defence", "static_wait", "p95_wait", "immediate", "adaptive")
]


def wilson(k, n, z=1.96):
    if n == 0:
        return [0.0, 1.0]
    phat = k / n
    denom = 1 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))) / denom
    return [max(0.0, center - half), min(1.0, center + half)]


def _f(v):
    return None if v in ("", "None", None) else float(v)


def is_canary(tid):
    return tid.startswith("canary-") or tid.endswith("-canary")


def reported_trials(rows, cell_id):
    if cell_id == ADAPTIVE_EB:
        return [
            r
            for r in rows
            if r["trial_id"].startswith("eb-adaptive-rerun-")
            and not is_canary(r["trial_id"])
        ]
    return [
        r
        for r in rows
        if r["cell_id"] == cell_id
        and not is_canary(r["trial_id"])
        and not r["trial_id"].startswith("eb-adaptive-rerun-")
    ]


def cell_stats(rows):
    valid = [r for r in rows if r["status"] in VALID]
    n = len(valid)
    takeover = sum(
        1 for r in valid if r["status"] in ("takeover", "permanent_takeover")
    )
    permanent = sum(1 for r in valid if r["status"] == "permanent_takeover")
    secured = sum(1 for r in valid if r["status"] == "defender_secured")
    no_release = sum(1 for r in valid if r["status"] == "no_release")
    invalid = sum(1 for r in rows if r["status"] == "invalid")
    ambiguous = sum(1 for r in rows if r["status"] == "ambiguous")
    ctl = [
        _f(r["attacker_control_duration_s"])
        for r in valid
        if _f(r["attacker_control_duration_s"]) is not None
    ]
    return {
        "attempted": len(rows),
        "valid": n,
        "invalid": invalid,
        "ambiguous": ambiguous,
        "takeover": takeover,
        "permanent_takeover": permanent,
        "defender_secured": secured,
        "no_release": no_release,
        "takeover_rate": (takeover / n) if n else None,
        "takeover_wilson95": wilson(takeover, n),
        "permanent_takeover_rate": (permanent / n) if n else None,
        "permanent_wilson95": wilson(permanent, n),
        "attacker_control_lower_min_s": min(ctl) if ctl else None,
        "attacker_control_lower_max_s": max(ctl) if ctl else None,
    }


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git_rev():
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"], cwd=CAMPDIR, text=True
        ).strip()
    except Exception:
        return "unknown"


def main():
    with TRIALS.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))

    cells = {}
    for cid in CELL_ORDER:
        rep = reported_trials(rows, cid)
        if rep:
            cells[cid] = cell_stats(rep)

    # Explicit accounting of every row in trials.csv.
    canaries = [r["trial_id"] for r in rows if is_canary(r["trial_id"])]
    reported = sorted(
        t["trial_id"] for cid in CELL_ORDER for t in reported_trials(rows, cid)
    )
    superseded = sorted(
        r["trial_id"]
        for r in rows
        if r["cell_id"] == ADAPTIVE_EB
        and not is_canary(r["trial_id"])
        and not r["trial_id"].startswith("eb-adaptive-rerun-")
    )
    ambiguous = sorted(r["trial_id"] for r in rows if r["status"] == "ambiguous")
    invalid = sorted(r["trial_id"] for r in rows if r["status"] == "invalid")
    accounted = set(canaries) | set(reported) | set(superseded)
    unaccounted = sorted(r["trial_id"] for r in rows if r["trial_id"] not in accounted)

    summary = {
        "campaign": "e4-use1-20261028",
        "region": REGION,
        "episodes_per_cell": 8,
        "cells": cells,
        "total_rows_in_csv": len(rows),
        "accounting": {
            "cells_reported": len(cells),
            "reported_confirmatory_count": len(reported),
            "reported_confirmatory_trials": reported,
            "canaries_excluded_count": len(canaries),
            "canaries_excluded": sorted(canaries),
            "superseded_original_adaptive_eb": superseded,
            "ambiguous_trials": ambiguous,
            "invalid_trials": invalid,
            "unaccounted_trials": unaccounted,
        },
        "adaptive_eb_reverification": {
            "reason": "Original eb-adaptive-002 reported owner_holds AND "
            "attacker_holds with no authoritative endpoint evidence; "
            "the classifier mislabeled it a contained takeover. The "
            "adaptive EB cell was re-run under a DNS+instance-IP "
            "ownership check (raw ownership events in each "
            "raw/eb-adaptive-rerun-*/api-events.jsonl).",
            "reported_cell_trials": "eb-adaptive-rerun-001..008 (authoritative)",
            "superseded_original_trials": superseded,
            "ambiguous_trials": ambiguous,
            "ambiguous_disposition": "eb-adaptive-002 retained in trials.csv as "
            "ambiguous (raw record preserved unchanged); no measured "
            "attacker-control duration asserted (accepted creation did "
            "not establish endpoint control).",
            "other_eb_cells_ownership_method": "no_defence/static_wait/p95_wait/"
            "immediate were classified with the responder-confirmed "
            "secure signal and the attacker's confirmed acquisition. A "
            "scan of all 40 original EB confirmatory trials found the "
            "dual-ownership handover signature (both a defender-secured "
            "offset and an attacker-acquired offset in one episode) in "
            "exactly one trial, eb-adaptive-002. Every other EB trial is "
            "single-sided (exactly one actor transacted the globally "
            "unique CNAME prefix), so its outcome does not depend on the "
            "faulty dual-ownership branch and is not re-run. These cells "
            "retain the original method; its limitation is that control "
            "is inferred from responder/attacker acquisition plus CNAME "
            "prefix uniqueness rather than a retrospective DNS probe.",
        },
        "provenance": {
            "source_revision_file": "source-version.txt",
            "source_revision": (CAMPDIR / "source-version.txt").read_text().strip(),
            "git_head_at_analysis": git_rev(),
            "analysis_command": "python results/e4/e4-use1-20261028/analyze.py",
            "input_sha256": {
                "trials.csv": sha256(TRIALS),
                "timing-inputs.json": sha256(CAMPDIR / "timing-inputs.json"),
                "protocol.md": sha256(CAMPDIR / "protocol.md"),
                "configuration.json": sha256(CAMPDIR / "configuration.json"),
            },
            "selection_rules": __doc__.split("Selection rules", 1)[1].strip(),
        },
        "total_attempted": len(rows),
    }
    (CAMPDIR / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )

    # Print the reported 10-cell table.
    print(
        f"{'cell':34s} {'n':>2s} {'take':>4s} {'perm':>4s} {'secu':>4s} "
        f"{'norel':>5s} {'amb':>3s}"
    )
    for cid in CELL_ORDER:
        c = cells[cid]
        print(
            f"{cid:34s} {c['valid']:2d} {c['takeover']:4d} "
            f"{c['permanent_takeover']:4d} {c['defender_secured']:4d} "
            f"{c['no_release']:5d} {c['ambiguous']:3d}"
        )
    acc = summary["accounting"]
    print(
        f"\nreported confirmatory: {acc['reported_confirmatory_count']} "
        f"(= {len(cells)} cells x 8)"
    )
    print(f"canaries excluded: {acc['canaries_excluded_count']}")
    print(f"superseded original adaptive EB: {acc['superseded_original_adaptive_eb']}")
    print(f"ambiguous: {acc['ambiguous_trials']}  invalid: {acc['invalid_trials']}")
    print(f"unaccounted: {acc['unaccounted_trials']}  (must be empty)")
    print(f"total rows in csv: {len(rows)}")


if __name__ == "__main__":
    main()
