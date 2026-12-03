"""Reproducible E6 analysis: regenerate summary.json from trials.csv.

Deterministic and read-only on trials.csv. Produces per-stage min/p50/p95/max
with each stage's own count of complete observations, the deletion-to-first-action
/ acquisition / verified-ready roll-ups, an interval-aware safety margin against
E4's censored D_cross, explicit trial accounting, and provenance (source revision,
analyzer hash, input hashes).

    python results/e6/e6-use1-20261028/analyze.py
"""

from __future__ import annotations

import csv
import hashlib
import json
import sys
from pathlib import Path

CAMPDIR = Path(__file__).resolve().parent
sys.path.insert(0, str(Path("D:/Colloquium/aws-2/Subdomain-Takeover-in-AWS/code")))
sys.path.insert(0, str(CAMPDIR.parents[2] / "Subdomain-Takeover-in-AWS" / "code"))

from exposure_sim.e6_stages import (  # noqa: E402
    percentile,
    safety_margin,
    summarize_stage,
)  # noqa: E402

TRIALS = CAMPDIR / "trials.csv"
TIMING = CAMPDIR / "timing-inputs-e4-reference.json"

STAGE_KEYS = [
    "delete_api_s",
    "delete_to_cloudtrail_s",
    "cloudtrail_to_workflow_start_s",
    "workflow_start_to_handler_entry_s",
    "handler_entry_to_first_action_s",
    "first_action_to_accepted_s",
    "accepted_to_verified_ready_s",
    "deletion_to_first_action_s",
    "deletion_to_acquisition_s",
    "deletion_to_verified_ready_s",
]


def _f(v):
    if v in ("", "None", None):
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _free_tier_block(rows: list[dict]) -> dict:
    """Authoritative transition accounting from budget-reconciliation.json.

    trials.csv state_transitions counts only each trial's OBSERVED reclaim
    execution; the true total also includes the per-trial cleanup NoAction
    executions, which the live budget guard undercounted. The reconciliation sums
    ALL team-e6 executions and is the figure of record.
    """
    recon_path = CAMPDIR / "budget-reconciliation.json"
    observed = sum(
        int(float(r["state_transitions"]))
        for r in rows
        if _f(r.get("state_transitions")) is not None
    )
    block = {
        "limit_transitions": 4000,
        "observed_reclaim_transitions_in_csv": observed,
    }
    if recon_path.exists():
        recon = json.loads(recon_path.read_text(encoding="utf-8"))
        block.update(
            {
                "true_added_all_executions": recon["e6_added_true_all_executions"],
                "total_transitions": recon["total"],
                "within_free_tier": recon["within_free_tier"],
                "overage_transitions": max(0, recon["total"] - 4000),
                "overage_usd_estimate": round(
                    max(0, recon["total"] - 4000) * 0.025 / 1000, 6
                ),
                "note": "The confirmatory sample was free-tier-sized, but the live "
                "guard undercounted per-trial cleanup NoAction executions, so the "
                "true total crossed 4000 by a few transitions. The overage is a "
                "fraction of a cent; the allowance resets at month start.",
            }
        )
    return block


def main() -> None:
    with TRIALS.open(encoding="utf-8", newline="") as fh:
        rows = list(csv.DictReader(fh))
    timing = json.loads(TIMING.read_text(encoding="utf-8"))

    canaries = [r for r in rows if str(r["is_canary"]).lower() == "true"]
    confirmatory = [r for r in rows if str(r["is_canary"]).lower() != "true"]

    per_service: dict[str, dict] = {}
    for service in ("s3", "eb"):
        conf = [r for r in confirmatory if r["service"] == service]
        valid = [r for r in conf if r["status"] == "valid"]
        censored = [r for r in conf if r["status"] == "censored"]
        invalid = [r for r in conf if r["status"] == "invalid"]

        # Correlation guard: a trial whose first reclaim action precedes its own
        # deletion indicates a stale same-name execution was matched (name reuse).
        # Exclude such trials from stage summaries and count them separately.
        def stale(r):
            dfa = _f(r.get("deletion_to_first_action_s"))
            dacq = _f(r.get("deletion_to_acquisition_s"))
            return (dfa is not None and dfa < -2.0) or (
                dacq is not None and dacq < -2.0
            )

        stale_corr = [r for r in (valid + censored) if stale(r)]
        # Stage summaries use every non-invalid, non-stale trial; each self-counts.
        usable = [r for r in (valid + censored) if not stale(r)]
        numeric = [{k: _f(r.get(k)) for k in STAGE_KEYS} for r in usable]
        stages = {k: summarize_stage([row[k] for row in numeric]) for k in STAGE_KEYS}

        # Safety margin vs E4 D_cross (cross-campaign comparison).
        dvals = timing[service]["D_cross_seconds"]
        lower = dvals.get("mean")
        upper = None if dvals.get("lower_bound") else dvals.get("p95")
        first_action = [row["deletion_to_first_action_s"] for row in numeric]
        ready = [row["deletion_to_verified_ready_s"] for row in numeric]
        p50_fa = percentile([v for v in first_action if v is not None], 50)
        p95_fa = percentile([v for v in first_action if v is not None], 95)
        p50_rd = percentile([v for v in ready if v is not None], 50)

        per_service[service] = {
            "attempted": len(conf),
            "valid": len(valid),
            "censored": len(censored),
            "invalid": len(invalid),
            "stale_correlation_excluded": len(stale_corr),
            "stage_summary_trials": len(usable),
            "canaries_excluded": sum(1 for r in canaries if r["service"] == service),
            "stage_summary_s": stages,
            "state_transitions_total": sum(
                int(float(r["state_transitions"]))
                for r in conf
                if _f(r.get("state_transitions")) is not None
            ),
            "d_cross_reference": {
                "mean_or_lower_s": lower,
                "p95_s": dvals.get("p95"),
                "is_lower_bound": bool(dvals.get("lower_bound")),
                "source": dvals.get("source"),
            },
            "safety_margin": {
                "note": "Cross-campaign comparison vs E4 D_cross. Positive margin "
                "means the responder acted before the cross-account window; for S3 "
                "D_cross is a right-censored lower bound, so margins are lower "
                "bounds, never an exact delay or a population guarantee.",
                "deletion_to_first_action_p50_vs_d_cross": safety_margin(
                    p50_fa, lower, upper
                ),
                "deletion_to_first_action_p95_vs_d_cross": safety_margin(
                    p95_fa, lower, upper
                ),
                "deletion_to_verified_ready_p50_vs_d_cross": safety_margin(
                    p50_rd, lower, upper
                ),
            },
        }

    summary = {
        "campaign": "e6-use1-20261028",
        "region": "us-east-1",
        "account": "063693212554",
        "measurement": "deployed responder latency breakdown (B7 / RQ2)",
        "route53_stage": "not_applicable: the preventive reclaim makes no DNS "
        "change, so there is no Route 53 / INSYNC stage on this remediation path",
        "per_service": per_service,
        "accounting": {
            "total_rows": len(rows),
            "confirmatory": len(confirmatory),
            "canaries_excluded": len(canaries),
            "by_service": {
                s: {
                    "attempted": per_service[s]["attempted"],
                    "valid": per_service[s]["valid"],
                    "censored": per_service[s]["censored"],
                    "invalid": per_service[s]["invalid"],
                }
                for s in ("s3", "eb")
            },
            "note": "Sample is below the 30/service target by operator-imposed "
            "free-tier constraint (Step Functions state-transition allowance); see "
            "findings.md and protocol.md.",
        },
        "free_tier": _free_tier_block(rows),
        "provenance": {
            "source_revision": (CAMPDIR / "source-version.txt").read_text().strip(),
            # Hash of this script rather than the repository HEAD, so the
            # summary only changes when the analysis itself changes.
            "analyzer_sha256": sha256(Path(__file__)),
            "analysis_command": "python results/e6/e6-use1-20261028/analyze.py",
            "input_sha256": {
                "trials.csv": sha256(TRIALS),
                "protocol.md": sha256(CAMPDIR / "protocol.md"),
                "configuration.json": sha256(CAMPDIR / "configuration.json"),
                "timing-inputs-e4-reference.json": sha256(TIMING),
            },
        },
    }
    (CAMPDIR / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )

    # Print compact tables.
    for service in ("s3", "eb"):
        ps = per_service[service]
        print(
            f"\n=== {service.upper()}  (valid={ps['valid']} censored={ps['censored']} "
            f"invalid={ps['invalid']}; tx={ps['state_transitions_total']}) ==="
        )
        print(
            f"{'stage':38s} {'n':>3s} {'min':>8s} {'p50':>8s} {'p95':>8s} {'max':>8s}"
        )
        for k in STAGE_KEYS:
            s = ps["stage_summary_s"][k]

            def fmt(x):
                return "-" if x is None else f"{x:.2f}"

            print(
                f"{k:38s} {s['n']:3d} {fmt(s['min']):>8s} {fmt(s['p50']):>8s} "
                f"{fmt(s['p95']):>8s} {fmt(s['max']):>8s}"
            )
    print(
        f"\nE6 transitions added (all executions): "
        f"{summary['free_tier'].get('true_added_all_executions', 'n/a')}; "
        f"account total {summary['free_tier'].get('total_transitions', 'n/a')} / 4000 free"
    )


if __name__ == "__main__":
    main()
