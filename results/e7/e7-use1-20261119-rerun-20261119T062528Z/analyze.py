"""Reproducible E7 stage-latency analysis (corrected rerun).

    python results/e7/e7-use1-20261119-rerun-20261119T062528Z/analyze.py

Reads trials.csv (regenerate it first with
``python -m exposure_sim.e7_live --stage report ...`` from
Subdomain-Takeover-in-AWS/code) and writes stage-latencies.json. Timestamps are
UTC strings: harness-clock stamps (activation) and Lambda-clock stamps (decision,
DNS submission), so cross-host differences carry clock-skew uncertainty
(not measured here; both hosts were NTP-synchronized). Within-Lambda intervals
(decision -> DNS submission) are single-clock and unaffected.
"""

from __future__ import annotations

import csv
import json
import math
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).parent


def ts(value: str) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def secs(a: str, b: str) -> float | None:
    x, y = ts(a), ts(b)
    return None if x is None or y is None else (y - x).total_seconds()


def dist(values: list[float]) -> dict:
    values = sorted(v for v in values if v is not None)
    if not values:
        return {"n": 0}

    def pct(p: float) -> float:
        k = (len(values) - 1) * p / 100
        lo, hi = math.floor(k), math.ceil(k)
        return values[lo] + (values[hi] - values[lo]) * (k - lo)

    return {
        "n": len(values),
        "min": values[0],
        "p50": pct(50),
        "p95": pct(95),
        "max": values[-1],
    }


def main() -> None:
    rows = list(csv.DictReader((HERE / "trials.csv").open(encoding="utf-8")))
    out: dict = {}
    for service in ("eb", "s3"):
        for trigger in ("event", "sweep"):
            cell = [
                r
                for r in rows
                if r["service"] == service
                and r["trigger"] == trigger
                and r["scenario"] == "takeover"
                and not r["trial_id"].startswith("canary-")
                and r["status"] == "contained"
            ]
            out[f"{service}-takeover-{trigger}"] = {
                "contained_trials": len(cell),
                "activation_to_decision_start_s": dist(
                    [secs(r["activation_utc"], r["decision_started_utc"]) for r in cell]
                ),
                "decision_start_to_decision_made_s": dist(
                    [secs(r["decision_started_utc"], r["decision_made_utc"]) for r in cell]
                ),
                "decision_made_to_dns_submitted_s": dist(
                    [secs(r["decision_made_utc"], r["mutation_submitted_utc"]) for r in cell]
                ),
                "dns_submitted_to_insync_observed_s": dist(
                    [
                        secs(r["mutation_submitted_utc"], r["route53_insync_observed_utc"])
                        for r in cell
                    ]
                ),
                "activation_to_first_cessation_s": dist(
                    [float(r["first_cessation_s"]) for r in cell if r["first_cessation_s"]]
                ),
                "activation_to_sustained_cessation_s": dist(
                    [
                        float(r["sustained_cessation_s"])
                        for r in cell
                        if r["sustained_cessation_s"]
                    ]
                ),
                "deletion_to_verified_control_s": dist(
                    [
                        float(r["external_control_verified_at_s"])
                        for r in cell
                        if r["external_control_verified_at_s"]
                    ]
                ),
                "deletion_to_acquisition_s": dist(
                    [float(r["acquisition_offset_s"]) for r in cell if r["acquisition_offset_s"]]
                ),
            }
    (HERE / "stage-latencies.json").write_text(
        json.dumps(out, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(out, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
