"""Offline E5 validation against held-out E4 confirmatory outcomes.

Use empirical release brackets, not fitted Gaussian delays. Enumerate the
product of the independently measured marginals; bootstrap those marginals
for sampling uncertainty. E4 outcomes never tune simulator inputs.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import itertools
import json
import math
import platform
import random
import subprocess
from collections import Counter
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from .dart import quantile, simulate_policy
from .e4_policies import POLICIES, Schedule, schedule_for
from .s3_release_analysis import wilson_interval

MODEL_VERSION = "e5-empirical-product-v2"
E1_EB = "e1/eb-20261027T064926Z/trials.csv"
E1_S3 = "e1/s3-20261027-run02/trials.csv"
E2 = "e2/eb-20261027T164400Z/trials.csv"
E3 = "e3/e3-use1-20261028/trials.csv"
E4 = "e4/e4-use1-20261028"
SCENARIOS = (
    "midpoint",
    "lower_endpoints",
    "upper_endpoints",
    "owner_immediate_assumption",
    "event_plus_15s_assumption",
)
VALID_STATUSES = {"takeover", "permanent_takeover", "defender_secured", "no_release"}


def nonnegative(value: object, context: str) -> float:
    if not isinstance(value, str | int | float):
        raise ValueError(f"{context}: missing or non-numeric value")
    number = float(value)
    if not math.isfinite(number) or number < 0:
        raise ValueError(f"{context}: must be finite and non-negative")
    return number


@dataclass(frozen=True)
class Sample:
    service: str
    quantity: str
    sample_id: str
    source: str
    lower_s: float
    upper_s: float | None
    censoring: str

    def __post_init__(self) -> None:
        nonnegative(self.lower_s, self.sample_id)
        if self.upper_s is not None:
            nonnegative(self.upper_s, self.sample_id)
            if self.upper_s < self.lower_s:
                raise ValueError(f"{self.sample_id}: reversed release bracket")

    def value(self, scenario: str, horizon_s: float) -> float:
        if scenario not in SCENARIOS:
            raise ValueError(f"unknown scenario: {scenario}")
        if self.upper_s is None:
            if self.lower_s <= horizon_s:
                raise ValueError(
                    "right-censoring does not establish no in-horizon release"
                )
            return self.lower_s  # Beyond horizon; NOT an estimated release time.
        if self.quantity == "D_owner" and scenario == "owner_immediate_assumption":
            return 0.0
        if self.quantity == "E":
            extra = 15.0 if scenario == "event_plus_15s_assumption" else 0.0
            return self.lower_s + extra
        if scenario == "lower_endpoints":
            return self.lower_s
        if scenario == "upper_endpoints":
            return self.upper_s
        return (self.lower_s + self.upper_s) / 2.0


@dataclass
class Evidence:
    root: Path
    hashes: dict[str, str] = field(default_factory=dict)

    def text(self, relative: str) -> str:
        data = (self.root / relative).read_bytes()
        self.hashes[relative] = hashlib.sha256(data).hexdigest()
        return data.decode("utf-8")

    def rows(self, relative: str) -> list[dict[str, str]]:
        return list(csv.DictReader(self.text(relative).splitlines()))

    def payload(self, relative: str) -> Any:
        return json.loads(self.text(relative))


def bracket_samples(
    rows: list[dict[str, str]],
    source: str,
    service: str,
    quantity: str,
    lower_key: str,
    upper_key: str,
) -> list[Sample]:
    if not rows:
        raise ValueError(f"{source}: no eligible measurements")
    return [
        Sample(
            service,
            quantity,
            row.get("trial_id", row.get("index", row.get("bucket", ""))),
            source,
            nonnegative(row[lower_key], f"{source}/{lower_key}"),
            nonnegative(row[upper_key], f"{source}/{upper_key}"),
            "left" if row.get(lower_key) == "0.0" else "interval",
        )
        for row in rows
    ]


def load_samples(evidence: Evidence) -> list[Sample]:
    samples = bracket_samples(
        evidence.rows(E1_EB),
        E1_EB,
        "eb",
        "D_owner",
        "eligibility_lower_s",
        "eligibility_upper_s",
    )
    samples += bracket_samples(
        [
            r
            for r in evidence.rows(E1_S3)
            if r["region"] == "us-east-1"
            and r["label"] == "confirmatory"
            and r["status"] == "success"
        ],
        E1_S3,
        "s3",
        "D_owner",
        "eligibility_lower_s",
        "eligibility_upper_s",
    )
    e3_rows = evidence.rows(E3)
    if any(r["status"] != "content_control_verified" for r in e3_rows):
        raise ValueError(
            "E3 contains unverified/censored episodes; review input selection"
        )
    samples += bracket_samples(
        e3_rows,
        E3,
        "eb",
        "D_cross",
        "release_lower_bound_s",
        "release_upper_bound_s",
    )
    for row in evidence.rows(E2):
        value = nonnegative(row["deletion_to_execution_start_s"], E2)
        samples.append(Sample("eb", "E", row["index"], E2, value, value, "observed"))
    calibration = f"{E4}/calibration/s3-dcross-long.json"
    for row in evidence.payload(calibration):
        if row["acquired"] or row["acquired_offset_s"] is not None:
            raise ValueError(
                "S3 calibration changed: finite release needs explicit analysis"
            )
        if not row["attempts"] or any(
            a["error"] != "OperationAborted" for a in row["attempts"]
        ):
            raise ValueError("S3 calibration contains non-reservation errors")
        last_fail = nonnegative(row["last_fail_offset_s"], calibration)
        if last_fail != max(
            nonnegative(a["offset_s"], calibration) for a in row["attempts"]
        ):
            raise ValueError(
                "S3 calibration last-failure offset disagrees with raw probes"
            )
        samples.append(
            Sample(
                "s3",
                "D_cross",
                str(row["trial"]),
                calibration,
                last_fail,
                None,
                "right",
            )
        )
    for row in evidence.rows(f"{E4}/trials.csv"):
        if row["trial_id"].startswith("canary-s3-"):
            value = nonnegative(row["event_ingestion_latency_s"], row["trial_id"])
            samples.append(
                Sample(
                    "s3",
                    "E",
                    row["trial_id"],
                    f"{E4}/trials.csv",
                    value,
                    value,
                    "observed",
                )
            )
    for service, quantity in itertools.product(
        ("eb", "s3"), ("D_owner", "D_cross", "E")
    ):
        if not any(s.service == service and s.quantity == quantity for s in samples):
            raise ValueError(f"no samples for {service}/{quantity}")
    return samples


def schedule_times(schedule: Schedule, horizon_s: float) -> list[float]:
    return [
        (schedule.start_offset_seconds + i * schedule.delta_seconds) / 60.0
        for i in range(schedule.max_attempts)
        if schedule.start_offset_seconds + i * schedule.delta_seconds <= horizon_s
    ]


@dataclass(frozen=True)
class Prediction:
    service: str
    policy: str
    scenario: str
    product_episodes: int
    takeover_rate: float
    permanent_takeover_rate: float
    input_bootstrap95_lower: float | None
    input_bootstrap95_upper: float | None


def predict(
    samples: list[Sample],
    schedule: Schedule,
    service: str,
    scenario: str,
    horizon_s: float,
    interval_s: float,
    bootstrap_replicates: int,
    seed: int,
) -> Prediction:
    if bootstrap_replicates < 0 or bootstrap_replicates == 1:
        raise ValueError("bootstrap_replicates must be 0 or >= 2")
    dimensions = [
        [
            s.value(scenario, horizon_s) / 60.0
            for s in samples
            if s.service == service and s.quantity == quantity
        ]
        for quantity in ("D_owner", "D_cross", "E")
    ]
    if any(not values for values in dimensions):
        raise ValueError(f"missing empirical marginal for {service}")
    sizes = [len(values) for values in dimensions]
    denominator = math.prod(sizes)
    times = schedule_times(schedule, horizon_s)
    taken_indices: list[tuple[int, int, int]] = []
    for i, j, k in itertools.product(*(range(n) for n in sizes)):
        outcome = simulate_policy(
            dimensions[1][j],
            times,
            interval_s / 60.0,
            horizon_s / 60.0,
            owner_delay_min=dimensions[0][i],
            event_latency_min=dimensions[2][k],
        )
        if outcome.taken:
            taken_indices.append((i, j, k))
    rate = len(taken_indices) / denominator
    bootstrap: list[float] = []
    rng = random.Random(seed)
    for _ in range(bootstrap_replicates):
        if rate in (0.0, 1.0):
            bootstrap.append(rate)
            continue
        weights = [Counter(rng.randrange(n) for _ in range(n)) for n in sizes]
        bootstrap.append(
            sum(
                weights[0][i] * weights[1][j] * weights[2][k]
                for i, j, k in taken_indices
            )
            / denominator
        )
    return Prediction(
        service,
        schedule.policy,
        scenario,
        denominator,
        rate,
        rate,
        quantile(bootstrap, 2.5) if bootstrap else None,
        quantile(bootstrap, 97.5) if bootstrap else None,
    )


def is_canary(trial_id: str) -> bool:
    return trial_id.startswith("canary-") or trial_id.endswith("-canary")


def select_reported_trials(
    records: list[dict[str, str]], accounting: dict[str, Any]
) -> list[dict[str, str]]:
    ids = {r["trial_id"] for r in records}
    if len(ids) != len(records):
        raise ValueError("duplicate E4 trial id")
    if any(
        r["status"] not in VALID_STATUSES | {"invalid", "ambiguous"} for r in records
    ):
        raise ValueError("unknown E4 outcome status")
    groups = [
        accounting[key]
        for key in (
            "reported_confirmatory_trials",
            "canaries_excluded",
            "superseded_original_adaptive_eb",
        )
    ]
    flattened = [tid for group in groups for tid in group]
    if (
        len(flattened) != len(set(flattened))
        or set(flattened) != ids
        or accounting["unaccounted_trials"]
    ):
        raise ValueError("E4 trial accounting must be disjoint and exhaustive")
    if accounting["reported_confirmatory_count"] != len(groups[0]):
        raise ValueError("E4 reported trial count disagrees with selection")
    if accounting["canaries_excluded_count"] != len(groups[1]):
        raise ValueError("E4 canary count disagrees with selection")
    if {tid for tid in ids if is_canary(tid)} != set(groups[1]):
        raise ValueError("E4 canary selection disagrees with trial identifiers")
    for status, key in (
        ("ambiguous", "ambiguous_trials"),
        ("invalid", "invalid_trials"),
    ):
        if {r["trial_id"] for r in records if r["status"] == status} != set(
            accounting[key]
        ):
            raise ValueError(f"E4 {status} accounting disagrees with trial outcomes")
    reported = set(groups[0])
    return [r for r in records if r["trial_id"] in reported]


def compare_cell(
    prediction: Prediction,
    records: list[dict[str, str]],
    expected_n: int,
) -> dict[str, Any]:
    confirmatory = [r for r in records if not is_canary(r["trial_id"])]
    if any(
        r["status"] not in VALID_STATUSES | {"invalid", "ambiguous"}
        for r in confirmatory
    ):
        raise ValueError("unknown E4 outcome status")
    valid = [r for r in confirmatory if r["status"] in VALID_STATUSES]
    if len({r["trial_id"] for r in records}) != len(records):
        raise ValueError("duplicate E4 trial id")
    n = len(valid)
    if len(confirmatory) > expected_n:
        raise ValueError("E4 cell exceeds its declared confirmatory sample size")
    result: dict[str, Any] = {
        "service": prediction.service,
        "policy": prediction.policy,
        "confirmatory_attempted": len(confirmatory),
        "valid": n,
        "invalid": sum(r["status"] == "invalid" for r in confirmatory),
        "ambiguous": sum(r["status"] == "ambiguous" for r in confirmatory),
        "excluded_canaries": len(records) - len(confirmatory),
        "coverage": "complete" if n == expected_n else "incomplete",
        "simulated_takeover_rate": prediction.takeover_rate,
        "simulated_permanent_takeover_rate": prediction.permanent_takeover_rate,
        "input_bootstrap95": [
            prediction.input_bootstrap95_lower,
            prediction.input_bootstrap95_upper,
        ],
    }
    for metric, statuses in (
        ("takeover", {"takeover", "permanent_takeover"}),
        ("permanent_takeover", {"permanent_takeover"}),
    ):
        count = sum(r["status"] in statuses for r in valid)
        interval = list(wilson_interval(count, n)) if n else None
        result[f"live_{metric}"] = count
        result[f"live_{metric}_rate"] = count / n if n else None
        result[f"live_{metric}_wilson95"] = interval
        predicted_rate = (
            prediction.takeover_rate
            if metric == "takeover"
            else prediction.permanent_takeover_rate
        )
        result[f"{metric}_agrees"] = (
            interval[0] - 1e-12 <= predicted_rate <= interval[1] + 1e-12
            if interval is not None and n >= expected_n
            else None
        )
    return result


def ownership_anomalies(evidence: Evidence, rows: list[dict[str, str]]) -> list[dict]:
    anomalies = []
    for row in rows:
        if is_canary(row["trial_id"]):
            continue
        source = f"{E4}/raw/{row['trial_id']}/api-events.jsonl"
        events = [json.loads(line) for line in evidence.text(source).splitlines()]
        checks = [e for e in events if e["event_type"] == "ownership"]
        if len(checks) != 1:
            raise ValueError(f"{source}: expected one final ownership check")
        details = checks[0]["details"]
        if details["owner_holds"] and details["attacker_holds"]:
            anomalies.append(
                {
                    "trial_id": row["trial_id"],
                    "source": source,
                    "issue": "both_accounts_reported_holding",
                    "reported_status": row["status"],
                }
            )
    return anomalies


def write_csv(path: Path, rows: list[dict[str, Any]]) -> None:
    if not rows:
        raise ValueError(f"{path}: refusing to write empty results")
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def run_validation(
    results_root: Path,
    output_dir: Path,
    bootstrap_replicates: int = 1000,
    seed: int = 20261028,
) -> dict[str, Any]:
    if bootstrap_replicates < 2:
        raise ValueError("validation requires at least two input bootstrap replicates")
    evidence = Evidence(results_root)
    config = evidence.payload(f"{E4}/configuration.json")
    timing = evidence.payload(f"{E4}/timing-inputs.json")
    live_summary = evidence.payload(f"{E4}/summary.json")
    samples = load_samples(evidence)
    records = evidence.rows(f"{E4}/trials.csv")
    accounting = live_summary["accounting"]
    selected = select_reported_trials(records, accounting)
    horizon = nonnegative(config["observation_horizon_s"], "horizon")
    interval = nonnegative(config["attempt_interval_s"], "attacker interval")
    if horizon <= 0 or interval <= 0 or config["region"] != "us-east-1":
        raise ValueError("E5 requires positive timing and the measured us-east-1 scope")
    predictions: list[Prediction] = []
    comparisons: list[dict[str, Any]] = []
    for service, policy in itertools.product(("eb", "s3"), POLICIES):
        schedule = schedule_for(policy, service, timing, horizon)
        cell_id = f"e4-{service}-{policy}-{config['region']}"
        cell_rows = [r for r in selected if r["cell_id"] == cell_id]
        for row in cell_rows:
            if (
                float(row["observation_horizon_s"]) != horizon
                or float(row["attempt_interval_s"]) != interval
            ):
                raise ValueError(f"{cell_id}: inconsistent live timing")
            raw = evidence.payload(f"{E4}/raw/{row['trial_id']}/result.json")
            if raw["schedule"] != schedule.as_record():
                raise ValueError(f"{row['trial_id']}: frozen/live schedule mismatch")
        for scenario in SCENARIOS:
            prediction = predict(
                samples,
                schedule,
                service,
                scenario,
                horizon,
                interval,
                bootstrap_replicates if scenario == "midpoint" else 0,
                seed,
            )
            predictions.append(prediction)
            if scenario != "midpoint":
                continue
            comparison = compare_cell(
                prediction, cell_rows, config["episodes_per_cell"]
            )
            comparison["excluded_canaries"] = sum(
                r["cell_id"] == cell_id and is_canary(r["trial_id"]) for r in records
            )
            comparison["excluded_superseded"] = sum(
                r["cell_id"] == cell_id
                and r["trial_id"] in accounting["superseded_original_adaptive_eb"]
                for r in records
            )
            reported = live_summary["cells"].get(cell_id)
            if reported is not None:
                for key in (
                    "valid",
                    "takeover",
                    "permanent_takeover",
                    "invalid",
                    "ambiguous",
                ):
                    computed = comparison[
                        key
                        if key in ("valid", "invalid", "ambiguous")
                        else f"live_{key}"
                    ]
                    if computed != reported[key]:
                        raise ValueError(
                            f"{cell_id}: raw CSV/summary mismatch for {key}"
                        )
            elif comparison["valid"]:
                raise ValueError(f"{cell_id}: missing live summary")
            comparisons.append(comparison)
    if sum(c["confirmatory_attempted"] for c in comparisons) != len(selected):
        raise ValueError("selected E4 trial belongs to an unknown cell")
    all_anomalies = ownership_anomalies(evidence, records)
    selected_ids = {r["trial_id"] for r in selected}
    anomalies = [a for a in all_anomalies if a["trial_id"] in selected_ids]
    historical_anomalies = [
        a for a in all_anomalies if a["trial_id"] not in selected_ids
    ]
    evaluated = [c for c in comparisons if c["coverage"] == "complete"]
    agreements = sum(
        bool(c[f"{metric}_agrees"])
        for c in evaluated
        for metric in ("takeover", "permanent_takeover")
    )
    summary = {
        "model_version": MODEL_VERSION,
        "status": (
            "analysis_complete_with_documented_limitations"
            if not anomalies and len(evaluated) == len(comparisons)
            else "analysis_complete_with_evidence_gaps"
        ),
        "horizon_s": horizon,
        "attacker_interval_s": interval,
        "bootstrap_replicates": bootstrap_replicates,
        "seed": seed,
        "complete_live_cells": len(evaluated),
        "planned_live_cells": len(comparisons),
        "agreeing_rate_comparisons": agreements,
        "evaluated_rate_comparisons": 2 * len(evaluated),
        "ownership_anomalies": anomalies,
        "historical_ownership_anomalies": historical_anomalies,
        "trial_accounting": accounting,
        "comparisons": comparisons,
        "limitations": [
            "Independent marginal product; paired owner/cross release dependence "
            "unmeasured.",
            "Midpoints approximate interval-censored release; endpoint scenarios "
            "are not bounds.",
            "E is deletion-to-workflow-start, not measured action readiness; "
            "E6 remains pending.",
            "E2 EB latency comes from another account/campaign; "
            "transferability is unverified.",
            "S3 E uses five excluded canaries, not confirmatory outcomes.",
            "S3 cross delay is right-censored; no mean/p95 or release distribution "
            "estimated.",
            "S3 beyond-horizon calibration is one name, not a population-wide "
            "guarantee.",
            "Ideal fixed-phase polls and scheduled attempts omit API/state-machine "
            "overhead.",
            "Input bootstrap assumes independent episodes; no campaign/account "
            "uncertainty.",
            "Exclusive ownership persists; preventive reclaim cannot evict "
            "an attacker.",
            "Original ambiguous adaptive EB observations are retained but superseded "
            "and excluded; the reported cell uses the DNS+instance-IP rerun.",
            "Other EB cells retain acquisition-plus-prefix-uniqueness inference, "
            "not retrospective endpoint/DNS verification.",
            "Control duration is not validated: no destructive recovery/DNS-cache "
            "model.",
            "Excluded canaries never substitute for confirmatory outcomes.",
            "Post-hoc comparison; no claim of prospective preregistration or "
            "general validation.",
        ],
    }
    source_root = Path(__file__).resolve().parents[1]
    sources = {
        f"exposure_sim/{name}": hashlib.sha256(
            (source_root / "exposure_sim" / name).read_bytes()
        ).hexdigest()
        for name in (
            "e5_validation.py",
            "model.py",
            "dart.py",
            "e4_policies.py",
            "s3_release_analysis.py",
        )
    }
    repository_root = Path(__file__).resolve().parents[3]
    revision = subprocess.check_output(
        ["git", "-C", str(repository_root), "rev-parse", "HEAD"], text=True
    ).strip()
    manifest = {
        "model_version": MODEL_VERSION,
        "base_git_revision": revision,
        "python": platform.python_version(),
        "source_sha256": sources,
        "input_sha256": evidence.hashes,
        "units": "seconds in inputs/outputs; minutes passed to shared simulator",
        "uncertainty": "95% percentile bootstrap of empirical input marginals; "
        "not Monte Carlo precision or live Wilson intervals",
        "primary_estimator": "exact empirical marginal product, bracket midpoints",
        "seed": seed,
        "bootstrap_replicates": bootstrap_replicates,
    }
    output_dir.mkdir(parents=True, exist_ok=True)
    for name, payload in (("summary.json", summary), ("manifest.json", manifest)):
        (output_dir / name).write_text(
            json.dumps(payload, indent=2, sort_keys=True, allow_nan=False) + "\n",
            encoding="utf-8",
        )
    write_csv(output_dir / "input-samples.csv", [asdict(s) for s in samples])
    write_csv(output_dir / "predictions.csv", [asdict(p) for p in predictions])
    write_csv(output_dir / "comparisons.csv", comparisons)
    write_findings(output_dir, summary)
    return summary


def write_findings(output_dir: Path, summary: dict[str, Any]) -> None:
    lines = [
        "# E5 findings: offline simulator validation",
        "",
        "**Offline comparison complete; interval consistency is not "
        "general validation.**",
        "",
        f"Evaluated {summary['complete_live_cells']}/{summary['planned_live_cells']} "
        "planned live cells. Primary simulated rate falls inside the live 95% Wilson "
        f"interval in {summary['agreeing_rate_comparisons']}/"
        f"{summary['evaluated_rate_comparisons']} rate comparisons "
        "(takeover and horizon-relative permanent takeover).",
        "",
        "Predictions are SIMULATED, not new AWS measurements. Inputs use E1 owner",
        "brackets, E3 cross-account brackets, E2 workflow-start latency (EB), and",
        "E4 calibration/canary inputs (S3). E4 confirmatory outcomes are held out.",
        "Policies are the actual frozen E4 schedules, including immediate retries.",
        "The existing corrected shared simulator enforces exclusive ownership.",
        "E4's explicit trial accounting selects 80 reported trials; 11 canaries",
        "and 8 superseded original adaptive EB trials remain excluded.",
        "",
        "| Service | Policy | Live n | Predicted takeover/permanent | "
        "Input bootstrap 95% | Live takeover (95% Wilson) | "
        "Live permanent (95% Wilson) | Agreement T/P |",
        "| --- | --- | ---: | ---: | --- | --- | --- | --- |",
    ]
    for cell in summary["comparisons"]:
        lo, hi = cell["input_bootstrap95"]
        live = []
        flags = []
        for metric in ("takeover", "permanent_takeover"):
            ci = cell[f"live_{metric}_wilson95"]
            live.append(
                f"{cell[f'live_{metric}']}/{cell['valid']} ({ci[0]:.3f}-{ci[1]:.3f})"
                if ci is not None
                else "pending"
            )
            flag = cell[f"{metric}_agrees"]
            flags.append("pending" if flag is None else ("yes" if flag else "NO"))
        lines.append(
            f"| {cell['service']} | {cell['policy']} | {cell['valid']} | "
            f"{cell['simulated_takeover_rate']:.3f} | {lo:.3f}-{hi:.3f} | "
            f"{live[0]} | {live[1]} | {' / '.join(flags)} |"
        )
    incomplete = [
        cell for cell in summary["comparisons"] if cell["coverage"] != "complete"
    ]
    completion = (
        "Finish the missing E4 cells before claiming complete comparison coverage."
        if incomplete
        else "All planned E4 cells have been analyzed; no comparison cells are missing."
    )
    lines += [
        "",
        "## Interpretation",
        "",
        "Agreement is an interval-inclusion diagnostic, not proof of equivalence.",
        "The two outcomes are identical in this preventive, exclusive-ownership model;",
        "they are not independent validation tests. Small n=8 live cells "
        "have wide CIs.",
        "Bootstrap intervals quantify finite input sampling only; zero-width intervals",
        "do not mean zero model uncertainty. Endpoint and assumption sensitivities",
        "are in predictions.csv, separate from the primary comparison.",
        "",
        "No E4 result was edited or used to tune the model. In particular, do not",
        "make the model evict held names merely to match a contained-takeover label.",
        "S3 agreement is only in-horizon consistency with a censored calibration,",
        "not validation of a finite release distribution or active-policy superiority.",
        "",
        "## Ownership evidence and exclusions",
        "",
    ]
    for anomaly in summary["ownership_anomalies"]:
        lines.append(
            f"- `{anomaly['trial_id']}`: {anomaly['issue']}; E4 reports "
            f"`{anomaly['reported_status']}`. Inspect `{anomaly['source']}`; "
            "exclusive endpoint ownership/recovery is not established by this check."
        )
    if not summary["ownership_anomalies"]:
        lines.append("No dual-ownership anomalies occur in the reported trial set.")
    for anomaly in summary["historical_ownership_anomalies"]:
        lines.append(
            f"- Historical `{anomaly['trial_id']}`: "
            f"`{anomaly['reported_status']}`, superseded and excluded. "
            "Raw evidence is preserved, not reinterpreted as endpoint recovery."
        )
    lines += [
        "- The reported adaptive EB cell uses eb-adaptive-rerun-001..008: "
        "0 takeover, 0 permanent takeover, 7 secured, 1 no-release.",
        "- The other four EB cells retain their original acquisition-plus-"
        "prefix-uniqueness inference; they lack retrospective DNS verification.",
    ]
    lines += ["", "## Limitations", ""]
    lines += [f"- {limitation}" for limitation in summary["limitations"]]
    lines += [
        "",
        "## Completion and reproduction",
        "",
        completion,
        "Offline comparison coverage is distinct from general model validation.",
        "E4's historical ambiguous trial is excluded under its final accounting.",
        "Action-ready timing (E6) remains separate from this offline comparison.",
        "Re-run using the command in protocol.md after new evidence arrives.",
        "manifest.json hashes every consumed input and simulator source; "
        "input-samples.csv",
        "retains per-measurement bounds and provenance. No AWS calls or resources.",
    ]
    (output_dir / "findings.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    root = Path(__file__).resolve().parents[3] / "results"
    parser.add_argument("--results-root", type=Path, default=root)
    parser.add_argument("--output-dir", type=Path, default=root / "e5/e5-use1-20261028")
    parser.add_argument("--bootstrap-replicates", type=int, default=1000)
    parser.add_argument("--seed", type=int, default=20261028)
    args = parser.parse_args()
    summary = run_validation(
        args.results_root, args.output_dir, args.bootstrap_replicates, args.seed
    )
    print(
        json.dumps(
            {
                key: value
                for key, value in summary.items()
                if key not in ("comparisons", "limitations")
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
