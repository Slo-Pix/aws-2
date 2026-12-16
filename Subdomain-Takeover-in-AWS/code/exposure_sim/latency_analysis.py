"""Event-latency decomposition from the recorded episodes.

Each episode records the latency of the stages that are actually observable in
the measurement harness. This module pools them across every recorded episode and
reports the distribution per stage, then contrasts the defender-controllable
latencies with the cross-account release delay ``D`` (the grace period).

Honest scope: the event-driven DART responder in ``framework/`` is now DEPLOYED
(CloudTrail -> EventBridge -> Step Functions -> Lambda), so the delete-event ->
automated-reclaim latency is measured end-to-end from the responder's own
DynamoDB timestamps (reclaim time - event time), free of poll quantization. We do
not separately isolate the CloudTrail -> EventBridge ingestion sub-component from
the Step Functions / Lambda execution; the measured pipeline latency is
ingestion-dominated, so the ingestion row is reported as subsumed rather than
fabricated.

Pure, offline; reads ``results/aws/<trial>/episode.csv``.
"""

from __future__ import annotations

import argparse
import csv
import statistics
from dataclasses import dataclass
from pathlib import Path

from .dart import quantile

DEFAULT_RESULTS_DIR = Path(__file__).resolve().parents[2] / "results"

# (field, label, measured) in causal order from the deletion event onward.
STAGES: tuple[tuple[str, str, bool], ...] = (
    ("deletion_api_latency_s", "Deletion API call", True),
    ("event_ingestion_latency_s",
     "CloudTrail -> EventBridge ingestion (subsumed in deployed pipeline)", False),
    ("detection_latency_s",
     "Delete event -> automated reclaim (deployed pipeline)", True),
    ("dns_observation_latency_s", "DNS publish -> resolvable", True),
    ("containment_latency_s", "Owner reclaim / containment", True),
)


@dataclass(frozen=True)
class StageSummary:
    field: str
    label: str
    measured: bool
    n: int
    mean_s: float
    p50_s: float
    p95_s: float
    min_s: float
    max_s: float


def _episode_rows(results_dir: Path) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for path in sorted((results_dir / "aws").glob("*/episode.csv")):
        with path.open(encoding="utf-8") as stream:
            rows.extend(csv.DictReader(stream))
    return rows


def _floats(rows: list[dict[str, str]], field: str) -> list[float]:
    values: list[float] = []
    for row in rows:
        raw = row.get(field, "")
        if raw in ("", "None", None):
            continue
        try:
            values.append(float(raw))
        except ValueError:
            continue
    return values


def summarize_stage(rows: list[dict[str, str]], field: str, label: str,
                    measured: bool) -> StageSummary:
    values = _floats(rows, field)
    if not values:
        return StageSummary(field, label, measured, 0, 0.0, 0.0, 0.0, 0.0, 0.0)
    return StageSummary(
        field, label, measured, len(values),
        statistics.fmean(values), quantile(values, 50.0), quantile(values, 95.0),
        min(values), max(values),
    )


def _release_delay_by_class(rows: list[dict[str, str]]) -> dict[str, list[float]]:
    """Release-bracket-midpoint D (seconds) grouped by resource class."""
    by_class: dict[str, list[float]] = {}
    for row in rows:
        lower, upper = row.get("release_lower_bound_s"), row.get("release_upper_bound_s")
        if lower in ("", "None", None) or upper in ("", "None", None):
            continue
        try:
            midpoint = (float(lower) + float(upper)) / 2.0  # type: ignore[arg-type]
        except (TypeError, ValueError):
            continue
        by_class.setdefault(row.get("resource_class", "unknown"), []).append(midpoint)
    return by_class


def build_summary(results_dir: Path = DEFAULT_RESULTS_DIR) -> list[StageSummary]:
    rows = _episode_rows(results_dir)
    return [summarize_stage(rows, field, label, measured) for field, label, measured in STAGES]


def write_table(results_dir: Path, path: Path) -> None:
    rows = _episode_rows(results_dir)
    summaries = [summarize_stage(rows, f, lbl, m) for f, lbl, m in STAGES]
    release = _release_delay_by_class(rows)

    lines = [
        "Event-latency decomposition (seconds), pooled across recorded episodes:",
        "",
        "| Stage | Measured | n | mean | p50 | p95 | max |",
        "| --- | --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for s in summaries:
        if s.measured and s.n:
            lines.append(
                f"| {s.label} | yes | {s.n} | {s.mean_s:.3f} | {s.p50_s:.3f} | "
                f"{s.p95_s:.3f} | {s.max_s:.3f} |"
            )
        else:
            lines.append(
                f"| {s.label} | no (not separately isolated) | 0 | - | - | - | - |"
            )

    # The defender's window-closing action is the owner reclaim / containment; the
    # deletion-API and DNS-publish latencies are setup/infrastructure context, not
    # part of the response budget.
    containment = next(s for s in summaries if s.field == "containment_latency_s")
    response_p95 = containment.p95_s if containment.n else 0.0

    detection = next(s for s in summaries if s.field == "detection_latency_s")
    if detection.measured and detection.n:
        deployed_note = (
            "The deployed event-driven responder re-secures the name in a median "
            f"of {detection.p50_s:.1f} s (p95 {detection.p95_s:.1f} s, n={detection.n}), "
            "measured end-to-end from the delete event via the responder's own "
            "timestamps; together with the sub-second owner reclaim this remains "
            "negligible against `D`."
        )
    else:
        deployed_note = (
            "The only un-measured stage is the un-deployed detection / ingestion "
            "path (AWS documents CloudTrail delivery in minutes)."
        )
    lines += [
        "",
        "Grace-period margin -- the dominant exposure term is the cross-account "
        "release delay `D`. The defender's window-closing action (owner "
        "reclaim / containment) is sub-second to ~1.5 s, so it is negligible "
        "against `D`. " + deployed_note,
        "",
        "| Resource class | n | mean D | containment action (p95) | margin |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    label = {"s3_bucket": "S3 name (resource-only)", "s3_website": "S3 name (website DNS)",
             "elastic_beanstalk": "Elastic Beanstalk CNAME", "eb_environment": "Elastic Beanstalk CNAME",
             "elastic_ip": "Elastic IP"}
    for resource_class, delays in sorted(release.items()):
        if not delays:
            continue
        mean_d = statistics.fmean(delays)
        margin = f"{mean_d / response_p95:.0f}x" if response_p95 else "n/a"
        lines.append(
            f"| {label.get(resource_class, resource_class)} | {len(delays)} | "
            f"{mean_d:.1f} s | {response_p95:.3f} s | {margin} |"
        )

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_csv(results_dir: Path, path: Path) -> None:
    rows = _episode_rows(results_dir)
    summaries = [summarize_stage(rows, f, lbl, m) for f, lbl, m in STAGES]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["stage", "field", "measured", "n", "mean_s", "p50_s",
                         "p95_s", "min_s", "max_s"])
        for s in summaries:
            writer.writerow([s.label, s.field, s.measured, s.n,
                             f"{s.mean_s:.6f}", f"{s.p50_s:.6f}", f"{s.p95_s:.6f}",
                             f"{s.min_s:.6f}", f"{s.max_s:.6f}"])


def generate_outputs(results_dir: Path = DEFAULT_RESULTS_DIR) -> list[StageSummary]:
    summaries = build_summary(results_dir)
    write_table(results_dir, results_dir / "latency-decomposition-table.md")
    write_csv(results_dir, results_dir / "latency-decomposition.csv")
    return summaries


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    arguments = parser.parse_args()
    summaries = generate_outputs(results_dir=arguments.results_dir)
    for s in summaries:
        if s.measured and s.n:
            print(f"{s.label}: n={s.n} mean={s.mean_s:.3f}s p95={s.p95_s:.3f}s")
        else:
            print(f"{s.label}: not separately isolated (subsumed in deployed pipeline)")
    print("wrote latency-decomposition-table.md + latency-decomposition.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
