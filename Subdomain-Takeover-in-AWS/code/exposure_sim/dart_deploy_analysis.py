"""Aggregate deployed-DART episodes into a deletion-to-reclaim latency table.

Reads ``results/aws/<trial>/episode.csv`` for the campaign trials and reports the
end-to-end latency of the deployed event-driven controller, measured from the
DeleteBucket CloudTrail ``eventTime`` to the responder's reclaim timestamp. It
is deletion-to-reclaim, not isolated detection: it includes CloudTrail ->
EventBridge delivery, workflow start and the reclaim call (stage breakdown:
revision experiment E6).
Pure and offline.
"""

from __future__ import annotations

import argparse
import csv
from dataclasses import fields
from pathlib import Path

from .dart import quantile
from .experiment_records import EpisodeRecord
from .s3_resource_pilot import DEFAULT_RESULTS_DIR

EPISODE_PREFIX = "deploy-e"
OUTPUT_DIR = DEFAULT_RESULTS_DIR.parent


def collect_rows(results_dir: Path, prefix: str = EPISODE_PREFIX) -> list[dict[str, str]]:
    rows: list[dict[str, str]] = []
    for path in sorted(results_dir.glob(f"{prefix}*/episode.csv")):
        with path.open(encoding="utf-8") as stream:
            rows.extend(csv.DictReader(stream))
    return rows


def detection_latencies(rows: list[dict[str, str]]) -> list[float]:
    values: list[float] = []
    for row in rows:
        raw = row.get("detection_latency_s", "")
        if raw in ("", "None", None):
            continue
        try:
            values.append(float(raw))
        except ValueError:
            continue
    return values


def summarize(rows: list[dict[str, str]]) -> dict[str, float | int | None]:
    latencies = detection_latencies(rows)
    return {
        "n": len(rows),
        "reclaim_observed": sum(1 for r in rows if r.get("status") == "reclaim_observed"),
        "min_s": min(latencies) if latencies else None,
        "median_s": quantile(latencies, 50.0) if latencies else None,
        "p95_s": quantile(latencies, 95.0) if latencies else None,
        "max_s": max(latencies) if latencies else None,
    }


def write_episodes_csv(path: Path, rows: list[dict[str, str]]) -> None:
    columns = [item.name for item in fields(EpisodeRecord)]
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)


def _fmt(value: float | int | None) -> str:
    if value is None:
        return "-"
    if isinstance(value, int):
        return str(value)
    return f"{value:.1f}"


def write_manuscript_table(path: Path, rows: list[dict[str, str]],
                           region: str = "us-east-1") -> None:
    stats = summarize(rows)
    n = stats["n"]
    lines = [
        f"Deployed event-driven DART controller -- deletion-to-reclaim latency "
        f"(seconds, from the DeleteBucket CloudTrail eventTime), {region}, n={n}:",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Episodes | {_fmt(stats['n'])} |",
        f"| Reclaim observed | {_fmt(stats['reclaim_observed'])} / {_fmt(stats['n'])} |",
        f"| Deletion-to-reclaim min (s) | {_fmt(stats['min_s'])} |",
        f"| Deletion-to-reclaim median (s) | {_fmt(stats['median_s'])} |",
        f"| Deletion-to-reclaim p95 (s) | {_fmt(stats['p95_s'])} |",
        f"| Deletion-to-reclaim max (s) | {_fmt(stats['max_s'])} |",
        "",
        "This is not isolated detection latency: it spans CloudTrail -> EventBridge "
        "delivery, workflow start and the reclaim call, and is dominated by event "
        "delivery; the owner reclaim itself is sub-second (Experiments 1-3, latency "
        "decomposition). Per-stage timings are in revision experiment E6. This is "
        "the deployed responder's exposure window from delete to automated re-secure.",
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_detection_plot(path: Path, rows: list[dict[str, str]]) -> bool:
    latencies = detection_latencies(rows)
    if not latencies:
        return False
    try:
        import matplotlib

        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:  # noqa: BLE001 - plotting is an optional artifact
        return False
    figure, axis = plt.subplots(figsize=(7, 3.5))
    order = sorted(range(len(latencies)), key=lambda i: latencies[i])
    axis.bar(range(len(latencies)), [latencies[i] for i in order], color="#3366aa")
    axis.set_xlabel("episode (sorted by latency)")
    axis.set_ylabel("deletion-to-reclaim (s)")
    axis.set_title("Deployed DART controller: deletion-to-reclaim latency")
    figure.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=120)
    plt.close(figure)
    return True


def generate_outputs(results_dir: Path, output_dir: Path,
                     prefix: str = EPISODE_PREFIX, region: str = "us-east-1") -> int:
    rows = collect_rows(results_dir, prefix)
    write_episodes_csv(output_dir / "dart-deploy-episodes.csv", rows)
    write_manuscript_table(output_dir / "dart-deploy-table.md", rows, region)
    write_detection_plot(output_dir / "dart-deploy-detection.png", rows)
    return sum(1 for r in rows if r.get("status") == "reclaim_observed")


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--output-dir", type=Path, default=OUTPUT_DIR)
    argument_parser.add_argument("--prefix", default=EPISODE_PREFIX)
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    observed = generate_outputs(arguments.results_dir, arguments.output_dir, arguments.prefix)
    print(f"reclaim_observed={observed}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
