"""Aggregate S3 release episodes into publication-ready tables and graphs."""

from __future__ import annotations

import csv
import math
from pathlib import Path


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
    """Return the Wilson score interval for a binomial proportion."""
    if total <= 0:
        raise ValueError("total must be positive")
    proportion = successes / total
    denominator = 1 + z**2 / total
    centre = (proportion + z**2 / (2 * total)) / denominator
    margin = (
        z
        * math.sqrt(
            proportion * (1 - proportion) / total + z**2 / (4 * total**2)
        )
        / denominator
    )
    return max(0.0, centre - margin), min(1.0, centre + margin)


def load_episodes(results_dir: Path, trial_prefix: str) -> list[dict[str, str]]:
    """Load one summary row per matching trial in stable trial-ID order."""
    rows: list[dict[str, str]] = []
    for path in sorted(results_dir.glob(f"{trial_prefix}*/episode.csv")):
        with path.open(encoding="utf-8", newline="") as stream:
            records = list(csv.DictReader(stream))
        if len(records) != 1:
            raise ValueError(f"expected one episode row in {path}")
        rows.append(records[0])
    return rows


def write_aggregate_csv(path: Path, rows: list[dict[str, str]]) -> None:
    if not rows:
        raise ValueError("no episode rows")
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def write_manuscript_table(path: Path, rows: list[dict[str, str]]) -> None:
    """Write the compact aggregate result table used by the paper draft."""
    total = len(rows)
    reclaimed = sum(row["status"] == "attacker_reclaimed" for row in rows)
    censored = sum(row["censored"].lower() == "true" for row in rows)
    cleanup_complete = sum(row["cleanup_status"] == "complete" for row in rows)
    lower, upper = wilson_interval(reclaimed, total)
    last_failures = [
        float(row["release_lower_bound_s"])
        for row in rows
        if row["release_lower_bound_s"]
    ]
    max_last_failure = max(last_failures) if last_failures else float("nan")
    total_attempts = sum(int(row["attacker_attempts"]) for row in rows)
    content = (
        "| Endpoint | Region | n | Reclaimed | Censored | Takeover probability "
        "(95% Wilson CI) | Latest failed claim | Attempts | Cleanup |\n"
        "| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- |\n"
        f"| S3 bucket name, resource-only | us-east-1 | {total} | {reclaimed} | "
        f"{censored} | {reclaimed / total:.3f} ({lower:.3f}-{upper:.3f}) | "
        f"{max_last_failure:.3f} s | {total_attempts} | "
        f"{cleanup_complete}/{total} complete |\n"
    )
    path.write_text(content, encoding="utf-8")


def plot_release_intervals(path: Path, rows: list[dict[str, str]]) -> None:
    """Plot observed release brackets and explicit right-censoring arrows."""
    import matplotlib.pyplot as plt

    if not rows:
        raise ValueError("no episode rows")
    ordered = sorted(rows, key=lambda row: row["trial_id"])
    figure, axis = plt.subplots(figsize=(9, 6))
    for index, row in enumerate(ordered, start=1):
        lower = float(row["release_lower_bound_s"] or 0.0) / 60.0
        upper_text = row["release_upper_bound_s"]
        if upper_text:
            upper = float(upper_text) / 60.0
            axis.hlines(index, lower, upper, color="#087e8b", linewidth=3)
            axis.plot([lower, upper], [index, index], "o", color="#087e8b")
        else:
            horizon = float(row["observation_horizon_s"]) / 60.0
            axis.hlines(index, lower, horizon, color="#c44536", linewidth=3)
            axis.annotate(
                "",
                xy=(horizon + 0.35, index),
                xytext=(horizon, index),
                arrowprops={"arrowstyle": "->", "color": "#c44536", "lw": 2},
            )
    axis.set_yticks(range(1, len(ordered) + 1))
    axis.set_yticklabels([row["trial_id"] for row in ordered], fontsize=8)
    axis.set_xlabel("Minutes after successful victim deletion")
    axis.set_ylabel("Independent episode")
    title = "S3 bucket-name release observations"
    if any(not row["release_upper_bound_s"] for row in ordered):
        title += " (arrows denote censoring)"
    axis.set_title(title)
    axis.grid(axis="x", color="#d9d9d9", linewidth=0.8)
    figure.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=200)
    plt.close(figure)


def generate_outputs(results_dir: Path, output_dir: Path, prefix: str) -> int:
    rows = load_episodes(results_dir, prefix)
    write_aggregate_csv(output_dir / "experiment-1-episodes.csv", rows)
    write_manuscript_table(output_dir / "experiment-1-table.md", rows)
    plot_release_intervals(output_dir / "experiment-1-release-intervals.png", rows)
    return len(rows)