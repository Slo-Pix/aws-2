"""Aggregate Elastic Beanstalk CNAME exposure episodes into paper artifacts."""

from __future__ import annotations

from pathlib import Path

from .eb_cname_pilot import REGION_CODES
from .s3_release_analysis import load_episodes, wilson_interval, write_aggregate_csv

RECLAIMABLE_STATUSES = {"release_observed", "dns_control_verified"}


def write_manuscript_table(
    path: Path, rows: list[dict[str, str]], region: str = "us-east-1"
) -> None:
    if not rows:
        raise ValueError("no episode rows")
    total = len(rows)
    observed = sum(row["status"] in RECLAIMABLE_STATUSES for row in rows)
    censored = sum(row["censored"].lower() == "true" for row in rows)
    claimed = sum(row["status"] == "dns_control_verified" for row in rows)
    cleanup_complete = sum(row["cleanup_status"] == "complete" for row in rows)
    lower, upper = wilson_interval(observed, total)
    last_reserved = [
        float(row["release_lower_bound_s"])
        for row in rows
        if row["release_lower_bound_s"]
    ]
    max_last_reserved = max(last_reserved) if last_reserved else float("nan")
    total_attempts = sum(int(row["attacker_attempts"]) for row in rows)
    content = (
        "| Endpoint | Region | n | Reclaimable observed | Censored | "
        "Reclaimable probability (95% Wilson CI) | Full cross-account claim | "
        "Last still-reserved probe | Attempts | Cleanup |\n"
        "| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |\n"
        f"| Elastic Beanstalk CNAME | {region} | {total} | {observed} | {censored} | "
        f"{observed / total:.3f} ({lower:.3f}-{upper:.3f}) | {claimed} | "
        f"{max_last_reserved:.3f} s | {total_attempts} | "
        f"{cleanup_complete}/{total} complete |\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def plot_release_intervals(path: Path, rows: list[dict[str, str]]) -> None:
    """Plot each episode's reserved/reclaimable bracket with censoring arrows."""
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
    axis.set_xlabel("Minutes after victim environment termination")
    axis.set_ylabel("Independent episode")
    title = "Elastic Beanstalk CNAME release observations"
    if any(not row["release_upper_bound_s"] for row in ordered):
        title += " (arrows denote censoring)"
    axis.set_title(title)
    axis.grid(axis="x", color="#d9d9d9", linewidth=0.8)
    figure.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=200)
    plt.close(figure)


def generate_outputs(
    results_dir: Path, output_dir: Path, prefix: str, region: str = "us-east-1"
) -> int:
    rows = load_episodes(results_dir, prefix)
    suffix = "" if region == "us-east-1" else f"-{REGION_CODES[region]}"
    write_aggregate_csv(output_dir / f"experiment-4{suffix}-episodes.csv", rows)
    write_manuscript_table(output_dir / f"experiment-4{suffix}-table.md", rows, region)
    plot_release_intervals(
        output_dir / f"experiment-4{suffix}-release-intervals.png", rows
    )
    return len(rows)
