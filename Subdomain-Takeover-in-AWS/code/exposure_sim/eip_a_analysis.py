"""Aggregate Elastic IP dangling-A reacquisition episodes into paper artifacts.

Elastic IP reacquisition is probabilistic, so the manuscript output is not a
release-time interval but a bound on the per-draw reacquisition probability.
When no episode reacquires its released address, the pooled draws give a
rule-of-three 95% upper bound (``3 / draws``) on that probability.
"""

from __future__ import annotations

import json
from pathlib import Path

from .s3_release_analysis import load_episodes, wilson_interval, write_aggregate_csv

REACQUIRED_STATUSES = {"reacquired"}


def draw_statistics(results_dir: Path, prefix: str) -> dict[str, int]:
    """Pooled distinct drawn IPs and total draws from the raw event logs."""
    distinct: set[str] = set()
    total_draws = 0
    for episode_dir in sorted(results_dir.glob(f"{prefix}*")):
        event_path = episode_dir / "events.jsonl"
        if not event_path.exists():
            continue
        for line in event_path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            if event.get("event_type") != "reclaim_attempt":
                continue
            total_draws += 1
            drawn_ip = event.get("details", {}).get("drawn_ip")
            if drawn_ip:
                distinct.add(str(drawn_ip))
    return {"total_draws": total_draws, "distinct_ips": len(distinct)}


def reacquisition_bound(reacquired: int, total_draws: int) -> str:
    if total_draws <= 0:
        return "n/a"
    if reacquired == 0:
        return f"< {3.0 / total_draws:.2e} (rule of three)"
    rate = reacquired / total_draws
    lower, upper = wilson_interval(reacquired, total_draws)
    return f"{rate:.2e} ({lower:.2e}-{upper:.2e})"


def write_manuscript_table(path: Path, rows: list[dict[str, str]], stats: dict[str, int]) -> None:
    if not rows:
        raise ValueError("no episode rows")
    total = len(rows)
    reacquired = sum(row["status"] in REACQUIRED_STATUSES for row in rows)
    censored = sum(row["censored"].lower() == "true" for row in rows)
    cleanup_complete = sum(row["cleanup_status"] == "complete" for row in rows)
    total_draws = stats["total_draws"] or sum(int(row["attacker_attempts"]) for row in rows)
    distinct = stats["distinct_ips"]
    ratio = distinct / total_draws if total_draws else float("nan")
    # Draws are not independent samples of the global pool: AWS returns an
    # account's own recently-released addresses, so the honest measure of the
    # attacker's sampling breadth is the distinct-address count, not the draw
    # count. A rule-of-three bound on raw draws would overstate that breadth.
    content = (
        "| Endpoint | Region | n | Reacquired | Censored | "
        "Attacker draws | Distinct attacker IPs | Distinct/draws | Cleanup |\n"
        "| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |\n"
        f"| Elastic IP (dangling A) | us-east-1 | {total} | {reacquired} | {censored} | "
        f"{total_draws} | {distinct} | {ratio:.3f} | "
        f"{cleanup_complete}/{total} complete |\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def plot_draw_counts(path: Path, rows: list[dict[str, str]]) -> None:
    """Plot each episode's attacker draw count, marking reacquired vs censored."""
    import matplotlib.pyplot as plt

    if not rows:
        raise ValueError("no episode rows")
    ordered = sorted(rows, key=lambda row: row["trial_id"])
    figure, axis = plt.subplots(figsize=(9, 6))
    for index, row in enumerate(ordered, start=1):
        draws = int(row["attacker_attempts"])
        reacquired = row["status"] in REACQUIRED_STATUSES
        color = "#087e8b" if reacquired else "#c44536"
        axis.barh(index, draws, color=color, height=0.6)
    axis.set_yticks(range(1, len(ordered) + 1))
    axis.set_yticklabels([row["trial_id"] for row in ordered], fontsize=8)
    axis.set_xlabel("Attacker Elastic IP allocations (draws)")
    axis.set_ylabel("Independent episode")
    title = "Elastic IP specific-address reacquisition attempts"
    if all(row["status"] not in REACQUIRED_STATUSES for row in ordered):
        title += " (all censored)"
    axis.set_title(title)
    axis.grid(axis="x", color="#d9d9d9", linewidth=0.8)
    figure.tight_layout()
    path.parent.mkdir(parents=True, exist_ok=True)
    figure.savefig(path, dpi=200)
    plt.close(figure)


def generate_outputs(results_dir: Path, output_dir: Path, prefix: str) -> int:
    rows = load_episodes(results_dir, prefix)
    stats = draw_statistics(results_dir, prefix)
    write_aggregate_csv(output_dir / "experiment-5-episodes.csv", rows)
    write_manuscript_table(output_dir / "experiment-5-table.md", rows, stats)
    plot_draw_counts(output_dir / "experiment-5-draws.png", rows)
    return len(rows)
