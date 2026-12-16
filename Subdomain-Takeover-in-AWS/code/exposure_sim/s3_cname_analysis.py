"""Aggregate S3 CNAME exposure episodes into publication-ready artifacts."""

from __future__ import annotations

from pathlib import Path

from .s3_release_analysis import (
    load_episodes,
    plot_release_intervals,
    wilson_interval,
    write_aggregate_csv,
)


def write_manuscript_table(path: Path, rows: list[dict[str, str]]) -> None:
    if not rows:
        raise ValueError("no episode rows")
    total = len(rows)
    controlled = sum(row["status"] == "dns_control_verified" for row in rows)
    censored = sum(row["censored"].lower() == "true" for row in rows)
    marker_verified = sum(row["marker_verified"].lower() == "true" for row in rows)
    cleanup_complete = sum(row["cleanup_status"] == "complete" for row in rows)
    lower, upper = wilson_interval(controlled, total)
    dns_latencies = [
        float(row["dns_observation_latency_s"])
        for row in rows
        if row["dns_observation_latency_s"]
    ]
    max_dns_latency = max(dns_latencies) if dns_latencies else float("nan")
    total_attempts = sum(int(row["attacker_attempts"]) for row in rows)
    content = (
        "| Endpoint | Region | n | DNS control verified | Censored | "
        "Control probability (95% Wilson CI) | Marker verified | "
        "Max post-claim DNS/HTTP verification | Attempts | Cleanup |\n"
        "| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |\n"
        f"| S3 website CNAME | us-east-1 | {total} | {controlled} | {censored} | "
        f"{controlled / total:.3f} ({lower:.3f}-{upper:.3f}) | "
        f"{marker_verified}/{total} | {max_dns_latency:.3f} s | "
        f"{total_attempts} | {cleanup_complete}/{total} complete |\n"
    )
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def generate_outputs(results_dir: Path, output_dir: Path, prefix: str) -> int:
    rows = load_episodes(results_dir, prefix)
    write_aggregate_csv(output_dir / "experiment-2-episodes.csv", rows)
    write_manuscript_table(output_dir / "experiment-2-table.md", rows)
    plot_release_intervals(
        output_dir / "experiment-2-release-intervals.png", rows
    )
    return len(rows)