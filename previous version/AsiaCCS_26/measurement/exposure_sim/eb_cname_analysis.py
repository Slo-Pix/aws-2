
from __future__ import annotations

from pathlib import Path

from .eb_cname_pilot import REGION_CODES
from .s3_release_analysis import load_episodes, wilson_interval, write_aggregate_csv

RECLAIMABLE_STATUSES = {"release_observed", "dns_control_verified"}


def write_result_table(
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


def generate_outputs(
    results_dir: Path, output_dir: Path, prefix: str, region: str = "us-east-1"
) -> int:
    rows = load_episodes(results_dir, prefix)
    suffix = "" if region == "us-east-1" else f"-{REGION_CODES[region]}"
    write_aggregate_csv(output_dir / f"experiment-4{suffix}-episodes.csv", rows)
    write_result_table(output_dir / f"experiment-4{suffix}-table.md", rows, region)
    return len(rows)
