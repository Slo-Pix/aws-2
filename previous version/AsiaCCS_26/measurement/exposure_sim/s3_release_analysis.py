
from __future__ import annotations

import csv
import math
from pathlib import Path


def wilson_interval(successes: int, total: int, z: float = 1.96) -> tuple[float, float]:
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


def write_result_table(path: Path, rows: list[dict[str, str]]) -> None:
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


def generate_outputs(results_dir: Path, output_dir: Path, prefix: str) -> int:
    rows = load_episodes(results_dir, prefix)
    write_aggregate_csv(output_dir / "experiment-1-episodes.csv", rows)
    write_result_table(output_dir / "experiment-1-table.md", rows)
    return len(rows)