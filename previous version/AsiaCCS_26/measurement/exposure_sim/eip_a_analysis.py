
from __future__ import annotations

import json
from pathlib import Path

from .s3_release_analysis import load_episodes, wilson_interval, write_aggregate_csv

REACQUIRED_STATUSES = {"reacquired"}


def draw_statistics(results_dir: Path, prefix: str) -> dict[str, int]:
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


def write_result_table(path: Path, rows: list[dict[str, str]], stats: dict[str, int]) -> None:
    if not rows:
        raise ValueError("no episode rows")
    total = len(rows)
    reacquired = sum(row["status"] in REACQUIRED_STATUSES for row in rows)
    censored = sum(row["censored"].lower() == "true" for row in rows)
    cleanup_complete = sum(row["cleanup_status"] == "complete" for row in rows)
    total_draws = stats["total_draws"] or sum(int(row["attacker_attempts"]) for row in rows)
    distinct = stats["distinct_ips"]
    ratio = distinct / total_draws if total_draws else float("nan")
                                                                          
                                                                             
                                                                             
                                                                             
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


def generate_outputs(results_dir: Path, output_dir: Path, prefix: str) -> int:
    rows = load_episodes(results_dir, prefix)
    stats = draw_statistics(results_dir, prefix)
    write_aggregate_csv(output_dir / "experiment-5-episodes.csv", rows)
    write_result_table(output_dir / "experiment-5-table.md", rows, stats)
    return len(rows)
