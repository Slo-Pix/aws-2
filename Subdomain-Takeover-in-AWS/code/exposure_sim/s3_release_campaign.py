"""Run 15 independent, bounded S3 cross-account release episodes."""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from pathlib import Path

import boto3

from .s3_release_analysis import generate_outputs
from .s3_resource_pilot import (
    DEFAULT_RESULTS_DIR,
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    PilotConfig,
    account_id,
    run_pilot,
)

DEFAULT_PREFIX = "s3r-use1-e"


def run_episode(config: PilotConfig, results_dir: Path) -> dict[str, object]:
    victim_s3 = boto3.Session(profile_name=config.victim_profile).client(
        "s3", region_name=config.region
    )
    attacker_s3 = boto3.Session(profile_name=config.attacker_profile).client(
        "s3", region_name=config.region
    )
    return asdict(run_pilot(config, victim_s3, attacker_s3, results_dir))


def build_configs(
    count: int, region: str, interval_s: float, horizon_s: float
) -> list[PilotConfig]:
    if count != 15:
        raise ValueError("Experiment 1 requires exactly 15 initial episodes")
    return [
        PilotConfig(
            trial_id=f"{DEFAULT_PREFIX}{index:03d}",
            region=region,
            attempt_interval_s=interval_s,
            observation_horizon_s=horizon_s,
        )
        for index in range(1, count + 1)
    ]


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--count", type=int, default=15)
    argument_parser.add_argument("--region", default="us-east-1")
    argument_parser.add_argument("--attempt-interval-s", type=float, default=60.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=5400.0)
    argument_parser.add_argument("--workers", type=int, default=15)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument(
        "--output-dir", type=Path, default=DEFAULT_RESULTS_DIR.parent
    )
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    configs = build_configs(
        arguments.count,
        arguments.region,
        arguments.attempt_interval_s,
        arguments.observation_horizon_s,
    )
    if arguments.workers < 1 or arguments.workers > arguments.count:
        raise ValueError("workers must be between 1 and count")
    existing = [
        config.trial_id
        for config in configs
        if (arguments.results_dir / config.trial_id).exists()
    ]
    if existing:
        raise FileExistsError(f"campaign trial IDs already exist: {existing}")
    plan = {
        "experiment": "S3 cross-account bucket-name release distribution",
        "episodes": len(configs),
        "concurrent_workers": arguments.workers,
        "region": arguments.region,
        "attempt_interval_s": arguments.attempt_interval_s,
        "observation_horizon_s": arguments.observation_horizon_s,
        "dns_records": 0,
        "public_resources": 0,
        "maximum_simultaneous_private_buckets": arguments.workers,
        "estimated_upper_cost_usd": 0.15,
        "outputs": [
            "experiment-1-episodes.csv",
            "experiment-1-table.md",
            "experiment-1-release-intervals.png",
        ],
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0
    if account_id(configs[0].victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("victim profile resolved to the wrong account")
    if account_id(configs[0].attacker_profile) != EXPECTED_ATTACKER_ACCOUNT:
        raise RuntimeError("attacker profile resolved to the wrong account")

    failures: list[str] = []
    with ThreadPoolExecutor(max_workers=arguments.workers) as executor:
        futures = {
            executor.submit(run_episode, config, arguments.results_dir): config
            for config in configs
        }
        for future in as_completed(futures):
            config = futures[future]
            try:
                summary = future.result()
                print(
                    json.dumps(
                        {
                            "trial_id": config.trial_id,
                            "status": summary["status"],
                            "cleanup_status": summary["cleanup_status"],
                        },
                        sort_keys=True,
                    )
                )
                if summary["cleanup_status"] != "complete":
                    failures.append(config.trial_id)
            except Exception as error:
                failures.append(config.trial_id)
                print(json.dumps({"trial_id": config.trial_id, "error": str(error)}))

    completed = generate_outputs(
        arguments.results_dir, arguments.output_dir, DEFAULT_PREFIX
    )
    print(json.dumps({"completed": completed, "failures": failures}, sort_keys=True))
    return 0 if completed == 15 and not failures else 2


if __name__ == "__main__":
    raise SystemExit(main())