"""Run independent Elastic IP dangling-A reacquisition episodes concurrently.

Each episode allocates a victim Elastic IP, publishes and verifies an owned
``A`` record to it, releases the address, and then draws Elastic IPs from the
controlled-attacker account up to a strict cap, looking for the exact released
address. Concurrency is kept low because every draw is a mutating EC2 call and
the account's concurrent Elastic IP quota is only five per region.
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from pathlib import Path

import boto3

from .eip_a_analysis import generate_outputs
from .eip_a_pilot import (
    DEFAULT_DRAW_BATCH,
    DEFAULT_MAX_DRAWS,
    AWS_RETRY_CONFIG,
    EipAPilotConfig,
    run_pilot,
)
from .s3_resource_pilot import (
    DEFAULT_RESULTS_DIR,
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    account_id,
)

DEFAULT_PREFIX = "eip-use1-e"


def build_configs(
    count: int,
    interval_s: float,
    horizon_s: float,
    max_draws: int,
    draw_batch_size: int,
) -> list[EipAPilotConfig]:
    if count != 15:
        raise ValueError("Experiment 5 requires exactly 15 initial episodes")
    return [
        EipAPilotConfig(
            trial_id=f"{DEFAULT_PREFIX}{index:03d}",
            hostname=f"eip-e{index:03d}.example-testbed.tld",
            attempt_interval_s=interval_s,
            observation_horizon_s=horizon_s,
            max_draws=max_draws,
            draw_batch_size=draw_batch_size,
        )
        for index in range(1, count + 1)
    ]


def run_episode(config: EipAPilotConfig, results_dir: Path) -> dict[str, object]:
    victim_session = boto3.Session(profile_name=config.victim_profile)
    return asdict(
        run_pilot(
            config,
            victim_session.client("ec2", region_name=config.region, config=AWS_RETRY_CONFIG),
            boto3.Session(profile_name=config.attacker_profile).client(
                "ec2", region_name=config.region, config=AWS_RETRY_CONFIG
            ),
            victim_session.client("route53", config=AWS_RETRY_CONFIG),
            results_dir,
        )
    )


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--count", type=int, default=15)
    argument_parser.add_argument("--attempt-interval-s", type=float, default=1.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=900.0)
    argument_parser.add_argument("--max-draws", type=int, default=DEFAULT_MAX_DRAWS)
    argument_parser.add_argument("--draw-batch-size", type=int, default=DEFAULT_DRAW_BATCH)
    argument_parser.add_argument("--workers", type=int, default=3)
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
        arguments.attempt_interval_s,
        arguments.observation_horizon_s,
        arguments.max_draws,
        arguments.draw_batch_size,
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
        "experiment": "Elastic IP dangling-A reacquisition",
        "episodes": len(configs),
        "concurrent_workers": arguments.workers,
        "hostnames": [config.hostname for config in configs],
        "region": "us-east-1",
        "attempt_interval_s": arguments.attempt_interval_s,
        "observation_horizon_s": arguments.observation_horizon_s,
        "max_draws_per_episode": arguments.max_draws,
        "draw_batch_size": arguments.draw_batch_size,
        "ground_truth": "attacker re-allocates the exact released IP (probabilistic)",
        "expected_outcome": "censored under a safe draw budget; bounds reacquisition probability",
        "estimated_upper_cost_usd": 0.30,
        "cleanup": "release every attacker and victim Elastic IP, delete every A record",
        "outputs": [
            "experiment-5-episodes.csv",
            "experiment-5-table.md",
            "experiment-5-draws.png",
        ],
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after pilot validation.")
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
                            "attacker_attempts": summary["attacker_attempts"],
                            "cleanup_status": summary["cleanup_status"],
                        },
                        sort_keys=True,
                    )
                )
                if (
                    summary["status"] not in {"reacquired", "censored"}
                    or summary["cleanup_status"] != "complete"
                ):
                    failures.append(config.trial_id)
            except Exception as error:  # noqa: BLE001
                failures.append(config.trial_id)
                print(json.dumps({"trial_id": config.trial_id, "error": str(error)}))

    completed = generate_outputs(
        arguments.results_dir, arguments.output_dir, DEFAULT_PREFIX
    )
    print(json.dumps({"completed": completed, "failures": failures}, sort_keys=True))
    return 0 if completed == 15 and not failures else 2


if __name__ == "__main__":
    raise SystemExit(main())
