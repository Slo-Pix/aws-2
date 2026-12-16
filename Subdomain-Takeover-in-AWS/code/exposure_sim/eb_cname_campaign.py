"""Run independent Elastic Beanstalk CNAME release episodes concurrently.

Each episode provisions a real single-instance environment in the victim
account, publishes and verifies an owned-hostname CNAME to it, terminates the
environment, and then times how long until the controlled-attacker account sees
the ``<prefix>.<region>.elasticbeanstalk.com`` name become reclaimable through
Elastic Beanstalk's ``CheckDNSAvailability`` API. The concurrency default is
deliberately low because each running environment consumes EC2 vCPU during
provisioning.
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import asdict
from pathlib import Path

import boto3

from .eb_cname_analysis import generate_outputs
from .eb_cname_pilot import (
    AWS_RETRY_CONFIG,
    REGION_CODES,
    EbCnamePilotConfig,
    run_pilot,
)
from .s3_resource_pilot import (
    DEFAULT_RESULTS_DIR,
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    account_id,
)

DEFAULT_PREFIX = "ebc-use1-e"


def episode_prefix(region: str) -> str:
    return f"ebc-{REGION_CODES[region]}-e"


def build_configs(
    count: int, interval_s: float, horizon_s: float, region: str = "us-east-1"
) -> list[EbCnamePilotConfig]:
    if count != 15:
        raise ValueError("Experiment 4 requires exactly 15 initial episodes")
    if region not in REGION_CODES:
        raise ValueError(
            "region must be one of the approved regions: "
            + ", ".join(sorted(REGION_CODES))
        )
    code = REGION_CODES[region]
    # us-east-1 keeps its original bare hostname/prefix naming so the
    # already-collected cell's artifacts and records are never disturbed; the
    # other regions are region-tagged so names and outputs cannot collide.
    tag = "" if region == "us-east-1" else f"{code}-"
    return [
        EbCnamePilotConfig(
            trial_id=f"ebc-{code}-e{index:03d}",
            hostname=f"ebc-{tag}e{index:03d}.example-testbed.tld",
            cname_prefix=f"coll-ebc-{tag}e{index:03d}",
            region=region,
            attempt_interval_s=interval_s,
            observation_horizon_s=horizon_s,
        )
        for index in range(1, count + 1)
    ]


def run_episode(config: EbCnamePilotConfig, results_dir: Path) -> dict[str, object]:
    victim_session = boto3.Session(profile_name=config.victim_profile)
    return asdict(
        run_pilot(
            config,
            victim_session.client(
                "elasticbeanstalk", region_name=config.region, config=AWS_RETRY_CONFIG
            ),
            boto3.Session(profile_name=config.attacker_profile).client(
                "elasticbeanstalk", region_name=config.region, config=AWS_RETRY_CONFIG
            ),
            victim_session.client("route53", config=AWS_RETRY_CONFIG),
            results_dir,
        )
    )


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--count", type=int, default=15)
    argument_parser.add_argument(
        "--region", choices=sorted(REGION_CODES), default="us-east-1"
    )
    argument_parser.add_argument("--attempt-interval-s", type=float, default=60.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=4500.0)
    argument_parser.add_argument("--workers", type=int, default=5)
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
        arguments.region,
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
    output_suffix = (
        "" if arguments.region == "us-east-1" else f"-{REGION_CODES[arguments.region]}"
    )
    plan = {
        "experiment": "Elastic Beanstalk CNAME exposure",
        "episodes": len(configs),
        "concurrent_workers": arguments.workers,
        "hostnames": [config.hostname for config in configs],
        "cname_prefixes": [config.cname_prefix for config in configs],
        "region": arguments.region,
        "attempt_interval_s": arguments.attempt_interval_s,
        "observation_horizon_s": arguments.observation_horizon_s,
        "maximum_simultaneous_environments": arguments.workers,
        "estimated_upper_cost_usd": 0.75,
        "cleanup": "terminate every environment, delete every application and CNAME",
        "outputs": [
            f"experiment-4{output_suffix}-episodes.csv",
            f"experiment-4{output_suffix}-table.md",
            f"experiment-4{output_suffix}-release-intervals.png",
        ],
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after canary validation.")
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
                if (
                    summary["status"] not in {"release_observed", "dns_control_verified", "censored"}
                    or summary["cleanup_status"] != "complete"
                ):
                    failures.append(config.trial_id)
            except Exception as error:  # noqa: BLE001
                failures.append(config.trial_id)
                print(json.dumps({"trial_id": config.trial_id, "error": str(error)}))

    completed = generate_outputs(
        arguments.results_dir,
        arguments.output_dir,
        episode_prefix(arguments.region),
        arguments.region,
    )
    print(json.dumps({"completed": completed, "failures": failures}, sort_keys=True))
    return 0 if completed == 15 and not failures else 2


if __name__ == "__main__":
    raise SystemExit(main())
