"""Concurrent campaign of deployed-DART detection episodes with a safe teardown.

Each episode (see ``dart_deploy_pilot``) creates then deletes an S3 bucket and
times how long the deployed CloudTrail -> EventBridge -> Step Functions -> Lambda
controller takes to re-secure the name. After all episodes, the campaign disables
the EventBridge rule and sweeps every ``coll-dart-*`` bucket, so a teardown
deletion cannot re-trigger the controller, then audits for orphans.

Owner account only. Run ``--execute`` after a green canary.
"""

from __future__ import annotations

import argparse
import json
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

import boto3

from .dart_deploy_analysis import EPISODE_PREFIX, generate_outputs
from .dart_deploy_pilot import (
    DEFAULT_HISTORY_TABLE,
    DEFAULT_RULE_NAME,
    DartDeployConfig,
    run_episode,
    sweep_and_audit,
)
from .s3_resource_pilot import DEFAULT_RESULTS_DIR, EXPECTED_VICTIM_ACCOUNT, account_id

DEFAULT_OUTPUT_DIR = DEFAULT_RESULTS_DIR.parent


def build_configs(
    count: int,
    poll_interval_s: float,
    delete_confirm_horizon_s: float,
    observation_horizon_s: float,
    history_table: str = DEFAULT_HISTORY_TABLE,
) -> list[DartDeployConfig]:
    if count < 1 or count > 30:
        raise ValueError("count must be between 1 and 30")
    configs = [
        DartDeployConfig(
            trial_id=f"{EPISODE_PREFIX}{index:03d}",
            poll_interval_s=poll_interval_s,
            delete_confirm_horizon_s=delete_confirm_horizon_s,
            observation_horizon_s=observation_horizon_s,
            history_table=history_table,
        )
        for index in range(1, count + 1)
    ]
    for config in configs:
        config.validate()
    return configs


def _run_one(config: DartDeployConfig, results_dir: Path) -> tuple[str, str]:
    session = boto3.Session(profile_name=config.victim_profile)
    s3 = session.client("s3", region_name=config.region)
    table = session.resource("dynamodb", region_name=config.region).Table(config.history_table)
    summary = run_episode(config, s3, table, results_dir)
    return summary.status, summary.detection_latency_s or ""


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--count", type=int, default=15)
    argument_parser.add_argument("--poll-interval-s", type=float, default=5.0)
    argument_parser.add_argument("--delete-confirm-horizon-s", type=float, default=180.0)
    argument_parser.add_argument("--observation-horizon-s", type=float, default=1500.0)
    argument_parser.add_argument("--workers", type=int, default=5)
    argument_parser.add_argument("--history-table", default=DEFAULT_HISTORY_TABLE)
    argument_parser.add_argument("--rule-name", default=DEFAULT_RULE_NAME)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    argument_parser.add_argument("--no-sweep", action="store_true")
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    configs = build_configs(
        arguments.count,
        arguments.poll_interval_s,
        arguments.delete_confirm_horizon_s,
        arguments.observation_horizon_s,
        arguments.history_table,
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
        "experiment": "deployed event-driven DART detection latency",
        "episodes": len(configs),
        "concurrent_workers": arguments.workers,
        "buckets": [config.bucket_name for config in configs],
        "region": "us-east-1",
        "poll_interval_s": arguments.poll_interval_s,
        "observation_horizon_s": arguments.observation_horizon_s,
        "history_table": arguments.history_table,
        "rule_name": arguments.rule_name,
        "estimated_upper_cost_usd": 0.15,
        "cleanup": "disable the EventBridge rule, delete every coll-dart-* bucket, audit",
        "outputs": ["dart-deploy-episodes.csv", "dart-deploy-table.md", "dart-deploy-detection.png"],
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after canary validation.")
        return 0

    if account_id(configs[0].victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("victim profile resolved to the wrong account")

    failures: list[str] = []
    with ThreadPoolExecutor(max_workers=arguments.workers) as executor:
        futures = {
            executor.submit(_run_one, config, arguments.results_dir): config
            for config in configs
        }
        for future in as_completed(futures):
            config = futures[future]
            try:
                status, latency = future.result()
                print(json.dumps({"trial_id": config.trial_id, "status": status,
                                  "detection_latency_s": latency}, sort_keys=True))
                if status != "reclaim_observed":
                    failures.append(config.trial_id)
            except Exception as error:  # noqa: BLE001
                failures.append(config.trial_id)
                print(json.dumps({"trial_id": config.trial_id, "error": str(error)}))

    audit: dict[str, object] = {"skipped": True}
    if not arguments.no_sweep:
        session = boto3.Session(profile_name=configs[0].victim_profile)
        s3 = session.client("s3", region_name="us-east-1")
        events = session.client("events", region_name="us-east-1")
        audit = sweep_and_audit(s3, events, arguments.rule_name)

    observed = generate_outputs(arguments.results_dir, arguments.output_dir, EPISODE_PREFIX)
    print(json.dumps({"reclaim_observed": observed, "failures": failures, "audit": audit},
                     sort_keys=True))
    clean = bool(audit.get("clean", True))
    return 0 if observed == arguments.count and not failures and clean else 2


if __name__ == "__main__":
    raise SystemExit(main())
