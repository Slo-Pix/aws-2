"""Independently monitor E2 process health and current AWS provisioning errors."""

import argparse
import json
import os
import time
from datetime import datetime, timezone
from pathlib import Path

import boto3


def provider_errors(path: Path, client) -> list[dict]:
    status = json.loads((path / "status.json").read_text())
    if status["status"] != "running" or not status["trials"]:
        return []
    trial = status["trials"][-1]
    names = {trial["original"], trial["placeholder"]}
    return [
        event
        for page in client.get_paginator("describe_events").paginate(
            ApplicationName=status["config"]["application"], Severity="ERROR",
            StartTime=datetime.fromisoformat(status["started_utc"]),
        )
        for event in page["Events"] if event.get("EnvironmentName") in names
    ]


def snapshot(path: Path) -> dict:
    status = json.loads((path / "status.json").read_text())
    try:
        os.kill(status["pid"], 0)
    except ProcessLookupError:
        alive = False
    else:
        alive = True
    age = (datetime.now(timezone.utc) - datetime.fromisoformat(status["heartbeat_utc"])).total_seconds()
    final_path = path / "supervisor-status.json"
    final = json.loads(final_path.read_text()) if final_path.exists() else {}
    return {
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "process_alive": alive, "heartbeat_age_s": age, "campaign_status": status["status"],
        "cleanup": status["cleanup"], "error": status.get("error"),
        "verified_confirmatory": sum(
            trial["index"] > 0 and trial["status"] == "verified_ready"
            and trial["cleanup"] == "environments_terminated_inventory_removed_rule_disabled"
            for trial in status["trials"]
        ),
        "last_operation": status.get("last_operation"),
        "supervisor_status": final.get("status"),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", type=Path)
    args = parser.parse_args()
    session = boto3.Session(profile_name="coll-attacker", region_name="us-east-1")
    if session.client("sts").get_caller_identity()["Account"] != "065247282231":
        raise RuntimeError("Unexpected watchdog AWS account")
    eb = session.client("elasticbeanstalk")
    deadline = time.monotonic() + 7 * 3600
    while time.monotonic() < deadline:
        observation = snapshot(args.campaign)
        with (args.campaign / "watchdog.jsonl").open("a") as handle:
            handle.write(json.dumps(observation) + "\n")
        print(json.dumps(observation), flush=True)
        if not observation["process_alive"]:
            if observation["supervisor_status"] != "complete":
                raise RuntimeError("E2 supervisor stopped before verified completion; inspect saved evidence")
            return
        if observation["heartbeat_age_s"] > 300 and not observation["supervisor_status"]:
            raise RuntimeError("E2 heartbeat stale; inspect runner before any restart")
        errors = provider_errors(args.campaign, eb)
        if errors:
            (args.campaign / "provider-errors-watchdog.json").write_text(
                json.dumps(errors, indent=2, default=str) + "\n"
            )
            raise RuntimeError(f"Current E2 provisioning failure: {errors[0]['Message']}")
        time.sleep(30)
    raise TimeoutError("Seven-hour independent E2 watch limit reached")


if __name__ == "__main__":
    main()
