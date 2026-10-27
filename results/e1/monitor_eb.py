"""Check the current EB campaign every five minutes without changing AWS resources."""

import json
import argparse
import os
import time
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "eb-five-minute-monitor.jsonl"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("status", type=Path)
    args = parser.parse_args()
    deadline = time.monotonic() + 7 * 3600
    while True:
        now = datetime.now(timezone.utc)
        observation = {"checked_utc": now.isoformat()}
        try:
            status = json.loads(args.status.read_text())
            try:
                os.kill(status["pid"], 0)
                alive = True
            except ProcessLookupError:
                alive = False
            age = (now - datetime.fromisoformat(status["heartbeat_utc"])).total_seconds()
            trials = status.get("trials", [])
            observation.update({
                "process_alive": alive,
                "campaign_status": status["status"],
                "cleanup": status["cleanup"],
                "heartbeat_age_s": age,
                "verified_confirmatory_trials": sum(
                    trial["label"] == "confirmatory"
                    and trial["status"] == "verified_ready"
                    and trial.get("cleanup") == "environments_terminated"
                    for trial in trials
                ),
                "last_operation": status.get("last_operation"),
                "environment_status": status.get("observed_environment_status"),
                "campaign_error": status.get("error"),
            })
            finished = not alive or status["cleanup"] in ("completed", "failed")
            observation["monitor_state"] = (
                "campaign_finished" if finished
                else "stale_heartbeat" if age > 300 else "checking"
            )
        except (OSError, ValueError, KeyError) as error:
            observation.update({"monitor_state": "read_error", "error": str(error)})
            finished = True
        if time.monotonic() >= deadline:
            observation["monitor_state"] = "monitor_time_limit"
            finished = True
        with OUTPUT.open("a") as handle:
            handle.write(json.dumps(observation) + "\n")
        print(json.dumps(observation), flush=True)
        if finished or observation["monitor_state"] == "stale_heartbeat":
            break
        time.sleep(300)


if __name__ == "__main__":
    main()
