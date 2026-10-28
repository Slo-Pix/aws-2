"""Verify and summarize a saved deployed E2 campaign; performs no AWS calls."""

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "e1"))
from run_s3 import quantile, wilson


def seconds(later: str, earlier: str) -> float:
    value = (datetime.fromisoformat(later) - datetime.fromisoformat(earlier)).total_seconds()
    if value < 0:
        raise ValueError("Negative timestamp difference")
    return value


def analyze(path: Path) -> dict:
    status = json.loads((path / "status.json").read_text())
    if (
        status["status"] != "collection_complete" or status["cleanup_failures"]
        or status.get("evidence_export_error")
        or status["cleanup"] != "trial_resources_cleaned"
    ):
        raise ValueError("Campaign, evidence export, or trial cleanup incomplete")
    trials = status["trials"]
    if [trial["index"] for trial in trials] != list(range(16)):
        raise ValueError("Expected one canary and 15 confirmatory trials")
    if len({trial["cname_prefix"] for trial in trials}) != 16:
        raise ValueError("Duplicate CNAME prefix")
    source = (path / "defender-source.py").read_bytes()
    if hashlib.sha256(source).hexdigest() != status["defender_source_sha256"]:
        raise ValueError("Defender source hash mismatch")
    logs = json.loads((path / "lambda-logs.json").read_text())
    history_observations = json.loads((path / "history-observations.json").read_text())
    environment_observations = [
        json.loads(line) for line in (path / "environment-observations.jsonl").read_text().splitlines()
    ]
    rows = []
    for trial in trials:
        if (
            trial["status"] != "verified_ready"
            or trial["label"] != ("canary" if trial["index"] == 0 else "confirmatory")
            or trial["cleanup"] != "environments_terminated_inventory_removed_rule_disabled"
        ):
            raise ValueError("Invalid trial status, label or cleanup")
        folder = path / f"trial-{trial['index']:02}"
        execution = json.loads((folder / "execution.json").read_text())
        history = json.loads((folder / "execution-history.json").read_text())
        calls = [json.loads(line) for line in (folder / "calls.jsonl").read_text().splitlines()]
        deletion = [call for call in calls if call["operation"] == "TerminateOriginalMeasured"]
        if len(deletion) != 1 or deletion[0] != trial["deletion"] or deletion[0]["outcome"] != "success":
            raise ValueError("Measured deletion mismatch")
        if any(call["sdk_retries"] != 0 for call in calls):
            raise ValueError("Unexpected hidden SDK retries in the harness")
        output = json.loads(execution["output"])
        if execution["status"] != "SUCCEEDED" or output != trial["workflow_output"]:
            raise ValueError("Saved workflow result mismatch")
        inputs = json.loads(execution["input"])
        if (
            inputs["original_id"] != trial["original_id"] or inputs["name"] != trial["cname_prefix"]
            or output["name"] != trial["cname_prefix"] or not inputs["cloudtrail_event_id"]
            or output["recl"]["outcome"] != "SUCCESS" or not output["recl"]["secured"]
        ):
            raise ValueError("Workflow identity or success mismatch")
        starts = [event for event in history if event["type"] == "ExecutionStarted"]
        successes = [event for event in history if event["type"] == "ExecutionSucceeded"]
        if (
            len(starts) != 1 or len(successes) != 1
            or json.loads(starts[0]["executionStartedEventDetails"]["input"]) != inputs
            or json.loads(successes[0]["executionSucceededEventDetails"]["output"]) != output
        ):
            raise ValueError("Execution history does not corroborate the workflow")
        if not any(
            trial["cname_prefix"] in item["message"] and "VerifyEBReady" in item["message"]
            for item in logs
        ):
            raise ValueError("Missing defender-side verified readiness log")
        for name in (trial["original"], trial["placeholder"]):
            matching = [item for item in environment_observations if item["name"] == name]
            ready = [
                env for item in matching for env in item["environments"]
                if env["Status"] == "Ready"
                and env.get("CNAME") == trial["cname_prefix"] + ".us-east-1.elasticbeanstalk.com"
            ]
            if not ready or matching[-1]["environments"]:
                raise ValueError("Missing expected CNAME/Ready or final absence observation")
            expected_id = trial["original_id"] if name == trial["original"] else trial["reclaimed_environment_id"]
            if any(env["EnvironmentId"] != expected_id for env in ready):
                raise ValueError("Environment identity mismatch")
        for operation in ("DescribeEnvironmentResources", "DescribeInstances", "DescribeSecurityGroups"):
            if sum(call["operation"] == operation and call["outcome"] == "success" for call in calls) < 2:
                raise ValueError("Missing original/replacement isolation verification")
        observations = [item for item in history_observations if item["name"] == trial["cname_prefix"]]
        if not observations or any(float(item["d_upper_seconds"]) < float(item["d_lower_seconds"]) for item in observations):
            raise ValueError("Missing or invalid timing history")
        row = {
            "index": trial["index"], "cname_prefix": trial["cname_prefix"],
            "cloudtrail_event_id": inputs["cloudtrail_event_id"], "execution_arn": trial["execution_arn"],
            "attempts": output["recl"]["attempt"],
            "deletion_to_execution_start_s": seconds(execution["startDate"], deletion[0]["utc_start"]),
            "deletion_to_acquisition_s": seconds(output["recl"]["acquired_at"], deletion[0]["utc_start"]),
            "deletion_to_workflow_success_s": seconds(execution["stopDate"], deletion[0]["utc_start"]),
            "deletion_to_verified_ready_s": trial["deletion_to_verified_ready_s"],
        }
        if trial["index"]:
            rows.append(row)
    with (path / "trials.csv").open("w", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    metrics = {}
    for key in ("deletion_to_execution_start_s", "deletion_to_acquisition_s",
                "deletion_to_workflow_success_s", "deletion_to_verified_ready_s"):
        values = [row[key] for row in rows]
        metrics[key] = dict(zip(("min", "p50", "p95", "max"), (
            min(values), quantile(values, .5), quantile(values, .95), max(values),
        )))
    result = {
        "valid_confirmatory": 15, "excluded_canaries": 1, "verified_ready": 15,
        "success_wilson_95": wilson(15, 15), "metrics_seconds": metrics,
        "source_sha256": status["defender_source_sha256"],
        "clock_note": "Acquisition and workflow stages use UTC across hosts; harness Ready latency uses monotonic spans. CloudTrail event time is not the precise API-request origin.",
        "reviewer_scope": "Deployed EB reclaim only, not public content, a cross-account race, policy superiority or containment",
        "completion": "Measurement analysis only; final teardown and independent cleanup are recorded separately in supervisor-status.json and cleanup-audit.json.",
    }
    (path / "summary.json").write_text(json.dumps(result, indent=2) + "\n")
    table = ["# E2: deployed EB reclaim", "", "15 confirmatory trials; one excluded canary.",
             "15/15 verified reclaims (95% Wilson CI 79.6%-100%).", "",
             "| Metric (seconds) | Min | p50 | p95 | Max |", "| --- | --- | --- | --- | --- |"]
    for key, values in metrics.items():
        table.append("| " + key + " | " + " | ".join(f"{value:.3f}" for value in values.values()) + " |")
    table.extend(["", result["clock_note"], result["reviewer_scope"], result["completion"], ""])
    (path / "table.md").write_text("\n".join(table))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("campaign", type=Path)
    print(json.dumps(analyze(parser.parse_args().campaign), indent=2))
