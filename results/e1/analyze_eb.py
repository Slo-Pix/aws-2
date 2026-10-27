"""Cross-check raw EB E1 spans and regenerate confirmatory analysis."""

import csv
import hashlib
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from run_eb import is_name_unavailable
from run_s3 import quantile, wilson


ROOT = Path(__file__).resolve().parent
RUN = ROOT / "eb-20261027T064926Z"


def verify(run: Path) -> list[dict]:
    status = json.loads((run / "status.json").read_text())
    if (
        status["status"] != "collection_complete"
        or status["cleanup"] != "completed"
        or status["cleanup_failures"]
    ):
        raise ValueError("Campaign or cleanup incomplete")
    trials = status["trials"]
    if [trial["index"] for trial in trials] != list(range(11)):
        raise ValueError("Expected one canary and ten ordered confirmatory trials")
    if len({trial["cname_prefix"] for trial in trials}) != 11:
        raise ValueError("Duplicate CNAME prefix")
    events = [json.loads(line) for line in (run / "events.jsonl").read_text().splitlines()]
    observations = [
        json.loads(line)
        for line in (run / "environment-observations.jsonl").read_text().splitlines()
    ]
    deletions = [i for i, event in enumerate(events) if event["operation"] == "TerminateEnvironmentMeasured"]
    if len(deletions) != 11 or any(event["sdk_retries"] != 0 for event in events):
        raise ValueError("Unexpected measured deletion count or hidden SDK retries")
    rows = []
    for trial, deletion_index in zip(trials, deletions):
        if (
            trial["status"] != "verified_ready"
            or trial["cleanup"] != "environments_terminated"
            or trial["label"] != ("canary" if trial["index"] == 0 else "confirmatory")
        ):
            raise ValueError("Invalid trial status or label")
        deletion = events[deletion_index]
        if deletion["outcome"] != "success":
            raise ValueError("Measured deletion failed")
        # A trial's recreate attempts end at its first successful create.
        attempts = []
        end_index = deletion_index
        for end_index in range(deletion_index + 1, len(events)):
            event = events[end_index]
            if event["operation"] == "CreateEnvironment":
                attempts.append(event)
                if event["outcome"] == "success":
                    break
        if not attempts or attempts[-1]["outcome"] != "success":
            raise ValueError("No accepted recreate")
        failures = trial.get("failures", [])
        if len(attempts) != trial["attempts"] or len(failures) != len(attempts) - 1:
            raise ValueError("Attempt count mismatch")
        for event, failure in zip(attempts[:-1], failures):
            if (
                event["outcome"] != "error"
                or event["error_code"] != failure["code"]
                or event["start_s"] != failure["start_s"]
                or event["end_s"] != failure["end_s"]
                or not is_name_unavailable(failure["code"], failure["message"], trial["cname_prefix"])
            ):
                raise ValueError("Unexpected failure or mismatched raw span")
        accepted = attempts[-1]
        lower = failures[-1]["start_s"] - deletion["start_s"] if failures else 0.0
        upper = accepted["end_s"] - deletion["start_s"]
        response_upper = accepted["end_s"] - deletion["end_s"]
        for key, value in (
            ("eligibility_lower_s", lower), ("eligibility_upper_s", upper),
            ("termination_request_to_acceptance_s", upper),
            ("termination_response_to_acceptance_s", response_upper),
        ):
            if abs(trial[key] - value) > 1e-8:
                raise ValueError(f"Timing mismatch: {key}")
        if trial["first_attempt_accepted"] != (not failures):
            raise ValueError("First-attempt flag mismatch")
        for name in (trial["original"], trial["recreated"]):
            matching = [item for item in observations if item["name"] == name]
            ready = [
                env for item in matching for env in item["environments"]
                if env["Status"] == "Ready"
                and env.get("CNAME") == trial["cname_prefix"] + ".us-east-1.elasticbeanstalk.com"
            ]
            if not ready or matching[-1]["environments"]:
                raise ValueError("Missing correct Ready CNAME or terminal absence observation")
            if name == trial["recreated"] and ready[0]["EnvironmentId"] != trial["reclaim_environment_id"]:
                raise ValueError("Recreated environment ID mismatch")
        cleanup_index = next(
            (i for i in range(end_index + 1, len(events))
             if events[i]["operation"] == "TerminateEnvironmentCleanup"),
            len(events),
        )
        isolation = events[end_index + 1:cleanup_index]
        for operation in ("DescribeEnvironmentResources", "DescribeInstancesIsolation", "DescribeSecurityGroupsIsolation"):
            if not any(event["operation"] == operation and event["outcome"] == "success" for event in isolation):
                raise ValueError(f"Missing post-recreate verification: {operation}")
        if not 0 <= lower <= upper <= trial["ready_observed_s"]:
            raise ValueError("Invalid interval")
        if trial["index"]:
            rows.append({
                key: trial[key] for key in (
                    "index", "cname_prefix", "attempts", "first_attempt_accepted",
                    "eligibility_lower_s", "eligibility_upper_s", "censoring",
                    "termination_request_to_acceptance_s",
                    "termination_response_to_acceptance_s", "ready_observed_s",
                )
            })
    return rows


def main() -> None:
    rows = verify(RUN)
    with (RUN / "trials.csv").open("w") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    metrics = {}
    for key in ("eligibility_lower_s", "eligibility_upper_s", "termination_response_to_acceptance_s", "ready_observed_s"):
        values = [row[key] for row in rows]
        metrics[key] = dict(zip(("min", "p50", "p95", "max"), (
            min(values), quantile(values, .5), quantile(values, .95), max(values),
        )))
    hashes = {
        filename: hashlib.sha256((RUN / filename).read_bytes()).hexdigest()
        for filename in ("status.json", "events.jsonl", "environment-observations.jsonl")
    }
    summary = {
        "n": len(rows), "canaries_excluded": 1, "verified_ready": 10,
        "success_wilson_95": wilson(10, 10), "first_attempt_successes": 0,
        "first_attempt_wilson_95": wilson(0, 10), "metrics_seconds": metrics,
        "raw_sha256": hashes,
        "analysis_source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "runner_source_sha256": hashlib.sha256((ROOT / "run_eb.py").read_bytes()).hexdigest(),
        "interval_origin": "Termination request start; lower=last unavailable call start; upper=accepted create response completion",
        "ready_metric": "Observed Ready plus one-instance/no-ingress checks, not public content availability",
        "caution": "Quantiles summarize bounds and observed latencies, not exact provider release times",
    }
    (RUN / "summary.json").write_text(json.dumps(summary, indent=2) + "\n")
    table = [
        "# E1: verified EB owner-reclaim observations", "",
        "us-east-1; 10 confirmatory trials; one excluded canary.",
        "Verified reclaim 10/10 (95% Wilson CI 72.2%-100%); first-attempt acceptance",
        "0/10 (95% Wilson CI 0%-27.8%). All ten eligibility intervals are interval-censored.", "",
        "| Metric (seconds) | Min | p50 | p95 | Max |",
        "| --- | --- | --- | --- | --- |",
    ]
    for key, metric in metrics.items():
        table.append("| " + key + " | " + " | ".join(f"{value:.3f}" for value in metric.values()) + " |")
    table.extend([
        "", "Eligibility lower and upper summaries are summaries of interval endpoints,",
        "not identified quantiles of exact release times. Ready latency includes provisioning.",
        "Quantiles use linear interpolation at index (n-1)*p.",
        "No cross-account comparison, live race, public content, or policy advantage is established.", "",
    ])
    (RUN / "table.md").write_text("\n".join(table))
    fig, axis = plt.subplots(figsize=(9, 5))
    for row in rows:
        axis.plot([row["eligibility_lower_s"], row["eligibility_upper_s"]],
                  [row["index"], row["index"]], "o-", markersize=3)
    axis.set(xlabel="Seconds from termination request start (conservative bounds)",
             ylabel="Confirmatory trial", title="EB same-owner eligibility: interval-censored observations")
    fig.tight_layout()
    fig.savefig(RUN / "owner-intervals.png", dpi=160)
    plt.close(fig)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
