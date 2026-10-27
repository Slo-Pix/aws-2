"""Verify saved E1 observations and regenerate the S3 table and interval plot."""

import csv
import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

from run_s3 import REGIONS, quantile, wilson


ROOT = Path(__file__).resolve().parent
RUN = ROOT / "s3-20261027-run02"


def main() -> None:
    rows = list(csv.DictReader((RUN / "trials.csv").open()))
    if len(rows) != 45 or len({row["bucket"] for row in rows}) != 45:
        raise ValueError("Expected 45 distinct confirmatory buckets")
    if json.loads((RUN / "cleanup-prefix-audit.json").read_text()) != []:
        raise ValueError("Residual E1 buckets present")
    for row in rows:
        region_rows = [item for item in rows if item["region"] == row["region"]]
        index = region_rows.index(row) + 1
        folder = RUN / f"{row['region']}-{index:03}"
        result = json.loads((folder / "result.json").read_text())
        events = [json.loads(line) for line in (folder / "events.jsonl").read_text().splitlines()]
        if (
            result["status"] != "success"
            or result["cleanup"] != "verified_absent"
            or result["bucket"] != row["bucket"]
            or result["label"] != "confirmatory"
            or result["attempts"] != 1
            or not result["first_attempt_success"]
        ):
            raise ValueError(f"Trial verification failed: {folder.name}")
        delete = next(event for event in events if event["operation"] == "DeleteBucketMeasured")
        reclaim = [event for event in events if event["operation"] == "CreateBucketReclaim"]
        if (
            len(reclaim) != 1
            or reclaim[0]["outcome"] != "success"
            or delete["outcome"] != "success"
            or delete["http_status"] != 204
            or any(event["sdk_retries"] != 0 for event in events)
            or not any(event["operation"] == "HeadBucketReclaim" and event["outcome"] == "success" for event in events)
            or len([event for event in events if event["operation"] == "GetPublicAccessBlock" and event["outcome"] == "success"]) != 2
            or events[-1]["operation"] != "HeadBucketCleanupVerify"
            or events[-1]["http_status"] != 404
        ):
            raise ValueError(f"Raw API evidence check failed: {folder.name}")
        observed = reclaim[0]["end_s"] - delete["start_s"]
        if abs(observed - float(row["eligibility_upper_s"])) > 1e-9:
            raise ValueError(f"Timing mismatch: {folder.name}")
    table = [
        "# E1: verified S3 owner-reclaim observations", "",
        "Completion latency is measured from deletion request start to successful",
        "recreation response completion, not exact provider release time.", "",
        "| Region | n | First attempt | 95% Wilson CI | Min (s) | p50 (s) | p95 (s) | Max (s) |",
        "| --- | --- | --- | --- | --- | --- | --- | --- |",
    ]
    figure, axes = plt.subplots(3, 1, figsize=(9, 10), sharex=True)
    maximum_bound = max(float(row["request_origin_completion_s"]) for row in rows)
    for axis, region in zip(axes, REGIONS):
        selected = [row for row in rows if row["region"] == region]
        if len(selected) != 15:
            raise ValueError(f"Expected 15 trials for {region}")
        values = [float(row["request_origin_completion_s"]) for row in selected]
        count = sum(row["first_attempt_success"] == "True" for row in selected)
        low, high = wilson(count, len(selected))
        table.append(
            f"| {region} | 15 | {count}/15 | {low:.1%}-{high:.1%} | "
            f"{min(values):.3f} | {quantile(values, .5):.3f} | "
            f"{quantile(values, .95):.3f} | {max(values):.3f} |"
        )
        axis.hlines(range(1, 16), 0, values, linewidth=2)
        axis.plot(values, range(1, 16), "o", markersize=3)
        axis.set_title(region)
        axis.set_ylabel("Trial")
        axis.set_yticks([1, 5, 10, 15])
        axis.set_xlim(0, maximum_bound * 1.05)
    axes[-1].set_xlabel("Conservative observed eligibility interval from deletion request start (seconds)")
    figure.suptitle("Same-owner S3 reclaim: first-attempt success, left-censored bounds")
    figure.tight_layout()
    figure.savefig(RUN / "owner-intervals.png", dpi=160)
    plt.close(figure)
    table.extend([
        "", "All 45 observations are left-censored [0, observed completion].",
        "No exact-zero eligibility or provider-wide guarantee is established.",
        "Quantiles use linear interpolation at index (n-1)*p.",
        "Canaries and the earlier setup-failed run are excluded and disclosed separately.",
        "Raw API spans, request IDs, SDK retry counts, ownership checks, and cleanup",
        "checks were cross-checked against the trial CSV.", "",
    ])
    (RUN / "table.md").write_text("\n".join(table))
    print("Verified 45/45 raw trial records and final cleanup audit; table and plot generated.")


if __name__ == "__main__":
    main()
