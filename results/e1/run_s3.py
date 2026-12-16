"""Bounded same-account lifecycle measurements of private, empty S3 buckets."""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError


REGIONS = ("us-east-1", "ap-south-1", "eu-west-1")
CONFIG = Config(
    retries={"total_max_attempts": 1},
    connect_timeout=10,
    read_timeout=15,
)
RETRYABLE = {"OperationAborted"}


def utc() -> str:
    return datetime.now(timezone.utc).isoformat()


def parameters(name: str, region: str) -> dict:
    result = {"Bucket": name}
    if region != "us-east-1":
        result["CreateBucketConfiguration"] = {"LocationConstraint": region}
    return result


def wilson(successes: int, total: int) -> tuple[float, float]:
    z = 1.959963984540054
    proportion = successes / total
    divisor = 1 + z * z / total
    center = (proportion + z * z / (2 * total)) / divisor
    half = z * math.sqrt(
        proportion * (1 - proportion) / total + z * z / (4 * total * total)
    ) / divisor
    return max(0.0, center - half), min(1.0, center + half)


def quantile(values: list[float], proportion: float) -> float:
    ordered = sorted(values)
    position = (len(ordered) - 1) * proportion
    low, high = math.floor(position), math.ceil(position)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


class Recorder:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.origin = time.monotonic()
        self.events: list[dict] = []

    def call(self, operation: str, function, **kwargs) -> tuple[dict, dict]:
        event = {
            "operation": operation,
            "utc_start": utc(),
            "start_s": time.monotonic() - self.origin,
        }
        try:
            response = function(**kwargs)
        except (ClientError, BotoCoreError) as error:
            event["outcome"] = "error"
            event["error_code"] = (
                error.response.get("Error", {}).get("Code", "Unknown")
                if isinstance(error, ClientError) else type(error).__name__
            )
            response = error.response if isinstance(error, ClientError) else {}
            raise
        else:
            event["outcome"] = "success"
            return response, event
        finally:
            event["end_s"] = time.monotonic() - self.origin
            event["utc_end"] = utc()
            metadata = response.get("ResponseMetadata", {})
            event["request_id"] = metadata.get("RequestId", "")
            event["http_status"] = metadata.get("HTTPStatusCode")
            event["sdk_retries"] = metadata.get("RetryAttempts", 0)
            self.events.append(event)
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(event, sort_keys=True) + "\n")


def private_check(recorder: Recorder, client, name: str, account: str) -> None:
    response, _ = recorder.call(
        "GetPublicAccessBlock", client.get_public_access_block,
        Bucket=name, ExpectedBucketOwner=account,
    )
    settings = response["PublicAccessBlockConfiguration"]
    required = (
        "BlockPublicAcls", "IgnorePublicAcls",
        "BlockPublicPolicy", "RestrictPublicBuckets",
    )
    if not all(settings.get(key) is True for key in required):
        raise RuntimeError("Bucket does not have all four public-access blocks enabled")


def trial(session, account: str, region: str, path: Path, label: str) -> dict:
    path.mkdir()
    name = f"coll-s3-release-e1-{uuid.uuid4().hex[:20]}"
    manifest = {"bucket": name, "region": region, "label": label, "created_utc": utc()}
    (path / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    recorder = Recorder(path / "events.jsonl")
    client = session.client("s3", region_name=region, config=CONFIG)
    result = {**manifest, "status": "running", "cleanup": "not_required", "attempts": 0}
    created = False
    try:
        recorder.call("CreateBucketSetup", client.create_bucket, **parameters(name, region))
        created = True
        result["cleanup"] = "pending"
        recorder.call(
            "HeadBucketSetup", client.head_bucket,
            Bucket=name, ExpectedBucketOwner=account,
        )
        private_check(recorder, client, name, account)
        _, deletion = recorder.call(
            "DeleteBucketMeasured", client.delete_bucket,
            Bucket=name, ExpectedBucketOwner=account,
        )
        deadline = time.monotonic() + 60
        last_failure_start = None
        while time.monotonic() < deadline:
            result["attempts"] += 1
            try:
                _, success = recorder.call(
                    "CreateBucketReclaim", client.create_bucket,
                    **parameters(name, region),
                )
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code")
                if code not in RETRYABLE:
                    raise
                last_failure_start = recorder.events[-1]["start_s"]
                time.sleep(2)
                continue
            recorder.call(
                "HeadBucketReclaim", client.head_bucket,
                Bucket=name, ExpectedBucketOwner=account,
            )
            private_check(recorder, client, name, account)
            result.update({
                "status": "success",
                "first_attempt_success": result["attempts"] == 1,
                "delete_api_s": deletion["end_s"] - deletion["start_s"],
                "reclaim_call_s": success["end_s"] - success["start_s"],
                "request_origin_completion_s": success["end_s"] - deletion["start_s"],
                "response_origin_completion_s": success["end_s"] - deletion["end_s"],
                "eligibility_lower_s": (
                    0.0 if last_failure_start is None
                    else max(0.0, last_failure_start - deletion["start_s"])
                ),
                "eligibility_upper_s": success["end_s"] - deletion["start_s"],
                "censoring": "left" if last_failure_start is None else "interval",
            })
            break
        else:
            result["status"] = "timeout"
            result["censoring"] = "right"
    except (ClientError, BotoCoreError, RuntimeError) as error:
        result["status"] = "error"
        result["error"] = (
            error.response.get("Error", {}).get("Code", "Unknown")
            if isinstance(error, ClientError) else type(error).__name__
        )
        if not created:
            server_failure = (
                isinstance(error, ClientError)
                and error.response.get("ResponseMetadata", {}).get("HTTPStatusCode", 0) >= 500
            )
            if isinstance(error, BotoCoreError) or server_failure:
                result["cleanup"] = "uncertain_setup_outcome"
        raise
    finally:
        if created:
            try:
                recorder.call(
                    "HeadBucketCleanup", client.head_bucket,
                    Bucket=name, ExpectedBucketOwner=account,
                )
                recorder.call(
                    "DeleteBucketCleanup", client.delete_bucket,
                    Bucket=name, ExpectedBucketOwner=account,
                )
                try:
                    recorder.call(
                        "HeadBucketCleanupVerify", client.head_bucket,
                        Bucket=name, ExpectedBucketOwner=account,
                    )
                except ClientError as error:
                    if error.response.get("ResponseMetadata", {}).get("HTTPStatusCode") != 404:
                        raise
                    result["cleanup"] = "verified_absent"
                else:
                    raise RuntimeError("Bucket still present after cleanup")
            except ClientError as error:
                if error.response.get("ResponseMetadata", {}).get("HTTPStatusCode") == 404:
                    result["cleanup"] = "verified_absent"
                else:
                    result["cleanup"] = "failed"
                    raise
            except (BotoCoreError, RuntimeError):
                result["cleanup"] = "failed"
                raise
            finally:
                (path / "result.json").write_text(json.dumps(result, indent=2) + "\n")
        else:
            (path / "result.json").write_text(json.dumps(result, indent=2) + "\n")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--expected-account", required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--confirmatory", action="store_true")
    args = parser.parse_args()
    session = boto3.Session(profile_name=args.profile)
    identity = session.client("sts", config=CONFIG).get_caller_identity()
    if identity["Account"] != args.expected_account:
        raise RuntimeError("Account mismatch; no resources created")
    args.output.mkdir(parents=True, exist_ok=False)
    (args.output / "configuration.json").write_text(json.dumps({
        "started_utc": utc(), "regions": REGIONS,
        "account_fingerprint_sha256": hashlib.sha256(identity["Account"].encode()).hexdigest(),
        "profile": args.profile, "sdk_version": boto3.__version__,
        "retry_interval_s": 2, "observation_timeout_s": 60,
        "sdk_total_max_attempts": 1, "canaries_excluded_from_analysis": True,
        "target_per_region": 15 if args.confirmatory else 0,
    }, indent=2) + "\n")
    results = []
    for region in REGIONS:
        canary = trial(session, identity["Account"], region, args.output / f"{region}-canary", "canary")
        if canary["status"] != "success" or canary["cleanup"] != "verified_absent":
            raise RuntimeError("Canary failed; campaign stopped")
        if not args.confirmatory:
            continue
        for index in range(1, 16):
            result = trial(
                session, identity["Account"], region,
                args.output / f"{region}-{index:03}", "confirmatory",
            )
            results.append(result)
            if result["status"] != "success" or result["cleanup"] != "verified_absent":
                raise RuntimeError("Unsuccessful trial; campaign stopped")
    if results:
        with (args.output / "trials.csv").open("w", newline="") as handle:
            writer = csv.DictWriter(handle, fieldnames=list(results[0]))
            writer.writeheader()
            writer.writerows(results)
        summaries = []
        for region in REGIONS:
            rows = [row for row in results if row["region"] == region]
            durations = [row["request_origin_completion_s"] for row in rows]
            first = sum(row["first_attempt_success"] for row in rows)
            low, high = wilson(first, len(rows))
            summaries.append({
                "region": region, "n": len(rows), "first_attempt_successes": first,
                "wilson95_low": low, "wilson95_high": high,
                "request_origin_completion_min_s": min(durations),
                "request_origin_completion_p50_s": quantile(durations, .5),
                "request_origin_completion_p95_s": quantile(durations, .95),
                "request_origin_completion_max_s": max(durations),
                "quantile_method": "linear interpolation, index (n-1)*p",
            })
        (args.output / "summary.json").write_text(json.dumps(summaries, indent=2) + "\n")
    print(f"Finished; records: {args.output}")


if __name__ == "__main__":
    main()
