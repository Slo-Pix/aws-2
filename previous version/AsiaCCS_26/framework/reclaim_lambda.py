
from __future__ import annotations

import datetime as dt
import math
import os
from typing import Any

import boto3
from botocore.exceptions import ClientError

EPSILON = float(os.environ.get("DART_EPSILON", "0.05"))                                  
A_MIN_SECONDS = float(os.environ.get("DART_A_MIN_SECONDS", "60"))                             
DELTA_SECONDS = EPSILON * A_MIN_SECONDS                                                 
HISTORY_TABLE = os.environ.get("DART_HISTORY_TABLE", "coll-dart-d-history")

_dynamodb = boto3.resource("dynamodb")


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    action = event.get("action")
    if action == "plan":
        return plan_schedule(event)
    if action == "reclaim":
        return reclaim_once(event)
    raise ValueError(f"unknown action: {action!r}")


def plan_schedule(event: dict[str, Any]) -> dict[str, Any]:
    resource_class = event["resource_class"]
    region = event["region"]
    samples = _load_history(resource_class, region)

                                                                                 
                                                                       
    lo = _quantile(samples, 1.0) if samples else 0.0
    default_hi = float(os.environ.get("DART_HI_SECONDS", "900"))
    hi = _quantile(samples, 99.0) if samples else default_hi
    max_attempts = max(1, math.ceil((hi - lo) / DELTA_SECONDS)) + 1

    return {
        "start_offset_seconds": int(round(max(0.0, lo))),
        "delta_seconds": max(1, int(round(DELTA_SECONDS))),
        "max_attempts": int(max_attempts),
    }


def reclaim_once(event: dict[str, Any]) -> dict[str, Any]:
    resource_class = event["resource_class"]
    name = event["name"]
    region = event["region"]
    attempt = int(event.get("attempt", 0)) + 1

    secured = _try_reclaim(resource_class, name, region)
    if secured:
        _record_observation(event)
    return {"secured": secured, "attempt": attempt}


def _try_reclaim(resource_class: str, name: str, region: str) -> bool:
    if resource_class != "s3":
        raise ValueError(f"unsupported resource_class: {resource_class!r}")
    return _reclaim_s3(name, region)


def _reclaim_s3(bucket: str, region: str) -> bool:
    s3 = boto3.client("s3", region_name=region)
    try:
        kwargs: dict[str, Any] = {"Bucket": bucket}
        if region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
        s3.create_bucket(**kwargs)
        return True
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "BucketAlreadyOwnedByYou":
            return True
        if code in ("BucketAlreadyExists", "OperationAborted"):
            return False
        raise

def _record_observation(event: dict[str, Any]) -> None:
    started_at = event.get("started_at")                                                
    if not started_at:
        return
    t0 = dt.datetime.fromisoformat(started_at)
    now = dt.datetime.now(dt.timezone.utc)
    observed_d = (now - t0).total_seconds()
    _dynamodb.Table(HISTORY_TABLE).put_item(
        Item={
            "class_region": f"{event['resource_class']}#{event['region']}",
            "ts": now.isoformat(),
            "name": event.get("name", ""),
            "observed_d_seconds": str(round(observed_d, 3)),
        }
    )


def _load_history(resource_class: str, region: str) -> list[float]:
    try:
        resp = _dynamodb.Table(HISTORY_TABLE).query(
            KeyConditionExpression="class_region = :k",
            ExpressionAttributeValues={":k": f"{resource_class}#{region}"},
            ScanIndexForward=False,
            Limit=int(os.environ.get("DART_WINDOW", "200")),
        )
    except ClientError:
        return []
    return [float(item["observed_d_seconds"]) for item in resp.get("Items", [])]


def _quantile(samples: list[float], pct: float) -> float:
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)
    k = (pct / 100.0) * (len(ordered) - 1)
    lo_i, hi_i = math.floor(k), math.ceil(k)
    if lo_i == hi_i:
        return ordered[lo_i]
    return ordered[lo_i] + (ordered[hi_i] - ordered[lo_i]) * (k - lo_i)
