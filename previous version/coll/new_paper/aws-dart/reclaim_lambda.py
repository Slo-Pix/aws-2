"""DART reclaim Lambda (AWS-side, DEFENSIVE).

Runs on YOUR OWN account and reclaims names for resources YOU deleted. It is
invoked by a Step Functions state machine (see statemachine.asl.json):

  * action="plan"    -> compute the retry schedule (start offset, spacing delta,
                        max attempts) from the online deallocation-delay history.
  * action="reclaim" -> make ONE reclaim attempt for the given resource. The long
                        waiting happens in Step Functions, not here, so the
                        15-minute Lambda limit never applies (the E5 fix).

Every value to fill in is marked TODO(you). Nothing here scans or touches
third-party domains; each reclaim primitive acts on a name in the caller's
account. boto3 is provided by the Lambda runtime.
"""

from __future__ import annotations

import datetime as dt
import math
import os
from typing import Any

import boto3
from botocore.exceptions import ClientError

# ---- DART parameters (see new_paper/paper/formal-model.md) -----------------
EPSILON = float(os.environ.get("DART_EPSILON", "0.05"))            # target takeover prob
A_MIN_SECONDS = float(os.environ.get("DART_A_MIN_SECONDS", "60"))  # fastest attacker defended
DELTA_SECONDS = EPSILON * A_MIN_SECONDS                            # dense retry spacing
HISTORY_TABLE = os.environ.get("DART_HISTORY_TABLE", "coll-dart-d-history")

_dynamodb = boto3.resource("dynamodb")


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """Entry point. Dispatches on event['action'] ('plan' or 'reclaim')."""
    action = event.get("action")
    if action == "plan":
        return plan_schedule(event)
    if action == "reclaim":
        return reclaim_once(event)
    raise ValueError(f"unknown action: {action!r}")


# ---- planning -------------------------------------------------------------

def plan_schedule(event: dict[str, Any]) -> dict[str, Any]:
    """Compute start offset, spacing, and max attempts from the D history."""
    resource_class = event["resource_class"]
    region = event["region"]
    samples = _load_history(resource_class, region)

    # Start at a low quantile of D (newsvendor fractile; p1 default = start early
    # and lean on retries). hi = high quantile bounds the dense region.
    lo = _quantile(samples, 1.0) if samples else 0.0
    default_hi = float(os.environ.get("DART_HI_SECONDS", "900"))  # TODO(you): per class
    hi = _quantile(samples, 99.0) if samples else default_hi
    max_attempts = max(1, math.ceil((hi - lo) / DELTA_SECONDS)) + 1

    return {
        "start_offset_seconds": int(round(max(0.0, lo))),
        "delta_seconds": max(1, int(round(DELTA_SECONDS))),
        "max_attempts": int(max_attempts),
    }


# ---- one reclaim attempt --------------------------------------------------

def reclaim_once(event: dict[str, Any]) -> dict[str, Any]:
    """Make ONE reclaim attempt; return {'secured': bool, 'attempt': n}."""
    resource_class = event["resource_class"]
    name = event["name"]
    region = event["region"]
    attempt = int(event.get("attempt", 0)) + 1

    secured = _try_reclaim(resource_class, name, region)
    if secured:
        _record_observation(event)
    return {"secured": secured, "attempt": attempt}


def _try_reclaim(resource_class: str, name: str, region: str) -> bool:
    if resource_class == "s3":
        return _reclaim_s3(name, region)
    if resource_class == "route53":
        return _reclaim_route53(name, region)
    if resource_class == "eip":
        return _reclaim_eip(name, region)
    if resource_class == "ebs":
        return _reclaim_ebs(name, region)
    raise ValueError(f"unknown resource_class: {resource_class!r}")


def _reclaim_s3(bucket: str, region: str) -> bool:
    """Plant a placeholder by (re)creating the bucket name. True if we own it now."""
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
            return True   # already ours
        if code in ("BucketAlreadyExists", "OperationAborted"):
            return False  # not free yet / taken -> retry later
        raise


def _reclaim_route53(record_name: str, _region: str) -> bool:
    """Neutralise the dangling record. UPSERT to a safe placeholder (or DELETE)."""
    route53 = boto3.client("route53")
    hosted_zone_id = os.environ["DART_HOSTED_ZONE_ID"]  # TODO(you): set via Terraform
    try:
        route53.change_resource_record_sets(
            HostedZoneId=hosted_zone_id,
            ChangeBatch={
                "Changes": [
                    {
                        "Action": "UPSERT",  # TODO(you): or "DELETE" the record entirely
                        "ResourceRecordSet": {
                            "Name": record_name,
                            "Type": "TXT",
                            "TTL": 60,
                            "ResourceRecords": [{"Value": "\"reclaimed-by-dart\""}],
                        },
                    }
                ]
            },
        )
        return True
    except ClientError:
        return False


def _reclaim_eip(target_address: str, region: str) -> bool:
    """Try to re-acquire a SPECIFIC released Elastic IP.

    NOTE(you): allocate_address() returns a RANDOM address from the pool, so
    reclaiming a specific address is probabilistic (allocate, compare, release
    if it does not match). One allocate-and-compare per call; Step Functions
    supplies the retries. TODO(you): decide keep/associate policy on a match.
    """
    ec2 = boto3.client("ec2", region_name=region)
    alloc = ec2.allocate_address(Domain="vpc")
    if alloc.get("PublicIp") == target_address:
        return True
    ec2.release_address(AllocationId=alloc["AllocationId"])  # hand it back
    return False


def _reclaim_ebs(cname_prefix: str, region: str) -> bool:
    """Reclaim an Elastic Beanstalk environment CNAME. TODO(you)."""
    # TODO(you): elasticbeanstalk.create_environment(CNAMEPrefix=cname_prefix, ...)
    # or swap_environment_cnames(...). Return True once the CNAME is yours.
    raise NotImplementedError("EBS reclaim: implement create_environment / CNAME swap")


# ---- online D-history store (DynamoDB) ------------------------------------

def _record_observation(event: dict[str, Any]) -> None:
    """Record the observed deallocation delay D for this episode."""
    started_at = event.get("started_at")  # ISO8601 of the delete (t0), from EventBridge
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
    """Load recent observed D values (seconds) for this class+region."""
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
    """Linear-interpolation percentile; pct in [0, 100]."""
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)
    k = (pct / 100.0) * (len(ordered) - 1)
    lo_i, hi_i = math.floor(k), math.ceil(k)
    if lo_i == hi_i:
        return ordered[lo_i]
    return ordered[lo_i] + (ordered[hi_i] - ordered[lo_i]) * (k - lo_i)
