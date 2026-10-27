"""DART reclaim Lambda (AWS-side, DEFENSIVE).

Runs on YOUR OWN account and reclaims names for resources YOU deleted. It is
invoked by a Step Functions state machine (see statemachine.asl.json):

  * action="plan"    -> compute the retry schedule (start offset, spacing delta,
                        max attempts) from the online deallocation-delay history.
  * action="reclaim" -> make ONE reclaim attempt for the given resource. The long
                        waiting happens in Step Functions, not here, so the
                        15-minute Lambda limit never applies.

Deployment-specific values are read from the environment and are listed under
"Operator configuration" in the repository README. Nothing here scans or touches
third-party domains; each reclaim primitive acts on a name in the caller's
account. boto3 is provided by the Lambda runtime.

The S3 and Route 53 reclaim paths are the ones deployed and measured. The
Elastic Beanstalk path is specified but not implemented; see _reclaim_ebs.
"""

from __future__ import annotations

import datetime as dt
import math
import os
from typing import Any

import boto3
from botocore.exceptions import ClientError

# ---- DART parameters (see the paper, Section 3.3) -----------------
EPSILON = float(os.environ.get("DART_EPSILON", "0.05"))            # target takeover prob
A_MIN_SECONDS = float(os.environ.get("DART_A_MIN_SECONDS", "60"))  # fastest attacker defended
DELTA_SECONDS = EPSILON * A_MIN_SECONDS                            # dense retry spacing
HISTORY_TABLE = os.environ.get("DART_HISTORY_TABLE", "coll-dart-d-history")

# Reclaim outcomes (Algorithm 1). NOT_YET means the identifier has not been
# released yet and the workflow should retry; OWNED_EXTERNALLY means another
# account holds it, which is terminal and triggers quarantine.
SUCCESS = "SUCCESS"
NOT_YET = "NOT_YET"
OWNED_EXTERNALLY = "OWNED_EXTERNALLY"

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
    # Cold-start upper bound, used until the history has samples for this cell.
    default_hi = float(os.environ.get("DART_HI_SECONDS", "900"))
    hi = _quantile(samples, 99.0) if samples else default_hi
    max_attempts = max(1, math.ceil((hi - lo) / DELTA_SECONDS)) + 1

    return {
        "start_offset_seconds": int(round(max(0.0, lo))),
        "delta_seconds": max(1, int(round(DELTA_SECONDS))),
        "max_attempts": int(max_attempts),
    }


# ---- one reclaim attempt --------------------------------------------------

def reclaim_once(event: dict[str, Any]) -> dict[str, Any]:
    """Make ONE reclaim attempt; return the outcome and the attempt counter."""
    resource_class = event["resource_class"]
    name = event["name"]
    region = event["region"]
    attempt = int(event.get("attempt", 0)) + 1

    outcome = _try_reclaim(resource_class, name, region)
    if outcome == SUCCESS:
        _record_observation(event)
    elif outcome == OWNED_EXTERNALLY:
        quarantine(event)

    # Always returned: the state machine passes this straight back in, so a
    # later success can bracket D between the last failure and itself.
    last_fail = float(event.get("last_fail_offset_seconds", 0.0))
    if outcome == NOT_YET:
        elapsed = _elapsed_since_t0(event)
        if elapsed is not None:
            last_fail = round(elapsed, 3)

    return {
        "outcome": outcome,
        "secured": outcome == SUCCESS,
        "attempt": attempt,
        "last_fail_offset_seconds": last_fail,
    }


def _try_reclaim(resource_class: str, name: str, region: str) -> str:
    if resource_class == "s3":
        return _reclaim_s3(name, region)
    if resource_class == "route53":
        return _reclaim_route53(name, region)
    if resource_class == "eip":
        return _reclaim_eip(name, region)
    if resource_class == "ebs":
        return _reclaim_ebs(name, region)
    raise ValueError(f"unknown resource_class: {resource_class!r}")


def _reclaim_s3(bucket: str, region: str) -> str:
    """Plant a placeholder by (re)creating the bucket name."""
    s3 = boto3.client("s3", region_name=region)
    try:
        kwargs: dict[str, Any] = {"Bucket": bucket}
        if region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
        s3.create_bucket(**kwargs)
        return SUCCESS
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "BucketAlreadyOwnedByYou":
            return SUCCESS
        if code == "OperationAborted":
            return NOT_YET           # deletion still in flight
        if code == "BucketAlreadyExists":
            return OWNED_EXTERNALLY  # the name is held by another account
        raise


def _reclaim_route53(record_name: str, _region: str) -> str:
    """Neutralise the dangling record. UPSERT to a safe placeholder (or DELETE)."""
    route53 = boto3.client("route53")
    hosted_zone_id = os.environ["DART_HOSTED_ZONE_ID"]
    try:
        route53.change_resource_record_sets(
            HostedZoneId=hosted_zone_id,
            ChangeBatch={
                "Changes": [
                    {
                        # UPSERT keeps the name under our control; DELETE removes
                        # the record outright. Configurable per deployment policy.
                        "Action": "UPSERT",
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
        return SUCCESS
    except ClientError:
        return NOT_YET


def _reclaim_eip(target_address: str, region: str) -> str:
    """Try to re-acquire a SPECIFIC released Elastic IP.

    NOTE: allocate_address() returns a RANDOM address from the pool, so
    reclaiming a specific address is probabilistic (allocate, compare, release
    if it does not match). One allocate-and-compare per call; Step Functions
    supplies the retries. Our measurements found this path never succeeds
    cross-account, because AWS allocation is account-sticky.
    """
    ec2 = boto3.client("ec2", region_name=region)
    alloc = ec2.allocate_address(Domain="vpc")
    if alloc.get("PublicIp") == target_address:
        return SUCCESS
    ec2.release_address(AllocationId=alloc["AllocationId"])  # hand it back
    return NOT_YET


def _reclaim_ebs(cname_prefix: str, region: str) -> str:
    """Elastic Beanstalk CNAME reclaim. SPECIFIED BUT NOT IMPLEMENTED.

    Our Elastic Beanstalk results measure the provider-side release delay from
    the attacker side; they do not exercise this defender-side path. Reclaiming
    the CNAME requires create_environment(CNAMEPrefix=...) or
    swap_environment_cnames(...), plus the corresponding elasticbeanstalk IAM
    actions, which the deployed least-privilege role does not grant.
    """
    raise NotImplementedError("Elastic Beanstalk reclaim is not implemented")


# ---- quarantine -----------------------------------------------------------

def quarantine(event: dict[str, Any]) -> None:
    """Record that the identifier is held by another account.

    Deliberately non-destructive: the dangling DNS record is left untouched and
    flagged for an operator. A failed reclaim is not proof of attacker
    ownership, so the framework never deletes a record on this path.
    """
    _dynamodb.Table(HISTORY_TABLE).put_item(
        Item={
            "class_region": f"quarantine#{event['resource_class']}#{event['region']}",
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "name": event.get("name", ""),
            "reason": OWNED_EXTERNALLY,
        }
    )


# ---- online D-history store (DynamoDB) ------------------------------------

def _elapsed_since_t0(event: dict[str, Any]) -> float | None:
    """Seconds from the recorded deletion time t0 to now, if t0 is known."""
    started_at = event.get("started_at")
    if not started_at:
        return None
    t0 = dt.datetime.fromisoformat(started_at)
    return (dt.datetime.now(dt.timezone.utc) - t0).total_seconds()


def _record_observation(event: dict[str, Any]) -> None:
    """Record the deallocation delay D as an interval, not a point.

    A failed attempt proves the name was still held at that offset, so D lies
    between the last failure and this success. This is the interval-censored
    observation the adaptive schedule consumes.
    """
    upper = _elapsed_since_t0(event)
    if upper is None:
        return
    lower = float(event.get("last_fail_offset_seconds", 0.0))
    _dynamodb.Table(HISTORY_TABLE).put_item(
        Item={
            "class_region": f"{event['resource_class']}#{event['region']}",
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "name": event.get("name", ""),
            "d_lower_seconds": str(round(lower, 3)),
            "d_upper_seconds": str(round(upper, 3)),
        }
    )


def _load_history(resource_class: str, region: str) -> list[float]:
    """Load recent D estimates (seconds) for this class+region.

    Each stored observation is an interval; the schedule uses its midpoint,
    matching how the reported measurements estimate D.
    """
    try:
        resp = _dynamodb.Table(HISTORY_TABLE).query(
            KeyConditionExpression="class_region = :k",
            ExpressionAttributeValues={":k": f"{resource_class}#{region}"},
            ScanIndexForward=False,
            Limit=int(os.environ.get("DART_WINDOW", "200")),
        )
    except ClientError:
        return []
    samples: list[float] = []
    for item in resp.get("Items", []):
        if "d_upper_seconds" in item:
            lower = float(item.get("d_lower_seconds", 0.0))
            samples.append((lower + float(item["d_upper_seconds"])) / 2.0)
        elif "observed_d_seconds" in item:
            samples.append(float(item["observed_d_seconds"]))
    return samples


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
