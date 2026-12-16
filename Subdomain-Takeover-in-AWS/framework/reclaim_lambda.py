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

The EB path is opt-in and requires a registered original environment plus an
operator-provisioned application, configuration template and no-ingress group.
Implementation does not itself constitute deployed measurement evidence.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import logging
import math
import os
import re
from typing import Any

import boto3
from botocore.config import Config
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
PROVISIONING = "PROVISIONING"

_dynamodb = boto3.resource("dynamodb")
_logger = logging.getLogger(__name__)
_logger.setLevel(logging.INFO)
_EB_CONFIG = Config(retries={"total_max_attempts": 1}, connect_timeout=5, read_timeout=15)

class EBTransientError(RuntimeError):
    """A provider service failure, not evidence that a CNAME is unavailable."""


def _eb_call(function, **parameters):
    try:
        return function(**parameters)
    except ClientError as error:
        if error.response["Error"]["Code"] in {
            "Throttling", "ThrottlingException", "TooManyRequestsException",
            "RequestLimitExceeded", "ServiceUnavailable", "ServiceUnavailableException",
        }:
            _logger.warning("Transient EB provisioning API error: %s", error)
            raise EBTransientError(str(error)) from error
        raise


def handler(event: dict[str, Any], _context: Any) -> dict[str, Any]:
    """Entry point. Dispatches on event['action'] ('plan' or 'reclaim')."""
    if event.get("detail-type") == "AWS API Call via CloudTrail":
        return route_eb_deletion(event)
    action = event.get("action")
    if action == "plan":
        return plan_schedule(event)
    if action == "reclaim":
        return reclaim_once(event)
    raise ValueError(f"unknown action: {action!r}")


def route_eb_deletion(event: dict[str, Any]) -> dict[str, Any]:
    """Resolve a trusted pre-delete inventory record, then start one workflow."""
    detail = event["detail"]
    region = os.environ["DART_EB_REGION"]
    account = os.environ["DART_ACCOUNT_ID"]
    if (
        event["source"] != "aws.elasticbeanstalk"
        or event["account"] != account
        or detail["recipientAccountId"] != account
        or event["region"] != region
        or detail["awsRegion"] != region
        or detail["eventSource"] != "elasticbeanstalk.amazonaws.com"
        or detail["eventName"] != "TerminateEnvironment"
        or detail.get("errorCode")
    ):
        raise ValueError("Not a successful authorized EB termination event")
    parameters = detail["requestParameters"]
    identifier = parameters.get("environmentId") or parameters.get("environmentName")
    if not identifier:
        raise ValueError("Termination event has no environment identifier")
    item = _dynamodb.Table(HISTORY_TABLE).get_item(
        Key={"class_region": f"inventory#ebs#{region}", "ts": identifier},
        ConsistentRead=True,
    ).get("Item")
    if not item:
        raise ValueError("Unregistered EB environment; refusing reclaim")
    now = dt.datetime.now(dt.timezone.utc)
    if float(item["expires_at"]) <= now.timestamp():
        raise ValueError("EB inventory registration expired")
    if (
        item["application"] != os.environ["DART_EB_APPLICATION"]
        or item["original_id"] != (parameters.get("environmentId") or item["original_id"])
        or item["original_name"] != (parameters.get("environmentName") or item["original_name"])
    ):
        raise ValueError("EB event does not match registered original")
    _eb_settings(item["cname_prefix"], region)
    payload = {
        "resource_class": "ebs", "name": item["cname_prefix"], "region": region,
        "started_at": detail["eventTime"], "original_id": item["original_id"],
        "cloudtrail_event_id": detail["eventID"],
    }
    execution_name = "eb-" + hashlib.sha256(item["original_id"].encode()).hexdigest()[:40]
    client = boto3.client("stepfunctions", region_name=region)
    try:
        response = client.start_execution(
            stateMachineArn=os.environ["DART_STATE_MACHINE_ARN"],
            name=execution_name, input=json.dumps(payload, sort_keys=True),
        )
    except ClientError as error:
        if error.response["Error"]["Code"] != "ExecutionAlreadyExists":
            raise
        _logger.info("Duplicate EB event for original %s", item["original_id"])
        return {"duplicate": True, "execution_name": execution_name}
    _logger.info(json.dumps({"operation": "RouteEBDeletion", "input": payload,
                            "execution_arn": response["executionArn"]}))
    return {"duplicate": False, "execution_arn": response["executionArn"]}


# ---- planning -------------------------------------------------------------

def _load_policy(
    resource_class: str, region: str, name: str | None
) -> dict[str, Any] | None:
    """Return a per-name frozen policy schedule, or None for the adaptive default.

    E4's live policy race registers exactly one policy record per episode, keyed
    by the resource name, so the single deployed responder runs whichever of the
    five policies that episode was assigned. When no such record exists (E2 and
    ordinary adaptive deployments) this returns None and plan_schedule falls back
    to the online-history schedule below, so existing behaviour is unchanged.

    A record with max_attempts <= 0 encodes the "no defence" policy; the state
    machine routes that to its NoAction branch without making a reclaim attempt.
    """
    if not name:
        return None
    item = _dynamodb.Table(HISTORY_TABLE).get_item(
        Key={"class_region": f"policy#{resource_class}#{region}", "ts": name},
        ConsistentRead=True,
    ).get("Item")
    if not item:
        return None
    return {
        "start_offset_seconds": int(round(float(item["start_offset_seconds"]))),
        "delta_seconds": max(1, int(round(float(item["delta_seconds"])))),
        "max_attempts": int(float(item["max_attempts"])),
    }


def plan_schedule(event: dict[str, Any]) -> dict[str, Any]:
    """Compute start offset, spacing, and max attempts from the D history.

    If this episode has a registered E4 policy (looked up by name), return its
    frozen schedule instead of the adaptive one.
    """
    resource_class = event["resource_class"]
    region = event["region"]
    policy = _load_policy(resource_class, region, event.get("name"))
    if policy is not None:
        return policy
    samples = _load_history(resource_class, region)

    # Start at a low quantile of D (newsvendor fractile; p1 default = start early
    # and lean on retries). hi = high quantile bounds the dense region.
    lo = _quantile(samples, 1.0) if samples and resource_class != "ebs" else 0.0
    # Cold-start upper bound, used until the history has samples for this cell.
    default_hi = float(os.environ.get("DART_HI_SECONDS", "900"))
    hi = _quantile(samples, 99.0) if samples else default_hi
    if resource_class == "ebs":
        # EB must keep checking provisioning after CNAME acquisition.
        hi = float(os.environ.get("DART_EB_HORIZON_SECONDS", "1200"))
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

    attempt_start = _elapsed_since_t0(event)
    outcome = _try_reclaim(resource_class, name, region, bool(event.get("acquired_at")))
    acquired_at = event.get("acquired_at", "")
    acquired_offset = float(event.get("acquired_offset_seconds", 0.0))
    if resource_class == "ebs" and outcome in (PROVISIONING, SUCCESS) and not acquired_at:
        acquired_at = dt.datetime.now(dt.timezone.utc).isoformat()
        acquired_offset = _elapsed_since_t0(event) or 0.0
    if outcome == SUCCESS:
        observation = dict(event)
        if resource_class == "ebs":
            observation["observed_upper_seconds"] = acquired_offset
        _record_observation(observation)
    elif outcome == OWNED_EXTERNALLY:
        quarantine(event)

    # Always returned: the state machine passes this straight back in, so a
    # later success can bracket D between the last failure and itself.
    last_fail = float(event.get("last_fail_offset_seconds", 0.0))
    if outcome == NOT_YET:
        if attempt_start is not None:
            last_fail = attempt_start

    if resource_class == "ebs":
        _logger.info(json.dumps({
            "operation": "EBAttempt", "name": name, "region": region, "attempt": attempt,
            "outcome": outcome, "utc_end": dt.datetime.now(dt.timezone.utc).isoformat(),
            "last_fail_offset_seconds": last_fail, "acquired_at": acquired_at,
            "acquired_offset_seconds": acquired_offset,
        }))

    return {
        "outcome": outcome,
        "secured": outcome == SUCCESS,
        "attempt": attempt,
        "last_fail_offset_seconds": last_fail,
        "acquired_at": acquired_at,
        "acquired_offset_seconds": acquired_offset,
    }


def _try_reclaim(resource_class: str, name: str, region: str, acquired: bool = False) -> str:
    if resource_class == "s3":
        return _reclaim_s3(name, region)
    if resource_class == "route53":
        return _reclaim_route53(name, region)
    if resource_class == "eip":
        return _reclaim_eip(name, region)
    if resource_class == "ebs":
        return _reclaim_ebs(name, region, allow_create=not acquired)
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


def _eb_settings(cname_prefix: str, region: str) -> tuple[str, str, str]:
    application = os.environ["DART_EB_APPLICATION"]
    template = os.environ["DART_EB_TEMPLATE"]
    group = os.environ["DART_EB_SECURITY_GROUP_ID"]
    prefix = os.environ["DART_EB_CNAME_PREFIX"]
    if (
        not application or not template or not group or not prefix
        or region != os.environ["DART_EB_REGION"]
        or not cname_prefix.startswith(prefix)
        or not re.fullmatch(r"[a-z][a-z0-9-]{2,61}[a-z0-9]", cname_prefix)
    ):
        raise ValueError("EB reclaim configuration or CNAME outside approved scope")
    return application, template, group


def _eb_environment_name(cname_prefix: str) -> str:
    return os.environ.get("DART_EB_ENVIRONMENT_PREFIX", "coll-dart-eb-") + hashlib.sha256(
        cname_prefix.encode()
    ).hexdigest()[:16]


def _reclaim_ebs(cname_prefix: str, region: str, allow_create: bool = True) -> str:
    """Acquire one registered CNAME; only verified Ready is terminal success."""
    application, template, group = _eb_settings(cname_prefix, region)
    name = _eb_environment_name(cname_prefix)
    expected = f"{cname_prefix}.{region}.elasticbeanstalk.com"
    eb = boto3.client("elasticbeanstalk", region_name=region, config=_EB_CONFIG)
    environments = _eb_call(eb.describe_environments,
        ApplicationName=application, EnvironmentNames=[name], IncludeDeleted=False,
    )["Environments"]
    if not allow_create:
        errors = _eb_call(
            eb.describe_events, ApplicationName=application,
            EnvironmentName=name, Severity="ERROR", MaxRecords=10,
        )["Events"]
        if errors:
            raise RuntimeError(f"EB placeholder provisioning error: {errors[0]['Message']}")
    if not environments:
        if not allow_create:
            _logger.info("Accepted EB placeholder not visible yet: %s", name)
            return PROVISIONING
        create_start = dt.datetime.now(dt.timezone.utc).isoformat()
        try:
            response = _eb_call(eb.create_environment,
                ApplicationName=application, EnvironmentName=name,
                CNAMEPrefix=cname_prefix, TemplateName=template,
                Tags=[{"Key": "ManagedBy", "Value": "dart-eb"},
                      {"Key": "CnamePrefix", "Value": cname_prefix},
                      {"Key": "CleanupRequired", "Value": "true"}],
            )
        except ClientError as error:
            code = error.response["Error"]["Code"]
            message = error.response["Error"].get("Message", "")
            if code == "InvalidParameterValue" and message == f"DNS name ({expected}) is not available.":
                _logger.info(json.dumps({"operation": "CreateEnvironment", "outcome": NOT_YET,
                                         "name": name, "cname": expected, "error": error.response,
                                         "utc_start": create_start,
                                         "utc_end": dt.datetime.now(dt.timezone.utc).isoformat()}))
                return NOT_YET
            raise
        _logger.info(json.dumps({"operation": "CreateEnvironment", "outcome": PROVISIONING,
                                "name": name, "cname": expected,
                                "environment_id": response["EnvironmentId"],
                                "utc_start": create_start,
                                "utc_end": dt.datetime.now(dt.timezone.utc).isoformat(),
                                "metadata": response["ResponseMetadata"]}, default=str))
        return PROVISIONING
    if len(environments) != 1:
        raise RuntimeError("Ambiguous EB environment identity")
    environment = environments[0]
    if environment.get("CNAME") != expected:
        raise RuntimeError("Existing EB environment has a different CNAME")
    tags = {
        item["Key"]: item["Value"]
        for item in _eb_call(eb.list_tags_for_resource, ResourceArn=environment["EnvironmentArn"])["ResourceTags"]
    }
    required_tags = {"ManagedBy": "dart-eb", "CnamePrefix": cname_prefix}
    if any(key in tags and tags[key] != value for key, value in required_tags.items()):
        raise RuntimeError("Existing EB environment is not this controller's placeholder")
    status = environment["Status"]
    if not required_tags.items() <= tags.items():
        if status == "Launching":
            _logger.info(json.dumps({
                "operation": "AwaitEBTags", "outcome": PROVISIONING,
                "environment_id": environment["EnvironmentId"], "cname": expected,
                "missing_keys": sorted(required_tags.keys() - tags.keys()),
            }))
            return PROVISIONING
        raise RuntimeError("Existing EB environment is not this controller's placeholder")
    if status in ("Launching", "Updating"):
        return PROVISIONING
    if status != "Ready":
        raise RuntimeError(f"Placeholder entered unexpected EB state: {status}")
    resources = _eb_call(eb.describe_environment_resources, EnvironmentId=environment["EnvironmentId"])["EnvironmentResources"]
    instances = [item["Id"] for item in resources["Instances"]]
    if resources.get("LoadBalancers") or len(instances) != 1:
        raise RuntimeError("Ready EB placeholder lacks exactly one instance/no load balancer")
    ec2 = boto3.client("ec2", region_name=region, config=_EB_CONFIG)
    reservations = _eb_call(ec2.describe_instances, InstanceIds=instances)["Reservations"]
    actual_instances = [item for reservation in reservations for item in reservation["Instances"]]
    if len(actual_instances) != 1 or actual_instances[0]["State"]["Name"] != "running":
        raise RuntimeError("EB placeholder instance is not running")
    actual_groups = {item["GroupId"] for item in actual_instances[0]["SecurityGroups"]}
    if actual_groups != {group}:
        raise RuntimeError("EB placeholder security groups differ from approved configuration")
    groups = _eb_call(ec2.describe_security_groups, GroupIds=[group])["SecurityGroups"]
    if len(groups) != 1 or groups[0]["IpPermissions"]:
        raise RuntimeError("EB placeholder has inbound access")
    _logger.info(json.dumps({"operation": "VerifyEBReady", "outcome": SUCCESS,
                            "environment_id": environment["EnvironmentId"], "cname": expected,
                            "instance_ids": instances, "security_group": group}))
    return SUCCESS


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
    upper = event.get("observed_upper_seconds")
    if upper is None:
        upper = _elapsed_since_t0(event)
    if upper is None:
        return
    lower = float(event.get("last_fail_offset_seconds", 0.0))
    _dynamodb.Table(HISTORY_TABLE).put_item(
        Item={
            "class_region": f"{event['resource_class']}#{event['region']}",
            "ts": dt.datetime.now(dt.timezone.utc).isoformat(),
            "name": event.get("name", ""),
            "d_lower_seconds": str(math.floor(lower * 1000) / 1000),
            "d_upper_seconds": str(math.ceil(upper * 1000) / 1000),
        }
    )


def _load_history(resource_class: str, region: str) -> list[float]:
    """Load recent D estimates (seconds) for this class+region.

    Each stored observation is an interval; the schedule uses its midpoint,
    matching how the reported measurements estimate D.
    """
    resp = _dynamodb.Table(HISTORY_TABLE).query(
        KeyConditionExpression="class_region = :k",
        ExpressionAttributeValues={":k": f"{resource_class}#{region}"},
        ScanIndexForward=False,
        Limit=int(os.environ.get("DART_WINDOW", "200")),
    )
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
