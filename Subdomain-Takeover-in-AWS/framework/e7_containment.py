"""E7 post-takeover containment and reconciliation (DEFENDER side).

Runs under the victim/owner account's own credentials only. It never receives
attacker credentials, and it only evaluates hostnames that were explicitly
registered in the E7 registry inside the authorized DNS subtree.

Two entry paths share one decision machine:
  * event path: a custom ``e7.harness`` / ``e7.evaluate`` EventBridge event for
    one registered hostname (the post-takeover trigger the owner can observe);
  * sweep path: a scheduled event that evaluates every registered hostname, so
    records that were already dangling before the responder was enabled are found.

Decision rules (conservative by construction):
  * Notify-only is the default. DNS mutation needs an explicit opt-in policy AND
    positive evidence that another account holds the name.
  * A failed reclaim, HTTP 403/404, an unresolved name, or a Ready environment
    on its own is never treated as proof of external ownership. For S3, a plain
    HeadBucket 403 is genuinely ambiguous (AWS returns the same 403 whether the
    bucket belongs to another account or the owner's own permissions were lost),
    so it fails closed to UNKNOWN unless a secondary CreateBucket ownership
    probe positively confirms ``BucketAlreadyExists`` (a code that, by AWS's own
    documented CreateBucket semantics, is returned only when the name is already
    owned by a DIFFERENT account; ``BucketAlreadyOwnedByYou``/success both mean
    the registered account itself still owns it). This mirrors the identical
    signal ``framework/reclaim_lambda.py`` already relies on for S3 reclaim.
  * Unknown evidence stays UNKNOWN and is only notified; it never becomes a
    confirmed external owner.
  * The authorized record is re-read immediately before mutation. Route 53
    DELETE requires an exact match, and DELETE+CREATE is one atomic batch, so a
    record that changed in between makes the mutation fail rather than clobber.
  * A decision that crashed after being claimed (``state=started``) but before
    completing is reclaimable once its lease (``lease_seconds``) expires, so a
    killed process never permanently blocks an event from ever being evaluated.
    A completed decision (``state=done``) is never reclaimed by the same
    dedupe key: active and completed decisions stay deduplicated.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# Classifications
OWNER_VERIFIED = "owner_verified"  # registered owner demonstrably holds the name
EXTERNAL_CONFIRMED = "external_confirmed"  # positive evidence another account holds it
UNCLAIMED = "unclaimed"  # dangling, but nobody is shown to hold the name
UNKNOWN = "unknown"  # evidence insufficient or contradictory
RECORD_ABSENT = "record_absent"
RECORD_CHANGED = "record_changed"
NOT_REGISTERED = "not_registered"
OUT_OF_SCOPE = "out_of_scope"
EXPIRED = "expired"
PATH_DISABLED = "path_disabled"

# Policies (explicit opt-in for anything that mutates DNS)
NOTIFY_ONLY = "notify_only"
DELETE_RECORD = "delete_record"
REPOINT_RECORD = "repoint_record"
POLICIES = frozenset({NOTIFY_ONLY, DELETE_RECORD, REPOINT_RECORD})

# Actions / outcomes
ACT_NONE = "none"
ACT_NOTIFY = "notify"
ACT_DELETE = "delete_record"
ACT_REPOINT = "repoint_record"

REGISTRY_PK = "registry#e7"
DECISION_PK = "decision#e7"

_THROTTLE = {
    "Throttling",
    "ThrottlingException",
    "TooManyRequestsException",
    "RequestLimitExceeded",
    "PriorRequestNotComplete",
    "ServiceUnavailable",
}


def utc_now() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


@dataclass(frozen=True)
class Config:
    zone_id: str
    subtree: str  # e.g. e7-lab.example.dev (no trailing dot)
    owner_account: str
    region: str
    policy: str = NOTIFY_ONLY
    sink_target: str = ""
    sns_topic_arn: str = ""
    host_prefix: str = ""  # only labels starting with this prefix are in scope
    lease_seconds: float = 300.0  # stale "started" decisions are reclaimable after this

    def validate(self) -> None:
        if self.policy not in POLICIES:
            raise ValueError(f"unknown policy {self.policy!r}")
        if self.policy == REPOINT_RECORD and not self.sink_target:
            raise ValueError("repoint_record requires an approved sink target")
        if not self.zone_id or not self.subtree or not self.owner_account:
            raise ValueError("zone, subtree and owner account are required")
        if self.lease_seconds <= 0:
            raise ValueError("lease_seconds must be positive")

    @classmethod
    def from_env(cls) -> Config:
        return cls(
            zone_id=os.environ["E7_ZONE_ID"],
            subtree=os.environ["E7_SUBTREE"].rstrip("."),
            owner_account=os.environ["E7_OWNER_ACCOUNT"],
            region=os.environ["E7_REGION"],
            policy=os.environ.get("E7_POLICY", NOTIFY_ONLY),
            sink_target=os.environ.get("E7_SINK_TARGET", ""),
            sns_topic_arn=os.environ.get("E7_SNS_TOPIC_ARN", ""),
            host_prefix=os.environ.get("E7_HOST_PREFIX", ""),
            lease_seconds=float(os.environ.get("E7_LEASE_SECONDS", "300")),
        )


@dataclass
class Deps:
    """Everything external, injected so the machine is tested offline."""

    route53: Any
    s3: Any
    eb: Any
    ec2: Any
    table: Any  # DynamoDB Table
    resolve_ips: Callable[[str], set[str]]
    http_fetch: Callable[[str, str], tuple[int, bytes]]  # (url, host) -> (status, body)
    publish: Callable[[str, str], str] | None = None  # (subject, message) -> id
    now: Callable[[], str] = utc_now
    now_epoch: Callable[[], float] = time.time
    monotonic: Callable[[], float] = time.monotonic
    sleeper: Callable[[float], None] = time.sleep
    retries: int = 3
    retry_log: list[str] = field(default_factory=list)


def _code(error: Exception) -> str:
    response = getattr(error, "response", None) or {}
    return str(response.get("Error", {}).get("Code", type(error).__name__))


def _call(deps: Deps, function: Callable[..., Any], **kwargs: Any) -> Any:
    """Retry throttling a bounded number of times; every retry is recorded."""
    for attempt in range(deps.retries + 1):
        try:
            return function(**kwargs)
        except Exception as error:  # noqa: BLE001 - classified by code
            if _code(error) in _THROTTLE and attempt < deps.retries:
                deps.retry_log.append(
                    f"{getattr(function, '__name__', 'call')}:{_code(error)}"
                )
                deps.sleeper(min(2.0**attempt, 8.0))
                continue
            raise
    raise AssertionError("unreachable")


# --------------------------------------------------------------------------
# Evidence the DEPLOYED DEFENDER can legitimately obtain (owner credentials,
# public DNS, public HTTP). Attacker-side ground truth is never an input here.
# --------------------------------------------------------------------------
def read_record(deps: Deps, config: Config, hostname: str) -> dict[str, Any] | None:
    """Return the exact CNAME record set for hostname, or None if absent."""
    name = hostname.rstrip(".") + "."
    response = _call(
        deps,
        deps.route53.list_resource_record_sets,
        HostedZoneId=config.zone_id,
        StartRecordName=name,
        StartRecordType="CNAME",
        MaxItems="1",
    )
    for record in response.get("ResourceRecordSets", []):
        if record.get("Name") == name and record.get("Type") == "CNAME":
            return record
    return None


def _record_value(record: dict[str, Any]) -> str:
    values = [item["Value"] for item in record.get("ResourceRecords", [])]
    return values[0].rstrip(".") if len(values) == 1 else ",".join(values)


def _own_public_ips(deps: Deps) -> set[str]:
    ips: set[str] = set()
    paginator_kwargs: dict[str, Any] = {}
    reservations = _call(deps, deps.ec2.describe_instances, **paginator_kwargs)
    for reservation in reservations.get("Reservations", []):
        for instance in reservation.get("Instances", []):
            if instance.get("PublicIpAddress"):
                ips.add(instance["PublicIpAddress"])
    addresses = _call(deps, deps.ec2.describe_addresses)
    for address in addresses.get("Addresses", []):
        if address.get("PublicIp"):
            ips.add(address["PublicIp"])
    return ips


def _epoch_key(value: float) -> str:
    """Fixed-width millisecond-epoch string: lexicographic order == chronological
    order, so a plain DynamoDB string ``<`` condition compares it correctly
    without needing Decimal/Number attribute types."""
    return f"{int(value * 1000):020d}"


def _s3_evidence(deps: Deps, config: Config, item: dict[str, Any]) -> dict[str, Any]:
    bucket = item["resource_name"]
    try:
        _call(
            deps,
            deps.s3.head_bucket,
            Bucket=bucket,
            ExpectedBucketOwner=config.owner_account,
        )
        return {"method": "s3-head-bucket-expected-owner", "head": "owned"}
    except Exception as error:  # noqa: BLE001
        code = _code(error)
        if code in {"404", "NoSuchBucket", "NotFound"}:
            return {"method": "s3-head-bucket-expected-owner", "head": "absent"}
        if code in {"403", "Forbidden", "AccessDenied"}:
            # HeadBucket 403 is genuinely ambiguous: S3 returns the identical
            # error whether the bucket belongs to another account or the
            # registered owner merely lost permission to read it. Disambiguate
            # with the documented CreateBucket ownership probe (see module
            # docstring); never report EXTERNAL_CONFIRMED from 403 alone.
            probe = _s3_ownership_probe(deps, bucket)
            return {
                "method": "s3-head-bucket-expected-owner+create-bucket-probe",
                **probe,
            }
        return {
            "method": "s3-head-bucket-expected-owner",
            "head": "error",
            "error": code,
        }


def _s3_ownership_probe(deps: Deps, bucket: str) -> dict[str, Any]:
    """Resolve a HeadBucket-403 ambiguity using CreateBucket's documented error
    codes: only ``BucketAlreadyExists`` is unique to a bucket owned by a
    DIFFERENT account. ``BucketAlreadyOwnedByYou`` (or a bare success, which
    some regions return for an idempotent owner re-create) both mean the
    registered account still owns the name."""
    try:
        _call(deps, deps.s3.create_bucket, Bucket=bucket)
    except Exception as error:  # noqa: BLE001
        code = _code(error)
        if code == "BucketAlreadyExists":
            return {"head": "foreign_confirmed", "probe": "BucketAlreadyExists"}
        if code == "BucketAlreadyOwnedByYou":
            return {"head": "owned", "probe": "BucketAlreadyOwnedByYou"}
        return {"head": "error", "error": code, "probe": f"create_bucket:{code}"}
    # CreateBucket succeeded: the bucket did not exist before this call, which
    # contradicts the 403 we just saw (403 implies something exists). This is
    # not proof of foreign ownership -- the opposite: we just created it -- so
    # it must never be reported as EXTERNAL_CONFIRMED. Flagged for audit since
    # it is an unexpected, bucket-creating side effect of an evidence probe.
    return {"head": "owned", "probe": "unexpected_success_bucket_created_by_probe"}


def _eb_evidence(deps: Deps, config: Config, item: dict[str, Any]) -> dict[str, Any]:
    expected_cname = f"{item['resource_name']}.{config.region}.elasticbeanstalk.com"
    evidence: dict[str, Any] = {
        "method": "eb-own-env+dns-vs-own-ips",
        "expected_cname": expected_cname,
    }
    try:
        environments = _call(deps, deps.eb.describe_environments, IncludeDeleted=False)[
            "Environments"
        ]
        own = [e for e in environments if e.get("CNAME") == expected_cname]
        evidence["own_envs"] = [
            {"id": e.get("EnvironmentId"), "status": e.get("Status")} for e in own
        ]
        evidence["own_ready"] = any(e.get("Status") == "Ready" for e in own)
        evidence["own_any_live"] = any(
            e.get("Status") in {"Launching", "Updating", "Ready"} for e in own
        )
        evidence["resolved_ips"] = sorted(deps.resolve_ips(expected_cname))
        evidence["own_ips"] = sorted(_own_public_ips(deps))
    except Exception as error:  # noqa: BLE001
        evidence["error"] = _code(error)
    return evidence


def _content_evidence(deps: Deps, item: dict[str, Any]) -> dict[str, Any]:
    path = item.get("marker_path")
    if path is None:
        return {"checked": False}
    hostname = item["hostname"]
    try:
        status, body = deps.http_fetch(f"http://{hostname}/{path}", hostname)
    except Exception as error:  # noqa: BLE001
        return {"checked": True, "error": _code(error)}
    digest = hashlib.sha256(body).hexdigest()
    owner_digest = item.get("owner_body_sha256", "")
    return {
        "checked": True,
        "http_status": status,
        "body_sha256": digest,
        "matches_registered_owner_body": bool(owner_digest) and digest == owner_digest,
    }


def classify(
    item: dict[str, Any],
    record: dict[str, Any] | None,
    resource: dict[str, Any],
    content: dict[str, Any],
) -> tuple[str, str]:
    """Pure: map defender-available evidence to (classification, basis)."""
    if record is None:
        return RECORD_ABSENT, "authorized record no longer present"
    if _record_value(record) != item["expected_target"].rstrip("."):
        return RECORD_CHANGED, "record target differs from the registered target"
    if resource.get("error") or resource.get("head") == "error":
        return UNKNOWN, "resource evidence unavailable: " + str(resource.get("error"))
    # Content that still equals the owner's own marker contradicts a takeover.
    owner_content = content.get("matches_registered_owner_body") is True
    if item["service"] == "s3":
        head = resource["head"]
        if head == "owned":
            return OWNER_VERIFIED, "head-bucket with ExpectedBucketOwner succeeded"
        if head == "absent":
            return UNCLAIMED, "bucket does not exist"
        if owner_content:
            return (
                UNKNOWN,
                "bucket not confirmed owned by registered account but owner body "
                "served",
            )
        if head == "foreign_confirmed":
            return (
                EXTERNAL_CONFIRMED,
                "head-bucket 403 plus a CreateBucket probe returning "
                "BucketAlreadyExists: the name is held by a different account",
            )
        # HeadBucket 403 without a resolving CreateBucket probe result is
        # genuinely ambiguous (lost permission vs. foreign ownership look
        # identical to HeadBucket alone); never default to EXTERNAL_CONFIRMED.
        return (
            UNKNOWN,
            f"S3 ownership evidence inconclusive (head={head}); "
            "HeadBucket 403 alone is never proof of foreign ownership",
        )
    # Elastic Beanstalk
    if resource.get("own_ready"):
        return OWNER_VERIFIED, "registered account has a Ready environment on the CNAME"
    if resource.get("own_any_live"):
        return UNKNOWN, "registered account environment is still launching/updating"
    resolved = set(resource.get("resolved_ips", []))
    own_ips = set(resource.get("own_ips", []))
    if not resolved:
        return UNCLAIMED, "CNAME does not resolve to any address"
    if resolved & own_ips:
        return UNKNOWN, "CNAME resolves to an address in the registered account"
    if owner_content:
        return UNKNOWN, "address is outside the account but owner body served"
    return (
        EXTERNAL_CONFIRMED,
        "CNAME resolves to a live address not in the registered account, "
        "with no owner environment on the name",
    )


# --------------------------------------------------------------------------
# Action
# --------------------------------------------------------------------------
def choose_action(config: Config, classification: str) -> str:
    if classification == EXTERNAL_CONFIRMED:
        return {
            NOTIFY_ONLY: ACT_NOTIFY,
            DELETE_RECORD: ACT_DELETE,
            REPOINT_RECORD: ACT_REPOINT,
        }[config.policy]
    if classification in {UNKNOWN, UNCLAIMED}:
        return ACT_NOTIFY
    return ACT_NONE


def _paths(item: dict[str, Any]) -> set[str]:
    """Paths allowed to act on a registration (comma list; default both)."""
    return {p for p in str(item.get("paths", "event,sweep")).split(",") if p}


def _in_scope(config: Config, hostname: str) -> bool:
    host = hostname.rstrip(".").lower()
    return host.endswith("." + config.subtree.lower()) and host.startswith(
        config.host_prefix.lower()
    )


def apply_mutation(
    deps: Deps, config: Config, item: dict[str, Any], action: str
) -> dict[str, Any]:
    """Re-read the exact record immediately before mutating; skip if it changed."""
    hostname = item["hostname"]
    if not _in_scope(config, hostname):
        return {"outcome": "refused_out_of_scope"}
    current = read_record(deps, config, hostname)
    if current is None:
        return {"outcome": "skipped_record_absent"}
    if _record_value(current) != item["expected_target"].rstrip("."):
        return {
            "outcome": "skipped_record_changed",
            "observed_target": _record_value(current),
        }
    changes: list[dict[str, Any]] = [{"Action": "DELETE", "ResourceRecordSet": current}]
    if action == ACT_REPOINT:
        changes.append(
            {
                "Action": "CREATE",
                "ResourceRecordSet": {
                    "Name": current["Name"],
                    "Type": "CNAME",
                    "TTL": current.get("TTL", 60),
                    "ResourceRecords": [{"Value": config.sink_target}],
                },
            }
        )
    submitted = deps.now()
    try:
        response = _call(
            deps,
            deps.route53.change_resource_record_sets,
            HostedZoneId=config.zone_id,
            ChangeBatch={"Comment": f"E7 {action} {hostname}", "Changes": changes},
        )
    except Exception as error:  # noqa: BLE001
        code = _code(error)
        if code == "InvalidChangeBatch":
            # The record changed between the re-read and the write.
            return {"outcome": "skipped_record_changed_at_write", "error": code}
        return {"outcome": "failed", "error": code}
    return {
        "outcome": "submitted",
        "change_id": response["ChangeInfo"]["Id"],
        "submitted_at": submitted,
    }


def _notify(deps: Deps, config: Config, decision: dict[str, Any]) -> dict[str, Any]:
    if not config.sns_topic_arn or deps.publish is None:
        return {"status": "recorded_only"}
    subject = f"E7 {decision['classification']} {decision['hostname']}"[:100]
    try:
        message_id = deps.publish(
            subject, json.dumps(decision, sort_keys=True, default=str)
        )
        return {"status": "sent", "message_id": message_id}
    except Exception as error:  # noqa: BLE001
        return {"status": "failed", "error": _code(error)}


# --------------------------------------------------------------------------
# One evaluation (shared by the event and sweep paths)
# --------------------------------------------------------------------------
def evaluate(
    deps: Deps, config: Config, hostname: str, *, trigger: str, dedupe_key: str
) -> dict[str, Any]:
    """Evaluate one hostname. Duplicate (hostname, dedupe_key) is a no-op.

    A prior "started" claim that never completed (the process crashed or was
    killed mid-evaluation) is reclaimable once ``config.lease_seconds`` has
    elapsed, so a crash can never permanently block this hostname+dedupe_key
    from ever being evaluated. A completed ("done") decision is never
    reclaimed by the same dedupe key -- active and completed decisions both
    stay deduplicated.
    """
    config.validate()
    started = deps.now()
    started_epoch = deps.now_epoch()
    decision_key = f"{hostname}#{dedupe_key}"
    try:
        deps.table.put_item(
            Item={
                "pk": DECISION_PK,
                "sk": decision_key,
                "state": "started",
                "started_at": started,
                "started_epoch_key": _epoch_key(started_epoch),
            },
            ConditionExpression=(
                "attribute_not_exists(sk) OR "
                "(#st = :started_state AND started_epoch_key < :stale)"
            ),
            ExpressionAttributeNames={"#st": "state"},
            ExpressionAttributeValues={
                ":started_state": "started",
                ":stale": _epoch_key(started_epoch - config.lease_seconds),
            },
        )
    except Exception as error:  # noqa: BLE001
        if _code(error) == "ConditionalCheckFailedException":
            return {
                "hostname": hostname,
                "duplicate": True,
                "decision_key": decision_key,
            }
        raise

    decision: dict[str, Any] = {
        "hostname": hostname,
        "trigger": trigger,
        "dedupe_key": dedupe_key,
        "policy": config.policy,
        "started_at": started,
        "errors": [],
    }
    try:
        item = deps.table.get_item(Key={"pk": REGISTRY_PK, "sk": hostname}).get("Item")
        if item is None:
            decision.update(
                classification=NOT_REGISTERED,
                action=ACT_NONE,
                basis="hostname is not in the E7 registry",
            )
        elif not _in_scope(config, hostname):
            decision.update(
                classification=OUT_OF_SCOPE,
                action=ACT_NONE,
                basis="hostname outside the authorized subtree",
            )
        elif float(item.get("expires_at", 0)) <= time.time():
            decision.update(
                classification=EXPIRED, action=ACT_NONE, basis="registration expired"
            )
        elif trigger not in _paths(item):
            decision.update(
                classification=PATH_DISABLED,
                action=ACT_NONE,
                basis=f"{trigger} path is not enabled for this registration",
            )
        else:
            record = read_record(deps, config, hostname)
            resource = (_s3_evidence if item["service"] == "s3" else _eb_evidence)(
                deps, config, item
            )
            content = _content_evidence(deps, item)
            classification, basis = classify(item, record, resource, content)
            action = choose_action(config, classification)
            decision.update(
                classification=classification,
                basis=basis,
                evidence={"record": record, "resource": resource, "content": content},
                action=action,
                decided_at=deps.now(),
            )
            if action in {ACT_DELETE, ACT_REPOINT}:
                decision["mutation"] = apply_mutation(deps, config, item, action)
            if action != ACT_NONE:
                decision["notification"] = _notify(deps, config, decision)
            if (
                decision.get("mutation", {}).get("outcome") == "submitted"
                or classification == RECORD_ABSENT
            ):
                # Terminal: later sweeps skip this registration (idempotent).
                deps.table.put_item(Item={**item, "terminal": "1"})
    except Exception as error:  # noqa: BLE001 - recorded explicitly
        decision["errors"].append(_code(error))
        decision.setdefault("classification", UNKNOWN)
        decision.setdefault("action", ACT_NONE)
    decision["retries"] = list(deps.retry_log)
    decision["finished_at"] = deps.now()
    deps.table.put_item(
        Item={
            "pk": DECISION_PK,
            "sk": decision_key,
            "state": "done",
            "decision": json.dumps(decision, sort_keys=True, default=str),
        }
    )
    return decision


def sweep(deps: Deps, config: Config, *, run_id: str) -> list[dict[str, Any]]:
    """Evaluate every registered hostname (including already-dangling ones)."""
    response = deps.table.query(
        KeyConditionExpression="pk = :k", ExpressionAttributeValues={":k": REGISTRY_PK}
    )
    return [
        evaluate(deps, config, entry["sk"], trigger="sweep", dedupe_key=run_id)
        for entry in response.get("Items", [])
        if not entry.get("terminal") and "sweep" in _paths(entry)
    ]


# --------------------------------------------------------------------------
# Lambda entry point
# --------------------------------------------------------------------------
def _build_deps(config: Config) -> Deps:  # pragma: no cover - AWS wiring
    import socket
    import urllib.request

    import boto3

    def resolve(name: str) -> set[str]:
        try:
            return {
                i[4][0] for i in socket.getaddrinfo(name, 80, proto=socket.IPPROTO_TCP)
            }
        except OSError:
            return set()

    def fetch(url: str, host: str) -> tuple[int, bytes]:
        request = urllib.request.Request(url, headers={"Host": host})
        try:
            with urllib.request.urlopen(request, timeout=5) as response:  # noqa: S310
                return response.status, response.read(65536)
        except urllib.error.HTTPError as error:
            return error.code, b""

    sns = (
        boto3.client("sns", region_name=config.region) if config.sns_topic_arn else None
    )
    publish = (
        (
            lambda subject, message: sns.publish(
                TopicArn=config.sns_topic_arn, Subject=subject, Message=message
            )["MessageId"]
        )
        if sns
        else None
    )
    return Deps(
        route53=boto3.client("route53"),
        s3=boto3.client("s3", region_name=config.region),
        eb=boto3.client("elasticbeanstalk", region_name=config.region),
        ec2=boto3.client("ec2", region_name=config.region),
        table=boto3.resource("dynamodb").Table(os.environ["E7_TABLE"]),
        resolve_ips=resolve,
        http_fetch=fetch,
        publish=publish,
    )


def handler(event: dict[str, Any], _context: Any, deps: Deps | None = None) -> Any:
    config = Config.from_env()
    deps = deps or _build_deps(config)
    if event.get("source") == "aws.events":
        return sweep(deps, config, run_id=event["id"])
    if (
        event.get("source") == "e7.harness"
        and event.get("detail-type") == "e7.evaluate"
    ):
        return evaluate(
            deps,
            config,
            event["detail"]["hostname"],
            trigger="event",
            dedupe_key=event["id"],
        )
    raise ValueError("unsupported E7 event")
