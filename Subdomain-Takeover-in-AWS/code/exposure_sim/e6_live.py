"""Live wiring for the E6 latency-breakdown campaign (not unit-tested).

Measures the DEPLOYED responder's per-stage latency on ONE owner account. For
each trial the runner provisions an original resource, deletes it (t0), lets the
isolated team-e6 responder react, and correlates stage timestamps end to end:

  delete (runner) -> CloudTrail eventTime -> workflow start -> Lambda handler
  entry -> first reclaim attempt (action-ready) -> reclaim accepted
  -> verified Ready (EB: measured externally here; S3: usable immediately).

Route 53 is NOT on this remediation path -- the preventive reclaim recreates the
resource under the same name and makes no DNS change -- so that stage is recorded
as not-applicable with an explanation, never a synthetic change.

The EB path runs against the E6 state-machine variant that stops at "accepted"
(statemachine-e6.asl.json), so Step Functions transitions stay inside the
free-tier allowance; verified-Ready is polled here instead. Pure parsing and
summary logic lives in e6_stages.py (unit-tested); this module only binds it to
boto3 and the deployment.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from .e4_drivers import EbDriver, S3Driver
from .e6_stages import count_state_transitions, extract_sfn_stages, stage_durations

EB_TRIAL_COST_USD = 0.03
S3_TRIAL_COST_USD = 0.002


def _utc_now_epoch() -> float:
    return dt.datetime.now(dt.UTC).timestamp()


def _iso_to_epoch(value: str | None) -> float | None:
    if not value:
        return None
    try:
        text = value.replace("Z", "+00:00")
        parsed = dt.datetime.fromisoformat(text)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.UTC)
        return parsed.timestamp()
    except ValueError:
        return None


def _eb_env_name(cname_prefix: str, suffix: str = "own") -> str:
    digest = hashlib.sha256(f"{cname_prefix}:{suffix}".encode()).hexdigest()[:16]
    return f"team-e6-env-{suffix}-{digest}"[:40]


def _reclaim_env_name(name_prefix: str, cname_prefix: str) -> str:
    """Mirror reclaim_lambda._eb_environment_name for the placeholder env."""
    return f"{name_prefix}-eb-" + hashlib.sha256(cname_prefix.encode()).hexdigest()[:16]


def _epoch(value: Any) -> float | None:
    if value is None:
        return None
    if isinstance(value, int | float):
        return float(value)
    try:
        return value.timestamp()
    except AttributeError:
        return _iso_to_epoch(str(value))


def _find_execution(sfn: Any, state_machine_arn: str, name: str, t0_epoch=None):
    """Return (executionArn, startEpoch, inputDict) for THIS trial's execution.

    Matches on the resource name AND, when ``t0_epoch`` is given, only executions
    that started at/after the deletion (minus a small clock-skew epsilon). This
    makes correlation robust to name reuse: a stale same-name execution from an
    earlier run (its startDate precedes this trial's t0) is never matched.
    """
    cutoff = None if t0_epoch is None else (t0_epoch - 5.0)
    token = None
    while True:
        kwargs = {"stateMachineArn": state_machine_arn, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        page = sfn.list_executions(**kwargs)
        for ex in page.get("executions", []):
            start = _epoch(ex.get("startDate"))
            if cutoff is not None and start is not None and start < cutoff:
                continue
            desc = sfn.describe_execution(executionArn=ex["executionArn"])
            try:
                payload = json.loads(desc.get("input", "{}"))
            except json.JSONDecodeError:
                continue
            if payload.get("name") == name:
                return ex["executionArn"], start, payload
        token = page.get("nextToken")
        if not token:
            return None, None, None


def _collect_execution(
    sfn: Any,
    state_machine_arn: str,
    name: str,
    *,
    t0_epoch: float | None = None,
    deadline_monotonic: float,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
    poll_s: float = 15.0,
) -> dict[str, Any]:
    """Wait for the responder execution to terminate; gather history + output."""
    execution_arn = start_epoch = payload = None
    status = "NO_EXECUTION"
    output: dict[str, Any] = {}
    while monotonic() < deadline_monotonic:
        if execution_arn is None:
            execution_arn, start_epoch, payload = _find_execution(
                sfn, state_machine_arn, name, t0_epoch
            )
        if execution_arn is not None:
            desc = sfn.describe_execution(executionArn=execution_arn)
            status = desc["status"]
            if status != "RUNNING":
                try:
                    output = json.loads(desc.get("output", "{}") or "{}")
                except json.JSONDecodeError:
                    output = {}
                break
        if monotonic() + poll_s >= deadline_monotonic:
            break
        sleeper(poll_s)
    history: list[dict[str, Any]] = []
    if execution_arn is not None:
        token = None
        while True:
            kwargs = {
                "executionArn": execution_arn,
                "maxResults": 1000,
                "includeExecutionData": False,
            }
            if token:
                kwargs["nextToken"] = token
            page = sfn.get_execution_history(**kwargs)
            history += page.get("events", [])
            token = page.get("nextToken")
            if not token:
                break
    return {
        "execution_arn": execution_arn,
        "start_epoch": start_epoch,
        "input": payload or {},
        "status": status,
        "output": output,
        "history": history,
    }


def _lookup_cloudtrail(
    ct: Any,
    event_name: str,
    resource_value: str,
    *,
    max_wait_s: float,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
) -> dict[str, Any]:
    """Best-effort authoritative CloudTrail eventID + eventTime for the delete.

    CloudTrail lookup is eventually consistent (minutes), so this is bounded and
    may return nulls; the EventBridge envelope time is captured separately.
    """
    deadline = monotonic() + max_wait_s
    while monotonic() < deadline:
        try:
            resp = ct.lookup_events(
                LookupAttributes=[
                    {"AttributeKey": "EventName", "AttributeValue": event_name}
                ],
                MaxResults=50,
            )
        except Exception:  # pragma: no cover - network/permission variance
            return {"event_id": None, "event_time_utc": None, "found": False}
        for ev in resp.get("Events", []):
            try:
                detail = json.loads(ev.get("CloudTrailEvent", "{}"))
            except json.JSONDecodeError:
                continue
            blob = json.dumps(detail)
            if resource_value in blob:
                return {
                    "event_id": detail.get("eventID"),
                    "event_time_utc": _iso_to_epoch(detail.get("eventTime")),
                    "found": True,
                }
        if monotonic() + 20.0 >= deadline:
            break
        sleeper(20.0)
    return {"event_id": None, "event_time_utc": None, "found": False}


def _fetch_lambda_entry(
    logs: Any,
    log_group: str,
    name: str,
    *,
    start_epoch: float | None,
    end_epoch: float | None,
) -> dict[str, Any]:
    """Best-effort Lambda handler entry + requestId + CreateEnvironment accepted."""
    if start_epoch is None:
        return {
            "handler_entry_utc": None,
            "request_id": None,
            "create_accepted_utc": None,
            "found": False,
        }
    start_ms = int((start_epoch - 30) * 1000)
    end_ms = int(((end_epoch or (start_epoch + 1200)) + 60) * 1000)
    try:
        events = []
        token = None
        while True:
            kw = {
                "logGroupName": log_group,
                "startTime": start_ms,
                "endTime": end_ms,
                "limit": 2000,
            }
            if token:
                kw["nextToken"] = token
            page = logs.filter_log_events(**kw)
            events += page.get("events", [])
            token = page.get("nextToken")
            if not token or len(events) >= 4000:
                break
    except Exception:  # pragma: no cover
        return {
            "handler_entry_utc": None,
            "request_id": None,
            "create_accepted_utc": None,
            "found": False,
        }
    handler_entry = request_id = create_accepted = None
    for ev in sorted(events, key=lambda e: e.get("timestamp", 0)):
        msg = ev.get("message", "")
        ts = ev.get("timestamp", 0) / 1000.0
        if msg.startswith("START RequestId:") and handler_entry is None:
            handler_entry = ts
            parts = msg.split()
            if len(parts) >= 3:
                request_id = parts[2]
        if '"operation": "CreateEnvironment"' in msg and name in msg:
            try:
                payload = json.loads(msg[msg.index("{") :])
                create_accepted = _iso_to_epoch(payload.get("utc_end")) or ts
            except (ValueError, json.JSONDecodeError):
                create_accepted = ts
    return {
        "handler_entry_utc": handler_entry,
        "request_id": request_id,
        "create_accepted_utc": create_accepted,
        "found": handler_entry is not None,
    }


def _poll_eb_ready(
    eb: Any,
    application: str,
    env_name: str,
    expected_cname: str,
    *,
    deadline_monotonic: float,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
    poll_s: float = 20.0,
) -> float | None:
    """Externally measure verified-Ready for the reclaim placeholder env."""
    while monotonic() < deadline_monotonic:
        try:
            envs = eb.describe_environments(
                ApplicationName=application,
                EnvironmentNames=[env_name],
                IncludeDeleted=False,
            ).get("Environments", [])
        except Exception:  # pragma: no cover
            envs = []
        for e in envs:
            if e.get("CNAME") == expected_cname and e.get("Status") == "Ready":
                return _utc_now_epoch()
        if monotonic() + poll_s >= deadline_monotonic:
            break
        sleeper(poll_s)
    return None


def run_e6_trial(
    *,
    deployment: dict[str, Any],
    trial_id: str,
    service: str,
    resource_name: str,
    schedule: dict[str, Any],
    region: str,
    owner_profile: str,
    raw_dir: Path,
    is_canary: bool = False,
    workflow_deadline_s: float = 900.0,
    ready_deadline_s: float = 1200.0,
    sleeper: Callable[[float], None] = time.sleep,
) -> dict[str, Any]:
    """Run one E6 latency-breakdown trial and return a correlated record."""
    import boto3

    monotonic = time.monotonic
    owner = boto3.Session(profile_name=owner_profile, region_name=region)
    s3c = owner.client("s3", region_name=region)
    ebc = owner.client("elasticbeanstalk", region_name=region)
    sfn = owner.client("stepfunctions", region_name=region)
    ct = owner.client("cloudtrail", region_name=region)
    logs = owner.client("logs", region_name=region)
    table = owner.resource("dynamodb", region_name=region).Table(
        deployment["history_table"]
    )
    state_machine_arn = deployment["state_machine_arn"]
    reclaim_log_group = deployment["reclaim_log_group"]
    name_prefix = deployment["name_prefix"]

    trial_dir = raw_dir / trial_id
    trial_dir.mkdir(parents=True, exist_ok=True)
    notes: list[str] = []
    error_count = 0

    def put_policy(max_attempts: int) -> None:
        table.put_item(
            Item={
                "class_region": f"policy#{'ebs' if service == 'eb' else 's3'}#{region}",
                "ts": resource_name,
                "start_offset_seconds": str(schedule["start_offset_seconds"]),
                "delta_seconds": str(schedule["delta_seconds"]),
                "max_attempts": str(max_attempts),
            }
        )

    # Build the driver (owner-only; attacker params reuse owner clients and are
    # never exercised in E6 -- no second account is involved).
    if service == "s3":
        driver: Any = S3Driver(
            name=resource_name,
            region=region,
            owner_s3=s3c,
            attacker_s3=s3c,
            victim_account=deployment["owner_account"],
            attacker_account=deployment["owner_account"],
            monotonic=monotonic,
        )
        cost = S3_TRIAL_COST_USD
        reclaim_env = None
    else:
        driver = EbDriver(
            cname_prefix=resource_name,
            region=region,
            owner_env_name=_eb_env_name(resource_name, "own"),
            application=deployment["owner"]["eb_application"],
            template=deployment["owner"]["eb_template"],
            owner_eb=ebc,
            attacker_eb=ebc,
            attacker_application=deployment["owner"]["eb_application"],
            attacker_template=deployment["owner"]["eb_template"],
            attacker_env_name=_eb_env_name(resource_name, "atk"),
            dynamodb_put=lambda item: table.put_item(Item=item),
            history_table_class_region=f"inventory#ebs#{region}",
            victim_account=deployment["owner_account"],
            monotonic=monotonic,
            sleeper=sleeper,
            owner_ec2=owner.client("ec2", region_name=region),
            attacker_ec2=owner.client("ec2", region_name=region),
        )
        cost = EB_TRIAL_COST_USD
        reclaim_env = _reclaim_env_name(name_prefix, resource_name)

    record: dict[str, Any] = {
        "trial_id": trial_id,
        "service": service,
        "resource_name": resource_name,
        "is_canary": is_canary,
        "region": region,
        "schedule": schedule,
        "route53_stage": "not_applicable",
        "route53_note": "The preventive reclaim recreates the resource under the "
        "same name and makes no Route 53 change, so there is no "
        "DNS-propagation stage on this remediation path.",
    }
    stages: dict[str, Any] = {}
    try:
        put_policy(int(schedule["max_attempts"]))
        prov = driver.owner_provision()
        record["provision"] = prov

        # t0: deletion (runner-side, single-host UTC + monotonic).
        delete_start_utc = _utc_now_epoch()
        delete_start_mono = monotonic()
        deletion = driver.owner_delete()
        delete_end_utc = _utc_now_epoch()
        stages["delete_request_start_utc"] = delete_start_utc
        stages["delete_response_utc"] = delete_end_utc
        record["delete"] = deletion

        # Follow the deployed responder execution.
        execu = _collect_execution(
            sfn,
            state_machine_arn,
            resource_name,
            t0_epoch=delete_start_utc,
            deadline_monotonic=delete_start_mono + workflow_deadline_s,
            monotonic=monotonic,
            sleeper=sleeper,
        )
        (trial_dir / "sfn-history.json").write_text(
            json.dumps(execu["history"], indent=2, default=str), encoding="utf-8"
        )
        sfn_stages = extract_sfn_stages(execu["history"])
        record["sfn_status"] = execu["status"]
        record["execution_arn"] = execu["execution_arn"]
        record["state_transitions"] = count_state_transitions(execu["history"])
        record["reclaim_attempts"] = sfn_stages["reclaim_attempts"]
        record["terminal_state"] = sfn_stages["terminal_state"]
        record["duplicate_execution_started"] = sfn_stages[
            "duplicate_execution_started"
        ]
        stages["execution_started_utc"] = (
            sfn_stages["execution_started_utc"] or execu["start_epoch"]
        )
        stages["first_reclaim_entered_utc"] = sfn_stages["first_reclaim_entered_utc"]
        stages["first_reclaim_task_started_utc"] = sfn_stages[
            "first_reclaim_task_started_utc"
        ]

        # EventBridge envelope time (S3) / CloudTrail eventTime in input (EB).
        inp = execu["input"]
        stages["eventbridge_started_at_utc"] = _iso_to_epoch(inp.get("started_at"))
        if service == "eb":
            # The EB router copies the CloudTrail eventTime + eventID into input.
            stages["cloudtrail_event_time_utc"] = _iso_to_epoch(inp.get("started_at"))
            record["cloudtrail_event_id"] = inp.get("cloudtrail_event_id")
            record["cloudtrail_source"] = "eb-router-input (authoritative)"

        # Lambda handler entry + requestId + create-accepted (best-effort).
        lam = _fetch_lambda_entry(
            logs,
            reclaim_log_group,
            resource_name,
            start_epoch=stages["execution_started_utc"],
            end_epoch=sfn_stages["terminal_utc"],
        )
        (trial_dir / "lambda-logs.json").write_text(
            json.dumps(lam, indent=2, default=str), encoding="utf-8"
        )
        stages["lambda_handler_entry_utc"] = lam["handler_entry_utc"]
        record["lambda_request_id"] = lam["request_id"]

        # Acquisition / creation-accepted.
        if service == "eb":
            acc = _iso_to_epoch(execu["output"].get("recl", {}).get("acquired_at"))
            stages["create_accepted_utc"] = lam["create_accepted_utc"] or acc
            # Verified Ready measured externally (keeps SFN transitions low).
            expected_cname = f"{resource_name}.{region}.elasticbeanstalk.com"
            stages["verified_ready_utc"] = _poll_eb_ready(
                ebc,
                deployment["owner"]["eb_application"],
                reclaim_env,
                expected_cname,
                deadline_monotonic=delete_start_mono + ready_deadline_s,
                monotonic=monotonic,
                sleeper=sleeper,
            )
            if stages["verified_ready_utc"] is None:
                notes.append("EB reclaim placeholder did not reach Ready in horizon")
        else:
            # S3: usable as soon as the bucket exists; terminal == accepted.
            stages["create_accepted_utc"] = sfn_stages["terminal_utc"]
            try:
                s3c.head_bucket(
                    Bucket=resource_name,
                    ExpectedBucketOwner=deployment["owner_account"],
                )
                stages["verified_ready_utc"] = _utc_now_epoch()
            except Exception:
                stages["verified_ready_utc"] = None
                notes.append("S3 bucket not confirmed usable post-reclaim")

        # Authoritative CloudTrail eventTime + eventID (bounded; may be delayed).
        event_name = "DeleteBucket" if service == "s3" else "TerminateEnvironment"
        resource_value = (
            resource_name
            if service == "s3"
            else record.get("delete", {}).get("environment_id", resource_name)
        )
        ctr = _lookup_cloudtrail(
            ct,
            event_name,
            resource_value,
            max_wait_s=120.0,
            monotonic=monotonic,
            sleeper=sleeper,
        )
        (trial_dir / "cloudtrail.json").write_text(
            json.dumps(ctr, indent=2, default=str), encoding="utf-8"
        )
        if ctr["found"]:
            stages["cloudtrail_event_time_utc"] = ctr["event_time_utc"]
            record["cloudtrail_event_id"] = ctr["event_id"]
            record["cloudtrail_source"] = "lookup_events (authoritative)"
        elif service == "s3":
            notes.append(
                "CloudTrail lookup not yet consistent; using EventBridge "
                "envelope time for deletion->workflow bracket"
            )

    except Exception as exc:  # live failure: record and still try to clean up.
        error_count += 1
        record["error"] = f"{type(exc).__name__}: {exc}"
        notes.append("trial raised; see error")
    finally:
        # Disarm so teardown deletion is not re-reclaimed (E4-corrected approach).
        try:
            put_policy(0)
        except Exception as exc:  # pragma: no cover
            notes.append(f"disarm failed: {exc}")
        try:
            cleanup = driver.cleanup()
            record["cleanup"] = cleanup
        except Exception as exc:
            error_count += 1
            record["cleanup"] = {"verified_absent": False, "error": str(exc)}

    durations = stage_durations(stages)
    record["stages_utc"] = stages
    record["durations_s"] = durations
    record["notes"] = notes
    record["error_count"] = error_count
    record["estimated_cost_usd"] = cost

    # Classify: valid if we observed the full reactive chain through verified
    # readiness; censored if the workflow or readiness did not complete in the
    # horizon; invalid on error.
    if error_count:
        status = "invalid"
    elif (
        stages.get("verified_ready_utc") is not None
        and stages.get("create_accepted_utc") is not None
        and stages.get("execution_started_utc") is not None
    ):
        status = "valid"
    else:
        status = "censored"
    record["status"] = status
    (trial_dir / "result.json").write_text(
        json.dumps(record, indent=2, sort_keys=True, default=str), encoding="utf-8"
    )
    return record
