"""E4 second-account attacker racer (AUTHORIZED, two-account test only).

From the owner's deletion time t0, a separate authorized account polls every
``interval_s`` seconds trying to ACQUIRE the released name (S3 bucket create, or
EB environment create on the original CNAME prefix). It records every attempt
and the first verified acquisition, then stops. It never serves third-party
traffic, never scans names it was not given, and only ever touches the single
registered test name for the episode.

Acquisition here means the attacker's create was accepted (it now holds the
name/CNAME). Who holds the name at the end of the episode is decided by the
owner-side classifier via authenticated ownership checks; this module only
captures the attacker's own attempts and its first acceptance.

Everything external is injected (client, monotonic clock, sleeper, recorder) so
the control flow is unit-tested without touching AWS.
"""

from __future__ import annotations

import datetime as dt
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any, Protocol

from botocore.exceptions import ClientError

# Terminal/transient outcome tokens for one acquisition attempt.
ACQUIRED = "ACQUIRED"  # attacker's create accepted; it holds the name
NOT_YET = "NOT_YET"  # name not released yet; keep polling
DEFENDER_HOLDS = "DEFENDER_HOLDS"  # another account already holds it (terminal)
ERROR = "ERROR"  # unexpected provider error (recorded, re-raised)


def _utc_now_iso() -> str:
    return dt.datetime.now(dt.UTC).isoformat()


class _Clock(Protocol):
    def __call__(self) -> float: ...


@dataclass
class AttackerAttempt:
    sequence: int
    timestamp_utc: str
    offset_s: float
    outcome: str
    request_id: str = ""
    error_code: str = ""
    detail: str = ""


@dataclass
class AttackerResult:
    """Outcome of the attacker's polling for one episode."""

    acquired: bool
    acquired_at_utc: str | None
    acquired_offset_s: float | None
    defender_holds_observed: bool
    attempts: list[AttackerAttempt] = field(default_factory=list)
    attempt_count: int = 0
    last_offset_s: float | None = None


def _error(exc: ClientError) -> tuple[str, str]:
    err = exc.response.get("Error", {})
    meta = exc.response.get("ResponseMetadata", {})
    return err.get("Code", ""), meta.get("RequestId", "")


def try_acquire_s3(s3: Any, bucket: str, region: str) -> tuple[str, str, str]:
    """One S3 acquisition attempt. Returns (outcome, error_code, request_id)."""
    try:
        kwargs: dict[str, Any] = {"Bucket": bucket}
        if region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": region}
        s3.create_bucket(**kwargs)
        return ACQUIRED, "", ""
    except ClientError as exc:
        code, request_id = _error(exc)
        if code == "BucketAlreadyOwnedByYou":
            return ACQUIRED, code, request_id
        if code == "OperationAborted":
            return NOT_YET, code, request_id  # deletion still in flight
        if code == "BucketAlreadyExists":
            return DEFENDER_HOLDS, code, request_id  # held by another account
        raise


def try_acquire_eb(
    eb: Any,
    cname_prefix: str,
    region: str,
    *,
    application: str,
    template: str,
    environment_name: str,
) -> tuple[str, str, str]:
    """One EB acquisition attempt on the original CNAME prefix.

    An accepted CreateEnvironment means the attacker now holds the CNAME. The
    exact "DNS name (...) is not available." message means the name is still
    held (by the owner's not-yet-released environment or by a defender that
    re-grabbed it) and the attacker keeps polling.
    """
    expected = f"{cname_prefix}.{region}.elasticbeanstalk.com"
    try:
        response = eb.create_environment(
            ApplicationName=application,
            EnvironmentName=environment_name,
            CNAMEPrefix=cname_prefix,
            TemplateName=template,
            Tags=[
                {"Key": "ManagedBy", "Value": "e4-attacker"},
                {"Key": "CnamePrefix", "Value": cname_prefix},
                {"Key": "CleanupRequired", "Value": "true"},
            ],
        )
        return ACQUIRED, "", response.get("EnvironmentId", "")
    except ClientError as exc:
        code, request_id = _error(exc)
        message = exc.response.get("Error", {}).get("Message", "")
        if (
            code == "InvalidParameterValue"
            and message == f"DNS name ({expected}) is not available."
        ):
            return NOT_YET, code, request_id
        raise


def poll_acquire(
    attempt_fn: Callable[[], tuple[str, str, str]],
    *,
    deadline_offset_s: float,
    interval_s: float,
    monotonic: _Clock,
    sleeper: Callable[[float], None],
    t0_monotonic: float,
    recorder: Callable[[AttackerAttempt], None] | None = None,
) -> AttackerResult:
    """Poll ``attempt_fn`` every ``interval_s`` until acquisition/terminal/deadline.

    ``attempt_fn`` returns (outcome, error_code, detail). Offsets are measured
    from ``t0_monotonic`` (the owner's deletion instant). Stops on ACQUIRED or
    DEFENDER_HOLDS, or when the next attempt would fall past the deadline.
    """
    result = AttackerResult(
        acquired=False,
        acquired_at_utc=None,
        acquired_offset_s=None,
        defender_holds_observed=False,
    )
    sequence = 0
    while True:
        offset = monotonic() - t0_monotonic
        if offset > deadline_offset_s:
            break
        sequence += 1
        try:
            outcome, error_code, detail = attempt_fn()
        except ClientError as exc:
            error_code, request_id = _error(exc)
            attempt = AttackerAttempt(
                sequence=sequence,
                timestamp_utc=_utc_now_iso(),
                offset_s=offset,
                outcome=ERROR,
                request_id=request_id,
                error_code=error_code,
                detail=str(exc),
            )
            result.attempts.append(attempt)
            result.attempt_count = sequence
            if recorder:
                recorder(attempt)
            raise
        attempt = AttackerAttempt(
            sequence=sequence,
            timestamp_utc=_utc_now_iso(),
            offset_s=offset,
            outcome=outcome,
            error_code=error_code,
            detail=detail,
        )
        result.attempts.append(attempt)
        result.last_offset_s = offset
        if recorder:
            recorder(attempt)

        if outcome == ACQUIRED:
            result.acquired = True
            result.acquired_at_utc = attempt.timestamp_utc
            result.acquired_offset_s = offset
            break
        if outcome == DEFENDER_HOLDS:
            result.defender_holds_observed = True
            break
        # NOT_YET: wait and retry, unless the next attempt would exceed deadline.
        if (monotonic() - t0_monotonic) + interval_s > deadline_offset_s:
            break
        sleeper(interval_s)

    result.attempt_count = sequence
    return result
