"""E6 latency-breakdown stage extraction and summaries (pure, unit-tested).

No AWS calls live here. Each function takes records already fetched by the live
layer -- Step Functions execution-history events, a CloudTrail event, Lambda log
lines, and the runner's own delete/ready timestamps -- and turns them into
correlated per-stage UTC timestamps, a Step Functions state-transition count for
the free-tier budget guard, and min/p50/p95/max summaries.

Conventions (see results/e6/<campaign>/protocol.md):
  * All cross-service stage times are UTC epoch seconds. boto3 returns Step
    Functions / CloudTrail times as timezone-aware datetimes; `_epoch` normalises
    both datetimes and numbers.
  * Local elapsed durations use a monotonic clock supplied by the live layer;
    they are kept separate from wall-clock cross-service stages.
  * A missing stage is ``None`` and is never treated as zero. A negative or
    out-of-order cross-service duration is reported with a flag, never clamped,
    so clock skew / precision problems surface instead of hiding.
  * CloudTrail ``eventTime`` has one-second granularity; the live layer records
    that precision so brackets involving it are read as +/- 1 s.
"""

from __future__ import annotations

import datetime as dt
import math
from typing import Any

# Step Functions history event types that each correspond to one billed state
# transition: the initial ExecutionStarted plus every "<Kind>StateEntered".
_ENTERED_SUFFIX = "StateEntered"
_EXECUTION_STARTED = "ExecutionStarted"


def _epoch(value: Any) -> float | None:
    """Normalise a Step Functions / CloudTrail time to UTC epoch seconds."""
    if value is None:
        return None
    if isinstance(value, bool):  # guard: bool is an int subclass
        return None
    if isinstance(value, int | float):
        return float(value)
    if isinstance(value, str):
        text = value.replace("Z", "+00:00")
        try:
            parsed = dt.datetime.fromisoformat(text)
        except ValueError:
            return None
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.UTC)
        return parsed.timestamp()
    # Assume a datetime-like object.
    try:
        return value.timestamp()
    except AttributeError:
        return None


def count_state_transitions(history_events: list[dict[str, Any]]) -> int:
    """Billed state transitions in one execution history.

    Counts ExecutionStarted and every ``*StateEntered`` event. This is the exact
    quantity AWS charges against the Step Functions free-tier allowance, so the
    budget guard can sum it across executions.
    """
    total = 0
    for ev in history_events:
        etype = ev.get("type", "")
        if etype == _EXECUTION_STARTED or etype.endswith(_ENTERED_SUFFIX):
            total += 1
    return total


def _entered_name(ev: dict[str, Any]) -> str | None:
    """State name for a ``*StateEntered`` event (details key varies by SDK)."""
    for key in ("stateEnteredEventDetails", "stateExitedEventDetails"):
        if key in ev and isinstance(ev[key], dict):
            return ev[key].get("name")
    return ev.get("name")


def extract_sfn_stages(history_events: list[dict[str, Any]]) -> dict[str, Any]:
    """Extract E6 stage timestamps and counters from one execution history.

    Returns UTC epochs for: execution start, Plan state entry, the FIRST Reclaim
    state entry (the responder's first reclaim attempt = action-ready), the first
    Lambda task-started for that Reclaim (handler dispatch), and the terminal
    state. Also returns the terminal state name, the number of reclaim attempts,
    the transition count, and a duplicate flag if ExecutionStarted repeats.
    """
    events = sorted(history_events, key=lambda e: _epoch(e.get("timestamp")) or 0.0)
    out: dict[str, Any] = {
        "execution_started_utc": None,
        "plan_entered_utc": None,
        "first_reclaim_entered_utc": None,
        "first_reclaim_task_started_utc": None,
        "terminal_state": None,
        "terminal_utc": None,
        "reclaim_attempts": 0,
        "state_transitions": count_state_transitions(history_events),
        "duplicate_execution_started": False,
    }
    seen_execution_started = False
    seen_first_reclaim = False
    pending_reclaim_task = False
    for ev in events:
        etype = ev.get("type", "")
        ts = _epoch(ev.get("timestamp"))
        if etype == _EXECUTION_STARTED:
            if seen_execution_started:
                out["duplicate_execution_started"] = True
            else:
                out["execution_started_utc"] = ts
                seen_execution_started = True
        elif etype.endswith(_ENTERED_SUFFIX):
            name = _entered_name(ev)
            if name == "Plan" and out["plan_entered_utc"] is None:
                out["plan_entered_utc"] = ts
            elif name == "Reclaim":
                out["reclaim_attempts"] += 1
                if not seen_first_reclaim:
                    out["first_reclaim_entered_utc"] = ts
                    seen_first_reclaim = True
                    pending_reclaim_task = True
            elif name in ("Done", "AcceptedForE6", "NoAction", "Quarantined", "GaveUp"):
                out["terminal_state"] = name
                out["terminal_utc"] = ts
        elif etype == "TaskStarted" and pending_reclaim_task:
            # First Lambda invocation after the first Reclaim state entry.
            out["first_reclaim_task_started_utc"] = ts
            pending_reclaim_task = False
        elif (
            etype
            in (
                "ExecutionSucceeded",
                "ExecutionFailed",
                "ExecutionAborted",
                "ExecutionTimedOut",
            )
            and out["terminal_utc"] is None
        ):
            out["terminal_utc"] = ts
            out["terminal_state"] = out["terminal_state"] or etype
    return out


def _duration(a: float | None, b: float | None) -> float | None:
    """b - a, or None if either endpoint is missing."""
    if a is None or b is None:
        return None
    return b - a


def stage_durations(stages: dict[str, Any]) -> dict[str, Any]:
    """Compute the reported latency stages from a merged stage-timestamp dict.

    `stages` merges runner, CloudTrail, Step Functions and external-Ready times:
      delete_request_start_utc, delete_response_utc, cloudtrail_event_time_utc,
      execution_started_utc, lambda_handler_entry_utc, first_reclaim_entered_utc,
      first_reclaim_task_started_utc, create_accepted_utc, verified_ready_utc.
    Returns named durations (seconds) and a list of negative/out-of-order flags.
    Durations are never clamped; a negative value is returned and flagged.
    """
    t0 = stages.get("delete_request_start_utc")
    pairs = {
        "delete_api_s": (
            stages.get("delete_request_start_utc"),
            stages.get("delete_response_utc"),
        ),
        "delete_to_cloudtrail_s": (t0, stages.get("cloudtrail_event_time_utc")),
        "cloudtrail_to_workflow_start_s": (
            stages.get("cloudtrail_event_time_utc"),
            stages.get("execution_started_utc"),
        ),
        "workflow_start_to_handler_entry_s": (
            stages.get("execution_started_utc"),
            stages.get("lambda_handler_entry_utc"),
        ),
        "handler_entry_to_first_action_s": (
            stages.get("lambda_handler_entry_utc"),
            stages.get("first_reclaim_task_started_utc")
            or stages.get("first_reclaim_entered_utc"),
        ),
        "first_action_to_accepted_s": (
            stages.get("first_reclaim_task_started_utc")
            or stages.get("first_reclaim_entered_utc"),
            stages.get("create_accepted_utc"),
        ),
        "accepted_to_verified_ready_s": (
            stages.get("create_accepted_utc"),
            stages.get("verified_ready_utc"),
        ),
        # End-to-end roll-ups the collaborator asked for.
        "deletion_to_first_action_s": (
            t0,
            stages.get("first_reclaim_task_started_utc")
            or stages.get("first_reclaim_entered_utc"),
        ),
        "deletion_to_acquisition_s": (t0, stages.get("create_accepted_utc")),
        "deletion_to_verified_ready_s": (t0, stages.get("verified_ready_utc")),
    }
    durations: dict[str, Any] = {}
    flags: list[str] = []
    for key, (a, b) in pairs.items():
        d = _duration(a, b)
        durations[key] = d
        # delete_api is a single-host monotonic-ish measure; others are
        # cross-service and a negative value means skew/precision to investigate.
        if d is not None and d < 0:
            flags.append(key)
    durations["negative_or_unordered"] = flags
    return durations


def percentile(values: list[float], pct: float) -> float | None:
    """Linear-interpolation percentile over non-None values; pct in [0, 100]."""
    xs = sorted(v for v in values if v is not None)
    if not xs:
        return None
    if len(xs) == 1:
        return xs[0]
    k = (pct / 100.0) * (len(xs) - 1)
    lo, hi = math.floor(k), math.ceil(k)
    if lo == hi:
        return xs[lo]
    return xs[lo] + (xs[hi] - xs[lo]) * (k - lo)


def summarize_stage(values: list[Any]) -> dict[str, Any]:
    """min / p50 / p95 / max and the count of COMPLETE (non-None) observations."""
    xs = [float(v) for v in values if v is not None]
    return {
        "n": len(xs),
        "min": min(xs) if xs else None,
        "p50": percentile(xs, 50),
        "p95": percentile(xs, 95),
        "max": max(xs) if xs else None,
    }


def summarize_table(
    per_trial: list[dict[str, Any]], stage_keys: list[str]
) -> dict[str, dict[str, Any]]:
    """Summarize each stage across trials; each stage reports its own count."""
    return {
        key: summarize_stage([row.get(key) for row in per_trial]) for key in stage_keys
    }


def safety_margin(
    action_latency_s: float | None,
    d_cross_lower_s: float | None,
    d_cross_upper_s: float | None,
) -> dict[str, Any]:
    """Interval-aware margin between a responder latency and a censored D_cross.

    D_cross (the cross-account re-registration delay) is interval-censored, so the
    margin is reported as a bracket: against the lower bound (worst case for the
    defender) and the upper bound. A right-censored upper bound (None) yields an
    open-ended margin. Positive means the responder acted before the attacker
    could; this is a comparison, not a population guarantee.
    """
    if action_latency_s is None:
        return {
            "margin_vs_lower_s": None,
            "margin_vs_upper_s": None,
            "censored_upper": d_cross_upper_s is None,
        }
    return {
        "margin_vs_lower_s": (
            None if d_cross_lower_s is None else d_cross_lower_s - action_latency_s
        ),
        "margin_vs_upper_s": (
            None if d_cross_upper_s is None else d_cross_upper_s - action_latency_s
        ),
        "censored_upper": d_cross_upper_s is None,
    }
