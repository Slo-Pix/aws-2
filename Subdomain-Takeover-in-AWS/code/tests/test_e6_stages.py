"""Offline tests for E6 stage extraction and summaries (no AWS)."""

from __future__ import annotations

import datetime as dt

from exposure_sim.e6_stages import (
    count_state_transitions,
    extract_sfn_stages,
    percentile,
    safety_margin,
    stage_durations,
    summarize_stage,
    summarize_table,
)


def _dt(epoch: float) -> dt.datetime:
    return dt.datetime.fromtimestamp(epoch, tz=dt.UTC)


def _history_eb_accepted():
    """A realistic EB E6 history: NOT_YET, then accepted create -> AcceptedForE6."""
    t = 1000.0
    return [
        {"type": "ExecutionStarted", "timestamp": _dt(t)},
        {
            "type": "TaskStateEntered",
            "timestamp": _dt(t + 1),
            "stateEnteredEventDetails": {"name": "Plan"},
        },
        {"type": "TaskScheduled", "timestamp": _dt(t + 1)},
        {"type": "TaskStarted", "timestamp": _dt(t + 2)},
        {"type": "TaskSucceeded", "timestamp": _dt(t + 3)},
        {
            "type": "TaskStateExited",
            "timestamp": _dt(t + 3),
            "stateExitedEventDetails": {"name": "Plan"},
        },
        {
            "type": "PassStateEntered",
            "timestamp": _dt(t + 3),
            "stateEnteredEventDetails": {"name": "Init"},
        },
        {
            "type": "ChoiceStateEntered",
            "timestamp": _dt(t + 3),
            "stateEnteredEventDetails": {"name": "Engaged?"},
        },
        {
            "type": "WaitStateEntered",
            "timestamp": _dt(t + 3),
            "stateEnteredEventDetails": {"name": "WaitStart"},
        },
        # attempt 1 -> NOT_YET
        {
            "type": "TaskStateEntered",
            "timestamp": _dt(t + 4),
            "stateEnteredEventDetails": {"name": "Reclaim"},
        },
        {"type": "TaskStarted", "timestamp": _dt(t + 5)},
        {"type": "TaskSucceeded", "timestamp": _dt(t + 6)},
        {
            "type": "ChoiceStateEntered",
            "timestamp": _dt(t + 6),
            "stateEnteredEventDetails": {"name": "Secured?"},
        },
        {
            "type": "WaitStateEntered",
            "timestamp": _dt(t + 6),
            "stateEnteredEventDetails": {"name": "WaitDelta"},
        },
        # attempt 2 -> accepted create (PROVISIONING)
        {
            "type": "TaskStateEntered",
            "timestamp": _dt(t + 250),
            "stateEnteredEventDetails": {"name": "Reclaim"},
        },
        {"type": "TaskStarted", "timestamp": _dt(t + 251)},
        {"type": "TaskSucceeded", "timestamp": _dt(t + 252)},
        {
            "type": "ChoiceStateEntered",
            "timestamp": _dt(t + 252),
            "stateEnteredEventDetails": {"name": "Secured?"},
        },
        {
            "type": "SucceedStateEntered",
            "timestamp": _dt(t + 252),
            "stateEnteredEventDetails": {"name": "AcceptedForE6"},
        },
        {"type": "ExecutionSucceeded", "timestamp": _dt(t + 252)},
    ]


def test_count_state_transitions_counts_entered_and_start():
    hist = _history_eb_accepted()
    # ExecutionStarted + Plan,Init,Engaged?,WaitStart,Reclaim,Secured?,WaitDelta,
    # Reclaim,Secured?,AcceptedForE6 = 1 + 10 = 11
    assert count_state_transitions(hist) == 11


def test_extract_sfn_stages_eb_accepted():
    st = extract_sfn_stages(_history_eb_accepted())
    assert st["execution_started_utc"] == 1000.0
    assert st["plan_entered_utc"] == 1001.0
    assert st["first_reclaim_entered_utc"] == 1004.0
    assert st["first_reclaim_task_started_utc"] == 1005.0
    assert st["terminal_state"] == "AcceptedForE6"
    assert st["terminal_utc"] == 1252.0
    assert st["reclaim_attempts"] == 2
    assert st["state_transitions"] == 11
    assert st["duplicate_execution_started"] is False


def test_duplicate_execution_started_flagged():
    hist = _history_eb_accepted()
    hist.append({"type": "ExecutionStarted", "timestamp": _dt(1000.0)})
    st = extract_sfn_stages(hist)
    assert st["duplicate_execution_started"] is True
    # The first (earliest) start is retained.
    assert st["execution_started_utc"] == 1000.0


def test_retries_counted_as_attempts():
    st = extract_sfn_stages(_history_eb_accepted())
    assert st["reclaim_attempts"] == 2  # two Reclaim state entries


def test_s3_success_terminal_done():
    t = 500.0
    hist = [
        {"type": "ExecutionStarted", "timestamp": _dt(t)},
        {
            "type": "TaskStateEntered",
            "timestamp": _dt(t + 1),
            "stateEnteredEventDetails": {"name": "Plan"},
        },
        {
            "type": "PassStateEntered",
            "timestamp": _dt(t + 2),
            "stateEnteredEventDetails": {"name": "Init"},
        },
        {
            "type": "ChoiceStateEntered",
            "timestamp": _dt(t + 2),
            "stateEnteredEventDetails": {"name": "Engaged?"},
        },
        {
            "type": "WaitStateEntered",
            "timestamp": _dt(t + 2),
            "stateEnteredEventDetails": {"name": "WaitStart"},
        },
        {
            "type": "TaskStateEntered",
            "timestamp": _dt(t + 12),
            "stateEnteredEventDetails": {"name": "Reclaim"},
        },
        {"type": "TaskStarted", "timestamp": _dt(t + 13)},
        {
            "type": "ChoiceStateEntered",
            "timestamp": _dt(t + 14),
            "stateEnteredEventDetails": {"name": "Secured?"},
        },
        {
            "type": "SucceedStateEntered",
            "timestamp": _dt(t + 14),
            "stateEnteredEventDetails": {"name": "Done"},
        },
        {"type": "ExecutionSucceeded", "timestamp": _dt(t + 14)},
    ]
    st = extract_sfn_stages(hist)
    assert st["terminal_state"] == "Done"
    assert st["reclaim_attempts"] == 1
    assert st["first_reclaim_task_started_utc"] == t + 13


def test_missing_data_returns_none_not_zero():
    # Only an execution start; everything else missing.
    st = extract_sfn_stages([{"type": "ExecutionStarted", "timestamp": _dt(1.0)}])
    assert st["plan_entered_utc"] is None
    assert st["first_reclaim_entered_utc"] is None
    assert st["terminal_utc"] is None
    d = stage_durations({"delete_request_start_utc": None})
    assert d["deletion_to_verified_ready_s"] is None
    assert d["negative_or_unordered"] == []


def test_stage_durations_basic_and_rollups():
    stages = {
        "delete_request_start_utc": 100.0,
        "delete_response_utc": 100.4,
        "cloudtrail_event_time_utc": 101.0,
        "execution_started_utc": 118.0,
        "lambda_handler_entry_utc": 119.0,
        "first_reclaim_task_started_utc": 120.0,
        "create_accepted_utc": 320.0,
        "verified_ready_utc": 560.0,
    }
    d = stage_durations(stages)
    assert abs(d["delete_api_s"] - 0.4) < 1e-9
    assert d["deletion_to_first_action_s"] == 20.0
    assert d["deletion_to_acquisition_s"] == 220.0
    assert d["deletion_to_verified_ready_s"] == 460.0
    assert d["negative_or_unordered"] == []


def test_negative_duration_flagged_not_clamped():
    stages = {
        "delete_request_start_utc": 100.0,
        "cloudtrail_event_time_utc": 99.0,  # 1s before delete -> skew/precision
        "execution_started_utc": 118.0,
    }
    d = stage_durations(stages)
    assert d["delete_to_cloudtrail_s"] == -1.0  # NOT clamped to 0
    assert "delete_to_cloudtrail_s" in d["negative_or_unordered"]


def test_percentile_and_summary():
    assert percentile([], 50) is None
    assert percentile([5.0], 95) == 5.0
    assert percentile([1.0, 2.0, 3.0, 4.0], 50) == 2.5
    s = summarize_stage([1.0, None, 3.0, 2.0])
    assert s["n"] == 3
    assert s["min"] == 1.0 and s["max"] == 3.0
    assert s["p50"] == 2.0


def test_summarize_table_per_stage_counts():
    rows = [
        {"a": 1.0, "b": 10.0},
        {"a": 2.0, "b": None},  # b missing here
        {"a": None, "b": 30.0},  # a missing here
    ]
    table = summarize_table(rows, ["a", "b"])
    assert table["a"]["n"] == 2
    assert table["b"]["n"] == 2
    assert table["a"]["min"] == 1.0
    assert table["b"]["max"] == 30.0


def test_safety_margin_interval_and_censoring():
    # Action latency well under a censored (open-ended) D_cross lower bound.
    m = safety_margin(25.0, d_cross_lower_s=195.0, d_cross_upper_s=None)
    assert m["margin_vs_lower_s"] == 170.0
    assert m["margin_vs_upper_s"] is None
    assert m["censored_upper"] is True
    # Missing action latency -> no margin.
    assert safety_margin(None, 195.0, 210.0)["margin_vs_lower_s"] is None
