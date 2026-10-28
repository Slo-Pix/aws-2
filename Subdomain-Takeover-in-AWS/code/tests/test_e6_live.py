"""Offline tests for E6 live-layer correlation (no AWS; a fake Step Functions)."""

from __future__ import annotations

import datetime as dt
import json

from exposure_sim.e6_live import _find_execution


class FakeSfn:
    """Minimal Step Functions stub: list_executions + describe_execution."""

    def __init__(self, executions):
        # executions: list of (arn, name, start_epoch)
        self._exe = executions

    def list_executions(self, **_kw):
        return {
            "executions": [
                {
                    "executionArn": arn,
                    "startDate": dt.datetime.fromtimestamp(ts, tz=dt.UTC),
                }
                for arn, _name, ts in self._exe
            ]
        }

    def describe_execution(self, executionArn):
        name = next(n for a, n, _ in self._exe if a == executionArn)
        return {"input": json.dumps({"name": name})}


def test_find_execution_matches_by_name():
    sfn = FakeSfn([("arn:new", "team-e6-s3-001", 2000.0)])
    arn, start, payload = _find_execution(sfn, "sm", "team-e6-s3-001")
    assert arn == "arn:new"
    assert start == 2000.0
    assert payload["name"] == "team-e6-s3-001"


def test_find_execution_skips_stale_same_name():
    # A stale execution (t=1000) from an earlier run and the current one (t=2000)
    # share the name; with t0=1990 only the current one is matched.
    sfn = FakeSfn(
        [
            ("arn:new", "team-e6-s3-canary", 2000.0),
            ("arn:stale", "team-e6-s3-canary", 1000.0),
        ]
    )
    arn, start, _ = _find_execution(sfn, "sm", "team-e6-s3-canary", t0_epoch=1990.0)
    assert arn == "arn:new"
    assert start == 2000.0


def test_find_execution_none_when_only_stale():
    sfn = FakeSfn([("arn:stale", "team-e6-s3-canary", 1000.0)])
    arn, start, payload = _find_execution(
        sfn, "sm", "team-e6-s3-canary", t0_epoch=1990.0
    )
    assert arn is None and start is None and payload is None


def test_find_execution_no_t0_matches_any():
    # Without t0 (legacy behaviour) the first same-name execution still matches.
    sfn = FakeSfn([("arn:stale", "team-e6-s3-canary", 1000.0)])
    arn, _, _ = _find_execution(sfn, "sm", "team-e6-s3-canary")
    assert arn == "arn:stale"
