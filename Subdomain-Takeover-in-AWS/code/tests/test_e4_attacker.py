"""Offline tests for the E4 second-account attacker racer.

The client, clock, sleeper and recorder are injected, so the polling control
flow is exercised without touching AWS.
"""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from exposure_sim import e4_attacker as atk
from exposure_sim.e4_attacker import (
    ACQUIRED,
    DEFENDER_HOLDS,
    NOT_YET,
    AttackerAttempt,
    poll_acquire,
    try_acquire_eb,
    try_acquire_s3,
)


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        self.t += dt


def _client_error(
    code: str, message: str = "", request_id: str = "req-1"
) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code, "Message": message},
            "ResponseMetadata": {"RequestId": request_id},
        },
        "Op",
    )


class FakeS3:
    def __init__(self, sequence: list) -> None:
        # Each entry is either "OK" or a ClientError to raise.
        self._sequence = list(sequence)
        self.calls = 0

    def create_bucket(self, **_kwargs):
        self.calls += 1
        item = self._sequence.pop(0) if self._sequence else "OK"
        if isinstance(item, ClientError):
            raise item
        return {}


class FakeEb:
    def __init__(self, sequence: list) -> None:
        self._sequence = list(sequence)
        self.calls = 0

    def create_environment(self, **_kwargs):
        self.calls += 1
        item = self._sequence.pop(0) if self._sequence else {"EnvironmentId": "e-x"}
        if isinstance(item, ClientError):
            raise item
        return item


# --- single-attempt classification --------------------------------------


def test_s3_attempt_outcomes():
    assert try_acquire_s3(FakeS3(["OK"]), "b", "us-east-1")[0] == ACQUIRED
    assert (
        try_acquire_s3(FakeS3([_client_error("OperationAborted")]), "b", "us-east-1")[0]
        == NOT_YET
    )
    assert (
        try_acquire_s3(
            FakeS3([_client_error("BucketAlreadyExists")]), "b", "us-east-1"
        )[0]
        == DEFENDER_HOLDS
    )
    assert (
        try_acquire_s3(
            FakeS3([_client_error("BucketAlreadyOwnedByYou")]), "b", "us-east-1"
        )[0]
        == ACQUIRED
    )


def test_s3_unexpected_error_propagates():
    with pytest.raises(ClientError):
        try_acquire_s3(FakeS3([_client_error("AccessDenied")]), "b", "us-east-1")


def test_eb_attempt_outcomes():
    ok = try_acquire_eb(
        FakeEb([{"EnvironmentId": "e-7"}]),
        "team-e4-eb-1",
        "us-east-1",
        application="app",
        template="tmpl",
        environment_name="env",
    )
    assert ok[0] == ACQUIRED and ok[2] == "e-7"
    not_avail = _client_error(
        "InvalidParameterValue",
        "DNS name (team-e4-eb-1.us-east-1.elasticbeanstalk.com) is not available.",
    )
    assert (
        try_acquire_eb(
            FakeEb([not_avail]),
            "team-e4-eb-1",
            "us-east-1",
            application="app",
            template="tmpl",
            environment_name="env",
        )[0]
        == NOT_YET
    )


# --- polling loop --------------------------------------------------------


def _run(attempt_fn, clock, deadline=300.0, interval=15.0, recorder=None):
    return poll_acquire(
        attempt_fn,
        deadline_offset_s=deadline,
        interval_s=interval,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        t0_monotonic=0.0,
        recorder=recorder,
    )


def test_acquires_after_two_not_yet():
    clock = FakeClock()
    s3 = FakeS3(
        [_client_error("OperationAborted"), _client_error("OperationAborted"), "OK"]
    )
    result = _run(lambda: try_acquire_s3(s3, "b", "us-east-1"), clock)
    assert result.acquired is True
    assert result.acquired_offset_s == pytest.approx(30.0)  # two 15s waits
    assert result.attempt_count == 3
    assert not result.defender_holds_observed


def test_defender_holds_is_terminal():
    clock = FakeClock()
    s3 = FakeS3(
        [_client_error("OperationAborted"), _client_error("BucketAlreadyExists")]
    )
    result = _run(lambda: try_acquire_s3(s3, "b", "us-east-1"), clock)
    assert result.acquired is False
    assert result.defender_holds_observed is True
    assert result.attempt_count == 2


def test_censored_at_deadline_no_infinite_loop():
    clock = FakeClock()
    s3 = FakeS3([_client_error("OperationAborted")] * 1000)
    result = _run(lambda: try_acquire_s3(s3, "b", "us-east-1"), clock, deadline=60.0)
    assert result.acquired is False
    assert result.defender_holds_observed is False
    # attempts at offsets 0,15,30,45,60 then stop (next would exceed 60)
    assert [a.offset_s for a in result.attempts] == [0.0, 15.0, 30.0, 45.0, 60.0]


def test_recorder_receives_every_attempt():
    clock = FakeClock()
    seen: list[AttackerAttempt] = []
    s3 = FakeS3([_client_error("OperationAborted"), "OK"])
    result = _run(
        lambda: try_acquire_s3(s3, "b", "us-east-1"), clock, recorder=seen.append
    )
    assert len(seen) == result.attempt_count == 2
    assert seen[-1].outcome == ACQUIRED


def test_unexpected_error_recorded_then_raised():
    clock = FakeClock()
    seen: list[AttackerAttempt] = []
    s3 = FakeS3([_client_error("AccessDenied", request_id="rid-9")])
    with pytest.raises(ClientError):
        _run(lambda: try_acquire_s3(s3, "b", "us-east-1"), clock, recorder=seen.append)
    assert seen and seen[-1].outcome == atk.ERROR
    assert seen[-1].request_id == "rid-9"
