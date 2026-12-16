"""Offline tests for the E4 single-episode race orchestrator.

The resource driver, Step Functions client, DynamoDB put, and the clock are all
injected, so the full provision -> delete -> race -> observe -> classify ->
cleanup flow runs without touching AWS.
"""

from __future__ import annotations

import json

import pytest
from botocore.exceptions import ClientError

from exposure_sim import e4_classify as clf
from exposure_sim.e4_attacker import ACQUIRED, DEFENDER_HOLDS, NOT_YET
from exposure_sim.e4_policies import Schedule
from exposure_sim.e4_race_pilot import EpisodeConfig, episode_record, run_episode


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, dt: float) -> None:
        self.t += dt


class FakeDriver:
    def __init__(
        self,
        *,
        service="eb",
        name="team-e4-eb-0001",
        attempts=None,
        owner_holds=True,
        attacker_holds=False,
        cleanup_absent=True,
        cleanup_error=None,
    ):
        self.service = service
        self.resource_name = name
        self._attempts = list(
            attempts or [(NOT_YET, "", ""), (DEFENDER_HOLDS, "BucketAlreadyExists", "")]
        )
        self._owner_holds = owner_holds
        self._attacker_holds = attacker_holds
        self._cleanup_absent = cleanup_absent
        self._cleanup_error = cleanup_error
        self.calls = []

    def owner_provision(self):
        self.calls.append("provision")
        return {"operation": "create", "elapsed_s": 1.0, "resource": self.resource_name}

    def owner_delete(self):
        self.calls.append("delete")
        return {"operation": "delete", "latency_s": 0.5}

    def attacker_attempt(self):
        return self._attempts.pop(0) if self._attempts else (NOT_YET, "", "")

    def owner_holds(self):
        return self._owner_holds

    def attacker_holds(self):
        return self._attacker_holds

    def cleanup(self):
        self.calls.append("cleanup")
        if self._cleanup_error:
            raise self._cleanup_error
        return {"verified_absent": self._cleanup_absent}


class FakeSfn:
    """One execution matching the name, with a scripted terminal state."""

    def __init__(
        self,
        *,
        status="SUCCEEDED",
        secured=True,
        start=1005.0,
        stop=1200.0,
        name="team-e4-eb-0001",
    ):
        self._status = status
        self._secured = secured
        self._start = start
        self._stop = stop
        self._name = name
        self.stopped = []

    def stop_execution(self, executionArn=None, **_kwargs):
        self.stopped.append(executionArn)
        return {}

    def list_executions(self, **_kwargs):
        return {
            "executions": [{"executionArn": "arn:exec:1", "startDate": self._start}]
        }

    def describe_execution(self, executionArn=None, **_kwargs):
        return {
            "executionArn": executionArn,
            "status": self._status,
            "input": json.dumps({"name": self._name}),
            "output": json.dumps(
                {
                    "recl": {
                        "secured": self._secured,
                        "outcome": "SUCCESS" if self._secured else "NOT_YET",
                    }
                }
            ),
            "startDate": self._start,
            "stopDate": self._stop,
        }


def _config(**over):
    params = dict(
        trial_id="e001",
        service="eb",
        policy="immediate",
        resource_name="team-e4-eb-0001",
        region="us-east-1",
        victim_account_id="481516234200",
        attacker_account_id="915728364100",
        state_machine_arn="arn:sm:test",
        history_table="team-e4-d-history",
        observation_horizon_s=120.0,
        attempt_interval_s=15.0,
    )
    params.update(over)
    return EpisodeConfig(**params)


def _run(config, driver, sfn, tmp_path, puts=None):
    clock = FakeClock()
    puts = puts if puts is not None else []
    schedule = Schedule(config.policy, 0, 15, 8)
    return run_episode(
        config,
        driver,
        schedule,
        dynamodb_put=puts.append,
        stepfunctions=sfn,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        results_dir=tmp_path,
        utc_epoch=lambda: 1000.0,
    )


# --- validation ----------------------------------------------------------


def test_rejects_bad_namespace(tmp_path):
    with pytest.raises(ValueError, match="team-e4-"):
        _config(resource_name="evil-0001").validate()


def test_rejects_same_account(tmp_path):
    with pytest.raises(ValueError, match="must differ"):
        _config(attacker_account_id="481516234200").validate()


# --- outcomes ------------------------------------------------------------


def test_defender_secured(tmp_path):
    driver = FakeDriver(
        attempts=[(NOT_YET, "", ""), (DEFENDER_HOLDS, "BucketAlreadyExists", "")],
        owner_holds=True,
        attacker_holds=False,
    )
    summary = _run(_config(), driver, FakeSfn(secured=True), tmp_path)
    assert summary.status == clf.DEFENDER_SECURED
    assert summary.winning_actor == "defender"
    assert summary.event_ingestion_latency_s == pytest.approx(5.0)  # 1005 - 1000
    assert summary.defender_secured_offset_s == pytest.approx(200.0)  # 1200 - 1000
    assert (tmp_path / "e001" / "result.json").exists()
    assert (tmp_path / "e001" / "api-events.jsonl").exists()


def test_permanent_takeover_no_defence(tmp_path):
    driver = FakeDriver(
        service="s3",
        name="team-e4-s3-0001",
        attempts=[(NOT_YET, "", ""), (ACQUIRED, "", "")],
        owner_holds=False,
        attacker_holds=True,
    )
    sfn = FakeSfn(status="SUCCEEDED", secured=False, name="team-e4-s3-0001")  # NoAction
    summary = _run(
        _config(service="s3", policy="no_defence", resource_name="team-e4-s3-0001"),
        driver,
        sfn,
        tmp_path,
    )
    assert summary.status == clf.PERMANENT_TAKEOVER
    assert summary.permanent_takeover and summary.winning_actor == "attacker"
    assert summary.attacker_control_lower_s == pytest.approx(120.0 - 15.0)
    assert summary.attacker_control_upper_s is None


def test_contained_takeover(tmp_path):
    driver = FakeDriver(
        attempts=[(NOT_YET, "", ""), (ACQUIRED, "", "")],
        owner_holds=True,
        attacker_holds=False,
    )
    summary = _run(
        _config(policy="static_wait"), driver, FakeSfn(secured=True), tmp_path
    )
    assert (
        summary.status == clf.TAKEOVER
        and summary.takeover
        and not summary.permanent_takeover
    )
    assert summary.winning_actor == "defender"
    # control = defender_secured_offset (200) - acquired_offset (15)
    assert summary.attacker_control_lower_s == pytest.approx(185.0)


def test_no_release_is_censored(tmp_path):
    driver = FakeDriver(
        attempts=[(NOT_YET, "", "")] * 50,
        owner_holds=False,
        attacker_holds=False,
    )
    sfn = FakeSfn(status="RUNNING", secured=False)  # responder never terminates
    summary = _run(_config(), driver, sfn, tmp_path)
    assert summary.status == clf.NO_RELEASE and summary.censored


def test_cleanup_failure_reported(tmp_path):
    err = ClientError(
        {"Error": {"Code": "ServiceException", "Message": "busy"}}, "Delete"
    )
    driver = FakeDriver(cleanup_error=err)
    summary = _run(_config(), driver, FakeSfn(secured=True), tmp_path)
    assert summary.cleanup_status == "incomplete"
    assert summary.error_count >= 1


def test_policy_record_registered(tmp_path):
    puts = []
    driver = FakeDriver()
    _run(_config(policy="p95_wait"), driver, FakeSfn(secured=True), tmp_path, puts=puts)
    assert puts and puts[0]["class_region"] == "policy#ebs#us-east-1"
    assert puts[0]["ts"] == "team-e4-eb-0001"
    assert puts[0]["policy"] == "p95_wait"


class AmbiguousDriver(FakeDriver):
    """Driver whose authoritative ownership_report cannot resolve a single
    controller (both accounts appear to hold the EB CNAME)."""

    def ownership_report(self):
        return {
            "owner_holds": True,
            "attacker_holds": True,
            "ambiguous": True,
            "evidence": {"method": "ready-presence-fallback", "resolved_ips": []},
        }


def test_ambiguous_ownership_classified_ambiguous(tmp_path):
    driver = AmbiguousDriver(
        attempts=[(NOT_YET, "", ""), (ACQUIRED, "", "")],
        owner_holds=True,
        attacker_holds=True,
    )
    summary = _run(_config(policy="adaptive"), driver, FakeSfn(secured=True), tmp_path)
    assert summary.status == "ambiguous"
    assert not summary.takeover and not summary.permanent_takeover
    # the ownership event records the ambiguity flag and the evidence
    import json as _json

    events = [
        _json.loads(ln)
        for ln in (tmp_path / "e001" / "api-events.jsonl").read_text().splitlines()
    ]
    own = next(e for e in events if e["event_type"] == "ownership")
    assert own["details"]["ambiguous"] is True
    assert "evidence" in own["details"]


def test_disarm_policy_before_teardown(tmp_path):
    """Before cleanup deletes the resource, the policy record is overwritten with
    max_attempts=0 so the teardown deletion event is routed to NoAction (the
    responder does not re-reclaim the name we are deleting)."""
    puts = []
    driver = FakeDriver(service="s3", name="team-e4-s3-0009")
    _run(
        _config(service="s3", policy="immediate", resource_name="team-e4-s3-0009"),
        driver,
        FakeSfn(secured=True, name="team-e4-s3-0009"),
        tmp_path,
        puts=puts,
    )
    # First put arms the real policy; the last put disarms it for teardown.
    assert puts[0]["class_region"] == "policy#s3#us-east-1"
    assert int(puts[0]["max_attempts"]) > 0
    disarm = puts[-1]
    assert disarm["class_region"] == "policy#s3#us-east-1"
    assert disarm["ts"] == "team-e4-s3-0009"
    assert disarm["max_attempts"] == "0"


def test_episode_record_maps_fields(tmp_path):
    driver = FakeDriver(
        attempts=[(NOT_YET, "", ""), (ACQUIRED, "", "")],
        owner_holds=False,
        attacker_holds=True,
    )
    config = _config(policy="no_defence")
    sfn = FakeSfn(status="SUCCEEDED", secured=False)
    summary = _run(config, driver, sfn, tmp_path)
    rec = episode_record(config, Schedule("no_defence", 0, 1, 0), summary)
    assert rec.cell_id == "e4-eb-no_defence-us-east-1"
    assert rec.policy == "no_defence"
    assert rec.winning_actor == "attacker"
    assert rec.winning_account_id == "915728364100"
    assert rec.resource_class == "elastic_beanstalk"
