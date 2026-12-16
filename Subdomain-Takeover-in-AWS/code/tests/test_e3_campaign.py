"""Mocked tests for the E3 campaign driver and account setup."""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from exposure_sim import e3_account_setup as setup
from exposure_sim import e3_campaign as camp
from exposure_sim import e3_cleanup_inventory as inv
from exposure_sim.e3_campaign import CampaignConfig
from exposure_sim.experiment_records import EpisodeRecord


def make_record(
    trial_id,
    status="content_control_verified",
    *,
    cost=0.1,
    cleanup="complete",
    marker=True,
    censored=False,
):
    return EpisodeRecord(
        trial_id=trial_id,
        cell_id="e3-eb-content-us-east-1",
        started_at_utc="t0",
        ended_at_utc="t1",
        status=status,
        resource_class="elastic_beanstalk",
        endpoint_form="cname_content",
        region="us-east-1",
        dns_zone="example.dev",
        dnssec="not_enabled",
        policy="attacker_full_claim",
        victim_account_id="100000000001",
        attacker_account_id="100000000002",
        resource_name="x.us-east-1.elasticbeanstalk.com",
        marker_id=trial_id,
        attempt_interval_s=20.0,
        observation_horizon_s=1800.0,
        attacker_attempts=5,
        defender_attempts=0,
        winning_actor="attacker" if marker else "none",
        winning_account_id="100000000002" if marker else "",
        marker_verified=marker,
        release_lower_bound_s=160.0,
        release_upper_bound_s=190.0,
        deletion_api_latency_s=1.0,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=200.0,
        censored=censored,
        cleanup_status=cleanup,
        estimated_cost_usd=cost,
        error_count=0,
        retry_count=4,
    )


def base_campaign(tmp_path, **kw):
    params = dict(
        campaign="c1",
        domain="example.dev",
        hosted_zone_id="Z0TEST",
        results_root=tmp_path,
    )
    params.update(kw)
    return CampaignConfig(**params)


def test_wilson_all_success():
    lower, upper = camp.wilson_interval(15, 15)
    assert 0.78 <= lower <= 0.80
    assert upper == 1.0


def test_run_campaign_retains_all_and_writes_trials(tmp_path):
    config = base_campaign(tmp_path)
    ids = ["e001", "e002", "e003"]
    statuses = {
        "e001": "content_control_verified",
        "e002": "censored",
        "e003": "aborted",
    }

    def runner(episode, raw_dir):
        s = statuses[episode.trial_id]
        return make_record(
            episode.trial_id,
            status=s,
            marker=s == "content_control_verified",
            censored=s == "censored",
        )

    records = camp.run_campaign(
        config,
        ids,
        runner=runner,
        probe_detector=lambda: "203.0.113.7/32",
        identity_check=lambda c: None,
        monotonic=lambda: 0.0,
    )
    assert [r.trial_id for r in records] == ids  # nothing dropped
    assert (config.campaign_dir / "trials.csv").exists()
    summary = camp.summarize(config, records)
    assert summary["attempted"] == 3
    assert summary["successful_content_control"] == 1
    assert summary["censored"] == 1
    assert summary["aborted"] == 1


def test_run_campaign_budget_cap_stops_early(tmp_path):
    config = base_campaign(tmp_path, budget_ceiling_usd=0.25)
    ids = [f"e{n:03d}" for n in range(1, 11)]

    def runner(episode, raw_dir):
        return make_record(episode.trial_id, cost=0.1)

    records = camp.run_campaign(
        config,
        ids,
        runner=runner,
        probe_detector=lambda: "203.0.113.7/32",
        identity_check=lambda c: None,
        monotonic=lambda: 0.0,
    )
    assert len(records) == 3  # 0.1*3 = 0.3 >= 0.25 after the third


def test_run_campaign_identity_failure_stops_before_mutation(tmp_path):
    config = base_campaign(tmp_path)
    calls = []

    def bad_identity(c):
        raise RuntimeError("account mismatch")

    def runner(episode, raw_dir):
        calls.append(episode.trial_id)
        return make_record(episode.trial_id)

    with pytest.raises(RuntimeError, match="account mismatch"):
        camp.run_campaign(
            config,
            ["e001"],
            runner=runner,
            probe_detector=lambda: "203.0.113.7/32",
            identity_check=bad_identity,
            monotonic=lambda: 0.0,
        )
    assert calls == []  # runner never invoked


def test_canary_gate():
    assert camp.canary_passed(make_record("canary001")) is True
    assert (
        camp.canary_passed(
            make_record("canary001", status="claim_unverified", marker=False)
        )
        is False
    )
    assert camp.canary_passed(make_record("canary001", cleanup="incomplete")) is False


# --- account setup idempotency ---


class FakeIam:
    def __init__(self, existing=False):
        self.existing = existing
        self.calls = []

    def _maybe_exists(self, op):
        if self.existing:
            raise ClientError(
                {"Error": {"Code": "EntityAlreadyExists", "Message": "x"}}, op
            )

    def create_role(self, **kw):
        self.calls.append(("create_role", kw["RoleName"]))
        self._maybe_exists("CreateRole")
        return {}

    def attach_role_policy(self, **kw):
        self.calls.append(("attach", kw["RoleName"], kw["PolicyArn"].split("/")[-1]))
        return {}

    def create_instance_profile(self, **kw):
        self.calls.append(("create_ip", kw["InstanceProfileName"]))
        self._maybe_exists("CreateInstanceProfile")
        return {}

    def add_role_to_instance_profile(self, **kw):
        self.calls.append(("add_role", kw["InstanceProfileName"]))
        return {}

    def create_service_linked_role(self, **kw):
        self.calls.append(("slr", kw["AWSServiceName"]))
        return {}


def test_account_setup_fresh():
    iam = FakeIam(existing=False)
    actions = setup.ensure_all(iam)
    names = [c[0] for c in iam.calls]
    assert ("create_role", setup.EC2_ROLE) in iam.calls
    assert ("create_role", setup.SERVICE_ROLE) in iam.calls
    assert "create_ip" in names
    assert any("created role" in a for a in actions)


def test_account_setup_idempotent():
    iam = FakeIam(existing=True)  # everything already exists
    actions = setup.ensure_all(iam)  # must not raise
    assert any("already present" in a for a in actions)


# --- cleanup inventory ---


class _InvEb:
    def __init__(self, apps, envs):
        self._apps = apps
        self._envs = envs

    def describe_applications(self):
        return {"Applications": [{"ApplicationName": a} for a in self._apps]}

    def describe_environments(self):
        return {"Environments": self._envs}


class _InvEc2:
    def describe_instances(self, **kw):
        return {"Reservations": []}


class _InvR53:
    def __init__(self, records):
        self._records = records

    def list_resource_record_sets(self, **kw):
        return {"ResourceRecordSets": self._records}


class _InvSession:
    def __init__(self, apps, envs, records):
        self._apps, self._envs, self._records = apps, envs, records

    def client(self, name, **kw):
        if name == "elasticbeanstalk":
            return _InvEb(self._apps, self._envs)
        if name == "ec2":
            return _InvEc2()
        return _InvR53(self._records)


def test_inventory_clean():
    apex = [
        {"Name": "e3-lab.x.dev.", "Type": "NS"},
        {"Name": "e3-lab.x.dev.", "Type": "SOA"},
    ]
    owner = _InvSession([], [], apex)
    attacker = _InvSession([], [], [])
    result = inv.build_inventory(owner, attacker, "us-east-1", "ZTEST")
    assert result["fully_clean"] is True
    assert result["residual_dns_records"] == []


def test_inventory_flags_residuals():
    apex = [
        {"Name": "e3-lab.x.dev.", "Type": "NS"},
        {"Name": "stuck.e3-lab.x.dev.", "Type": "CNAME"},
    ]
    owner = _InvSession(
        ["e3-own-e004"], [{"EnvironmentName": "o-e004", "Status": "Ready"}], apex
    )
    attacker = _InvSession([], [], [])
    result = inv.build_inventory(owner, attacker, "us-east-1", "ZTEST")
    assert result["fully_clean"] is False
    assert result["owner_account"]["residual_applications"] == ["e3-own-e004"]
    assert {"name": "stuck.e3-lab.x.dev.", "type": "CNAME"} in result[
        "residual_dns_records"
    ]
