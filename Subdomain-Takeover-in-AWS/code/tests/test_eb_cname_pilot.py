"""Offline tests for the bounded Elastic Beanstalk CNAME pilot."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from exposure_sim.eb_cname_pilot import EbCnamePilotConfig, run_pilot
from exposure_sim.experiment_records import read_events

EB_DOMAIN = "us-east-1.elasticbeanstalk.com"


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def monotonic(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += seconds


class FakeEbClient:
    """Minimal Elastic Beanstalk stand-in for both accounts."""

    def __init__(
        self, failures_before_available: int = 0, ready_after_polls: int = 0
    ) -> None:
        self.failures_before_available = failures_before_available
        self.ready_after_polls = ready_after_polls
        self.dns_checks = 0
        self.ready_polls = 0
        self.applications: set[str] = set()
        self.environments: dict[str, dict[str, Any]] = {}
        self.env_by_id: dict[str, dict[str, Any]] = {}
        self.created_prefixes: list[str] = []
        self.terminated: list[str] = []
        self.deleted_apps: list[str] = []
        self.last_option_settings: list[dict[str, str]] = []

    def create_application(self, **kwargs: Any) -> dict[str, Any]:
        self.applications.add(str(kwargs["ApplicationName"]))
        return {"Application": {"ApplicationName": kwargs["ApplicationName"]}}

    def create_environment(self, **kwargs: Any) -> dict[str, Any]:
        prefix = str(kwargs["CNAMEPrefix"])
        self.created_prefixes.append(prefix)
        self.last_option_settings = list(kwargs.get("OptionSettings", []))
        cname = f"{prefix}.{EB_DOMAIN}"
        env_id = f"e-{kwargs['EnvironmentName']}"
        record = {
            "EnvironmentId": env_id,
            "EnvironmentName": str(kwargs["EnvironmentName"]),
            "CNAME": cname,
            "Status": "Launching",
            "Health": "Grey",
        }
        self.environments[str(kwargs["EnvironmentName"])] = record
        self.env_by_id[env_id] = record
        return {"EnvironmentId": env_id, "CNAME": cname, "Status": "Launching"}

    def describe_environments(self, **kwargs: Any) -> dict[str, Any]:
        if "EnvironmentIds" in kwargs:
            output = []
            for env_id in kwargs["EnvironmentIds"]:
                record = self.env_by_id.get(env_id)
                if record:
                    self.ready_polls += 1
                    status = (
                        "Ready"
                        if self.ready_polls > self.ready_after_polls
                        else "Launching"
                    )
                    output.append({**record, "Status": status})
            return {"Environments": output}
        if "EnvironmentNames" in kwargs:
            return {
                "Environments": [
                    self.environments[name]
                    for name in kwargs["EnvironmentNames"]
                    if name in self.environments
                ]
            }
        return {"Environments": list(self.environments.values())}

    def check_dns_availability(self, **kwargs: Any) -> dict[str, Any]:
        self.dns_checks += 1
        prefix = str(kwargs["CNAMEPrefix"])
        available = self.dns_checks > self.failures_before_available
        return {"Available": available, "FullyQualifiedCNAME": f"{prefix}.{EB_DOMAIN}"}

    def terminate_environment(self, **kwargs: Any) -> dict[str, Any]:
        name = str(kwargs["EnvironmentName"])
        self.terminated.append(name)
        if name in self.environments:
            self.environments[name]["Status"] = "Terminating"
        return {"Status": "Terminating"}

    def delete_application(self, **kwargs: Any) -> dict[str, Any]:
        self.deleted_apps.append(str(kwargs["ApplicationName"]))
        return {}


class FakeRoute53Client:
    def __init__(self) -> None:
        self.actions: list[str] = []
        self.records: list[tuple[str, str, str]] = []

    def change_resource_record_sets(self, **kwargs: Any) -> dict[str, Any]:
        change = kwargs["ChangeBatch"]["Changes"][0]
        action = str(change["Action"])
        self.actions.append(action)
        record = change["ResourceRecordSet"]
        self.records.append(
            (
                str(record["Type"]),
                str(record["Name"]),
                str(record["ResourceRecords"][0]["Value"]),
            )
        )
        return {"ChangeInfo": {"Id": f"change-{action.lower()}"}}

    def get_change(self, **kwargs: Any) -> dict[str, Any]:
        return {"ChangeInfo": {"Id": kwargs["Id"], "Status": "INSYNC"}}


def test_release_observed_records_provider_reclaimability_and_cleans_up() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeEbClient()
    attacker = FakeEbClient(failures_before_available=1)
    route53 = FakeRoute53Client()
    config = EbCnamePilotConfig(
        trial_id="ebc-offline-001",
        hostname="ebc-offline-001.example-testbed.tld",
        cname_prefix="coll-ebc-offline-001",
        attempt_interval_s=60.0,
        observation_horizon_s=600.0,
    )

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: config.eb_cname,
    )

    assert summary.status == "release_observed"
    assert summary.release_lower_bound_s == 0.0
    assert summary.release_upper_bound_s == 60.0
    assert summary.dns_observation_latency_s == 0.0
    assert summary.winning_actor == "attacker"
    assert summary.marker_verified is False
    assert summary.resource_class == "elastic_beanstalk"
    assert summary.endpoint_form == "cname"
    assert summary.dnssec == "not_enabled"
    assert summary.cleanup_status == "complete"
    # Route 53 published then withdrew a CNAME to the region-qualified EB name.
    assert route53.actions == ["CREATE", "DELETE"]
    assert route53.records[0] == (
        "CNAME",
        "ebc-offline-001.example-testbed.tld",
        "coll-ebc-offline-001.us-east-1.elasticbeanstalk.com",
    )
    # The victim environment used a single-instance environment + instance profile.
    namespaces = {
        setting["OptionName"]: setting["Value"]
        for setting in victim.last_option_settings
    }
    assert namespaces["EnvironmentType"] == "SingleInstance"
    assert namespaces["IamInstanceProfile"] == "aws-elasticbeanstalk-ec2-role"
    assert victim.terminated == [config.victim_environment]
    assert config.victim_application in victim.deleted_apps
    # No full-claim environment was created for a release-only episode.
    assert attacker.created_prefixes == []
    events = read_events(results_dir / config.trial_id / "events.jsonl")
    assert [event.sequence for event in events] == list(range(1, len(events) + 1))
    assert sum(event.event_type == "ground_truth" for event in events) == 1
    assert any(
        event.operation == "CheckDNSAvailability" and event.outcome == "success"
        for event in events
    )


def test_full_claim_canary_verifies_cross_account_takeover() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeEbClient()
    attacker = FakeEbClient(failures_before_available=0)
    route53 = FakeRoute53Client()
    config = EbCnamePilotConfig(
        trial_id="ebc-offline-canary",
        hostname="ebc-offline-canary.example-testbed.tld",
        cname_prefix="coll-ebc-canary",
        attempt_interval_s=60.0,
        observation_horizon_s=600.0,
        claim_environment=True,
    )

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: config.eb_cname,
    )

    assert summary.status == "dns_control_verified"
    assert summary.marker_verified is True
    assert summary.winning_actor == "attacker"
    assert summary.cleanup_status == "complete"
    # Attacker really provisioned an environment on the released prefix.
    assert attacker.created_prefixes == [config.cname_prefix]
    assert config.attacker_application in attacker.deleted_apps
    assert config.victim_application in victim.deleted_apps
    events = read_events(results_dir / config.trial_id / "events.jsonl")
    attacker_gt = next(
        event
        for event in events
        if event.event_type == "ground_truth" and event.actor == "attacker"
    )
    assert attacker_gt.details["claim_verified"] is True


def test_prefix_that_never_releases_is_censored() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeEbClient()
    attacker = FakeEbClient(failures_before_available=10_000)
    route53 = FakeRoute53Client()
    config = EbCnamePilotConfig(
        trial_id="ebc-offline-censored",
        hostname="ebc-offline-censored.example-testbed.tld",
        cname_prefix="coll-ebc-censored",
        attempt_interval_s=60.0,
        observation_horizon_s=120.0,
    )

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: config.eb_cname,
    )

    assert summary.status == "censored"
    assert summary.censored is True
    assert summary.release_upper_bound_s is None
    assert summary.winning_actor == "none"
    assert summary.cleanup_status == "complete"
    assert attacker.created_prefixes == []


def test_cname_target_is_region_qualified() -> None:
    config = EbCnamePilotConfig(
        trial_id="ebc-offline-002",
        hostname="ebc-offline-002.example-testbed.tld",
        cname_prefix="coll-ebc-002",
    )
    assert config.eb_cname == "coll-ebc-002.us-east-1.elasticbeanstalk.com"


def test_approved_regions_validate_and_qualify_cname() -> None:
    for region, code in (("ap-south-1", "aps1"), ("eu-west-1", "euw1")):
        config = EbCnamePilotConfig(
            trial_id=f"ebc-{code}-e001",
            hostname=f"ebc-{code}-e001.example-testbed.tld",
            cname_prefix=f"coll-ebc-{code}-e001",
            region=region,
        )
        config.validate()
        assert (
            config.eb_cname
            == f"coll-ebc-{code}-e001.{region}.elasticbeanstalk.com"
        )


def test_unapproved_region_is_rejected() -> None:
    config = EbCnamePilotConfig(
        trial_id="ebc-usw2-e001",
        hostname="ebc-usw2-e001.example-testbed.tld",
        cname_prefix="coll-ebc-usw2-e001",
        region="us-west-2",
    )
    try:
        config.validate()
    except ValueError as error:
        assert "approved" in str(error)
    else:
        raise AssertionError("unapproved region accepted")


def test_hostname_outside_owned_zone_is_rejected() -> None:
    config = EbCnamePilotConfig(
        trial_id="ebc-offline-003",
        hostname="ebc-offline-003.example.com",
        cname_prefix="coll-ebc-003",
    )
    try:
        config.validate()
    except ValueError as error:
        assert "approved domain" in str(error)
    else:
        raise AssertionError("hostname outside the owned zone was accepted")
