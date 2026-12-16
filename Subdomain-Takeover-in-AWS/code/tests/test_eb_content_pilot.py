"""Mocked unit tests for the E3 full-content EB takeover pilot.

Every AWS client, the HTTP fetcher, the resolver, and the clock are injected, so
these tests exercise the full control flow without touching AWS. They assert the
safety properties: identity/scope rejection, author-default rejection,
permission errors that stop rather than loop, exact name-unavailable retries,
marker-mismatch rejection, accepted-but-unhealthy failure, deadline-with-cleanup,
and residual-resource reporting.
"""

from __future__ import annotations

import json

import pytest
from botocore.exceptions import ClientError

from exposure_sim import eb_content_pilot as e3
from exposure_sim.eb_content_pilot import EbContentPilotConfig, HttpResponse, MarkerSpec

OWNER = "100000000001"
ATTACKER = "100000000002"
OWNER_VALUE = "OWNER-MARKER-VALUE"
ATTACKER_VALUE = "ATTACKER-MARKER-VALUE"


@pytest.fixture(autouse=True)
def _accounts(monkeypatch):
    monkeypatch.setattr(e3, "EXPECTED_VICTIM_ACCOUNT", OWNER)
    monkeypatch.setattr(e3, "EXPECTED_ATTACKER_ACCOUNT", ATTACKER)


@pytest.fixture(autouse=True)
def _deterministic_markers(monkeypatch):
    def fake_generate(actor, trial_id):
        if actor == "owner":
            return MarkerSpec(path="owner-path", value=OWNER_VALUE)
        return MarkerSpec(path="attacker-path", value=ATTACKER_VALUE)

    monkeypatch.setattr(e3.MarkerSpec, "generate", staticmethod(fake_generate))


class FakeClock:
    def __init__(self):
        self.t = 0.0

    def monotonic(self):
        return self.t

    def sleep(self, dt):
        self.t += dt


class FakeEb:
    def __init__(
        self,
        available_after=0,
        create_env_error=None,
        ready_status="Ready",
        delete_app_error=None,
    ):
        self.available_after = available_after  # successful CheckDNSAvailability calls
        self._dns_calls = 0
        self.create_env_error = create_env_error
        self.ready_status = ready_status
        self.delete_app_error = delete_app_error
        self.terminated = []
        self.deleted_apps = []
        self.created_envs = []

    def list_available_solution_stacks(self):
        return {
            "SolutionStacks": ["64bit Amazon Linux 2023 v4.14.0 running Python 3.13"]
        }

    def create_application(self, **kw):
        return {}

    def create_storage_location(self):
        return {"S3Bucket": "elasticbeanstalk-us-east-1-fake"}

    def create_application_version(self, **kw):
        return {}

    def describe_application_versions(self, **kw):
        return {"ApplicationVersions": [{"Status": "Processed"}]}

    def create_environment(self, **kw):
        if self.create_env_error is not None:
            raise self.create_env_error
        self.created_envs.append(kw["EnvironmentName"])
        return {
            "EnvironmentId": f"e-{kw['EnvironmentName']}",
            "CNAME": f"{kw['CNAMEPrefix']}.us-east-1.elasticbeanstalk.com",
        }

    def describe_environments(self, EnvironmentIds=None, **kw):
        return {"Environments": [{"Status": self.ready_status, "Health": "Green"}]}

    def describe_environment_resources(self, EnvironmentId=None, **kw):
        return {"EnvironmentResources": {"Instances": [{"Id": "i-123"}]}}

    def terminate_environment(self, EnvironmentName=None, **kw):
        self.terminated.append(EnvironmentName)
        return {}

    def check_dns_availability(self, CNAMEPrefix=None, **kw):
        self._dns_calls += 1
        return {"Available": self._dns_calls > self.available_after}

    def delete_application(self, ApplicationName=None, **kw):
        if self.delete_app_error is not None:
            raise self.delete_app_error
        self.deleted_apps.append(ApplicationName)
        return {}


class FakeEc2:
    def __init__(self, world_open=False, revoke_works=True, delete_error=None):
        self.world_open = world_open
        self.revoke_works = revoke_works
        self.delete_error = delete_error
        self.deleted = []

    def describe_vpcs(self, **kw):
        return {"Vpcs": [{"VpcId": "vpc-default"}]}

    def create_security_group(self, **kw):
        return {"GroupId": "sg-locked"}

    def authorize_security_group_ingress(self, **kw):
        return {}

    def describe_instances(self, InstanceIds=None, **kw):
        return {
            "Reservations": [
                {"Instances": [{"SecurityGroups": [{"GroupId": "sg-eb-default"}]}]}
            ]
        }

    def describe_security_groups(self, GroupIds=None, **kw):
        perms = []
        if self.world_open:
            perms = [
                {
                    "IpProtocol": "tcp",
                    "FromPort": 80,
                    "ToPort": 80,
                    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
                }
            ]
        return {"SecurityGroups": [{"GroupId": GroupIds[0], "IpPermissions": perms}]}

    def revoke_security_group_ingress(self, **kw):
        if self.revoke_works:
            self.world_open = False
        return {}

    def delete_security_group(self, GroupId=None, **kw):
        if self.delete_error is not None:
            raise self.delete_error
        self.deleted.append(GroupId)
        return {}


class FakeS3:
    def put_object(self, **kw):
        return {}


class FakeRoute53:
    def __init__(self):
        self.changes = []

    def change_resource_record_sets(self, **kw):
        action = kw["ChangeBatch"]["Changes"][0]["Action"]
        self.changes.append(action)
        return {"ChangeInfo": {"Id": f"/change/{action}"}}

    def get_change(self, Id=None, **kw):
        return {"ChangeInfo": {"Status": "INSYNC"}}


def make_http(attacker_body=ATTACKER_VALUE, attacker_status=200):
    def fetch(url, host, timeout):
        if "owner-path" in url:
            return HttpResponse(status=200, headers={}, body=OWNER_VALUE.encode())
        if "attacker-path" in url:
            return HttpResponse(
                status=attacker_status, headers={}, body=attacker_body.encode()
            )
        return HttpResponse(status=404, headers={}, body=b"")

    return fetch


def base_config(tmp_path, **overrides):
    params = dict(
        trial_id="canary001",
        hostname="ebc001.e3-lab.example.dev",
        cname_prefix="e3-ebc-canary001",
        hosted_zone_id="Z0TEST",
        domain="example.dev",
        probe_cidr="203.0.113.7/32",
    )
    params.update(overrides)
    return EbContentPilotConfig(**params)


def run(
    config,
    tmp_path,
    *,
    owner_eb=None,
    attacker_eb=None,
    owner_ec2=None,
    attacker_ec2=None,
    http=None,
):
    clock = FakeClock()
    return e3.run_pilot(
        config,
        owner_eb=owner_eb or FakeEb(),
        attacker_eb=attacker_eb or FakeEb(available_after=1),
        owner_ec2=owner_ec2 or FakeEc2(),
        attacker_ec2=attacker_ec2 or FakeEc2(),
        owner_s3=FakeS3(),
        attacker_s3=FakeS3(),
        route53=FakeRoute53(),
        results_dir=tmp_path,
        http_fetch=http or make_http(),
        resolver=lambda h: config.eb_cname,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
    )


# --- validation / scope rejection ---


def test_rejects_author_domain(tmp_path):
    with pytest.raises(ValueError, match="author's domain"):
        base_config(
            tmp_path, domain="example-testbed.tld", hostname="x.e3-lab.example-testbed.tld"
        ).validate()


def test_rejects_author_zone(tmp_path):
    with pytest.raises(ValueError, match="author's hosted zone"):
        base_config(tmp_path, hosted_zone_id="Z045903426ZKGQDW93H9U").validate()


def test_rejects_placeholder_accounts(tmp_path, monkeypatch):
    monkeypatch.setattr(e3, "EXPECTED_VICTIM_ACCOUNT", "111111111111")
    with pytest.raises(ValueError, match="placeholder account"):
        base_config(tmp_path).validate()


def test_rejects_same_account(tmp_path, monkeypatch):
    monkeypatch.setattr(e3, "EXPECTED_ATTACKER_ACCOUNT", OWNER)
    with pytest.raises(ValueError, match="must differ"):
        base_config(tmp_path).validate()


def test_rejects_hostname_outside_subtree(tmp_path):
    with pytest.raises(ValueError, match="child of e3-lab"):
        base_config(tmp_path, hostname="evil.example.dev").validate()


def test_rejects_non_slash32_probe(tmp_path):
    with pytest.raises(ValueError, match="IPv4 /32"):
        base_config(tmp_path, probe_cidr="203.0.113.0/24").validate()


# --- happy path ---


def test_full_content_control_success(tmp_path):
    summary = run(base_config(tmp_path), tmp_path)
    assert summary.status == "content_control_verified"
    assert summary.marker_verified is True
    assert summary.cleanup_status == "complete"
    # raw evidence written
    trial_dir = tmp_path / "canary001"
    assert (trial_dir / "result.json").exists()
    markers = (trial_dir / "marker-observations.jsonl").read_text().strip().splitlines()
    attacker_obs = [
        json.loads(m) for m in markers if json.loads(m)["actor"] == "attacker"
    ][0]
    assert attacker_obs["matched_expected_actor_marker"] is True
    # protective cleanup removed the CNAME
    result = json.loads((trial_dir / "result.json").read_text())
    assert result["cleanup_status"] == "complete"


# --- marker integrity ---


def test_owner_marker_served_as_attacker_is_rejected(tmp_path):
    # Attacker path serves the OWNER value -> must not count as content control.
    summary = run(
        base_config(tmp_path), tmp_path, http=make_http(attacker_body=OWNER_VALUE)
    )
    assert summary.marker_verified is False
    assert summary.status == "claim_unverified"
    assert summary.cleanup_status == "complete"  # still cleaned up


def test_accepted_but_unhealthy_is_not_success(tmp_path):
    # Attacker environment never reaches Ready -> abort, not success; cleanup runs.
    attacker_eb = FakeEb(available_after=1, ready_status="Launching")
    config = base_config(tmp_path, provision_timeout_s=30.0)
    summary = run(config, tmp_path, attacker_eb=attacker_eb)
    assert summary.marker_verified is False
    assert summary.status == "aborted"
    assert attacker_eb.deleted_apps  # cleanup still deleted the attacker app


# --- failure handling ---


def test_permission_error_stops_without_loop(tmp_path):
    err = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "no"}}, "CreateEnvironment"
    )
    owner_eb = FakeEb(create_env_error=err)
    summary = run(base_config(tmp_path), tmp_path, owner_eb=owner_eb)
    assert summary.status == "aborted"
    assert summary.error_count >= 1


def test_release_never_happens_is_censored(tmp_path):
    # CheckDNSAvailability always False within the horizon -> censored, no claim.
    attacker_eb = FakeEb(available_after=10_000)
    config = base_config(tmp_path, observation_horizon_s=120.0, attempt_interval_s=20.0)
    summary = run(config, tmp_path, attacker_eb=attacker_eb)
    assert summary.status == "censored"
    assert summary.censored is True
    assert summary.marker_verified is False


def test_fail_closed_on_world_open_ingress(tmp_path):
    # Owner instance SG stays world-open even after revoke -> abort before probing.
    owner_ec2 = FakeEc2(world_open=True, revoke_works=False)
    summary = run(base_config(tmp_path), tmp_path, owner_ec2=owner_ec2)
    assert summary.status == "aborted"


def test_cleanup_residual_is_reported(tmp_path):
    # Attacker application deletion fails during cleanup -> reported, not hidden.
    err = ClientError(
        {"Error": {"Code": "ServiceException", "Message": "busy"}}, "DeleteApplication"
    )
    attacker_eb = FakeEb(available_after=1, delete_app_error=err)
    summary = run(base_config(tmp_path), tmp_path, attacker_eb=attacker_eb)
    assert summary.cleanup_status == "incomplete"
    assert summary.error_count >= 1
