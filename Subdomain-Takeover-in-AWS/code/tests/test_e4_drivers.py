"""Offline tests for the S3 and EB resource drivers (fake AWS clients)."""

from __future__ import annotations

from botocore.exceptions import ClientError

from exposure_sim.e4_attacker import ACQUIRED, DEFENDER_HOLDS, NOT_YET
from exposure_sim.e4_drivers import EbDriver, S3Driver


def _err(code, message=""):
    return ClientError({"Error": {"Code": code, "Message": message}}, "Op")


class Clock:
    def __init__(self):
        self.t = 0.0

    def mono(self):
        self.t += 1.0
        return self.t

    def sleep(self, dt):
        self.t += dt


# --- S3 ------------------------------------------------------------------


class FakeS3:
    def __init__(self, *, owned_by=None, head_errors=None, create_error=None):
        self.owned_by = owned_by  # account id that "owns" the bucket, or None
        self._head_errors = dict(head_errors or {})
        self._create_error = create_error
        self.created = False
        self.deleted = False
        self.pab = False

    def create_bucket(self, **_kw):
        if self._create_error:
            raise self._create_error
        self.created = True
        self.owned_by = "owner"
        return {}

    def put_public_access_block(self, **_kw):
        self.pab = True

    def delete_bucket(self, **_kw):
        self.deleted = True
        self.owned_by = None

    def head_bucket(self, Bucket=None, ExpectedBucketOwner=None, **_kw):
        if self.owned_by == ExpectedBucketOwner:
            return {}
        raise _err("404")


def test_s3_provision_sets_private_and_pab():
    s3 = FakeS3()
    d = S3Driver(
        name="team-e4-s3-1",
        region="us-east-1",
        owner_s3=s3,
        attacker_s3=FakeS3(),
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    info = d.owner_provision()
    assert s3.created and s3.pab and info["operation"] == "CreateBucket"


def test_s3_ownership_checks():
    owner = FakeS3(owned_by="owner")
    atk = FakeS3(owned_by="atk")
    d = S3Driver(
        name="team-e4-s3-1",
        region="us-east-1",
        owner_s3=owner,
        attacker_s3=atk,
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    assert d.owner_holds() is True
    assert d.attacker_holds() is True
    owner.owned_by = None
    assert d.owner_holds() is False


def test_s3_attacker_attempt_maps_outcomes():
    d = S3Driver(
        name="b",
        region="us-east-1",
        owner_s3=FakeS3(),
        attacker_s3=FakeS3(create_error=_err("OperationAborted")),
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    assert d.attacker_attempt()[0] == NOT_YET
    d2 = S3Driver(
        name="b",
        region="us-east-1",
        owner_s3=FakeS3(),
        attacker_s3=FakeS3(create_error=_err("BucketAlreadyExists")),
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    assert d2.attacker_attempt()[0] == DEFENDER_HOLDS
    d3 = S3Driver(
        name="b",
        region="us-east-1",
        owner_s3=FakeS3(),
        attacker_s3=FakeS3(),
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    assert d3.attacker_attempt()[0] == ACQUIRED


def test_s3_cleanup_verifies_absent():
    owner = FakeS3(owned_by="owner")
    atk = FakeS3(owned_by=None)
    d = S3Driver(
        name="b",
        region="us-east-1",
        owner_s3=owner,
        attacker_s3=atk,
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    result = d.cleanup()
    assert owner.deleted and result["verified_absent"] is True


def test_s3_cleanup_defender_holds_attacker_delete_denied():
    """When the defender (owner) holds the reclaimed bucket, the attacker's
    best-effort delete is AccessDenied; cleanup must swallow it, proceed to the
    owner's delete, and verify the bucket is absent."""

    class DenyingS3(FakeS3):
        def delete_bucket(self, **_kw):
            if self.owned_by not in (None, "atk"):
                raise _err("AccessDenied", "not the bucket owner")
            self.deleted = True
            self.owned_by = None

    owner = FakeS3(owned_by="owner")
    atk = DenyingS3(owned_by="owner")  # bucket exists, owned by the owner account
    d = S3Driver(
        name="b",
        region="us-east-1",
        owner_s3=owner,
        attacker_s3=atk,
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    result = d.cleanup()
    assert owner.deleted and result["verified_absent"] is True


# --- EB ------------------------------------------------------------------


class FakeEb:
    def __init__(self, *, envs=None, create_id="e-owner"):
        self._envs = list(envs or [])
        self._create_id = create_id
        self.created = []
        self.terminated = []
        self._ready = False

    def create_environment(self, **kw):
        self.created.append(kw)
        self._envs.append(
            {
                "EnvironmentId": self._create_id,
                "EnvironmentName": kw["EnvironmentName"],
                "CNAME": f"{kw['CNAMEPrefix']}.us-east-1.elasticbeanstalk.com",
                "Status": "Ready",
            }
        )
        return {
            "EnvironmentId": self._create_id,
            "CNAME": f"{kw['CNAMEPrefix']}.us-east-1.elasticbeanstalk.com",
        }

    def describe_environments(self, EnvironmentIds=None, IncludeDeleted=None, **_kw):
        if EnvironmentIds:
            return {
                "Environments": [
                    e for e in self._envs if e["EnvironmentId"] in EnvironmentIds
                ]
            }
        return {"Environments": self._envs}

    def terminate_environment(self, EnvironmentName=None, EnvironmentId=None, **_kw):
        self.terminated.append(EnvironmentName or EnvironmentId)
        for e in self._envs:
            if (
                e["EnvironmentName"] == EnvironmentName
                or e["EnvironmentId"] == EnvironmentId
            ):
                e["Status"] = "Terminating"
        return {}

    def describe_environment_resources(self, EnvironmentId=None, **_kw):
        for e in self._envs:
            if e["EnvironmentId"] == EnvironmentId and e.get("instance_id"):
                return {
                    "EnvironmentResources": {"Instances": [{"Id": e["instance_id"]}]}
                }
        return {"EnvironmentResources": {"Instances": []}}


class FakeEc2:
    def __init__(self, ip_by_instance=None):
        self._ip = dict(ip_by_instance or {})

    def describe_instances(self, InstanceIds=None, **_kw):
        return {
            "Reservations": [
                {
                    "Instances": [
                        {"PublicIpAddress": self._ip.get(i)}
                        for i in (InstanceIds or [])
                    ]
                }
            ]
        }


def _eb_driver(owner_eb, attacker_eb, puts):
    return EbDriver(
        cname_prefix="team-e4-eb-1",
        region="us-east-1",
        owner_env_name="team-e4-eb-env-1",
        application="team-e4-app",
        template="team-e4-tmpl",
        owner_eb=owner_eb,
        attacker_eb=attacker_eb,
        attacker_application="atk-app",
        attacker_template="atk-tmpl",
        attacker_env_name="atk-env",
        dynamodb_put=puts.append,
        history_table_class_region="inventory#ebs#us-east-1",
        victim_account="owner",
        monotonic=Clock().mono,
        sleeper=lambda _s: None,
    )


def test_eb_provision_registers_inventory():
    puts = []
    owner = FakeEb(create_id="e-abc")
    d = _eb_driver(owner, FakeEb(), puts)
    info = d.owner_provision()
    assert info["environment_id"] == "e-abc"
    assert owner.created[0]["TemplateName"] == "team-e4-tmpl"
    inv = puts[0]
    assert inv["class_region"] == "inventory#ebs#us-east-1"
    assert inv["ts"] == "e-abc" and inv["original_id"] == "e-abc"
    assert inv["cname_prefix"] == "team-e4-eb-1"
    assert float(inv["expires_at"]) > 0


def test_eb_ownership_and_cleanup():
    cname = "team-e4-eb-1.us-east-1.elasticbeanstalk.com"
    owner = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-own",
                "EnvironmentName": "o",
                "CNAME": cname,
                "Status": "Ready",
            }
        ]
    )
    atk = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-atk",
                "EnvironmentName": "a",
                "CNAME": cname,
                "Status": "Ready",
            }
        ]
    )
    d = _eb_driver(owner, atk, [])
    assert d.owner_holds() and d.attacker_holds()
    result = d.cleanup()
    assert "e-own" in owner.terminated and "e-atk" in atk.terminated
    assert result["verified_absent"] is True  # both now Terminating


CNAME_1 = "team-e4-eb-1.us-east-1.elasticbeanstalk.com"


def _eb_driver_with_ec2(owner_eb, attacker_eb, owner_ec2, attacker_ec2, resolver):
    return EbDriver(
        cname_prefix="team-e4-eb-1",
        region="us-east-1",
        owner_env_name="team-e4-eb-env-1",
        application="team-e4-app",
        template="team-e4-tmpl",
        owner_eb=owner_eb,
        attacker_eb=attacker_eb,
        attacker_application="atk-app",
        attacker_template="atk-tmpl",
        attacker_env_name="atk-env",
        dynamodb_put=lambda _i: None,
        history_table_class_region="inventory#ebs#us-east-1",
        victim_account="owner",
        monotonic=Clock().mono,
        sleeper=lambda _s: None,
        owner_ec2=owner_ec2,
        attacker_ec2=attacker_ec2,
        resolver=resolver,
    )


def test_eb_ownership_report_owner_controls_via_dns():
    """Both accounts have a Ready env on the CNAME, but DNS routes to the owner's
    instance IP -> owner controls, not ambiguous."""
    owner = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-own",
                "EnvironmentName": "o",
                "CNAME": CNAME_1,
                "Status": "Ready",
                "instance_id": "i-own",
            }
        ]
    )
    atk = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-atk",
                "EnvironmentName": "a",
                "CNAME": CNAME_1,
                "Status": "Ready",
                "instance_id": "i-atk",
            }
        ]
    )
    d = _eb_driver_with_ec2(
        owner,
        atk,
        FakeEc2({"i-own": "10.0.0.1"}),
        FakeEc2({"i-atk": "10.0.0.2"}),
        resolver=lambda _c: {"10.0.0.1"},
    )
    r = d.ownership_report()
    assert r["owner_holds"] and not r["attacker_holds"] and not r["ambiguous"]
    assert r["evidence"]["method"] == "dns+instance-ip"


def test_eb_ownership_report_attacker_controls_via_dns():
    owner = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-own",
                "EnvironmentName": "o",
                "CNAME": CNAME_1,
                "Status": "Ready",
                "instance_id": "i-own",
            }
        ]
    )
    atk = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-atk",
                "EnvironmentName": "a",
                "CNAME": CNAME_1,
                "Status": "Ready",
                "instance_id": "i-atk",
            }
        ]
    )
    d = _eb_driver_with_ec2(
        owner,
        atk,
        FakeEc2({"i-own": "10.0.0.1"}),
        FakeEc2({"i-atk": "10.0.0.2"}),
        resolver=lambda _c: {"10.0.0.2"},
    )
    r = d.ownership_report()
    assert r["attacker_holds"] and not r["owner_holds"] and not r["ambiguous"]


def test_eb_ownership_report_dual_ready_dns_lag_is_ambiguous():
    """Both accounts have a Ready env on the CNAME and DNS resolves to neither
    instance (TTL lag) -> AMBIGUOUS, never a silent defender recovery.

    This is exactly the eb-adaptive-002 situation: the old describe-only check
    reported both holding and the classifier called it a contained takeover."""
    owner = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-own",
                "EnvironmentName": "o",
                "CNAME": CNAME_1,
                "Status": "Ready",
                "instance_id": "i-own",
            }
        ]
    )
    atk = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-atk",
                "EnvironmentName": "a",
                "CNAME": CNAME_1,
                "Status": "Ready",
                "instance_id": "i-atk",
            }
        ]
    )
    d = _eb_driver_with_ec2(
        owner,
        atk,
        FakeEc2({"i-own": "10.0.0.1"}),
        FakeEc2({"i-atk": "10.0.0.2"}),
        resolver=lambda _c: {"203.0.113.9"},  # stale/third IP
    )
    r = d.ownership_report()
    assert r["ambiguous"] and r["owner_holds"] and r["attacker_holds"]
    assert r["evidence"]["method"] == "ready-presence-fallback"


def test_eb_ownership_report_launching_attacker_not_counted():
    """A non-Ready (Launching) attacker env reporting the CNAME does NOT count as
    holding; only the Ready owner env does."""
    owner = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-own",
                "EnvironmentName": "o",
                "CNAME": CNAME_1,
                "Status": "Ready",
                "instance_id": "i-own",
            }
        ]
    )
    atk = FakeEb(
        envs=[
            {
                "EnvironmentId": "e-atk",
                "EnvironmentName": "a",
                "CNAME": CNAME_1,
                "Status": "Launching",
            }
        ]
    )
    d = _eb_driver_with_ec2(
        owner,
        atk,
        FakeEc2({"i-own": "10.0.0.1"}),
        FakeEc2({}),
        resolver=lambda _c: {"10.0.0.1"},
    )
    r = d.ownership_report()
    assert r["owner_holds"] and not r["attacker_holds"] and not r["ambiguous"]


def test_s3_ownership_report_exclusive():
    owner = FakeS3(owned_by="owner")
    atk = FakeS3(owned_by=None)
    d = S3Driver(
        name="b",
        region="us-east-1",
        owner_s3=owner,
        attacker_s3=atk,
        victim_account="owner",
        attacker_account="atk",
        monotonic=Clock().mono,
    )
    r = d.ownership_report()
    assert r["owner_holds"] and not r["attacker_holds"] and not r["ambiguous"]


def test_eb_attacker_attempt_not_available_is_not_yet():
    not_avail = _err(
        "InvalidParameterValue",
        "DNS name (team-e4-eb-1.us-east-1.elasticbeanstalk.com) is not available.",
    )

    class _Atk(FakeEb):
        def create_environment(self, **kw):
            raise not_avail

    d = _eb_driver(FakeEb(), _Atk(), [])
    assert d.attacker_attempt()[0] == NOT_YET
