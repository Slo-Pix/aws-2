"""Offline tests for E8 (S3 account regional namespace). No AWS/network calls."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from exposure_sim import e8_live as live
from exposure_sim import e8_namespace as ns

OWNER = "100000000001"
SECOND = "200000000002"
SUBTREE = "e3-lab.example.test"


def err(code: str, status: int = 400) -> ClientError:
    return ClientError(
        {
            "Error": {"Code": code},
            "ResponseMetadata": {"RequestId": "rid", "HTTPStatusCode": status},
        },
        "Op",
    )


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.t += s


class Service:
    """Shared fake S3: documented namespace behaviour, configurable rejection."""

    def __init__(self, cross_account_code: str | None = "AccessDenied") -> None:
        self.buckets: dict[str, dict] = {}
        self.cross_account_code = cross_account_code  # None => permissive (acquires)
        self.calls: list[tuple] = []
        self.fail_for: dict[str, str] = {}  # account -> code on any create

    def client(self, account: str) -> Client:
        return Client(self, account)


class Client:
    def __init__(self, svc: Service, account: str) -> None:
        self.svc, self.account = svc, account

    # --- create / head / delete ---
    def create_bucket(self, Bucket, BucketNamespace=None, **kw):
        s = self.svc
        s.calls.append(("create", self.account, Bucket, BucketNamespace))
        if self.account in s.fail_for:
            raise err(s.fail_for[self.account], 403)
        if Bucket.endswith("-an"):
            if BucketNamespace != "account-regional":
                raise err("InvalidBucketName")
            parts = Bucket.rsplit("-", 4)  # ...-<acct>-us-east-1-an
            embedded = Bucket[: -len("-us-east-1-an")].rsplit("-", 1)[-1]
            if embedded != self.account:
                if s.cross_account_code is None:
                    pass  # permissive: falls through to create
                else:
                    raise err(s.cross_account_code, 403)
            del parts
        elif BucketNamespace == "account-regional":
            raise err("InvalidBucketName")
        if Bucket in s.buckets:
            raise err(
                (
                    "BucketAlreadyOwnedByYou"
                    if s.buckets[Bucket]["owner"] == self.account
                    else "BucketAlreadyExists"
                ),
                409,
            )
        s.buckets[Bucket] = {"owner": self.account, "objects": {}, "policy": None}
        return {"ResponseMetadata": {"HTTPStatusCode": 200, "RequestId": "rid"}}

    def head_bucket(self, Bucket, ExpectedBucketOwner=None):
        b = self.svc.buckets.get(Bucket)
        if b is None:
            raise err("404", 404)
        if ExpectedBucketOwner and b["owner"] != ExpectedBucketOwner:
            raise err("403", 403)
        return {}

    def delete_bucket(self, Bucket):
        self.svc.calls.append(("delete", self.account, Bucket))
        b = self.svc.buckets.get(Bucket)
        if b is None or b["owner"] != self.account:
            raise err("NoSuchBucket", 404)
        del self.svc.buckets[Bucket]
        return {"ResponseMetadata": {"RequestId": "rid"}}

    # --- website bits ---
    def _own(self, Bucket):
        b = self.svc.buckets.get(Bucket)
        if b is None or b["owner"] != self.account:
            raise err("NoSuchBucket", 404)
        return b

    def put_public_access_block(self, Bucket, **kw):
        self._own(Bucket)
        if getattr(self.svc, "block_public", False):
            raise err("AccessDenied", 403)

    def put_bucket_website(self, Bucket, **kw):
        self._own(Bucket)["website"] = True

    def put_object(self, Bucket, Key, Body, **kw):
        self._own(Bucket)["objects"][Key] = Body

    def put_bucket_policy(self, Bucket, Policy):
        self._own(Bucket)["policy"] = Policy

    def delete_object(self, Bucket, Key):
        self._own(Bucket)["objects"].pop(Key, None)

    def delete_bucket_policy(self, Bucket):
        self._own(Bucket)["policy"] = None

    def delete_bucket_website(self, Bucket):
        self._own(Bucket).pop("website", None)


def make_deps(svc: Service, clock: Clock):
    return {
        "owner_s3": svc.client(OWNER),
        "second_s3": svc.client(SECOND),
        "monotonic": clock.monotonic,
        "sleeper": clock.sleep,
    }


def ns_cfg(**kw) -> ns.NsTrialConfig:
    d = dict(
        trial_id="ns-001",
        prefix="e8-n001-abc123",
        owner_account=OWNER,
        second_account=SECOND,
        horizon_s=120.0,
        interval_s=60.0,
        config_fingerprint="cfg",
        code_fingerprint="code",
    )
    d.update(kw)
    return ns.NsTrialConfig(**d)


def run_ns(svc: Service, tmp_path: Path, **kw):
    clock = Clock()
    reg = ns.Registry()
    summary = ns.run_namespace_trial(ns_cfg(**kw), make_deps(svc, clock), tmp_path, reg)
    return summary, reg


def events(tmp_path: Path, trial="ns-001") -> list[dict]:
    path = tmp_path / trial / "events.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


# ---- names, namespace parameter, scope -------------------------------------


def test_namespace_name_construction_and_validation() -> None:
    name = ns.ns_bucket_name("e8-n001-abc123", OWNER)
    assert name == f"e8-n001-abc123-{OWNER}-us-east-1-an"
    assert ns.is_ns_name(name, OWNER) and not ns.is_ns_name(name, SECOND)
    with pytest.raises(ValueError):
        ns.ns_bucket_name("other-prefix", OWNER)  # outside e8-
    with pytest.raises(ValueError):
        ns.ns_bucket_name("e8-x", "123")  # not 12 digits
    with pytest.raises(ValueError):
        ns.ns_bucket_name("e8-" + "a" * 40, OWNER)  # > 63 chars
    with pytest.raises(ValueError):
        ns.ns_bucket_name("e8-UPPER", OWNER)


def test_namespace_is_passed_only_through_the_sdk_parameter() -> None:
    seen = []

    class C:
        def create_bucket(self, **kw):
            seen.append(kw)
            return {"ResponseMetadata": {"HTTPStatusCode": 200}}

    ns.attempt_create(C(), "e8-a", ns.NS_ACCOUNT_REGIONAL)
    ns.attempt_create(C(), "e8-a", None)
    ns.attempt_create(C(), "e8-a", ns.NS_GLOBAL)
    assert seen[0] == {"Bucket": "e8-a", "BucketNamespace": "account-regional"}
    assert seen[1] == {"Bucket": "e8-a"}  # omitted, not an empty value
    assert seen[2] == {"Bucket": "e8-a", "BucketNamespace": "global"}
    assert all("CreateBucketConfiguration" not in k for k in seen)  # us-east-1


def test_real_sdk_model_supports_bucket_namespace() -> None:
    import botocore.session

    model = botocore.session.get_session().get_service_model("s3")
    assert (
        "BucketNamespace" in model.operation_model("CreateBucket").input_shape.members
    )


def test_registry_and_identity_guards() -> None:
    reg = ns.Registry()
    with pytest.raises(ns.ScopeError):
        reg.add_bucket("production-bucket", OWNER)
    with pytest.raises(ns.ScopeError):
        reg.add_hostname("e8-x.other.example", SUBTREE)
    with pytest.raises(ns.ScopeError):
        reg.add_hostname("www.e3-lab.example.test", SUBTREE)
    with pytest.raises(ns.ScopeError):
        reg.require_bucket("e8-unregistered")

    class Sts:
        def __init__(self, a):
            self.a = a

        def get_caller_identity(self):
            return {"Account": self.a}

    exp = {"owner": OWNER, "second": SECOND}
    ns.verify_identities({"owner": Sts(OWNER), "second": Sts(SECOND)}, exp)
    with pytest.raises(RuntimeError):
        ns.verify_identities({"owner": Sts(OWNER), "second": Sts("999999999999")}, exp)
    with pytest.raises(RuntimeError):
        ns.verify_identities(
            {"owner": Sts(OWNER), "second": Sts(OWNER)},
            {"owner": OWNER, "second": OWNER},
        )


# ---- classification ---------------------------------------------------------


def res(code: str = "", ok: bool = False, transport: bool = False) -> dict:
    return {"ok": ok, "code": code, "transport": transport}


def test_error_categories_never_equate_errors_with_protection() -> None:
    assert ns.classify_attempt(res(ok=True)) == "acquired"
    for code in ("OperationAborted", "SlowDown", "InternalError", "ServiceUnavailable"):
        assert ns.classify_attempt(res(code)) == "retryable"
    assert (
        ns.classify_attempt(res("Transport:EndpointConnectionError", transport=True))
        == "retryable"
    )
    for code in (
        "SignatureDoesNotMatch",
        "InvalidAccessKeyId",
        "IllegalLocationConstraintException",
        "TooManyBuckets",
    ):
        assert ns.classify_attempt(res(code)) == "request_error"
    for code in ("BucketAlreadyExists", "AccessDenied", "InvalidBucketName"):
        assert ns.classify_attempt(res(code)) == "rejected"


def att(mode, category, code=""):
    return {"mode": mode, "category": category, "code": code}


def test_trial_classification_distinguishes_documented_validated_and_unattributed() -> (
    None
):
    P = ns.PRIMARY_MODE
    assert ns.classify_trial([att(P, "acquired")], True)[0] == ns.ACQUIRED
    assert ns.classify_trial([att("m2_no_header", "acquired")], True)[0] == ns.ACQUIRED
    assert (
        ns.classify_trial([att(P, "rejected", "BucketAlreadyExists")], True)[0]
        == ns.REJECTED_DOCUMENTED
    )
    # AccessDenied is NOT proof by itself: only counts with a passing control.
    assert (
        ns.classify_trial([att(P, "rejected", "AccessDenied")], True)[0]
        == ns.REJECTED_CONTROL_VALIDATED
    )
    assert (
        ns.classify_trial([att(P, "rejected", "AccessDenied")], False)[0]
        == ns.UNATTRIBUTED
    )
    assert (
        ns.classify_trial([att(P, "rejected", "BucketAlreadyExists")], False)[0]
        == ns.UNATTRIBUTED
    )


def test_temporary_lock_and_request_errors_are_censored_not_protection() -> None:
    P = ns.PRIMARY_MODE
    only_lock = [att(P, "retryable", "OperationAborted")] * 5
    assert ns.classify_trial(only_lock, True)[0] == ns.CENSORED
    bad_request = [att(P, "request_error", "InvalidArgument")] * 3
    assert ns.classify_trial(bad_request, True)[0] == ns.CENSORED
    # other modes failing never creates a rejection verdict for the primary mode
    assert (
        ns.classify_trial([att("m2_no_header", "rejected", "InvalidBucketName")], True)[
            0
        ]
        == ns.CENSORED
    )


# ---- full trials against the fake service ----------------------------------


def test_trial_rejected_with_validated_control(tmp_path: Path) -> None:
    svc = Service("AccessDenied")
    summary, reg = run_ns(svc, tmp_path)
    target = f"e8-n001-abc123-{OWNER}-us-east-1-an"
    assert summary.status == ns.REJECTED_CONTROL_VALIDATED
    assert summary.bucket_name == target
    assert (
        summary.owner_create_ok and summary.owner_verified and summary.deleted_verified
    )
    assert summary.control_start_ok and summary.control_end_ok
    assert summary.owner_recreate_ok is True
    assert summary.rounds == 3  # t=0,60,120
    assert summary.primary_codes == {"AccessDenied": 3}
    # modes M2/M3 on a -an name are malformed-request observations, kept separate
    assert summary.other_mode_codes == {
        "m2_no_header": {"InvalidBucketName": 3},
        "m3_header_global": {"InvalidBucketName": 3},
    }
    assert summary.cleanup_status == "complete" and svc.buckets == {}
    # second account tried the EXACT owner-qualified name in all three modes
    exact = [
        c for c in svc.calls if c[0] == "create" and c[1] == SECOND and c[2] == target
    ]
    assert {c[3] for c in exact} == {"account-regional", None, "global"}
    saved = json.loads((tmp_path / "ns-001" / "summary.json").read_text())
    assert saved["status"] == ns.REJECTED_CONTROL_VALIDATED


def test_documented_rejection_code_is_conclusive(tmp_path: Path) -> None:
    summary, _ = run_ns(Service("BucketAlreadyExists"), tmp_path)
    assert summary.status == ns.REJECTED_DOCUMENTED


def test_second_account_own_qualified_name_is_a_different_name(tmp_path: Path) -> None:
    svc = Service("AccessDenied")
    run_ns(svc, tmp_path)
    creates = {c[2] for c in svc.calls if c[0] == "create" and c[1] == SECOND}
    own = {n for n in creates if SECOND in n}
    assert own and all(n != f"e8-n001-abc123-{OWNER}-us-east-1-an" for n in own)
    assert all(ns.is_ns_name(n, SECOND) for n in own)


def test_unexpected_acquisition_is_verified_reported_and_cleaned(
    tmp_path: Path,
) -> None:
    svc = Service(None)  # permissive: second account CAN create the owner's name
    summary, _ = run_ns(svc, tmp_path)
    assert summary.status == ns.ACQUIRED
    assert summary.acquired_mode == ns.PRIMARY_MODE
    assert summary.acquired_ownership_verified is True
    assert summary.rounds == 1  # stops at the acquisition
    assert summary.owner_recreate_ok is None  # owner does not race/mask it
    assert svc.buckets == {} and summary.cleanup_status == "complete"
    kinds = [e["details"].get("label") for e in events(tmp_path)]
    assert "acquired_verify" in kinds and "acquired_cleanup" in kinds


def test_failed_own_control_makes_the_rejection_unattributed(tmp_path: Path) -> None:
    svc = Service("AccessDenied")
    # second account cannot create anything of its own (e.g. IAM): control fails
    real = Client.create_bucket

    def create(self, Bucket, BucketNamespace=None, **kw):
        if self.account == SECOND and SECOND in Bucket:
            raise err("AccessDenied", 403)
        return real(self, Bucket, BucketNamespace, **kw)

    Client.create_bucket = create
    try:
        summary, _ = run_ns(svc, tmp_path)
    finally:
        Client.create_bucket = real
    assert summary.control_start_ok is False
    assert summary.status == ns.UNATTRIBUTED
    assert summary.status not in ns.VALID_NS_STATUSES


def test_temporary_lock_for_the_whole_window_is_censored(tmp_path: Path) -> None:
    svc = Service("OperationAborted")
    summary, _ = run_ns(svc, tmp_path)
    assert summary.status == ns.CENSORED
    assert summary.primary_codes == {"OperationAborted": 3}


def test_owner_recreation_happens_after_the_cross_account_window(
    tmp_path: Path,
) -> None:
    run_ns(Service("AccessDenied"), tmp_path)
    ev = events(tmp_path)
    last_exact = max(
        i
        for i, e in enumerate(ev)
        if str(e["details"].get("label", "")).startswith("exact_")
    )
    first_recreate = min(
        i for i, e in enumerate(ev) if e["details"].get("label") == "owner_recreate"
    )
    assert first_recreate > last_exact


def test_owner_create_failure_is_invalid_and_no_second_account_attempt(
    tmp_path: Path,
) -> None:
    svc = Service("AccessDenied")
    svc.fail_for[OWNER] = "AccessDenied"
    summary, _ = run_ns(svc, tmp_path)
    assert summary.status == ns.INVALID and summary.error_count == 1
    assert not [c for c in svc.calls if c[1] == SECOND]


def test_cleanup_never_touches_unregistered_buckets(tmp_path: Path) -> None:
    svc = Service("AccessDenied")
    svc.buckets["someone-elses-bucket"] = {
        "owner": OWNER,
        "objects": {},
        "policy": None,
    }
    run_ns(svc, tmp_path)
    assert "someone-elses-bucket" in svc.buckets
    assert all(c[2].startswith("e8-") for c in svc.calls if c[0] == "delete")
    reg = ns.Registry()
    with pytest.raises(ns.ScopeError):
        reg.require_bucket("someone-elses-bucket")


def test_config_rejects_non_namespace_mode_and_same_account() -> None:
    with pytest.raises(ValueError):
        ns_cfg(namespace_mode="global").validate()
    with pytest.raises(ValueError):
        ns_cfg(second_account=OWNER).validate()


# ---- website: native endpoint vs real custom-hostname routing ---------------


class Route53:
    def __init__(self) -> None:
        self.records: dict[str, dict] = {}

    def change_resource_record_sets(self, HostedZoneId, ChangeBatch):
        for ch in ChangeBatch["Changes"]:
            r = ch["ResourceRecordSet"]
            if ch["Action"] == "DELETE":
                self.records.pop(r["Name"], None)
            else:
                self.records[r["Name"]] = r
        return {"ChangeInfo": {"Id": "/change/C", "Status": "PENDING"}}

    def get_change(self, Id):
        return {"ChangeInfo": {"Status": "INSYNC"}}


def web_deps(svc: Service, r53: Route53, clock: Clock):
    """HTTP model of S3 website routing: bucket = Host header's leading name for
    native endpoints, the WHOLE Host header for custom hostnames."""

    def http_get(host: str, path: str):
        if host.endswith(".s3-website-us-east-1.amazonaws.com"):
            bucket = host[: -len(".s3-website-us-east-1.amazonaws.com")]
        elif host in r53.records:
            bucket = host  # S3 uses the Host header as the bucket name
        else:
            return {"status": None, "body": b"", "remote_ip": "", "error": "gaierror"}
        b = svc.buckets.get(bucket)
        if b is None:
            body = b"<Error><Code>NoSuchBucket</Code></Error>"
            return {"status": 404, "body": body, "remote_ip": "1.2.3.4", "error": ""}
        if path in b["objects"] and b["policy"]:
            return {
                "status": 200,
                "body": b["objects"][path],
                "remote_ip": "1.2.3.4",
                "error": "",
            }
        return {
            "status": 403,
            "body": b"<Code>AccessDenied</Code>",
            "remote_ip": "1.2.3.4",
            "error": "",
        }

    deps = make_deps(svc, clock)
    deps.update(
        route53=r53,
        http_get=http_get,
        dns_lookup=lambda h: {
            "status": 0,
            "cnames": [],
            "ips": ["1.2.3.4"],
            "valid": True,
        },
    )
    return deps


def web_cfg(**kw) -> ns.WebConfig:
    d = dict(
        trial_id="web-001",
        prefix="e8-w-w001-abc123",
        owner_account=OWNER,
        zone_id="Z1",
        subtree=SUBTREE,
        poll_interval_s=10.0,
        poll_horizon_s=30.0,
    )
    d.update(kw)
    return ns.WebConfig(**d)


def test_native_endpoint_serves_but_custom_hostname_does_not(tmp_path: Path) -> None:
    svc, r53, clock = Service(), Route53(), Clock()
    reg = ns.Registry()
    s = ns.run_website_check(web_cfg(), web_deps(svc, r53, clock), tmp_path, reg)
    assert s.config_accepted and s.control_config_accepted
    assert s.ns_native_outcome == "served"  # native 200 ...
    assert (
        s.ns_custom_outcome == "not_found:NoSuchBucket"
    )  # ... does not imply hostname routing
    assert s.ns_custom_consistent_negative is True
    assert s.control_custom_outcome == "served"  # ordinary hostname-named bucket works
    assert s.status == "valid"
    # naming probes: header demands the suffix; the suffix demands the header
    assert s.naming_probes == {
        "ns_header_hostname_style_name_without_suffix": "InvalidBucketName",
        "no_header_name_with_an_suffix": "InvalidBucketName",
    }
    assert s.cleanup_status == "complete"
    assert svc.buckets == {} and r53.records == {}


def test_website_observations_carry_real_host_and_marker_hash(tmp_path: Path) -> None:
    svc, r53, clock = Service(), Route53(), Clock()
    ns.run_website_check(web_cfg(), web_deps(svc, r53, clock), tmp_path, ns.Registry())
    obs = [
        e for e in events(tmp_path, "web-001") if e["event_type"] == "http_observation"
    ]
    custom = [e for e in obs if e["details"]["label"] == "ns_custom_hostname"]
    assert custom and all(
        e["details"]["host_header"] == e["details"]["host"] for e in custom
    )
    assert all(e["details"]["host"].endswith(SUBTREE) for e in custom)
    served = [e for e in obs if e["outcome"] == "served"]
    assert served and all(
        e["details"]["body_sha256"] == e["details"]["expected_marker_sha256"]
        for e in served
    )


def test_blocked_public_access_is_reported_not_papered_over(tmp_path: Path) -> None:
    svc, r53, clock = Service(), Route53(), Clock()
    svc.block_public = True
    s = ns.run_website_check(
        web_cfg(), web_deps(svc, r53, clock), tmp_path, ns.Registry()
    )
    assert s.status == ns.INVALID and s.blocked_by_public_access is True
    assert s.cleanup_status == "complete" and svc.buckets == {}


def test_http_classification_requires_exact_marker() -> None:
    m = b"marker"

    def o(status, body=b"", error=""):
        return {"status": status, "body": body, "error": error}

    assert ns.classify_http(o(200, m), m) == "served"
    assert ns.classify_http(o(200, b"other"), m) == "wrong_content"
    assert (
        ns.classify_http(o(404, b"<Code>NoSuchBucket</Code>"), m)
        == "not_found:NoSuchBucket"
    )
    assert (
        ns.classify_http(o(403, b"<Code>AccessDenied</Code>"), m)
        == "forbidden:AccessDenied"
    )
    assert ns.classify_http(o(None, error="Timeout"), m) == "transport_error"
    assert ns.classify_http(o(301), m) == "http_301"
    assert (
        ns.native_website_host("b", "us-east-1")
        == "b.s3-website-us-east-1.amazonaws.com"
    )


def test_website_cleanup_is_restricted_to_registered_resources(tmp_path: Path) -> None:
    svc, r53, clock = Service(), Route53(), Clock()
    svc.buckets["unrelated"] = {"owner": OWNER, "objects": {}, "policy": None}
    r53.records["www.e3-lab.example.test"] = {"Name": "www.e3-lab.example.test"}
    ns.run_website_check(web_cfg(), web_deps(svc, r53, clock), tmp_path, ns.Registry())
    assert "unrelated" in svc.buckets and "www.e3-lab.example.test" in r53.records


# ---- campaign gating, safe resume, reports ----------------------------------


def make_config(tmp_path: Path, **kw) -> live.E8Config:
    d = dict(
        campaign="e8-test",
        results_root=tmp_path,
        subtree=SUBTREE,
        zone_id="Z1",
        owner_account=OWNER,
        second_account=SECOND,
    )
    d.update(kw)
    return live.E8Config(**d)


def good_ns(config: live.E8Config, trial_id: str, **kw) -> dict:
    cfg_fp, code_fp = live.fingerprints(config)
    d = dict(
        trial_id=trial_id,
        kind="canary" if trial_id == live.NS_CANARY else "confirmatory",
        status=ns.REJECTED_CONTROL_VALIDATED,
        bucket_name=f"e8-{trial_id}",
        owner_account=OWNER,
        second_account=SECOND,
        region="us-east-1",
        namespace_mode="account-regional",
        owner_create_ok=True,
        owner_verified=True,
        deleted_verified=True,
        control_start_ok=True,
        control_end_ok=True,
        rounds=11,
        primary_codes={"AccessDenied": 11},
        other_mode_codes={},
        acquired_mode="",
        acquired_ownership_verified=None,
        owner_recreate_ok=True,
        cleanup_status="complete",
        error_count=0,
        failure_reason="",
        window_s=600.0,
        started_utc="",
        ended_utc="",
        config_fingerprint=cfg_fp,
        code_fingerprint=code_fp,
    )
    d.update(kw)
    return d


def good_web(config: live.E8Config, trial_id: str, **kw) -> dict:
    cfg_fp, code_fp = live.fingerprints(config)
    d = dict(
        trial_id=trial_id,
        kind="canary" if trial_id == live.WEB_CANARY else "confirmatory",
        status="valid",
        ns_bucket="b",
        ns_hostname="h",
        control_hostname="c",
        marker_sha256="x",
        config_accepted=True,
        ns_native_outcome="served",
        ns_custom_outcome="not_found:NoSuchBucket",
        ns_custom_consistent_negative=True,
        control_custom_outcome="served",
        control_config_accepted=True,
        naming_probes={},
        blocked_by_public_access=False,
        cleanup_status="complete",
        error_count=0,
        failure_reason="",
        config_fingerprint=cfg_fp,
        code_fingerprint=code_fp,
        started_utc="",
        ended_utc="",
    )
    d.update(kw)
    return d


def fake_runners(config, ran: list[str], **overrides):
    def run_ns_(trial_id):
        ran.append(trial_id)
        s = good_ns(config, trial_id, **overrides.get(trial_id, {}))
        out = config.raw_dir / trial_id
        out.mkdir(parents=True)
        (out / "summary.json").write_text(json.dumps(s))
        return s

    def run_web_(trial_id):
        ran.append(trial_id)
        s = good_web(config, trial_id, **overrides.get(trial_id, {}))
        out = config.raw_dir / trial_id
        out.mkdir(parents=True)
        (out / "summary.json").write_text(json.dumps(s))
        return s

    return {"ns": run_ns_, "web": run_web_}


def test_plan_is_frozen_matrix(tmp_path: Path) -> None:
    plan = live.build_plan(make_config(tmp_path))
    assert [t for f, t in plan if f == "ns" and t != live.NS_CANARY] == [
        f"ns-{i:03d}" for i in range(1, 16)
    ]
    assert len([1 for f, t in plan if f == "web" and t != live.WEB_CANARY]) == 3
    assert plan[0] == ("ns", live.NS_CANARY) and plan[1] == ("web", live.WEB_CANARY)


def test_bucket_prefixes_are_unique_across_trials_and_canary_attempts(
    tmp_path: Path,
) -> None:
    c1 = make_config(tmp_path)
    c2 = make_config(tmp_path, canary_attempt=2)
    names = {
        live.ns_trial_config(c1, t).names()["target"]
        for _, t in live.build_plan(c1)
        if _ == "ns"
    }
    assert len(names) == 16
    assert (
        live.ns_trial_config(c1, live.NS_CANARY).names()["target"]
        != live.ns_trial_config(c2, live.NS_CANARY).names()["target"]
    )
    for _, t in live.build_plan(c1):
        if _ == "web":
            live.web_trial_config(c1, t).names()  # within S3 / DNS length limits


def test_full_campaign_runs_canaries_then_all_trials(tmp_path: Path) -> None:
    config, ran = make_config(tmp_path), []
    live.run_campaign(config, runners=fake_runners(config, ran))
    assert ran[:2] == [live.NS_CANARY, live.WEB_CANARY]
    assert len([t for t in ran if t.startswith("ns-")]) == 15
    assert len([t for t in ran if t.startswith("web-")]) == 3


def test_failed_canary_blocks_only_its_family(tmp_path: Path) -> None:
    config, ran = make_config(tmp_path), []
    over = {live.NS_CANARY: {"control_start_ok": False}}
    live.run_campaign(config, runners=fake_runners(config, ran, **over))
    assert not [t for t in ran if t.startswith("ns-")]
    assert [t for t in ran if t.startswith("web-")]
    assert "canary FAILED for ns" in (config.campaign_dir / "campaign.log").read_text()


def test_canary_acceptance_conditions(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    cfg_fp, code_fp = live.fingerprints(config)
    ok = good_ns(config, live.NS_CANARY)
    assert live.canary_failures("ns", ok, cfg_fp, code_fp) == []
    for key, value in (
        ("status", ns.ACQUIRED),
        ("status", ns.CENSORED),
        ("owner_recreate_ok", False),
        ("control_end_ok", None),
        ("cleanup_status", "incomplete"),
        ("error_count", 1),
        ("namespace_mode", "global"),
        ("rounds", 1),
        ("deleted_verified", False),
    ):
        bad = good_ns(config, live.NS_CANARY, **{key: value})
        assert live.canary_failures("ns", bad, cfg_fp, code_fp), (key, value)
    assert (
        live.canary_failures("web", good_web(config, live.WEB_CANARY), cfg_fp, code_fp)
        == []
    )
    for key, value in (
        ("control_custom_outcome", "not_found:NoSuchBucket"),
        ("config_accepted", False),
        ("status", "invalid"),
    ):
        bad = good_web(config, live.WEB_CANARY, **{key: value})
        assert live.canary_failures("web", bad, cfg_fp, code_fp), key


def test_resume_never_reuses_a_canary_with_different_config_or_code(
    tmp_path: Path,
) -> None:
    config, ran = make_config(tmp_path), []
    stale = good_ns(config, live.NS_CANARY, config_fingerprint="other-config")
    out = config.raw_dir / live.NS_CANARY
    out.mkdir(parents=True)
    (out / "summary.json").write_text(json.dumps(stale))
    live.run_campaign(config, runners=fake_runners(config, ran))
    assert live.NS_CANARY not in ran  # not overwritten ...
    assert not [t for t in ran if t.startswith("ns-")]  # ... and does not gate
    assert (
        json.loads((out / "summary.json").read_text())["config_fingerprint"]
        == "other-config"
    )
    assert (
        "refusing to reuse or overwrite"
        in (config.campaign_dir / "campaign.log").read_text()
    )

    # same config, but the canary ran under different CODE: gate fails
    config2 = make_config(tmp_path / "b")
    old_code = good_ns(config2, live.NS_CANARY, code_fingerprint="old-code")
    out2 = config2.raw_dir / live.NS_CANARY
    out2.mkdir(parents=True)
    (out2 / "summary.json").write_text(json.dumps(old_code))
    ran2: list[str] = []
    live.run_campaign(config2, runners=fake_runners(config2, ran2))
    assert not [t for t in ran2 if t.startswith("ns-")]
    assert (
        "code fingerprint differs"
        in (config2.campaign_dir / "campaign.log").read_text()
    )


def test_resume_reuses_a_passing_canary_with_matching_fingerprints(
    tmp_path: Path,
) -> None:
    config, ran = make_config(tmp_path), []
    good = good_ns(config, live.NS_CANARY)
    out = config.raw_dir / live.NS_CANARY
    out.mkdir(parents=True)
    (out / "summary.json").write_text(json.dumps(good))
    live.run_campaign(config, runners=fake_runners(config, ran))
    assert (
        live.NS_CANARY not in ran and len([t for t in ran if t.startswith("ns-")]) == 15
    )


def test_budget_and_runtime_caps_stop_new_trials(tmp_path: Path) -> None:
    config, ran = make_config(tmp_path, budget_ceiling_usd=0.03), []
    live.run_campaign(config, runners=fake_runners(config, ran))
    assert len(ran) == 3  # per-trial 0.01 -> stops at the ceiling


def test_reports_are_deterministic_and_provenance_is_write_once(tmp_path: Path) -> None:
    config, ran = make_config(tmp_path), []
    live.run_campaign(config, runners=fake_runners(config, ran))
    live.record_run(config, "all")
    (config.campaign_dir / "configuration.json").write_text("ORIGINAL")
    (config.campaign_dir / "source-version.txt").write_text("ORIGINAL")
    live.record_run(config, "report")
    assert (config.campaign_dir / "configuration.json").read_text() == "ORIGINAL"
    assert (config.campaign_dir / "source-version.txt").read_text() == "ORIGINAL"
    s1 = live.write_reports(config)
    first = (config.campaign_dir / "summary.json").read_bytes()
    first_csv = (config.campaign_dir / "trials.csv").read_bytes()
    live.write_reports(config)
    assert (config.campaign_dir / "summary.json").read_bytes() == first
    assert (config.campaign_dir / "trials.csv").read_bytes() == first_csv
    nt = s1["namespace_trials"]
    assert nt["attempted"] == 15 and nt["valid"] == 15 and nt["acquired"] == 0
    assert (
        nt["acquisition_wilson95"][0] == 0.0
        and abs(nt["acquisition_wilson95"][1] - 0.2039) < 1e-3
    )
    assert nt["status_counts"] == {ns.REJECTED_CONTROL_VALIDATED: 15}
    assert s1["website_checks"]["ns_custom_hostname_outcomes"] == {
        "not_found:NoSuchBucket": 3
    }
    assert any("unmeasured" in row["status"] for row in s1["scenario_matrix"])
    assert s1["record_accounting"]["total_summaries"] == 20


def test_website_observations_capture_redirect_headers_and_body_head(
    tmp_path: Path,
) -> None:
    svc, r53, clock = Service(), Route53(), Clock()
    deps = web_deps(svc, r53, clock)
    inner = deps["http_get"]

    def redirecting(host: str, path: str):
        obs = inner(host, path)
        if host.endswith(SUBTREE):
            return {
                "status": 307,
                "body": b"<html>moved</html>",
                "remote_ip": "1.2.3.4",
                "error": "",
                "headers": {"location": "http://elsewhere.example/"},
            }
        return obs

    deps["http_get"] = redirecting
    s = ns.run_website_check(web_cfg(), deps, tmp_path, ns.Registry())
    assert s.control_custom_outcome == "http_307"
    assert s.status == ns.INVALID  # failed positive control => not a valid check
    obs = [
        e
        for e in events(tmp_path, "web-001")
        if e["event_type"] == "http_observation"
        and e["details"]["label"] == "control_custom_hostname"
    ]
    assert obs and obs[0]["details"]["response_headers"] == {
        "location": "http://elsewhere.example/"
    }
    assert obs[0]["details"]["body_head"] == "<html>moved</html>"
    # a 307 is never "served"
    assert all(e["outcome"] == "http_307" for e in obs)


def test_website_poll_horizon_default_allows_dns_propagation() -> None:
    assert (
        ns.WebConfig(
            trial_id="w",
            prefix="e8-w",
            owner_account=OWNER,
            zone_id="Z",
            subtree=SUBTREE,
        ).poll_horizon_s
        == 900.0
    )
    assert (
        live.E8Config(
            campaign="c",
            results_root=Path("."),
            subtree=SUBTREE,
            zone_id="Z",
            owner_account=OWNER,
            second_account=SECOND,
        ).web_poll_horizon_s
        == 900.0
    )


# ---- in-AWS prober -----------------------------------------------------------

import importlib.util as _ilu  # noqa: E402

_PROBER = Path(__file__).resolve().parents[2] / "framework" / "e8_prober.py"
_pspec = _ilu.spec_from_file_location("e8_prober", _PROBER)
prober = _ilu.module_from_spec(_pspec)
_pspec.loader.exec_module(prober)


def test_prober_only_fetches_e8_hosts_in_scope() -> None:
    ok = [
        f"e8-w-cw3-abc123-ns.{SUBTREE}",
        "e8-w-cw3-abc123-111111111111-us-east-1-an.s3-website-us-east-1.amazonaws.com",
    ]
    for host in ok:
        assert prober.allowed(host, SUBTREE)
    for host in (
        f"www.{SUBTREE}",  # in the zone but not e8-
        "e8-x.example.com",  # e8- but another domain
        "e8-x.s3-website-eu-west-1.amazonaws.com",  # other region endpoint
        "evil.com",
        f"e7-x.{SUBTREE}",
    ):
        assert not prober.allowed(host, SUBTREE), host


def test_prober_handler_rejects_out_of_scope_without_any_network(monkeypatch) -> None:
    monkeypatch.setenv("E8_PROBE_SUFFIX", SUBTREE)
    assert prober.handler({"host": "evil.com", "path": ""}, None) == {
        "error": "host outside the authorized E8 scope"
    }


def test_prober_fetch_wrapper_converts_results_and_errors() -> None:
    import base64
    import io

    class Lam:
        def __init__(self, payload):
            self.payload = payload

        def invoke(self, FunctionName, Payload):
            assert FunctionName == "e8-prober"
            assert json.loads(Payload) == {"host": "e8-h", "path": "p"}
            return {"Payload": io.BytesIO(json.dumps(self.payload).encode())}

    good = {
        "status": 200,
        "body_b64": base64.b64encode(b"hi").decode(),
        "remote_ip": "1.2.3.4",
        "headers": {"server": "AmazonS3"},
        "resolved": ["1.2.3.4"],
    }
    got = live.make_prober_fetch(Lam(good))("e8-h", "p")
    assert got["status"] == 200 and got["body"] == b"hi" and got["error"] == ""
    assert got["headers"] == {"server": "AmazonS3"} and got["resolved"] == ["1.2.3.4"]
    bad = live.make_prober_fetch(Lam({"error": "DnsError:gaierror", "resolved": []}))(
        "e8-h", "p"
    )
    assert bad["status"] is None and bad["error"] == "DnsError:gaierror"

    class Boom:
        def invoke(self, **kw):
            raise RuntimeError("x")

    assert live.make_prober_fetch(Boom())("e8-h", "p")["error"] == "Invoke:RuntimeError"


class _Iam:
    def __init__(self):
        self.calls = []

    def create_role(self, **kw):
        self.calls.append(("create_role", kw["RoleName"]))
        return {"Role": {"Arn": f"arn:aws:iam::{OWNER}:role/{kw['RoleName']}"}}

    def put_role_policy(self, **kw):
        self.calls.append(("put_role_policy", kw["RoleName"], kw["PolicyDocument"]))

    def delete_role_policy(self, **kw):
        self.calls.append(("delete_role_policy", kw["RoleName"]))

    def delete_role(self, **kw):
        self.calls.append(("delete_role", kw["RoleName"]))


class _Logs:
    def __init__(self):
        self.calls = []

    def create_log_group(self, **kw):
        self.calls.append(("create_log_group", kw["logGroupName"]))

    def put_retention_policy(self, **kw):
        self.calls.append(("retention", kw["retentionInDays"]))

    def delete_log_group(self, **kw):
        self.calls.append(("delete_log_group", kw["logGroupName"]))


class _Lambda:
    class exceptions:  # noqa: N801 - mirrors the botocore client attribute
        class ResourceNotFoundException(Exception):
            pass

        class InvalidParameterValueException(Exception):
            pass

    def __init__(self, exists=False):
        self.exists, self.calls = exists, []

    def get_function(self, FunctionName):
        if not self.exists:
            raise self.exceptions.ResourceNotFoundException()
        return {}

    def create_function(self, **kw):
        self.calls.append(
            (
                "create_function",
                kw["FunctionName"],
                kw["Environment"],
                kw["Timeout"],
                kw["MemorySize"],
            )
        )
        return {"FunctionArn": "arn:fn"}

    def get_waiter(self, name):
        class W:
            def wait(self, **kw):
                return None

        return W()

    def delete_function(self, **kw):
        self.calls.append(("delete_function", kw["FunctionName"]))


class _Session:
    def __init__(self, lam):
        self.iam, self.logs, self.lam = _Iam(), _Logs(), lam

    def client(self, name, region_name=None):
        return {"iam": self.iam, "logs": self.logs, "lambda": self.lam}[name]


def test_prober_deploy_is_minimal_scoped_and_refuses_existing() -> None:
    sess = _Session(_Lambda())
    out = live.deploy_prober(sess, "us-east-1", SUBTREE)
    assert out["log_group"] == "/aws/lambda/e8-prober"
    policy = json.loads(next(c for c in sess.iam.calls if c[0] == "put_role_policy")[2])
    actions = policy["Statement"][0]["Action"]
    assert actions == ["logs:CreateLogStream", "logs:PutLogEvents"]  # logs only
    assert policy["Statement"][0]["Resource"].endswith(
        "log-group:/aws/lambda/e8-prober:*"
    )
    fn = next(c for c in sess.lam.calls if c[0] == "create_function")
    assert fn[1] == "e8-prober" and fn[3] == 15 and fn[4] == 128
    assert fn[2] == {"Variables": {"E8_PROBE_SUFFIX": SUBTREE}}
    with pytest.raises(RuntimeError):
        live.deploy_prober(_Session(_Lambda(exists=True)), "us-east-1", SUBTREE)


def test_prober_delete_touches_only_e8_prober_resources() -> None:
    sess = _Session(_Lambda())
    result = live.delete_prober(sess, "us-east-1")
    assert set(result.values()) == {"deleted"}
    touched = [c[1] for c in sess.lam.calls + sess.iam.calls + sess.logs.calls]
    assert all("e8-prober" in str(t) for t in touched)


def test_superseded_attempts_are_listed_but_never_mixed_into_reports(
    tmp_path: Path,
) -> None:
    config, ran = make_config(tmp_path), []
    live.run_campaign(config, runners=fake_runners(config, ran))
    old = config.raw_dir / "canary-ns-superseded-1"
    old.mkdir()
    stale = good_ns(config, live.NS_CANARY, bucket_name="e8-cn1-old", status="censored")
    (old / "summary.json").write_text(json.dumps(stale))
    summary = live.write_reports(config)
    assert summary["superseded_attempts"] == {"canary-ns-superseded-1": "censored"}
    import csv as _csv

    rows = list(_csv.DictReader((config.campaign_dir / "trials.csv").open()))
    ids = [r["trial_id"] for r in rows]
    assert ids.count(live.NS_CANARY) == 1 and "e8-cn1-old" not in {
        r["bucket_name"] for r in rows
    }


def test_code_fingerprint_ignores_line_endings(tmp_path: Path) -> None:
    """A CRLF (Windows) checkout and an LF checkout of the same commit must
    fingerprint identically, or resume/report gating breaks across machines."""
    lf, crlf = tmp_path / "lf", tmp_path / "crlf"
    lf.mkdir()
    crlf.mkdir()
    (lf / "m.py").write_bytes(b"a = 1\nb = 2\n")
    (crlf / "m.py").write_bytes(b"a = 1\r\nb = 2\r\n")
    assert ns.code_fingerprint([lf / "m.py"]) == ns.code_fingerprint([crlf / "m.py"])
    (crlf / "m.py").write_bytes(b"a = 1\r\nb = 3\r\n")
    assert ns.code_fingerprint([lf / "m.py"]) != ns.code_fingerprint([crlf / "m.py"])


def test_reports_are_lf_and_carry_only_trial_fingerprints(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regenerating reports with different code must not change their bytes."""
    config, ran = make_config(tmp_path), []
    live.run_campaign(config, runners=fake_runners(config, ran))
    live.write_reports(config)
    first = {
        n: (config.campaign_dir / n).read_bytes()
        for n in ("trials.csv", "website.csv", "summary.json")
    }
    assert b"\r" not in first["trials.csv"] + first["website.csv"]
    summary = json.loads(first["summary.json"])
    assert "fingerprints_at_report" not in summary
    assert set(summary["trial_fingerprints"]) == {"confirmatory", "canary"}
    monkeypatch.setattr(live, "fingerprints", lambda _c: ("other-cfg", "other-code"))
    live.write_reports(config)
    for name, data in first.items():
        assert (config.campaign_dir / name).read_bytes() == data, name
