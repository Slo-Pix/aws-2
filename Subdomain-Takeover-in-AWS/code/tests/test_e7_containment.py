"""Offline tests for the E7 containment/reconciliation machine."""

from __future__ import annotations

import sys
import time
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "framework"))

import e7_containment as e7  # noqa: E402

SUBTREE = "e7-lab.example.test"
OWNER = "000000000001"
ZONE = "ZTESTZONE"


class Err(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class FakeTable:
    def __init__(self) -> None:
        self.items: dict[tuple[str, str], dict[str, Any]] = {}

    def put_item(
        self,
        Item: dict[str, Any],
        ConditionExpression: str = "",
        ExpressionAttributeNames: dict[str, str] | None = None,
        ExpressionAttributeValues: dict[str, Any] | None = None,
    ) -> None:  # noqa: N803
        key = (Item["pk"], Item["sk"])
        if ConditionExpression:
            existing = self.items.get(key)
            if "started_epoch_key" in ConditionExpression:
                # attribute_not_exists(sk) OR (state=started AND stale)
                values = ExpressionAttributeValues or {}
                names = ExpressionAttributeNames or {}
                state_attr = names.get("#st", "state")
                if existing is not None:
                    is_started = existing.get(state_attr) == values.get(
                        ":started_state"
                    )
                    is_stale = is_started and existing.get(
                        "started_epoch_key", ""
                    ) < values.get(":stale", "")
                    if not is_stale:
                        raise Err("ConditionalCheckFailedException")
            elif key in self.items:
                raise Err("ConditionalCheckFailedException")
        self.items[key] = Item

    def get_item(self, Key: dict[str, str]) -> dict[str, Any]:  # noqa: N803
        item = self.items.get((Key["pk"], Key["sk"]))
        return {"Item": item} if item else {}

    def query(self, **_: Any) -> dict[str, Any]:
        return {
            "Items": [v for (pk, _), v in self.items.items() if pk == e7.REGISTRY_PK]
        }


class FakeRoute53:
    def __init__(self) -> None:
        self.records: dict[str, dict[str, Any]] = {}
        self.batches: list[list[dict[str, Any]]] = []
        self.fail_with: str | None = None

    def add(self, name: str, target: str, ttl: int = 60) -> None:
        full = name.rstrip(".") + "."
        self.records[full] = {
            "Name": full,
            "Type": "CNAME",
            "TTL": ttl,
            "ResourceRecords": [{"Value": target}],
        }

    def list_resource_record_sets(self, **kw: Any) -> dict[str, Any]:
        rec = self.records.get(kw["StartRecordName"])
        return {"ResourceRecordSets": [rec] if rec else []}

    def change_resource_record_sets(self, **kw: Any) -> dict[str, Any]:
        if self.fail_with:
            raise Err(self.fail_with)
        changes = kw["ChangeBatch"]["Changes"]
        # Route 53 DELETE must match the existing record exactly.
        for ch in changes:
            rrs = ch["ResourceRecordSet"]
            if ch["Action"] == "DELETE" and self.records.get(rrs["Name"]) != rrs:
                raise Err("InvalidChangeBatch")
        for ch in changes:
            rrs = ch["ResourceRecordSet"]
            if ch["Action"] == "DELETE":
                del self.records[rrs["Name"]]
            else:
                self.records[rrs["Name"]] = rrs
        self.batches.append(changes)
        return {"ChangeInfo": {"Id": "/change/C1", "Status": "PENDING"}}


class FakeS3:
    def __init__(self, mode: str) -> None:
        self.mode = mode  # owned | foreign | absent | error | ambiguous
        self.create_bucket_calls = 0

    def head_bucket(self, **_: Any) -> dict[str, Any]:
        if self.mode == "owned":
            return {}
        if self.mode == "ambiguous":
            raise Err("403")  # 403 that the create_bucket probe cannot resolve
        raise Err(
            {"foreign": "403", "absent": "404", "error": "InternalError"}[self.mode]
        )

    def create_bucket(self, **_: Any) -> dict[str, Any]:
        self.create_bucket_calls += 1
        if self.mode == "foreign":
            raise Err("BucketAlreadyExists")
        if self.mode == "ambiguous":
            raise Err("AccessDenied")
        return {}


class FakeEB:
    def __init__(
        self, envs: list[dict[str, Any]] | None = None, fail: bool = False
    ) -> None:
        self.envs = envs or []
        self.fail = fail

    def describe_environments(self, **_: Any) -> dict[str, Any]:
        if self.fail:
            raise Err("AccessDenied")
        return {"Environments": self.envs}


class FakeEC2:
    def __init__(self, ips: list[str] | None = None) -> None:
        self.ips = ips or []

    def describe_instances(self, **_: Any) -> dict[str, Any]:
        return {
            "Reservations": [
                {"Instances": [{"PublicIpAddress": ip} for ip in self.ips]}
            ]
        }

    def describe_addresses(self, **_: Any) -> dict[str, Any]:
        return {"Addresses": []}


def make(
    policy: str = e7.NOTIFY_ONLY,
    *,
    s3: str = "foreign",
    eb: FakeEB | None = None,
    ec2: FakeEC2 | None = None,
    resolved: set[str] | None = None,
    body: bytes = b"attacker",
    now_epoch: Any = None,
    **cfg: Any,
):
    config = e7.Config(
        zone_id=ZONE,
        subtree=SUBTREE,
        owner_account=OWNER,
        region="us-east-1",
        policy=policy,
        **{"sns_topic_arn": "arn:aws:sns:us-east-1:000000000001:e7", **cfg},
    )
    route53 = FakeRoute53()
    table = FakeTable()
    published: list[str] = []
    deps_kwargs: dict[str, Any] = dict(
        route53=route53,
        s3=FakeS3(s3),
        eb=eb or FakeEB(),
        ec2=ec2 or FakeEC2(),
        table=table,
        resolve_ips=lambda _n: resolved or set(),
        http_fetch=lambda _u, _h: (200, body),
        publish=lambda s, m: published.append(s) or "mid",
        sleeper=lambda _s: None,
    )
    if now_epoch is not None:
        deps_kwargs["now_epoch"] = now_epoch
    deps = e7.Deps(**deps_kwargs)
    return config, deps, route53, table, published


def register(
    table: FakeTable,
    route53: FakeRoute53,
    service: str = "s3",
    host: str = f"t1.{SUBTREE}",
    **extra: Any,
) -> str:
    target = (
        "bkt.s3-website-us-east-1.amazonaws.com"
        if service == "s3"
        else ("pfx.us-east-1.elasticbeanstalk.com")
    )
    item = {
        "pk": e7.REGISTRY_PK,
        "sk": host,
        "hostname": host,
        "service": service,
        "resource_name": "bkt" if service == "s3" else "pfx",
        "expected_target": target,
        "expires_at": str(time.time() + 3600),
        "marker_path": "m",
        "owner_body_sha256": "x" * 64,
    }
    item.update(extra)
    table.put_item(item)
    route53.add(host, item["expected_target"])
    return host


def run(config, deps, host, key="k1", trigger="event"):
    return e7.evaluate(deps, config, host, trigger=trigger, dedupe_key=key)


# ---- policy defaults --------------------------------------------------------
def test_default_policy_is_notify_only_and_never_mutates() -> None:
    config, deps, r53, table, published = make()
    host = register(table, r53)
    d = run(config, deps, host)
    assert d["classification"] == e7.EXTERNAL_CONFIRMED
    assert d["action"] == e7.ACT_NOTIFY
    assert r53.batches == [] and host + "." in r53.records
    assert published


def test_repoint_requires_sink_and_unknown_policy_rejected() -> None:
    with pytest.raises(ValueError):
        e7.Config(
            ZONE, SUBTREE, OWNER, "us-east-1", policy=e7.REPOINT_RECORD
        ).validate()
    with pytest.raises(ValueError):
        e7.Config(ZONE, SUBTREE, OWNER, "us-east-1", policy="nuke").validate()


# ---- ownership ambiguity ----------------------------------------------------
def test_s3_head_error_is_unknown_not_confirmed() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD, s3="error")
    host = register(table, r53)
    d = run(config, deps, host)
    assert d["classification"] == e7.UNKNOWN
    assert d["action"] == e7.ACT_NOTIFY
    assert r53.batches == []


def test_foreign_bucket_serving_owner_body_is_unknown() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD, body=b"owner")
    import hashlib

    host = register(table, r53, owner_body_sha256=hashlib.sha256(b"owner").hexdigest())
    d = run(config, deps, host)
    assert d["classification"] == e7.UNKNOWN
    assert r53.batches == []


def test_eb_unresolvable_is_unclaimed_not_malicious() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD, resolved=set())
    host = register(table, r53, service="eb")
    d = run(config, deps, host)
    assert d["classification"] == e7.UNCLAIMED
    assert r53.batches == []


def test_eb_launching_owner_env_is_unknown() -> None:
    eb = FakeEB(
        [
            {
                "CNAME": "pfx.us-east-1.elasticbeanstalk.com",
                "Status": "Launching",
                "EnvironmentId": "e-1",
            }
        ]
    )
    config, deps, r53, table, _ = make(e7.DELETE_RECORD, eb=eb, resolved={"9.9.9.9"})
    host = register(table, r53, service="eb")
    assert run(config, deps, host)["classification"] == e7.UNKNOWN
    assert r53.batches == []


def test_eb_resolving_to_foreign_ip_is_confirmed() -> None:
    config, deps, r53, table, _ = make(
        e7.DELETE_RECORD, resolved={"9.9.9.9"}, ec2=FakeEC2(["1.1.1.1"])
    )
    host = register(table, r53, service="eb")
    assert run(config, deps, host)["classification"] == e7.EXTERNAL_CONFIRMED


# ---- S3 HeadBucket-403 ambiguity: CreateBucket positive-signal probe --------
def test_s3_403_resolved_foreign_by_create_bucket_probe_is_confirmed() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD, s3="foreign")
    host = register(table, r53)
    d = run(config, deps, host)
    assert d["classification"] == e7.EXTERNAL_CONFIRMED
    assert deps.s3.create_bucket_calls == 1
    assert d["evidence"]["resource"]["probe"] == "BucketAlreadyExists"


def test_s3_403_unresolved_by_probe_stays_unknown_never_confirmed() -> None:
    """HeadBucket 403 where the CreateBucket probe is ALSO denied must never be
    reported as EXTERNAL_CONFIRMED -- this is the exact ambiguity (lost
    permission vs. foreign ownership) that 403 alone cannot resolve."""
    config, deps, r53, table, _ = make(e7.DELETE_RECORD, s3="ambiguous")
    host = register(table, r53)
    d = run(config, deps, host)
    assert d["classification"] == e7.UNKNOWN
    assert d["action"] == e7.ACT_NOTIFY
    assert r53.batches == []


def test_s3_403_where_probe_reveals_still_owned_is_owner_verified() -> None:
    """IAM can deny HeadBucket but allow CreateBucket; BucketAlreadyOwnedByYou
    proves the registered account still owns the name despite the 403."""

    class StillOwnedS3(FakeS3):
        def create_bucket(self, **_: Any) -> dict[str, Any]:
            self.create_bucket_calls += 1
            raise Err("BucketAlreadyOwnedByYou")

    config, deps, r53, table, _ = make(e7.DELETE_RECORD, s3="foreign")
    deps.s3 = StillOwnedS3("foreign")
    host = register(table, r53)
    d = run(config, deps, host)
    assert d["classification"] == e7.OWNER_VERIFIED
    assert d["action"] == e7.ACT_NONE
    assert r53.batches == []


def test_s3_probe_unexpected_success_is_not_reported_as_foreign() -> None:
    """If CreateBucket unexpectedly succeeds (contradicting the 403), that is
    not proof of foreign ownership -- the probe itself just created the
    bucket -- so it must stay OWNER_VERIFIED/flagged, never EXTERNAL_CONFIRMED."""

    class SurprisingS3(FakeS3):
        def create_bucket(self, **_: Any) -> dict[str, Any]:
            self.create_bucket_calls += 1
            return {}

    config, deps, r53, table, _ = make(e7.DELETE_RECORD, s3="foreign")
    deps.s3 = SurprisingS3("foreign")
    host = register(table, r53)
    d = run(config, deps, host)
    assert d["classification"] != e7.EXTERNAL_CONFIRMED
    assert r53.batches == []
    assert d["evidence"]["resource"]["probe"] == (
        "unexpected_success_bucket_created_by_probe"
    )


# ---- stale decision lease / reclaim -----------------------------------------
def test_stale_started_decision_is_reclaimed_after_lease_expiry() -> None:
    clock = {"t": 1_000_000.0}
    config, deps, r53, table, _ = make(
        e7.DELETE_RECORD, lease_seconds=60.0, now_epoch=lambda: clock["t"]
    )
    host = register(table, r53)
    # Simulate a crashed process: it claimed the decision but never finished.
    table.put_item(
        Item={
            "pk": e7.DECISION_PK,
            "sk": f"{host}#evt-1",
            "state": "started",
            "started_at": "stale",
            "started_epoch_key": e7._epoch_key(clock["t"]),
        }
    )
    clock["t"] += 120.0  # past the 60s lease
    d = run(config, deps, host, key="evt-1")
    assert d.get("duplicate") is not True
    assert d["classification"] == e7.EXTERNAL_CONFIRMED
    assert table.items[(e7.DECISION_PK, f"{host}#evt-1")]["state"] == "done"


def test_fresh_started_decision_within_lease_is_duplicate() -> None:
    clock = {"t": 1_000_000.0}
    config, deps, r53, table, _ = make(
        e7.DELETE_RECORD, lease_seconds=300.0, now_epoch=lambda: clock["t"]
    )
    host = register(table, r53)
    table.put_item(
        Item={
            "pk": e7.DECISION_PK,
            "sk": f"{host}#evt-1",
            "state": "started",
            "started_at": "fresh",
            "started_epoch_key": e7._epoch_key(clock["t"]),
        }
    )
    clock["t"] += 5.0  # well within the 300s lease
    d = run(config, deps, host, key="evt-1")
    assert d.get("duplicate") is True
    assert r53.batches == []


def test_completed_decision_is_never_reclaimed_regardless_of_age() -> None:
    clock = {"t": 1_000_000.0}
    config, deps, r53, table, _ = make(
        e7.DELETE_RECORD, lease_seconds=60.0, now_epoch=lambda: clock["t"]
    )
    host = register(table, r53)
    first = run(config, deps, host, key="evt-1")
    assert first["mutation"]["outcome"] == "submitted"
    clock["t"] += 10_000.0  # long past any lease
    again = run(config, deps, host, key="evt-1")
    assert again.get("duplicate") is True
    assert len(r53.batches) == 1  # the "done" decision was never reprocessed


def test_lease_seconds_must_be_positive() -> None:
    with pytest.raises(ValueError):
        e7.Config(ZONE, SUBTREE, OWNER, "us-east-1", lease_seconds=0.0).validate()


# ---- legitimate redeployment ------------------------------------------------
def test_legit_s3_redeploy_is_left_untouched() -> None:
    config, deps, r53, table, published = make(e7.DELETE_RECORD, s3="owned")
    host = register(table, r53)
    d = run(config, deps, host)
    assert d["classification"] == e7.OWNER_VERIFIED
    assert d["action"] == e7.ACT_NONE
    assert r53.batches == [] and not published


def test_legit_eb_redeploy_is_left_untouched() -> None:
    eb = FakeEB(
        [
            {
                "CNAME": "pfx.us-east-1.elasticbeanstalk.com",
                "Status": "Ready",
                "EnvironmentId": "e-1",
            }
        ]
    )
    config, deps, r53, table, _ = make(
        e7.DELETE_RECORD, eb=eb, resolved={"1.1.1.1"}, ec2=FakeEC2(["1.1.1.1"])
    )
    host = register(table, r53, service="eb")
    d = run(config, deps, host)
    assert d["classification"] == e7.OWNER_VERIFIED and r53.batches == []


# ---- scoped / exact DNS mutation -------------------------------------------
def test_delete_opt_in_deletes_exact_record_only() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53)
    r53.add(f"other.{SUBTREE}", "keep.example.net")
    d = run(config, deps, host)
    assert d["mutation"]["outcome"] == "submitted"
    assert host + "." not in r53.records
    assert f"other.{SUBTREE}." in r53.records
    assert len(r53.batches) == 1 and len(r53.batches[0]) == 1


def test_repoint_is_one_atomic_delete_plus_create() -> None:
    config, deps, r53, table, _ = make(
        e7.REPOINT_RECORD, sink_target="sink.example.net"
    )
    host = register(table, r53)
    run(config, deps, host)
    assert [c["Action"] for c in r53.batches[0]] == ["DELETE", "CREATE"]
    assert r53.records[host + "."]["ResourceRecords"][0]["Value"] == "sink.example.net"


def test_hostname_outside_subtree_is_refused() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53, host="prod.example.test")
    d = run(config, deps, host)
    assert d["classification"] == e7.OUT_OF_SCOPE and r53.batches == []


def test_unregistered_and_expired_are_not_acted_on() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    r53.add(f"x.{SUBTREE}", "t.example.net")
    assert run(config, deps, f"x.{SUBTREE}")["classification"] == e7.NOT_REGISTERED
    host = register(table, r53, host=f"old.{SUBTREE}", expires_at="1")
    assert run(config, deps, host)["classification"] == e7.EXPIRED
    assert r53.batches == []


# ---- changed records --------------------------------------------------------
def test_record_changed_before_evaluation_is_skipped() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53)
    r53.add(host, "different.example.net")
    d = run(config, deps, host)
    assert d["classification"] == e7.RECORD_CHANGED and r53.batches == []


def test_record_changed_between_reread_and_write_fails_closed() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53)
    real = r53.list_resource_record_sets
    calls = {"n": 0}

    def racing(**kw: Any) -> dict[str, Any]:
        calls["n"] += 1
        out = real(**kw)
        if calls["n"] == 2:  # the immediate pre-mutation re-read: change after it
            r53.add(host, "swapped.example.net")
        return out

    r53.list_resource_record_sets = racing  # type: ignore[method-assign]
    d = run(config, deps, host)
    assert d["mutation"]["outcome"] == "skipped_record_changed_at_write"
    assert (
        r53.records[host + "."]["ResourceRecords"][0]["Value"] == "swapped.example.net"
    )


def test_missing_record_is_absent_no_action() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53)
    del r53.records[host + "."]
    assert run(config, deps, host)["classification"] == e7.RECORD_ABSENT


# ---- duplicate delivery / idempotency --------------------------------------
def test_duplicate_event_delivery_acts_once() -> None:
    config, deps, r53, table, published = make(e7.DELETE_RECORD)
    host = register(table, r53)
    first = run(config, deps, host, key="evt-1")
    second = run(config, deps, host, key="evt-1")
    assert first["mutation"]["outcome"] == "submitted"
    assert second["duplicate"] is True
    assert len(r53.batches) == 1 and len(published) == 1


def test_new_delivery_after_containment_is_harmless() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53)
    run(config, deps, host, key="evt-1")
    again = run(config, deps, host, key="evt-2")
    assert again["classification"] == e7.RECORD_ABSENT
    assert len(r53.batches) == 1


# ---- errors / retries are recorded -----------------------------------------
def test_mutation_failure_is_recorded_not_swallowed() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53)
    r53.fail_with = "AccessDenied"
    d = run(config, deps, host)
    assert d["mutation"] == {"outcome": "failed", "error": "AccessDenied"}


def test_throttling_is_retried_and_recorded() -> None:
    config, deps, r53, table, _ = make()
    host = register(table, r53)
    real = r53.list_resource_record_sets
    state = {"n": 0}

    def flaky(**kw: Any) -> dict[str, Any]:
        state["n"] += 1
        if state["n"] == 1:
            raise Err("Throttling")
        return real(**kw)

    r53.list_resource_record_sets = flaky  # type: ignore[method-assign]
    d = run(config, deps, host)
    assert d["classification"] == e7.EXTERNAL_CONFIRMED
    assert d["retries"] and "Throttling" in d["retries"][0]


# ---- reconciliation sweep ---------------------------------------------------
def test_sweep_finds_records_that_were_already_dangling() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    a = register(table, r53, host=f"a.{SUBTREE}")
    b = register(table, r53, host=f"b.{SUBTREE}")
    results = e7.sweep(deps, config, run_id="sched-1")
    assert {r["hostname"] for r in results} == {a, b}
    assert all(r["trigger"] == "sweep" for r in results)
    assert a + "." not in r53.records and b + "." not in r53.records


def test_sweep_rerun_same_schedule_id_is_a_noop() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    register(table, r53)
    e7.sweep(deps, config, run_id="sched-1")
    again = e7.sweep(deps, config, run_id="sched-1")
    assert all(r.get("duplicate") for r in again)


def test_handler_routes_events() -> None:
    config, deps, r53, table, _ = make(e7.NOTIFY_ONLY)
    host = register(table, r53)
    import os

    os.environ.update(
        E7_ZONE_ID=ZONE,
        E7_SUBTREE=SUBTREE,
        E7_OWNER_ACCOUNT=OWNER,
        E7_REGION="us-east-1",
    )
    out = e7.handler(
        {
            "source": "e7.harness",
            "detail-type": "e7.evaluate",
            "id": "ev-9",
            "detail": {"hostname": host},
        },
        None,
        deps,
    )
    assert out["trigger"] == "event"
    swept = e7.handler({"source": "aws.events", "id": "sched-9"}, None, deps)
    assert swept[0]["trigger"] == "sweep"
    with pytest.raises(ValueError):
        e7.handler({"source": "other"}, None, deps)


# ---- per-registration path gating / terminal state -------------------------
def test_path_gating_isolates_registrations() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    ev = register(table, r53, host=f"ev.{SUBTREE}", paths="event")
    sw = register(table, r53, host=f"sw.{SUBTREE}", paths="sweep")
    off = register(table, r53, host=f"off.{SUBTREE}", paths="")
    results = e7.sweep(deps, config, run_id="s1")
    assert [r["hostname"] for r in results] == [sw]
    gated = run(config, deps, ev, trigger="sweep", key="x")
    assert gated["classification"] == e7.PATH_DISABLED
    assert run(config, deps, off, trigger="event", key="y")["action"] == e7.ACT_NONE
    assert ev + "." in r53.records and off + "." in r53.records


def test_contained_registration_is_terminal_for_later_sweeps() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD)
    host = register(table, r53)
    e7.sweep(deps, config, run_id="s1")
    assert e7.sweep(deps, config, run_id="s2") == []
    assert table.items[(e7.REGISTRY_PK, host)]["terminal"] == "1"


def test_host_prefix_confines_scope_within_a_shared_subtree() -> None:
    config, deps, r53, table, _ = make(e7.DELETE_RECORD, host_prefix="e7-")
    inside = register(table, r53, host=f"e7-a.{SUBTREE}")
    outside = register(table, r53, host=f"legacy.{SUBTREE}")
    assert run(config, deps, inside)["mutation"]["outcome"] == "submitted"
    assert run(config, deps, outside)["classification"] == e7.OUT_OF_SCOPE
    assert outside + "." in r53.records


def test_root_marker_path_is_checked_for_content() -> None:
    config, deps, r53, table, _ = make(e7.NOTIFY_ONLY)
    host = register(table, r53, marker_path="")
    d = run(config, deps, host)
    assert d["evidence"]["content"]["checked"] is True
