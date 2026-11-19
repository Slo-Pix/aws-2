"""Offline tests for the E7 single-episode orchestrator (e7_pilot).

Everything AWS-shaped is faked; no network or AWS calls are made.
"""

from __future__ import annotations

import json
from pathlib import Path

from exposure_sim import e7_pilot as pilot

VICTIM = "100000000001"
ATTACKER = "200000000002"
SUBTREE = "e7-lab.example.test"


class Clock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


class FakeS3:
    def __init__(self) -> None:
        self.buckets: set[str] = set()

    def create_bucket(self, **kw) -> dict:
        name = kw["Bucket"]
        if name in self.buckets:
            raise _err("BucketAlreadyOwnedByYou")
        self.buckets.add(name)
        return {}

    def put_public_access_block(self, **kw) -> dict:
        return {}

    def delete_bucket(self, **kw) -> dict:
        self.buckets.discard(kw["Bucket"])
        return {}

    def head_bucket(self, **kw) -> dict:
        if kw["Bucket"] not in self.buckets:
            raise _err("404")
        if (
            kw.get("ExpectedBucketOwner")
            and self._owner_of(kw["Bucket"]) != kw["ExpectedBucketOwner"]
        ):
            raise _err("403")
        return {}

    def _owner_of(self, name: str) -> str:
        return self.owner_account if name in self.buckets else ""


def _err(code: str):
    from botocore.exceptions import ClientError

    return ClientError(
        {"Error": {"Code": code}, "ResponseMetadata": {"RequestId": "r"}}, "Op"
    )


class FakeRoute53:
    def __init__(self) -> None:
        self.records: dict[str, dict] = {}

    def change_resource_record_sets(self, **kw):
        for ch in kw["ChangeBatch"]["Changes"]:
            rrs = ch["ResourceRecordSet"]
            name = rrs["Name"].rstrip(".") + "."
            if ch["Action"] == "DELETE":
                self.records.pop(name, None)
            else:
                self.records[name] = rrs
        return {"ChangeInfo": {"Id": "/change/C", "Status": "PENDING"}}

    def get_change(self, **kw):
        self.get_change_calls = getattr(self, "get_change_calls", 0) + 1
        status = "INSYNC" if self.get_change_calls > 1 else "PENDING"
        return {"ChangeInfo": {"Status": status}}

    def list_resource_record_sets(self, **kw):
        name = kw["StartRecordName"].rstrip(".") + "."
        rec = self.records.get(name)
        return {"ResourceRecordSets": [rec] if rec else []}


class FakeTable:
    def __init__(self) -> None:
        self.items: dict[tuple, dict] = {}

    def put_item(self, Item, **_):
        self.items[(Item["pk"], Item["sk"])] = Item

    def get_item(self, Key):
        item = self.items.get((Key["pk"], Key["sk"]))
        return {"Item": item} if item else {}

    def query(self, ExpressionAttributeValues, **_):
        pk = ExpressionAttributeValues[":k"]
        return {"Items": [v for (p, _), v in self.items.items() if p == pk]}


class FakeEvents:
    def __init__(self) -> None:
        self.sent: list[dict] = []

    def put_events(self, Entries):
        self.sent.extend(Entries)


def _s3_content(bodies: dict[str, bytes]):
    def fetch(hostname: str, path: str) -> bytes:
        return bodies.get(hostname, b"")

    return fetch


def make_deps(
    clock: Clock, bodies: dict[str, bytes], *, s3=None, route53=None, table=None
):
    s3 = s3 or FakeS3()
    route53 = route53 or FakeRoute53()
    table = table or FakeTable()
    events = FakeEvents()
    return (
        {
            "owner_s3": s3,
            "attacker_s3": s3,
            "route53": route53,
            "e7_table": table,
            "events": events,
            "monotonic": clock.monotonic,
            "sleeper": clock.sleep,
            "now_epoch": lambda: clock.t,
            "http_fetch": lambda host, path: bodies.get(host, b""),
            "dns_query": lambda name, url: (
                {"status": 0, "ips": ["1.1.1.1"], "cnames": []}
                if name.rstrip(".") + "." in route53.records
                else {"status": 3, "ips": [], "cnames": []}
            ),
            "dns_fetch": lambda ip, host, path: (200, bodies.get(host, b"")),
            "configure_owner_marker": (
                lambda driver, cfg, body, path: bodies.__setitem__(cfg.hostname, body)
            ),
            "configure_attacker_marker": (
                lambda driver, cfg, body, path: bodies.__setitem__(cfg.hostname, body)
            ),
        },
        s3,
        route53,
        table,
        events,
    )


def base_config(**overrides) -> pilot.TrialConfig:
    trial_id = overrides.get("trial_id", "t1")
    service = overrides.get("service", "s3")
    hostname = f"e7-{trial_id}.{SUBTREE}"
    # Tests pass legacy hostname/resource_name only to name their trial; the real
    # rules (S3 bucket == hostname, e7- prefix) are derived here unless a test
    # sets validate_* to exercise a bad value.
    bad = overrides.pop("bad", {})
    for legacy in ("hostname", "resource_name"):
        overrides.pop(legacy, None)
    defaults = dict(
        trial_id=trial_id,
        scenario=pilot.TAKEOVER,
        service=service,
        trigger=pilot.EVENT_TRIGGER,
        resource_name=hostname if service == "s3" else f"team-e7-eb-{trial_id}",
        hostname=hostname,
        subtree=SUBTREE,
        zone_id="Z1",
        region="us-east-1",
        victim_account_id=VICTIM,
        attacker_account_id=ATTACKER,
        acquisition_horizon_s=60.0,
        observation_rounds_before=1,
        observation_interval_s=1.0,
        sustain_rounds=2,
        containment_wait_s=10.0,
    )
    defaults.update(overrides)
    defaults.update(bad)
    return pilot.TrialConfig(**defaults)


def _put_decision(table: FakeTable, hostname: str, decision: dict) -> None:
    table.put_item(
        Item={
            "pk": "decision#e7",
            "sk": f"{hostname}#k",
            "decision": json.dumps(decision),
        }
    )


def test_takeover_trial_contained_via_event(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config()

    # Simulate the deployed containment lambda's side effects deterministically:
    # once PutEvents is observed, record a terminal "submitted" decision and
    # remove the CNAME (what the real e7_containment handler would do).
    real_put = deps["events"].put_events

    def put_events(Entries):
        real_put(Entries)
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        route53.records.pop(hostname.rstrip(".") + ".", None)
        _put_decision(
            table,
            hostname,
            {
                "classification": "external_confirmed",
                "action": "delete_record",
                "mutation": {"outcome": "submitted"},
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)

    assert summary.status == pilot.STATUS_CONTAINED
    assert summary.external_control_verified is True
    assert summary.classification == "external_confirmed"
    assert summary.action == "delete_record"
    assert not summary.false_containment
    assert events.sent  # event path actually fired


def test_stale_decision_from_a_reused_hostname_is_never_picked_up(
    tmp_path: Path,
) -> None:
    """A decision item left over from an earlier evaluation of this same
    hostname (e.g. a prior trial run under a different policy) must never be
    mistaken for this trial's own result, even though it is the only item
    matching the hostname prefix when the new decision has not landed yet."""
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config()

    # Pre-seed a stale "done" decision for this hostname (distinct dedupe key,
    # as a different past activation would have used), as if left over from an
    # earlier trial attempt that reused the same hostname. Its finished_at
    # predates any real activation_utc.
    table.put_item(
        Item={
            "pk": "decision#e7",
            "sk": f"{config.hostname}#stale-dedupe-key",
            "decision": json.dumps(
                {
                    "classification": "not_registered",
                    "action": "none",
                    "finished_at": "2000-01-01T00:00:00Z",
                }
            ),
        }
    )

    real_put = deps["events"].put_events

    def put_events(Entries):
        real_put(Entries)
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        route53.records.pop(hostname.rstrip(".") + ".", None)
        _put_decision(
            table,
            hostname,
            {
                "classification": "external_confirmed",
                "action": "delete_record",
                "mutation": {"outcome": "submitted"},
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)

    # The fresh decision (with action delete_record), not the stale leftover
    # (action none), must be what the trial reports.
    assert summary.status == pilot.STATUS_CONTAINED
    assert summary.action == "delete_record"
    assert summary.classification == "external_confirmed"


def test_takeover_trial_sweep_waits_for_decision(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t2",
        hostname=f"t2.{SUBTREE}",
        resource_name="team-e7-t2",
        trigger=pilot.SWEEP_TRIGGER,
    )

    # No PutEvents call should be made for the sweep trigger; instead a decision
    # simply appears later (as the deployed schedule would produce it).
    appeared = {"done": False}
    real_sleep = clock.sleep

    def sleep_and_maybe_decide(seconds: float) -> None:
        real_sleep(seconds)
        if clock.t > 5 and not appeared["done"]:
            appeared["done"] = True
            route53.records.pop(config.hostname.rstrip(".") + ".", None)
            _put_decision(
                table,
                config.hostname,
                {
                    "classification": "external_confirmed",
                    "action": "delete_record",
                    "mutation": {"outcome": "submitted"},
                    "finished_at": "2099-01-01T00:00:10Z",
                },
            )

    deps["sleeper"] = sleep_and_maybe_decide
    summary = pilot.run_trial(config, deps, tmp_path)

    assert events.sent == []  # sweep trigger never calls PutEvents
    assert summary.status == pilot.STATUS_CONTAINED
    assert summary.trigger == pilot.SWEEP_TRIGGER


def test_censored_when_attacker_never_acquires(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]

    def never_acquire(**kw):
        return "DEFENDER_HOLDS", "BucketAlreadyExists", ""

    import exposure_sim.e4_attacker as e4_attacker

    original = e4_attacker.try_acquire_s3
    e4_attacker.try_acquire_s3 = lambda s3c, bucket, region: (  # type: ignore[assignment]
        "NOT_YET",
        "OperationAborted",
        "",
    )
    try:
        config = base_config(
            trial_id="t3",
            hostname=f"t3.{SUBTREE}",
            resource_name="team-e7-t3",
            acquisition_horizon_s=20.0,
            attempt_interval_s=5.0,
        )
        summary = pilot.run_trial(config, deps, tmp_path)
    finally:
        e4_attacker.try_acquire_s3 = original  # type: ignore[assignment]

    assert summary.status == pilot.STATUS_NO_ACQUISITION
    assert summary.censored is True
    assert summary.external_control_verified is False
    assert events.sent == []  # containment is never activated without acquisition


def test_benign_redeploy_is_left_untouched(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t4",
        scenario=pilot.BENIGN_CONTROL,
        hostname=f"t4.{SUBTREE}",
        resource_name="team-e7-t4",
    )

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        # Correct defender behaviour: owner redeploy classifies OWNER_VERIFIED,
        # no mutation.
        _put_decision(
            table,
            hostname,
            {
                "classification": "owner_verified",
                "action": "none",
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)

    assert summary.status == pilot.STATUS_CONTROL_UNTOUCHED
    assert summary.false_containment is False
    assert summary.classification == "owner_verified" and summary.action == "none"


def test_false_containment_is_flagged_when_control_is_mutated(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t5",
        scenario=pilot.BENIGN_CONTROL,
        hostname=f"t5.{SUBTREE}",
        resource_name="team-e7-t5",
    )

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        route53.records.pop(hostname.rstrip(".") + ".", None)
        _put_decision(
            table,
            hostname,
            {
                "classification": "external_confirmed",
                "action": "delete_record",
                "mutation": {"outcome": "submitted"},
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)

    assert summary.status == pilot.STATUS_FALSE_CONTAINMENT
    assert summary.false_containment is True


def test_no_decision_within_horizon_is_censored(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t6",
        hostname=f"t6.{SUBTREE}",
        resource_name="team-e7-t6",
        containment_wait_s=5.0,
    )
    # PutEvents fires but nothing ever writes a decision -> censored.
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_NO_CONTAINMENT_DECISION
    assert summary.censored is True


def test_registration_is_inert_until_armed_at_activation(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(trial_id="t8", containment_wait_s=5.0)
    paths_seen: list[str] = []
    real_put = table.put_item

    def spy(Item, **kw):
        if Item.get("pk") == "registry#e7":
            paths_seen.append(Item["paths"])
        real_put(Item, **kw)

    table.put_item = spy  # type: ignore[method-assign]
    pilot.run_trial(config, deps, tmp_path)
    assert paths_seen == ["", pilot.EVENT_TRIGGER]


def test_unverified_takeover_is_invalid_and_never_activated(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    # The second account acquires the name but its marker never becomes visible.
    deps["configure_attacker_marker"] = lambda driver, cfg, body, path: None
    config = base_config(trial_id="t9", marker_timeout_s=10.0)
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_UNVERIFIED_TAKEOVER
    assert summary.status not in pilot.VALID_STATUSES
    assert events.sent == []


def test_notify_only_decision_is_not_counted_as_contained(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(trial_id="t10", containment_wait_s=10.0)

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        _put_decision(
            table,
            hostname,
            {
                "classification": "unknown",
                "action": "notify",
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_NOT_CONTAINED
    assert summary.status in pilot.VALID_STATUSES
    assert "action=notify" in summary.failure_reason


def test_observations_are_persisted_with_full_fields(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(trial_id="t11", containment_wait_s=5.0)

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        route53.records.pop(hostname.rstrip(".") + ".", None)
        _put_decision(
            table,
            hostname,
            {
                "classification": "external_confirmed",
                "action": "delete_record",
                "mutation": {"outcome": "submitted"},
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    pilot.run_trial(config, deps, tmp_path)

    obs_path = tmp_path / "t11" / "observations.jsonl"
    assert obs_path.exists()
    lines = [json.loads(ln) for ln in obs_path.read_text().splitlines() if ln.strip()]
    assert len(lines) >= 1
    for row in lines:
        assert row["phase"] in ("pre_activation", "post_activation")
        assert "t_offset_s" in row and "timestamp_utc" in row and "sequence" in row
        for resolver_obs in row["resolvers"].values():
            for field_name in (
                "dns_status",
                "dns_error",
                "cnames",
                "ips",
                "ttl",
                "http_status",
                "fetch_error",
                "content",
            ):
                assert field_name in resolver_obs


def test_reload_observations_round_trips_for_recompute(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(trial_id="t12", containment_wait_s=5.0)

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        route53.records.pop(hostname.rstrip(".") + ".", None)
        _put_decision(
            table,
            hostname,
            {
                "classification": "external_confirmed",
                "action": "delete_record",
                "mutation": {"outcome": "submitted"},
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.observations_recomputed_match is True


def test_mismatched_observations_file_aborts_the_trial(tmp_path: Path) -> None:
    """A genuinely corrupted/incomplete observations.jsonl must be detected,
    not silently trusted -- this is the audit guarantee requirement #16 needs."""
    expected = pilot.e7_probe.Timeline(
        first_cessation_s=5.0,
        sustained_cessation_s=10.0,
        reappeared=False,
        rounds=3,
        censored=False,
        unavailable_resolver_observations=0,
    )
    obs_path = tmp_path / "observations.jsonl"
    # Write rounds that do NOT reproduce `expected` (always-attacker content).
    pilot._append_round(
        obs_path,
        sequence=1,
        phase="post_activation",
        t_offset=0.0,
        resolvers={"g": {"content": "attacker"}},
    )
    ok, disk_timeline = pilot.verify_observations_reproduce_timeline(
        obs_path, 0.0, 3, expected
    )
    assert ok is False
    assert disk_timeline.first_cessation_s is None


def test_unavailable_resolver_observations_propagate_to_summary(
    tmp_path: Path,
) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t13", containment_wait_s=10.0, observation_interval_s=1.0
    )

    def flaky_dns(name: str, url: str):
        flaky_dns.calls += 1  # type: ignore[attr-defined]
        if flaky_dns.calls % 2 == 0:  # type: ignore[attr-defined]
            return {"status": None, "ips": [], "cnames": [], "available": False}
        return {
            "status": 0,
            "ips": ["1.1.1.1"],
            "cnames": [],
            "available": True,
        }

    flaky_dns.calls = 0  # type: ignore[attr-defined]
    deps["dns_query"] = flaky_dns

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        route53.records.pop(hostname.rstrip(".") + ".", None)
        _put_decision(
            table,
            hostname,
            {
                "classification": "external_confirmed",
                "action": "delete_record",
                "mutation": {"outcome": "submitted"},
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.unavailable_resolver_observations >= 1


def test_control_with_silently_tampered_record_is_false_containment(
    tmp_path: Path,
) -> None:
    """Even if the decision never recorded a 'submitted' mutation, a control
    whose Route 53 record no longer matches exactly must not be reported as
    untouched -- requirement: exact pre/post record comparison."""
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t14",
        scenario=pilot.BENIGN_CONTROL,
        containment_wait_s=5.0,
    )

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        # Decision reports no mutation outcome at all (e.g. an out-of-band or
        # partially-applied change), but the record's TTL is altered directly.
        key = hostname.rstrip(".") + "."
        if key in route53.records:
            route53.records[key] = {
                **route53.records[key],
                "TTL": route53.records[key]["TTL"] + 1,
            }
        _put_decision(
            table,
            hostname,
            {
                "classification": "owner_verified",
                "action": "none",
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_FALSE_CONTAINMENT
    assert summary.record_unchanged is False


def test_record_check_event_persists_snapshot_for_audit(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t15", scenario=pilot.BENIGN_CONTROL, containment_wait_s=5.0
    )

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        _put_decision(
            table,
            hostname,
            {
                "classification": "owner_verified",
                "action": "none",
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)

    events_path = tmp_path / "t15" / "events.jsonl"
    rows = [json.loads(ln) for ln in events_path.read_text().splitlines() if ln.strip()]
    check = next(r for r in rows if r["event_type"] == "record_check")
    snapshot = check["details"]["observed_record"]
    recomputed = pilot.record_matches_expected_from_snapshot(
        snapshot,
        config.hostname,
        check["details"]["expected_target"],
        check["details"]["expected_ttl"],
    )
    assert (
        recomputed == summary.record_unchanged == check["details"]["record_unchanged"]
    )


def test_summary_json_written(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t7",
        hostname=f"t7.{SUBTREE}",
        resource_name="team-e7-t7",
        containment_wait_s=5.0,
    )
    pilot.run_trial(config, deps, tmp_path)
    data = json.loads((tmp_path / "t7" / "summary.json").read_text())
    assert data["trial_id"] == "t7" and data["service"] == "s3"


def test_config_validates_namespace_and_scope() -> None:
    import pytest

    with pytest.raises(ValueError):
        base_config(bad={"resource_name": "bad-name"}).validate()
    with pytest.raises(ValueError):
        base_config(bad={"hostname": "x.other.test"}).validate()
    with pytest.raises(ValueError):
        base_config(bad={"hostname": f"no-prefix.{SUBTREE}"}).validate()
    with pytest.raises(ValueError):
        base_config(service="eb", bad={"resource_name": "bad-name"}).validate()
    with pytest.raises(ValueError):
        base_config(victim_account_id=ATTACKER).validate()


# ---- control/canary acceptance (no silent pass without a decision) ----------


def test_control_with_no_decision_is_censored_never_untouched(tmp_path: Path) -> None:
    clock = Clock()
    deps, s3, route53, table, events = make_deps(clock, {})
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t7",
        scenario=pilot.BENIGN_CONTROL,
        containment_wait_s=5.0,
    )
    # The defender never writes a decision (e.g. sweep disabled / stale stack):
    # the record is untouched, but that is NOT evidence of correct non-action.
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_CONTROL_NO_DECISION
    assert summary.status != pilot.STATUS_CONTROL_UNTOUCHED
    assert summary.censored is True and summary.false_containment is False
    assert summary.record_unchanged is True
    assert "no fresh defender decision" in summary.failure_reason
    assert summary.redeploy_verified is True
    assert summary.status not in pilot.VALID_STATUSES


def test_control_with_only_a_stale_decision_is_not_untouched(tmp_path: Path) -> None:
    clock = Clock()
    deps, s3, route53, table, events = make_deps(clock, {})
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(
        trial_id="t8", scenario=pilot.BENIGN_CONTROL, containment_wait_s=5.0
    )
    _put_decision(
        table,
        config.hostname,
        {
            "classification": "owner_verified",
            "action": "none",
            "policy": "notify_only",
            "finished_at": "2000-01-01T00:00:00+00:00",
        },
    )
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_CONTROL_NO_DECISION


def test_control_aborts_when_redeploy_is_not_verified(tmp_path: Path) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    calls = {"n": 0}

    def configure(driver, cfg, body, path):
        calls["n"] += 1
        # first call (initial deploy) serves the owner marker; the redeploy
        # never serves it.
        bodies[cfg.hostname] = body if calls["n"] == 1 else b"not-the-owner"

    deps["configure_owner_marker"] = configure
    config = base_config(
        trial_id="t9", scenario=pilot.BENIGN_CONTROL, marker_timeout_s=3.0
    )
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_ABORTED
    assert summary.redeploy_verified is False
    assert summary.error_count == 1
    assert events.sent == []  # never activated against an unverified control


def test_fresh_decision_comparison_uses_instants_not_strings() -> None:
    cutoff = pilot.parse_utc("2026-11-19T15:35:08.567453Z")
    # Same instant as the cutoff but with the Lambda's "+00:00" suffix.
    same = {"finished_at": "2026-11-19T15:35:08.567453+00:00"}
    earlier = {"finished_at": "2026-11-19T15:35:08.567452+00:00"}
    assert pilot.is_fresh(same, cutoff)
    assert not pilot.is_fresh(earlier, cutoff)
    assert not pilot.is_fresh({"finished_at": "x"}, cutoff)
    assert not pilot.is_fresh({}, cutoff)
    assert not pilot.is_fresh(same, None)


def test_takeover_summary_records_per_resolver_reappearance_fields(
    tmp_path: Path,
) -> None:
    clock = Clock()
    bodies: dict[str, bytes] = {}
    deps, s3, route53, table, events = make_deps(clock, bodies)
    s3.owner_account = VICTIM  # type: ignore[attr-defined]
    config = base_config(trial_id="t10")

    def put_events(Entries):
        hostname = json.loads(Entries[0]["Detail"])["hostname"]
        route53.records.pop(hostname.rstrip(".") + ".", None)
        _put_decision(
            table,
            hostname,
            {
                "classification": "external_confirmed",
                "action": "delete_record",
                "mutation": {"outcome": "submitted"},
                "finished_at": "2099-01-01T00:00:10Z",
            },
        )

    deps["events"].put_events = put_events  # type: ignore[assignment]
    summary = pilot.run_trial(config, deps, tmp_path)
    assert summary.status == pilot.STATUS_CONTAINED
    assert summary.resolver_reappeared is False
    assert summary.resolver_reappearance_events == 0
    saved = json.loads((tmp_path / "t10" / "summary.json").read_text())
    assert saved["resolver_reappeared"] is False
