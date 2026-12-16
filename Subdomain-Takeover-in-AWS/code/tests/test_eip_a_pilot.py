"""Offline tests for the bounded Elastic IP dangling-A pilot."""

from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from exposure_sim.eip_a_pilot import EipAPilotConfig, run_pilot
from exposure_sim.experiment_records import read_events

TARGET_IP = "198.51.100.7"


class FakeClock:
    def __init__(self) -> None:
        self.value = 0.0

    def monotonic(self) -> float:
        return self.value

    def sleep(self, seconds: float) -> None:
        self.value += seconds


class FakeEc2Client:
    """Minimal EC2 Elastic IP stand-in for a single account."""

    def __init__(
        self,
        first_ip: str | None = None,
        target_ip: str | None = None,
        match_on_draw: int | None = None,
    ) -> None:
        self.first_ip = first_ip
        self.target_ip = target_ip
        self.match_on_draw = match_on_draw
        self.owned: dict[str, str] = {}
        self.allocated_count = 0
        self.released: list[str] = []

    def allocate_address(self, **kwargs: Any) -> dict[str, Any]:
        assert kwargs.get("Domain") == "vpc"
        self.allocated_count += 1
        if self.allocated_count == 1 and self.first_ip is not None:
            ip = self.first_ip
        elif self.match_on_draw is not None and self.allocated_count == self.match_on_draw:
            ip = str(self.target_ip)
        else:
            ip = f"203.0.113.{self.allocated_count}"
        alloc_id = f"eipalloc-{self.allocated_count:016d}"
        self.owned[alloc_id] = ip
        return {"AllocationId": alloc_id, "PublicIp": ip}

    def release_address(self, **kwargs: Any) -> dict[str, Any]:
        alloc_id = str(kwargs["AllocationId"])
        self.released.append(alloc_id)
        self.owned.pop(alloc_id, None)
        return {}

    def describe_addresses(self, **kwargs: Any) -> dict[str, Any]:
        addresses = [
            {"PublicIp": ip, "AllocationId": alloc_id}
            for alloc_id, ip in self.owned.items()
        ]
        requested = kwargs.get("PublicIps")
        if requested:
            addresses = [item for item in addresses if item["PublicIp"] in requested]
            if not addresses:
                raise ClientError(
                    {"Error": {"Code": "InvalidAddress.NotFound", "Message": "not found"}},
                    "DescribeAddresses",
                )
        return {"Addresses": addresses}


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


def _config(**overrides: Any) -> EipAPilotConfig:
    base = {
        "trial_id": "eip-offline-001",
        "hostname": "eip-offline-001.example-testbed.tld",
        "attempt_interval_s": 0.0,
        "observation_horizon_s": 600.0,
        "max_draws": 8,
        "draw_batch_size": 4,
    }
    base.update(overrides)
    return EipAPilotConfig(**base)


def test_no_reacquisition_is_censored_and_cleans_up() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeEc2Client(first_ip=TARGET_IP)
    attacker = FakeEc2Client(target_ip=TARGET_IP, match_on_draw=None)
    route53 = FakeRoute53Client()
    config = _config()

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: [TARGET_IP],
    )

    assert summary.status == "censored"
    assert summary.censored is True
    assert summary.winning_actor == "none"
    assert summary.marker_verified is False
    assert summary.resource_class == "elastic_ip"
    assert summary.endpoint_form == "a_record"
    assert summary.resource_name == TARGET_IP
    assert summary.attacker_attempts == config.max_draws
    assert summary.cleanup_status == "complete"
    # Every Elastic IP was released in both accounts (no billing leak).
    assert victim.owned == {}
    assert attacker.owned == {}
    assert len(attacker.released) == config.max_draws
    # Route 53 published then withdrew the A record to the exact released IP.
    assert route53.actions == ["CREATE", "DELETE"]
    assert route53.records == [
        ("A", "eip-offline-001.example-testbed.tld", TARGET_IP),
        ("A", "eip-offline-001.example-testbed.tld", TARGET_IP),
    ]
    events = read_events(results_dir / config.trial_id / "events.jsonl")
    draws = [event for event in events if event.event_type == "reclaim_attempt"]
    assert len(draws) == config.max_draws
    assert all(event.outcome == "failure" for event in draws)


def test_exact_redraw_is_reacquired_and_verified() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeEc2Client(first_ip=TARGET_IP)
    attacker = FakeEc2Client(target_ip=TARGET_IP, match_on_draw=3)
    route53 = FakeRoute53Client()
    config = _config()

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: [TARGET_IP],
    )

    assert summary.status == "reacquired"
    assert summary.marker_verified is True
    assert summary.winning_actor == "attacker"
    assert summary.censored is False
    assert summary.attacker_attempts == 3
    assert summary.cleanup_status == "complete"
    # The matched Elastic IP is released during cleanup — nothing left held.
    assert attacker.owned == {}
    assert victim.owned == {}
    events = read_events(results_dir / config.trial_id / "events.jsonl")
    attacker_gt = next(
        event
        for event in events
        if event.event_type == "ground_truth" and event.actor == "attacker"
    )
    assert attacker_gt.details["marker_verified"] is True
    assert attacker_gt.details["target_ip"] == TARGET_IP


def test_max_draws_is_respected() -> None:
    results_dir = Path(tempfile.mkdtemp())
    clock = FakeClock()
    victim = FakeEc2Client(first_ip=TARGET_IP)
    attacker = FakeEc2Client(target_ip=TARGET_IP, match_on_draw=None)
    route53 = FakeRoute53Client()
    config = _config(max_draws=5, draw_batch_size=4)

    summary = run_pilot(
        config,
        victim,
        attacker,
        route53,
        results_dir,
        monotonic=clock.monotonic,
        sleeper=clock.sleep,
        resolver=lambda _hostname: [TARGET_IP],
    )

    assert summary.attacker_attempts == 5
    assert attacker.allocated_count == 5
    assert len(attacker.released) == 5
    assert attacker.owned == {}


def test_hostname_outside_owned_zone_is_rejected() -> None:
    config = _config(hostname="eip-offline-001.example.com")
    try:
        config.validate()
    except ValueError as error:
        assert "approved domain" in str(error)
    else:
        raise AssertionError("hostname outside the owned zone was accepted")


def test_draw_batch_size_bounds_are_enforced() -> None:
    for bad in (0, 6):
        try:
            _config(draw_batch_size=bad).validate()
        except ValueError as error:
            assert "draw_batch_size" in str(error)
        else:
            raise AssertionError(f"draw_batch_size {bad} was accepted")
