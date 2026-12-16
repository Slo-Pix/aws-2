"""Offline tests for the frozen E4 policy schedules and outcome classifier."""

from __future__ import annotations

import pytest

from exposure_sim import e4_classify as clf
from exposure_sim.e4_policies import POLICIES, schedule_for

TIMING = {
    "eb": {
        "D_cross_seconds": {"mean": 162.54, "p95": 195.734},
        "D_owner_seconds": {
            "p50_lower": 114.353,
            "p95_lower": 179.725,
            "p50_upper": 132.726,
            "p95_upper": 198.055,
        },
    },
    "s3": {
        "D_cross_seconds": {"mean": 20.0, "p95": 45.0},
        "D_owner_seconds": {"p50": 0.0},
    },
}
HORIZON = 1800.0


# --- schedules -----------------------------------------------------------


def test_no_defence_has_zero_attempts():
    s = schedule_for("no_defence", "eb", TIMING, HORIZON)
    assert s.max_attempts == 0  # routes to NoAction in the state machine


def test_static_and_p95_are_single_shot_at_dcross():
    static = schedule_for("static_wait", "eb", TIMING, HORIZON)
    p95 = schedule_for("p95_wait", "eb", TIMING, HORIZON)
    assert (static.start_offset_seconds, static.max_attempts) == (163, 1)
    assert (p95.start_offset_seconds, p95.max_attempts) == (196, 1)


def test_immediate_starts_at_zero_and_covers_horizon():
    s = schedule_for("immediate", "s3", TIMING, HORIZON)
    assert s.start_offset_seconds == 0
    assert s.delta_seconds * s.max_attempts >= HORIZON


def test_adaptive_eb_starts_early_and_is_dense():
    s = schedule_for("adaptive", "eb", TIMING, HORIZON)
    assert s.policy == "adaptive"
    assert s.start_offset_seconds == 0  # EB adaptive starts immediately
    assert s.delta_seconds == 3
    assert s.delta_seconds * s.max_attempts >= 1200


def test_static_requires_frozen_dcross():
    timing = {"s3": {"D_cross_seconds": None, "D_owner_seconds": {"p50": 0.0}}}
    with pytest.raises(ValueError, match="D_cross not frozen"):
        schedule_for("static_wait", "s3", timing, HORIZON)


def test_record_round_trip_is_strings():
    rec = schedule_for("p95_wait", "eb", TIMING, HORIZON).as_record()
    assert rec["policy"] == "p95_wait"
    assert all(isinstance(v, str) for v in rec.values())
    assert int(rec["max_attempts"]) == 1


def test_all_policies_produce_a_schedule():
    for p in POLICIES:
        assert schedule_for(p, "eb", TIMING, HORIZON).policy == p


# --- classifier ----------------------------------------------------------


def _c(**over):
    base = dict(
        policy="immediate",
        horizon_s=HORIZON,
        attacker_acquired=False,
        attacker_acquired_offset_s=None,
        defender_secured=False,
        defender_secured_offset_s=None,
        owner_holds_at_end=False,
        attacker_holds_at_end=False,
        schedule_exhausted=False,
    )
    base.update(over)
    return clf.classify(**base)


def test_defender_secured():
    r = _c(defender_secured=True, owner_holds_at_end=True)
    assert r.status == clf.DEFENDER_SECURED
    assert r.winning_actor == "defender" and not r.takeover


def test_no_release_is_censored():
    r = _c()  # nobody acquired, name never released
    assert r.status == clf.NO_RELEASE
    assert r.censored and r.winning_actor == "none"


def test_contained_takeover_reports_control_interval():
    r = _c(
        attacker_acquired=True,
        attacker_acquired_offset_s=100.0,
        defender_secured=True,
        defender_secured_offset_s=250.0,
        owner_holds_at_end=True,
    )
    assert r.status == clf.TAKEOVER and r.takeover and not r.permanent_takeover
    assert r.winning_actor == "defender"
    assert r.attacker_control_lower_s == pytest.approx(150.0)
    assert r.attacker_control_upper_s == pytest.approx(150.0)


def test_permanent_takeover_when_attacker_holds_and_schedule_exhausted():
    r = _c(
        policy="no_defence",
        attacker_acquired=True,
        attacker_acquired_offset_s=200.0,
        attacker_holds_at_end=True,
        schedule_exhausted=True,
    )
    assert r.status == clf.PERMANENT_TAKEOVER and r.permanent_takeover
    assert r.winning_actor == "attacker"
    assert r.attacker_control_lower_s == pytest.approx(HORIZON - 200.0)
    assert r.attacker_control_upper_s is None  # open-ended, still censored


def test_attacker_hold_is_permanent_even_if_schedule_still_running():
    # Preventive, non-destructive policies never evict: an attacker hold at the
    # horizon is permanent regardless of schedule_exhausted.
    r = _c(
        attacker_acquired=True,
        attacker_acquired_offset_s=200.0,
        attacker_holds_at_end=True,
        schedule_exhausted=False,
    )
    assert r.status == clf.PERMANENT_TAKEOVER and r.permanent_takeover


def test_invalid_is_never_a_success():
    r = _c(invalid=True, defender_secured=True, owner_holds_at_end=True)
    assert r.status == clf.INVALID and not r.takeover and r.censored


def test_ambiguous_dual_ownership_is_not_a_contained_takeover():
    # The eb-adaptive-002 shape: defender_secured AND owner_holds AND
    # attacker_holds all true. The old code called this a contained takeover
    # (defender recovery); with the ownership evidence unresolved it must be
    # ambiguous -- no takeover/permanent/secured claim.
    r = _c(
        attacker_acquired=True,
        attacker_acquired_offset_s=82.0,
        defender_secured=True,
        defender_secured_offset_s=229.0,
        owner_holds_at_end=True,
        attacker_holds_at_end=True,
        ambiguous=True,
    )
    assert r.status == clf.AMBIGUOUS
    assert not r.takeover and not r.permanent_takeover
    assert r.winning_actor == "unresolved" and r.censored
    # control is open-ended from acquisition, never zeroed
    assert r.attacker_control_lower_s == pytest.approx(HORIZON - 82.0)
    assert r.attacker_control_upper_s is None
