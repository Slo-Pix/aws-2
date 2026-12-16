"""Deterministic exclusive-ownership races on illustrative equal-delay profiles.

The original table allowed a late defender to evict an attacker. These expected
values instead keep attacker ownership until an explicit containment action.
"""

from __future__ import annotations

from fractions import Fraction

from exposure_sim.experiment import monte_carlo
from exposure_sim.model import ResourceProfile, attacker_attempt_times, simulate_episode

HORIZON = 30.0
INTERVAL = 5.0  # attacker polls every 5 minutes, as in the baseline

# Alpha counts polls under attacker ownership, not repeated resource creation.
LIGHT_EXPECTED = {0: 6, 5: 0, 10: 6, 15: 6, 20: 6, 25: 6, 30: 6}
HEAVY_EXPECTED = {0: 5, 5: 5, 10: 0, 15: 5, 20: 5, 25: 5, 30: 5}

D_LIGHT = 3.0
D_HEAVY = 7.5


def _alpha(d: float, w_t: float) -> Fraction:
    res = simulate_episode(d, w_t, INTERVAL, HORIZON)
    return Fraction(res.successes, res.attempts)


def test_attacker_attempt_count_matches_paper() -> None:
    # 0,5,10,15,20,25,30 -> a_t = 7 attempts.
    assert attacker_attempt_times(INTERVAL, HORIZON) == [0, 5, 10, 15, 20, 25, 30]


def test_light_workload_preserves_attacker_ownership() -> None:
    for w_t, numerator in LIGHT_EXPECTED.items():
        assert _alpha(D_LIGHT, float(w_t)) == Fraction(numerator, 7), f"light w_t={w_t}"


def test_heavy_workload_preserves_attacker_ownership() -> None:
    for w_t, numerator in HEAVY_EXPECTED.items():
        assert _alpha(D_HEAVY, float(w_t)) == Fraction(numerator, 7), f"heavy w_t={w_t}"


def test_ideal_wait_drives_alpha_to_zero() -> None:
    assert _alpha(D_LIGHT, 5.0) == 0  # light ideal
    assert _alpha(D_HEAVY, 10.0) == 0  # heavy ideal


def test_aggressive_polling_reopens_window() -> None:
    # With a 1-min attacker, the "ideal" 10-min wait no longer guarantees 0.
    res = simulate_episode(D_HEAVY, 10.0, 1.0, HORIZON)
    assert res.alpha > 0


def test_defender_too_early_is_ineffective() -> None:
    # w_t < D: defender fires before deallocation, attacker control is unbounded.
    res = simulate_episode(D_HEAVY, 0.0, 5.0, HORIZON)
    assert res.control_time_min == float("inf")
    assert res.successes > 0


def test_single_shot_uses_owner_delay_and_event_latency() -> None:
    res = simulate_episode(
        60.0, 0.0, 0.25, 75.0,
        owner_delay_min=0.0, event_latency_min=1.0,
    )
    assert res.successes == 0


def test_single_shot_does_not_evict_attacker() -> None:
    res = simulate_episode(3.0, 5.0, 1.0, 10.0)
    assert res.control_time_min == float("inf")
    assert res.successes == 8


def test_single_shot_outside_horizon_cannot_reclaim() -> None:
    res = simulate_episode(3.0, 11.0, 1.0, 10.0)
    assert res.control_time_min == float("inf")


def test_monte_carlo_propagates_owner_and_event_timing() -> None:
    fast = ResourceProfile(
        "owner", 3.0, 0.0, 10.0, owner_delay_min=0.0, event_latency_min=1.0,
    )
    assert monte_carlo(fast, 0.0, 1.0, 10).alpha_mean == 0.0
    slow = ResourceProfile(
        "owner", 3.0, 0.0, 10.0, owner_delay_min=0.0, event_latency_min=4.0,
    )
    assert monte_carlo(slow, 0.0, 1.0, 10).permanent_rate == 1.0


if __name__ == "__main__":
    # Zero-dependency runner so the suite works even without pytest installed.
    import sys

    tests = sorted(
        (name, obj)
        for name, obj in list(globals().items())
        if name.startswith("test_") and callable(obj)
    )
    failures = 0
    for name, fn in tests:
        try:
            fn()
            print(f"PASS  {name}")
        except AssertionError as exc:  # noqa: PERF203
            failures += 1
            print(f"FAIL  {name}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
