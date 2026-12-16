"""Tests for the DART policy and the multi-attempt race.

Deterministic (fixed seeds); no network. Run with pytest.
"""

from __future__ import annotations

import math

import pytest

from exposure_sim.dart import (
    dart_times,
    quantile,
    run_head_to_head,
    simulate_policy,
    simulate_safe_delete,
)
from exposure_sim.model import ResourceProfile, simulate_episode

HEAVY = ResourceProfile("ebs_heavy_stoch", 7.5, 2.0)


def test_single_attempt_matches_single_shot() -> None:
    # One defender attempt at w_t must reproduce model.simulate_episode exactly.
    for d, w in [(7.5, 10.0), (7.5, 5.0), (3.0, 5.0), (9.0, 8.0)]:
        multi = simulate_policy(d, [w], 5.0, 30.0)
        single = simulate_episode(d, w, 5.0, 30.0)
        assert multi.successes == single.successes, (d, w)
        assert multi.control_time_min == single.control_time_min, (d, w)


def test_dart_cannot_evict_an_attacker() -> None:
    rows = run_head_to_head(HEAVY, 10.0, [1.0], n_trials=1000, seed=1)
    dart = next(r for r in rows if r.policy == "DART")
    assert dart.permanent_rate == dart.takeover_rate
    assert dart.permanent_rate > 0.0


def test_immediate_owner_reclaim_beats_cross_account_release() -> None:
    out = simulate_policy(
        60.0, [0.0], 0.25, 75.0,
        owner_delay_min=0.0, event_latency_min=18.7 / 60.0,
    )
    assert not out.taken
    assert out.defender_attempts == 1


def test_owner_delay_is_absolute_not_added_to_event_latency() -> None:
    out = simulate_policy(
        10.0, [0.0], 0.25, 20.0,
        owner_delay_min=2.0, event_latency_min=3.0,
    )
    assert not out.taken


def test_early_attempt_fails_until_owner_eligible() -> None:
    out = simulate_policy(
        10.0, [0.0], 0.25, 20.0,
        owner_delay_min=2.0, event_latency_min=1.0,
    )
    assert out.permanent
    retried = simulate_policy(
        10.0, [0.0, 1.0], 0.25, 20.0,
        owner_delay_min=2.0, event_latency_min=1.0,
    )
    assert not retried.taken
    assert retried.defender_attempts == 2


def test_late_owner_cannot_reclaim_attacker_owned_name() -> None:
    out = simulate_policy(
        3.0, [4.0, 5.0], 1.0, 10.0, owner_delay_min=0.0,
    )
    assert out.taken
    assert out.control_time_min == math.inf
    assert out.defender_attempts == 1


def test_reclaim_after_horizon_is_not_effective() -> None:
    out = simulate_policy(
        3.0, [0.0], 1.0, 10.0,
        owner_delay_min=0.0, event_latency_min=11.0,
    )
    assert out.permanent
    assert out.defender_attempts == 0


def test_single_and_multi_agree_with_owner_timing() -> None:
    for owner, event, wait in [(0.0, 1.0, 0.0), (2.0, 1.0, 0.0), (0.0, 4.0, 0.0)]:
        kwargs = {"owner_delay_min": owner, "event_latency_min": event}
        multi = simulate_policy(3.0, [wait], 1.0, 10.0, **kwargs)
        single = simulate_episode(3.0, wait, 1.0, 10.0, **kwargs)
        assert multi.successes == single.successes
        assert multi.control_time_min == single.control_time_min


def test_unreleased_cross_account_name_has_no_takeover() -> None:
    out = simulate_policy(20.0, [], 1.0, 10.0, owner_delay_min=0.0)
    assert not out.taken
    assert not out.permanent


@pytest.mark.parametrize("times", [[2.0, 1.0], [-1.0], [math.nan], [math.inf]])
def test_invalid_attempt_schedule_rejected(times: list[float]) -> None:
    with pytest.raises(ValueError):
        simulate_policy(3.0, times, 1.0, 10.0)


def test_defender_wins_exact_tie_as_explicit_model_convention() -> None:
    assert not simulate_policy(3.0, [3.0], 1.0, 10.0).taken


@pytest.mark.parametrize(
    "kwargs",
    [
        {"owner_delay_min": -1.0},
        {"event_latency_min": -1.0},
        {"owner_delay_min": math.nan},
        {"event_latency_min": math.inf},
    ],
)
def test_invalid_owner_timing_rejected(kwargs: dict[str, float]) -> None:
    with pytest.raises(ValueError):
        simulate_policy(3.0, [0.0], 1.0, 10.0, **kwargs)


def test_safe_delete_beyond_horizon_does_not_contain() -> None:
    out = simulate_safe_delete(3.0, 11.0, 1.0, 10.0)
    assert out.permanent
    assert out.defender_attempts == 0


def test_static_keeps_a_permanent_tail() -> None:
    rows = run_head_to_head(HEAVY, 10.0, [1.0], n_trials=1000, seed=1)
    static = next(r for r in rows if r.policy.startswith("static"))
    assert static.permanent_rate > 0.0


def test_dart_beats_baselines_under_fast_attacker() -> None:
    # 15-second attacker: DART must beat both single-shot policies.
    rows = run_head_to_head(HEAVY, 10.0, [0.25], n_trials=1000, seed=1)
    by = {r.policy: r for r in rows}
    assert by["DART"].takeover_rate < by["static w_t (paper)"].takeover_rate
    assert by["DART"].takeover_rate < by["blind p95"].takeover_rate


def test_dart_spacing_is_epsilon_times_amin() -> None:
    hist = [7.0, 7.5, 8.0, 6.5, 9.0]
    times = dart_times(hist, epsilon=0.05, a_min_min=1.0, horizon_min=30.0)
    # In the dense region the spacing is epsilon * a_min = 0.05 min.
    assert abs((times[1] - times[0]) - 0.05) < 1e-9


def test_quantile_endpoints() -> None:
    xs = [float(i) for i in range(101)]
    assert quantile(xs, 0.0) == 0.0
    assert quantile(xs, 100.0) == 100.0
    assert abs(quantile(xs, 50.0) - 50.0) < 1e-9


def test_safe_delete_wins_when_responder_beats_delay() -> None:
    # Responder acts at L=1 min, name not reclaimable until D=7.5 min: no window.
    out = simulate_safe_delete(7.5, 1.0, 0.25, 30.0)
    assert out.successes == 0
    assert not out.taken
    assert out.defender_attempts == 1  # one delete/re-secure action issued


def test_safe_delete_contains_but_never_permanent() -> None:
    # Responder too slow (L=15 > D=7.5): a window opens, but removal contains it.
    out = simulate_safe_delete(7.5, 15.0, 0.25, 30.0)
    assert out.taken
    assert not out.permanent  # record removal always bounds exposure
    assert out.control_time_min <= 15.0


def test_no_defense_is_permanent_takeover() -> None:
    rows = run_head_to_head(HEAVY, 10.0, [0.25], n_trials=1000, seed=1,
                            include_no_defense=True)
    no_def = next(r for r in rows if r.policy == "no defense")
    assert no_def.permanent_rate > 0.9  # never acting -> attacker holds the name


def test_safe_delete_column_zero_under_fast_responder() -> None:
    rows = run_head_to_head(HEAVY, 10.0, [0.25], n_trials=1000, seed=1,
                            safe_delete_latency_min=1.0)
    safe = next(r for r in rows if r.policy == "safe-delete")
    assert safe.takeover_rate == 0.0
    assert safe.permanent_rate == 0.0


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__]))
