"""Tests for the DART policy and the multi-attempt race.

Deterministic (fixed seeds); no network. Run standalone:
    PYTHONPATH=. python tests/test_dart.py
"""

from __future__ import annotations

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


def test_dart_removes_permanent_takeover() -> None:
    rows = run_head_to_head(HEAVY, 10.0, [1.0], n_trials=1000, seed=1)
    dart = next(r for r in rows if r.policy == "DART")
    assert dart.permanent_rate == 0.0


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
        except AssertionError as exc:
            failures += 1
            print(f"FAIL  {name}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
