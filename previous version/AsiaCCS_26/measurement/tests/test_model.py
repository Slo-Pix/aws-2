
from __future__ import annotations

from fractions import Fraction

from exposure_sim.model import attacker_attempt_times, simulate_episode

HORIZON = 30.0
INTERVAL = 5.0                                                    

                                                           
LIGHT_EXPECTED = {0: 6, 5: 0, 10: 1, 15: 2, 20: 3, 25: 4, 30: 5}                 
HEAVY_EXPECTED = {0: 5, 5: 5, 10: 0, 15: 1, 20: 2, 25: 3, 30: 4}                 

D_LIGHT = 3.0
D_HEAVY = 7.5


def _alpha(d: float, w_t: float) -> Fraction:
    res = simulate_episode(d, w_t, INTERVAL, HORIZON)
    return Fraction(res.successes, res.attempts)


def test_attacker_attempt_count_matches_expected_value() -> None:
                                             
    assert attacker_attempt_times(INTERVAL, HORIZON) == [0, 5, 10, 15, 20, 25, 30]


def test_light_workload_reproduces_table4() -> None:
    for w_t, numerator in LIGHT_EXPECTED.items():
        assert _alpha(D_LIGHT, float(w_t)) == Fraction(numerator, 7), f"light w_t={w_t}"


def test_heavy_workload_reproduces_table4() -> None:
    for w_t, numerator in HEAVY_EXPECTED.items():
        assert _alpha(D_HEAVY, float(w_t)) == Fraction(numerator, 7), f"heavy w_t={w_t}"


def test_ideal_wait_drives_alpha_to_zero() -> None:
    assert _alpha(D_LIGHT, 5.0) == 0               
    assert _alpha(D_HEAVY, 10.0) == 0               


def test_aggressive_polling_reopens_window() -> None:
                                                                            
    res = simulate_episode(D_HEAVY, 10.0, 1.0, HORIZON)
    assert res.alpha > 0


def test_defender_too_early_is_ineffective() -> None:
                                                                                 
    res = simulate_episode(D_HEAVY, 0.0, 5.0, HORIZON)
    assert res.control_time_min == float("inf")
    assert res.successes > 0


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
