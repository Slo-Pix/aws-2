"""Checks of the Phase B model against closed-form results (run: pytest)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import numpy as np
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import model  # noqa: E402

N = 400_000


def _p(d: float, interval: float, poll: float, retry: str = "R1", lag: float = 0.0,
       a: float = 0.0, seed: int = 1) -> float:
    rng = np.random.default_rng(seed)
    return float(model.race(np.full(N, d), rng, interval, lag, a, poll, retry)["protected"].mean())


@pytest.mark.parametrize("interval,poll", [(600, 15), (600, 60), (3600, 15), (3600, 60)])
def test_race_matches_closed_form(interval: float, poll: float) -> None:
    # R1, no lag/action: start - D ~ Unif[0, I], attacker V ~ Unif[0, p], p <= I
    # => P(W < V) = p / (2 I).
    assert _p(1000.0, interval, poll) == pytest.approx(poll / (2 * interval), rel=0.06)


@pytest.mark.parametrize("d,interval", [(165.0, 600.0), (3610.0, 600.0), (165.0, 3600.0), (3610.0, 86400.0)])
def test_alert_before_claimable_is_min_one_d_over_i(d: float, interval: float) -> None:
    rng = np.random.default_rng(2)
    r = model.race(np.full(N, d), rng, interval, 0.0, 0.0, 15.0, "R1")
    assert r["alert_before"].mean() == pytest.approx(min(1.0, d / interval), abs=0.005)


def test_single_attempt_never_protects_when_release_is_after_the_first_scan() -> None:
    # S3-like: D_cross (~1 h) > I (10 min): the one attempt always precedes release.
    assert _p(3610.0, 600.0, 15.0, retry="R2") == 0.0


def test_action_slower_than_attacker_poll_never_wins() -> None:
    assert _p(1000.0, 600.0, 15.0, a=60.0) == 0.0


def test_detection_lag_beyond_release_plus_poll_never_wins() -> None:
    assert _p(165.0, 600.0, 15.0, lag=300.0) == 0.0
    # a lag well below D_cross does not change the steady-state result
    assert _p(1000.0, 600.0, 15.0, lag=60.0) == pytest.approx(15 / 1200, rel=0.06)


def test_inputs_are_the_15_plus_15_measured_brackets() -> None:
    dc = model.load_dcross()
    assert dc["eb"].shape == dc["s3"].shape == (15, 2)
    assert (dc["eb"][:, 0] <= dc["eb"][:, 1]).all() and (dc["s3"][:, 0] < dc["s3"][:, 1]).all()
    assert 120 < dc["eb"].min() and dc["eb"].max() < 210  # E3: 123.1-206.3 s
    assert 3500 < dc["s3"].min() and dc["s3"].max() < 3650  # E7: 3635-3648 s minus 60 s poll


def test_e4_live_outcomes_are_quoted_unchanged() -> None:
    t = model.ours()["e4_live_takeovers"]
    assert t["eb-adaptive"] == "0/8" and t["eb-immediate"] == "5/8" and t["eb-no_defence"] == "8/8"
    assert all(t[f"s3-{p}"] == "0/8" for p in ("adaptive", "immediate", "no_defence", "p95_wait", "static_wait"))


def test_summary_is_deterministic() -> None:
    a = json.dumps(model._round(model.run()), sort_keys=True)
    b = json.dumps(model._round(model.run()), sort_keys=True)
    assert a == b
