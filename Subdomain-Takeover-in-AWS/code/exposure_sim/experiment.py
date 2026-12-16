"""Monte Carlo sweeps over wait time, plus the adaptive wait-time policy."""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass

from .model import ResourceProfile, simulate_episode


@dataclass(frozen=True)
class SweepRow:
    """Aggregated result for one (profile, attacker interval, w_t) cell."""

    profile: str
    attacker_interval_min: float
    w_t_min: float
    alpha_mean: float
    alpha_ci95: float
    tau_mean_min: float  # mean over episodes where control was bounded
    permanent_rate: float  # fraction of episodes with unbounded attacker control


def _ci95(values: list[float]) -> float:
    """Half-width of the 95% confidence interval (normal approximation)."""
    n = len(values)
    if n < 2:
        return 0.0
    return 1.96 * statistics.stdev(values) / math.sqrt(n)


def monte_carlo(
    profile: ResourceProfile,
    w_t_min: float,
    attacker_interval_min: float,
    n_trials: int,
    seed: int = 0,
) -> SweepRow:
    """Run n_trials episodes for one cell and aggregate alpha and tau."""
    rng = random.Random(seed)
    alphas: list[float] = []
    bounded_taus: list[float] = []
    permanent = 0
    for _ in range(n_trials):
        d = profile.sample_deallocation(rng)
        res = simulate_episode(
            d, w_t_min, attacker_interval_min, profile.horizon_min,
            owner_delay_min=profile.owner_delay_min,
            event_latency_min=profile.event_latency_min,
        )
        alphas.append(res.alpha)
        if math.isinf(res.control_time_min):
            permanent += 1
        else:
            bounded_taus.append(res.control_time_min)
    return SweepRow(
        profile=profile.name,
        attacker_interval_min=attacker_interval_min,
        w_t_min=w_t_min,
        alpha_mean=statistics.fmean(alphas),
        alpha_ci95=_ci95(alphas),
        tau_mean_min=statistics.fmean(bounded_taus) if bounded_taus else 0.0,
        permanent_rate=permanent / n_trials if n_trials else 0.0,
    )


def sweep_w_t(
    profile: ResourceProfile,
    w_t_values: list[float],
    attacker_interval_min: float,
    n_trials: int,
    seed: int = 0,
) -> list[SweepRow]:
    """Sweep a grid of wait-time values for one profile and attacker interval."""
    return [
        monte_carlo(profile, w, attacker_interval_min, n_trials, seed + i)
        for i, w in enumerate(w_t_values)
    ]


def adaptive_w_t(dealloc_samples: list[float], percentile: float = 95.0) -> float:
    """Recommend a wait time from observed deallocation delays.

    Samples must describe owner eligibility relative to event delivery, not
    cross-account release. The p-th percentile makes the attempt late enough
    in about p% of episodes, but cannot recover an attacker-held name. This
    replaces the static, hand-tuned per-resource w_t with a data-driven rule.
    """
    if not dealloc_samples:
        raise ValueError("need at least one sample")
    if not 0.0 <= percentile <= 100.0:
        raise ValueError("percentile must be in [0, 100]")
    ordered = sorted(dealloc_samples)
    k = (percentile / 100.0) * (len(ordered) - 1)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)
