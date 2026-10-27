"""DART (Deallocation-Aware Reclaim Timing) and a head-to-head comparison.

The static-wait baseline defender acts ONCE at a hand-tuned wait time w_t. DART
instead RETRIES the reclaim at an attacker-aware spacing across the estimated
support of the deallocation delay D, stopping at the first success. This module
adds:

  * a multi-attempt defender race (a superset of model.simulate_episode);
  * three policy attempt-time generators (static w_t, blind p95, DART);
  * a head-to-head runner that reports takeover rate, permanent-takeover rate,
    mean exposure tau, and the number of reclaim attempts issued.

Everything is local; no AWS or network calls. The deallocation delays are
ILLUSTRATIVE (calibrated to the static-wait baseline), not measured AWS ground
truth.
"""

from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass
from typing import Callable

from .model import ResourceProfile, attacker_attempt_times


def quantile(samples: list[float], pct: float) -> float:
    """Linear-interpolation percentile; pct in [0, 100]."""
    if not samples:
        raise ValueError("need at least one sample")
    if not 0.0 <= pct <= 100.0:
        raise ValueError("pct must be in [0, 100]")
    ordered = sorted(samples)
    k = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(k)
    hi = math.ceil(k)
    if lo == hi:
        return ordered[lo]
    return ordered[lo] + (ordered[hi] - ordered[lo]) * (k - lo)


# --------------------------------------------------------------------------
# Policy attempt-time generators: each returns the sorted times (minutes after
# the delete) at which the defender will TRY to reclaim the name.
# --------------------------------------------------------------------------

def static_times(w_t: float) -> list[float]:
    """Static-wait baseline: a single reclaim attempt at the hand-tuned w_t."""
    return [w_t]


def blind_p95_times(dealloc_hist: list[float], percentile: float = 95.0) -> list[float]:
    """Blind data-driven policy: a single attempt at the p-th percentile of D."""
    return [quantile(dealloc_hist, percentile)]


def dart_times(
    dealloc_hist: list[float],
    epsilon: float,
    a_min_min: float,
    horizon_min: float,
    q_lo: float = 1.0,
    q_hi: float = 99.0,
    backoff: float = 1.5,
) -> list[float]:
    """DART: retry at attacker-aware spacing delta across the estimated support.

    delta = epsilon * a_min bounds the per-episode takeover probability at
    epsilon for any attacker polling no faster than a_min (Poisson-race bound).
    Dense, even spacing covers [lo, hi]; beyond hi the spacing backs off
    geometrically (the rare tail).
    """
    lo = quantile(dealloc_hist, q_lo)
    hi = quantile(dealloc_hist, q_hi)
    delta = epsilon * a_min_min
    if delta <= 0:
        raise ValueError("delta must be > 0")
    times: list[float] = []
    t = max(0.0, lo)
    while t <= hi and t <= horizon_min + 1e-9:
        times.append(round(t, 6))
        t += delta
    step = delta
    while t <= horizon_min + 1e-9:
        times.append(round(t, 6))
        step *= backoff
        t += step
    if not times:
        times.append(round(max(0.0, lo), 6))
    return times


# --------------------------------------------------------------------------
# Multi-attempt race
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class PolicyOutcome:
    """Outcome of one episode for a (possibly multi-attempt) defender."""

    successes: int
    attacker_attempts: int
    defender_attempts: int
    control_time_min: float  # tau; math.inf if the attacker holds permanently

    @property
    def taken(self) -> bool:
        """Whether the attacker reclaimed the name at least once."""
        return self.successes > 0

    @property
    def permanent(self) -> bool:
        """Whether the attacker holds the name permanently (defender never secures)."""
        return math.isinf(self.control_time_min)


def simulate_policy(
    dealloc_delay_min: float,
    defender_times: list[float],
    attacker_interval_min: float,
    horizon_min: float,
) -> PolicyOutcome:
    """Race a multi-attempt defender against a periodic attacker for one episode.

    The name is reclaimable at t >= D. The defender secures it at its first
    attempt >= D; the attacker succeeds on any poll in [D, t_secure). Ties go to
    the defender (it owns the private CloudTrail delete clock). With a single
    attempt this reduces exactly to model.simulate_episode.
    """
    attempts = attacker_attempt_times(attacker_interval_min, horizon_min)

    t_secure: float | None = None
    defender_attempts = 0
    for w in defender_times:
        if w > horizon_min + 1e-9:
            break
        defender_attempts += 1
        if w >= dealloc_delay_min:
            t_secure = w
            break

    successes = 0
    first_success: float | None = None
    for t_a in attempts:
        name_free = t_a >= dealloc_delay_min
        defender_owns = t_secure is not None and t_a >= t_secure
        if name_free and not defender_owns:
            successes += 1
            if first_success is None:
                first_success = t_a

    if first_success is None:
        control_time = 0.0
    elif t_secure is not None:
        control_time = max(0.0, t_secure - first_success)
    else:
        control_time = math.inf

    return PolicyOutcome(successes, len(attempts), defender_attempts, control_time)


def simulate_safe_delete(
    dealloc_delay_min: float,
    response_latency_min: float,
    attacker_interval_min: float,
    horizon_min: float,
) -> PolicyOutcome:
    """Race a *record-removal* (or re-secure) responder against the attacker.

    Instead of reclaiming the name, the defender removes the dangling DNS record
    (or re-secures the name) once, at ``response_latency_min`` after t0. The
    attacker controls the subdomain only if it acquires the name while the record
    still dangles: a poll ``t_a`` with ``D <= t_a < L``. Removing the record
    contains any takeover at ``L`` (no permanent tail). Re-securing the name has
    the identical takeover curve -- it differs only in side effects (a re-secure
    preserves the subdomain; a delete returns NXDOMAIN) -- so this models the
    takeover dimension of both trivial remediations. The defender wins outright
    (zero takeover) whenever ``L < D``: the measured cross-account ``D`` is the
    responder's time budget.
    """
    if response_latency_min < 0:
        raise ValueError("response_latency_min must be >= 0")
    attempts = attacker_attempt_times(attacker_interval_min, horizon_min)
    successes = 0
    first_success: float | None = None
    for t_a in attempts:
        if dealloc_delay_min <= t_a < response_latency_min:
            successes += 1
            if first_success is None:
                first_success = t_a
    if first_success is None:
        control_time = 0.0
    else:
        control_time = max(0.0, response_latency_min - first_success)
    defender_attempts = 1 if response_latency_min <= horizon_min + 1e-9 else 0
    return PolicyOutcome(successes, len(attempts), defender_attempts, control_time)


# --------------------------------------------------------------------------
# Head-to-head
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class HeadToHeadRow:
    """Aggregated metrics for one (profile, policy, attacker interval) cell."""

    profile: str
    policy: str
    attacker_interval_min: float
    takeover_rate: float       # fraction of episodes the attacker reclaimed >= once
    takeover_ci95: float
    permanent_rate: float      # fraction of episodes with unbounded attacker control
    mean_tau_min: float        # mean exposure over transiently-taken episodes
    mean_defender_attempts: float


def _ci95(values: list[float]) -> float:
    """Half-width of the 95% confidence interval (normal approximation)."""
    n = len(values)
    if n < 2:
        return 0.0
    return 1.96 * statistics.stdev(values) / math.sqrt(n)


def run_head_to_head(
    profile: ResourceProfile,
    static_w_t: float,
    attacker_intervals: list[float],
    n_trials: int,
    epsilon: float = 0.05,
    a_min_min: float = 1.0,
    warmup: int = 500,
    seed: int = 0,
    include_no_defense: bool = False,
    safe_delete_latency_min: float | None = None,
) -> list[HeadToHeadRow]:
    """Compare the paper's static w_t, a blind p95 wait, and DART.

    A fixed warmup sample of D provides the estimate the data-driven policies
    use, so the only thing changing across cells is the attacker's speed.
    Within each attacker interval every policy sees the SAME D draws (paired
    comparison).

    Two reference controls can be switched on (both reviewer-requested): a
    ``no defense`` baseline (the defender never acts -> the takeover threat) and
    a ``safe-delete`` baseline (the defender removes the dangling record, or
    re-secures the name, once at ``safe_delete_latency_min`` after t0). They are
    evaluated on the same paired D draws as the timing policies.
    """
    rng = random.Random(seed)
    hist = [profile.sample_deallocation(rng) for _ in range(warmup)]
    dart = dart_times(hist, epsilon, a_min_min, profile.horizon_min)
    blind = blind_p95_times(hist)
    static = static_times(static_w_t)

    def _reclaim(times: list[float]):
        return lambda d, iv: simulate_policy(d, times, iv, profile.horizon_min)

    # Insertion order = column order in the write-ups.
    evaluators: dict[str, Callable[[float, float], PolicyOutcome]] = {}
    if include_no_defense:
        evaluators["no defense"] = _reclaim([])
    evaluators["static w_t (paper)"] = _reclaim(static)
    evaluators["blind p95"] = _reclaim(blind)
    if safe_delete_latency_min is not None:
        latency = safe_delete_latency_min
        evaluators["safe-delete"] = (
            lambda d, iv: simulate_safe_delete(d, latency, iv, profile.horizon_min)
        )
    evaluators["DART"] = _reclaim(dart)

    rows: list[HeadToHeadRow] = []
    for interval in attacker_intervals:
        d_draws = [profile.sample_deallocation(rng) for _ in range(n_trials)]
        for name, evaluate in evaluators.items():
            taken_flags: list[float] = []
            taus: list[float] = []
            def_attempts: list[float] = []
            permanent = 0
            for d in d_draws:
                out = evaluate(d, interval)
                taken_flags.append(1.0 if out.taken else 0.0)
                def_attempts.append(float(out.defender_attempts))
                if out.permanent:
                    permanent += 1
                elif out.control_time_min > 0.0:
                    taus.append(out.control_time_min)
            rows.append(
                HeadToHeadRow(
                    profile=profile.name,
                    policy=name,
                    attacker_interval_min=interval,
                    takeover_rate=statistics.fmean(taken_flags),
                    takeover_ci95=_ci95(taken_flags),
                    permanent_rate=permanent / n_trials if n_trials else 0.0,
                    mean_tau_min=statistics.fmean(taus) if taus else 0.0,
                    mean_defender_attempts=statistics.fmean(def_attempts)
                    if def_attempts
                    else 0.0,
                )
            )
    return rows
