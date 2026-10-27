
from __future__ import annotations

import math
import random
import statistics
from dataclasses import dataclass
from typing import Callable

from .model import ResourceProfile, attacker_attempt_times


def quantile(samples: list[float], pct: float) -> float:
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


                                                                            
                                                                              
                                                                 
                                                                            

def static_times(w_t: float) -> list[float]:
    return [w_t]


def blind_p95_times(dealloc_hist: list[float], percentile: float = 95.0) -> list[float]:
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


                                                                            
                    
                                                                            

@dataclass(frozen=True)
class PolicyOutcome:

    successes: int
    attacker_attempts: int
    defender_attempts: int
    control_time_min: float                                                   

    @property
    def taken(self) -> bool:
        return self.successes > 0

    @property
    def permanent(self) -> bool:
        return math.isinf(self.control_time_min)


def simulate_policy(
    dealloc_delay_min: float,
    defender_times: list[float],
    attacker_interval_min: float,
    horizon_min: float,
) -> PolicyOutcome:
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


                                                                            
              
                                                                            

@dataclass(frozen=True)
class HeadToHeadRow:

    profile: str
    policy: str
    attacker_interval_min: float
    takeover_rate: float                                                            
    takeover_ci95: float
    permanent_rate: float                                                            
    mean_tau_min: float                                                       
    mean_defender_attempts: float


def _ci95(values: list[float]) -> float:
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
    rng = random.Random(seed)
    hist = [profile.sample_deallocation(rng) for _ in range(warmup)]
    dart = dart_times(hist, epsilon, a_min_min, profile.horizon_min)
    blind = blind_p95_times(hist)
    static = static_times(static_w_t)

    def _reclaim(times: list[float]):
        return lambda d, iv: simulate_policy(d, times, iv, profile.horizon_min)

                                                      
    evaluators: dict[str, Callable[[float, float], PolicyOutcome]] = {}
    if include_no_defense:
        evaluators["no defense"] = _reclaim([])
    evaluators["static w_t"] = _reclaim(static)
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
