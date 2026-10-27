
from __future__ import annotations

import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class ResourceProfile:

    name: str
    dealloc_mean_min: float
    dealloc_sd_min: float
    horizon_min: float = 30.0

    def sample_deallocation(self, rng: random.Random) -> float:
        if self.dealloc_sd_min <= 0:
            return self.dealloc_mean_min
        return max(0.0, rng.gauss(self.dealloc_mean_min, self.dealloc_sd_min))


def attacker_attempt_times(interval_min: float, horizon_min: float) -> list[float]:
    if interval_min <= 0:
        raise ValueError("interval_min must be > 0")
    times: list[float] = []
    t = 0.0
    while t <= horizon_min + 1e-9:
        times.append(round(t, 6))
        t += interval_min
    return times


@dataclass(frozen=True)
class EpisodeResult:

    successes: int
    attempts: int
    control_time_min: float                                                   

    @property
    def alpha(self) -> float:
        return self.successes / self.attempts if self.attempts else 0.0


def simulate_episode(
    dealloc_delay_min: float,
    w_t_min: float,
    attacker_interval_min: float,
    horizon_min: float,
) -> EpisodeResult:
    attempts = attacker_attempt_times(attacker_interval_min, horizon_min)
    defender_effective = w_t_min >= dealloc_delay_min

    successes = 0
    first_success: float | None = None
    for t_a in attempts:
        name_free = t_a >= dealloc_delay_min
        defender_owns = defender_effective and t_a >= w_t_min
        if name_free and not defender_owns:
            successes += 1
            if first_success is None:
                first_success = t_a

    if first_success is None:
        control_time = 0.0
    elif defender_effective:
                                                                            
        control_time = max(0.0, w_t_min - first_success)
    else:
                                                                              
        control_time = math.inf

    return EpisodeResult(
        successes=successes,
        attempts=len(attempts),
        control_time_min=control_time,
    )
