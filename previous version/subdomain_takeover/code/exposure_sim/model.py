"""Core timing model for a single deletion episode.

Timeline of one episode (all times in minutes after the delete API call):

  * t = 0            the organization deletes the resource (CloudTrail logs it).
  * t = D            AWS finishes deallocating the reclaimable name. Before D,
                     NOBODY (attacker or defender) can recreate the name.
  * t = w_t          the defender's framework acts once: it tries to plant a
                     placeholder. If the name is free (w_t >= D) and the
                     attacker has not already grabbed it, the defender owns the
                     name from then on. If w_t < D the defender fires too early,
                     the recreate fails, and (matching the baseline's observed
                     behavior) the dangling record is left exploitable.
  * attacker polls   the attacker tries to reclaim at a fixed interval; an
                     attempt at t_a succeeds iff the name is free (t_a >= D)
                     and the defender does not already own it.

The deallocation delay D is the quantity we MEASURE on real AWS (see
``measured_dart.py``). Here it is drawn from an illustrative per-resource
distribution.
"""

from __future__ import annotations

import math
import random
from dataclasses import dataclass


@dataclass(frozen=True)
class ResourceProfile:
    """Deallocation-delay profile for one resource type / workload.

    Attributes:
        name: human-readable label.
        dealloc_mean_min: mean of the deallocation delay D, in minutes.
        dealloc_sd_min: standard deviation of D in minutes (0 = deterministic).
        horizon_min: observation window after deletion, in minutes.
    """

    name: str
    dealloc_mean_min: float
    dealloc_sd_min: float
    horizon_min: float = 30.0

    def sample_deallocation(self, rng: random.Random) -> float:
        """Draw one deallocation delay D (minutes), clamped to be non-negative."""
        if self.dealloc_sd_min <= 0:
            return self.dealloc_mean_min
        return max(0.0, rng.gauss(self.dealloc_mean_min, self.dealloc_sd_min))


def attacker_attempt_times(interval_min: float, horizon_min: float) -> list[float]:
    """Return the times (minutes after deletion) at which the attacker tries."""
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
    """Outcome of one simulated episode."""

    successes: int
    attempts: int
    control_time_min: float  # tau; math.inf if the attacker holds permanently

    @property
    def alpha(self) -> float:
        """Attacker success ratio over the episode's attempts."""
        return self.successes / self.attempts if self.attempts else 0.0


def simulate_episode(
    dealloc_delay_min: float,
    w_t_min: float,
    attacker_interval_min: float,
    horizon_min: float,
) -> EpisodeResult:
    """Simulate one deletion episode and return the attacker outcome."""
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
        # Defender reclaims/cleans up at w_t, ending the attacker's control.
        control_time = max(0.0, w_t_min - first_success)
    else:
        # Defender never becomes effective this episode: control is unbounded.
        control_time = math.inf

    return EpisodeResult(
        successes=successes,
        attempts=len(attempts),
        control_time_min=control_time,
    )
