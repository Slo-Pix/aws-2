"""Core timing model for a single deletion episode.

Timeline of one episode (all times in minutes after the delete API call):

  * t = 0            the organization deletes the resource (CloudTrail logs it).
  * t = D_owner      the original owner becomes eligible to recreate the name.
  * t = D_cross      another account becomes eligible to create the name.
  * t = E + w_t      the defender attempts reclaim, w_t after event delivery E.
                     It succeeds only if E + w_t >= D_owner and an attacker
                     has not already acquired the name.
  * attacker polls   the attacker tries to reclaim at a fixed interval; an
                     attempt at t_a succeeds iff the name is free (t_a >= D_cross)
                     and the defender does not already own it.

The cross-account delay D_cross is the quantity we MEASURE on real AWS (see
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
        owner_delay_min: owner eligibility; None explicitly assumes D_owner=D_cross.
        event_latency_min: event delivery/action latency E before policy waits.
    """

    name: str
    dealloc_mean_min: float
    dealloc_sd_min: float
    horizon_min: float = 30.0
    owner_delay_min: float | None = None
    event_latency_min: float = 0.0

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
    *,
    owner_delay_min: float | None = None,
    event_latency_min: float = 0.0,
) -> EpisodeResult:
    """Single-shot reclaim; None assumes equal owner/cross-account eligibility."""
    result, _ = simulate_reclaim_attempts(
        dealloc_delay_min, [w_t_min], attacker_interval_min, horizon_min,
        owner_delay_min=owner_delay_min, event_latency_min=event_latency_min,
    )
    return result


def simulate_reclaim_attempts(
    dealloc_delay_min: float,
    defender_times: list[float],
    attacker_interval_min: float,
    horizon_min: float,
    *,
    owner_delay_min: float | None = None,
    event_latency_min: float = 0.0,
) -> tuple[EpisodeResult, int]:
    """Shared exclusive-ownership race; waits are relative to event delivery.

    D_owner and D_cross are absolute offsets from deletion. Eligibility requires
    E+w >= D_owner, not E+w >= E+D_owner. Exact ties favor the defender as a
    deterministic modeling convention, not an AWS guarantee. A successful
    attacker keeps the resource; reclaim alone cannot evict it.
    """
    owner_delay = dealloc_delay_min if owner_delay_min is None else owner_delay_min
    for name, value in (
        ("dealloc_delay_min", dealloc_delay_min),
        ("owner_delay_min", owner_delay),
        ("event_latency_min", event_latency_min),
        ("horizon_min", horizon_min),
    ):
        if not math.isfinite(value) or value < 0:
            raise ValueError(f"{name} must be finite and >= 0")
    if not math.isfinite(attacker_interval_min) or attacker_interval_min <= 0:
        raise ValueError("attacker_interval_min must be finite and > 0")
    if any(not math.isfinite(w) or w < 0 for w in defender_times):
        raise ValueError("defender_times must be finite and >= 0")
    if defender_times != sorted(defender_times):
        raise ValueError("defender_times must be sorted")
    attempts = attacker_attempt_times(attacker_interval_min, horizon_min)
    eligible = [t for t in attempts if t >= dealloc_delay_min]
    first_attacker = eligible[0] if eligible else math.inf
    defender_attempts = 0
    secured = False
    for wait in defender_times:
        actual_time = event_latency_min + wait
        if actual_time > horizon_min + 1e-9:
            break
        defender_attempts += 1
        if actual_time > first_attacker:
            break  # External ownership is terminal, not a retryable delay.
        if actual_time >= owner_delay:
            secured = True
            break
    taken = bool(eligible) and not secured
    return (
        EpisodeResult(
            successes=len(eligible) if taken else 0,
            attempts=len(attempts),
            control_time_min=math.inf if taken else 0.0,
        ),
        defender_attempts,
    )
