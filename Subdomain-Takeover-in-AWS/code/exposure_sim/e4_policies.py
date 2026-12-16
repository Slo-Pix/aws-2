"""Frozen E4 policy schedules (the five compared remediation policies).

Each policy is turned into a deterministic ``(start_offset_seconds,
delta_seconds, max_attempts)`` schedule that the deployed responder runs through
its one ``Plan -> Reclaim -> Check`` loop. The schedules are computed once from
the frozen timing inputs and registered per episode, so every episode is
independent and reproducible (the adaptive schedule is frozen here rather than
drifting with online history during the campaign, which would couple episodes).

Policies (proposal, "Policies compared in E4"):

1. no_defence      - responder makes no reclaim attempt (max_attempts = 0).
2. static_wait     - a single reclaim at mean(D_cross).
3. p95_wait        - a single reclaim at p95(D_cross).
4. immediate       - reclaim at offset 0, retrying until success or horizon.
5. adaptive        - DART schedule derived from the D_owner history.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

POLICIES = ("no_defence", "static_wait", "p95_wait", "immediate", "adaptive")

# DART dense-retry spacing (proposal Section 3.3): DELTA = EPSILON * A_MIN.
EPSILON = 0.05
A_MIN_SECONDS = 60.0
DELTA_SECONDS = EPSILON * A_MIN_SECONDS  # 3 s

# Immediate reclaim retries on NOT_YET at the measurement cadence used elsewhere.
IMMEDIATE_DELTA_SECONDS = 15.0


@dataclass(frozen=True)
class Schedule:
    policy: str
    start_offset_seconds: int
    delta_seconds: int
    max_attempts: int

    def as_record(self) -> dict[str, str]:
        """DynamoDB-ready string fields for the per-episode policy record."""
        return {
            "policy": self.policy,
            "start_offset_seconds": str(self.start_offset_seconds),
            "delta_seconds": str(self.delta_seconds),
            "max_attempts": str(self.max_attempts),
        }


def _quantile(samples: list[float], pct: float) -> float:
    """Linear-interpolation percentile; matches reclaim_lambda._quantile."""
    if not samples:
        raise ValueError("no samples")
    ordered = sorted(samples)
    k = (pct / 100.0) * (len(ordered) - 1)
    lo_i, hi_i = math.floor(k), math.ceil(k)
    if lo_i == hi_i:
        return ordered[lo_i]
    return ordered[lo_i] + (ordered[hi_i] - ordered[lo_i]) * (k - lo_i)


def _adaptive_schedule(
    d_owner_samples: list[float], service: str, horizon_s: float
) -> tuple[int, int, int]:
    """Frozen DART schedule, mirroring reclaim_lambda.plan_schedule's math.

    Start at a low quantile of D_owner (start early, lean on retries); bound the
    dense region by a high quantile (or the EB provisioning horizon for EB).
    """
    lo = _quantile(d_owner_samples, 1.0) if d_owner_samples and service != "eb" else 0.0
    if service == "eb":
        hi = horizon_s
    else:
        hi = _quantile(d_owner_samples, 99.0) if d_owner_samples else horizon_s
    max_attempts = max(1, math.ceil((hi - lo) / DELTA_SECONDS)) + 1
    return int(round(max(0.0, lo))), int(round(DELTA_SECONDS)), int(max_attempts)


def schedule_for(
    policy: str,
    service: str,
    timing_inputs: dict,
    horizon_s: float,
) -> Schedule:
    """Return the frozen schedule for one policy/service cell.

    ``timing_inputs`` is the loaded timing-inputs.json. ``service`` is "eb" or
    "s3". For static/p95 the service's D_cross must be present (S3 requires the
    calibration to have been frozen first).
    """
    if policy not in POLICIES:
        raise ValueError(f"unknown policy: {policy!r}")
    if service not in ("eb", "s3"):
        raise ValueError(f"unknown service: {service!r}")

    cell = timing_inputs[service]

    if policy == "no_defence":
        return Schedule(policy, 0, 1, 0)

    if policy in ("static_wait", "p95_wait"):
        d_cross = cell.get("D_cross_seconds")
        if not d_cross:
            raise ValueError(
                f"{service} D_cross not frozen yet; run the calibration before "
                f"the {policy} cell"
            )
        key = "mean" if policy == "static_wait" else "p95"
        offset = d_cross[key]
        if offset is None:
            raise ValueError(f"{service} D_cross[{key}] missing")
        return Schedule(policy, int(round(offset)), 1, 1)

    if policy == "immediate":
        max_attempts = max(1, math.ceil(horizon_s / IMMEDIATE_DELTA_SECONDS))
        return Schedule(policy, 0, int(IMMEDIATE_DELTA_SECONDS), max_attempts)

    # adaptive
    samples = _d_owner_samples(cell)
    start, delta, attempts = _adaptive_schedule(samples, service, horizon_s)
    return Schedule(policy, start, delta, attempts)


def _d_owner_samples(cell: dict) -> list[float]:
    """Extract frozen D_owner point samples (interval midpoints) for adaptive.

    Uses explicit ``samples`` if provided; otherwise derives representative
    midpoints from the recorded p50/p95 bounds so the frozen schedule is
    deterministic. S3's owner window is ~0.
    """
    d_owner = cell.get("D_owner_seconds", {})
    if "samples" in d_owner:
        return [float(x) for x in d_owner["samples"]]
    if d_owner.get("p50") == 0.0:
        return [0.0]
    lower50 = d_owner.get("p50_lower")
    upper50 = d_owner.get("p50_upper")
    lower95 = d_owner.get("p95_lower")
    upper95 = d_owner.get("p95_upper")
    samples: list[float] = []
    if lower50 is not None and upper50 is not None:
        samples.append((lower50 + upper50) / 2.0)
    if lower95 is not None and upper95 is not None:
        samples.append((lower95 + upper95) / 2.0)
    return samples or [0.0]
