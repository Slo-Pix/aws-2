"""Fit deallocation-delay profiles to the MEASURED release brackets and run the
static-vs-DART comparison on real per-service data.

Experiments 1-5 bracket the deallocation delay D per service as
``[release_lower_bound_s, release_upper_bound_s]`` per episode (last-still-
reserved / first-available). This module turns those brackets into
``ResourceProfile`` objects -- D estimated as the bracket midpoint -- and runs
the head-to-head so the DART result rests on measured delays, not the
illustrative numbers in ``__main__.py``. Elastic IP is deliberately excluded:
its cross-account deallocation delay is censored (allocation is account-sticky),
so no reclaim-timing race applies to it.

Everything here is local and deterministic given a seed; no AWS or network.
"""

from __future__ import annotations

import argparse
import csv
import random
import statistics
from dataclasses import dataclass
from pathlib import Path

from .dart import HeadToHeadRow, quantile, run_head_to_head, simulate_safe_delete
from .model import ResourceProfile

DEFAULT_RESULTS_DIR = Path(__file__).resolve().parents[2] / "results"

# Cells with a finite, measured deallocation delay. The three S3 forms share one
# delay (name retention governs, not the record form -- Experiments 1-3 agree),
# so they are pooled into a single S3-name profile.
S3_SOURCES = (
    "experiment-1-episodes.csv",
    "experiment-2-episodes.csv",
    "experiment-3-episodes.csv",
)
EB_SOURCES = ("experiment-4-episodes.csv",)

# Frozen observation horizons (minutes) from frozen-design.md.
S3_HORIZON_MIN = 75.0
EB_HORIZON_MIN = 20.0

# Attacker poll intervals swept in the head-to-head (minutes): 5 min, 1 min, 15 s.
DEFAULT_INTERVALS = (5.0, 1.0, 0.25)

# Reviewer-requested baseline controls. "no defense" (defender never acts) is the
# takeover threat; "safe-delete" removes the dangling record (or re-secures the
# name) once at a fast event-driven responder latency. The live pilot measured the
# owner's re-secure at ~0 s; 1 min is a conservative detect-and-act budget.
SAFE_DELETE_LATENCY_MIN = 1.0

# Responder-latency sweep for the grace-period budget (minutes). Shows how fast the
# safe-delete / re-secure responder must be, per service, to keep takeover at zero.
GRACE_LATENCIES_MIN = (0.25, 1.0, 2.0, 3.0, 4.0, 5.0, 10.0, 30.0, 60.0, 75.0)


def _midpoint_delays_min(path: Path) -> list[float]:
    """Estimate D (minutes) per episode as the release-bracket midpoint."""
    delays: list[float] = []
    with path.open(encoding="utf-8") as stream:
        for row in csv.DictReader(stream):
            lower = row.get("release_lower_bound_s")
            upper = row.get("release_upper_bound_s")
            try:
                lo = float(lower)  # type: ignore[arg-type]
                up = float(upper)  # type: ignore[arg-type]
            except (TypeError, ValueError):
                continue  # censored / no bracket (e.g. Elastic IP)
            delays.append(((lo + up) / 2.0) / 60.0)
    return delays


def measured_delays(results_dir: Path, sources: tuple[str, ...]) -> list[float]:
    delays: list[float] = []
    for source in sources:
        delays.extend(_midpoint_delays_min(results_dir / source))
    return delays


@dataclass(frozen=True)
class MeasuredProfile:
    profile: ResourceProfile
    n: int
    mean_min: float
    sd_min: float
    p05_min: float
    p95_min: float


def build_profile(name: str, delays: list[float], horizon_min: float) -> MeasuredProfile:
    if len(delays) < 2:
        raise ValueError(f"need at least two measured delays for {name}")
    return MeasuredProfile(
        profile=ResourceProfile(
            name=name,
            dealloc_mean_min=statistics.fmean(delays),
            dealloc_sd_min=statistics.pstdev(delays),
            horizon_min=horizon_min,
        ),
        n=len(delays),
        mean_min=statistics.fmean(delays),
        sd_min=statistics.pstdev(delays),
        p05_min=quantile(delays, 5.0),
        p95_min=quantile(delays, 95.0),
    )


def build_measured_profiles(
    results_dir: Path = DEFAULT_RESULTS_DIR,
) -> dict[str, MeasuredProfile]:
    return {
        "s3": build_profile(
            "s3_name_measured", measured_delays(results_dir, S3_SOURCES), S3_HORIZON_MIN
        ),
        "eb": build_profile(
            "eb_cname_measured", measured_delays(results_dir, EB_SOURCES), EB_HORIZON_MIN
        ),
    }


def run_measured_comparison(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    intervals: tuple[float, ...] = DEFAULT_INTERVALS,
    n_trials: int = 4000,
    epsilon: float = 0.05,
    seed: int = 7,
) -> tuple[dict[str, MeasuredProfile], list[HeadToHeadRow]]:
    """Head-to-head on measured D: a hand-tuned static w_t (set to the mean of the
    measured delay, the thesis's "tuned to typical D" choice), a blind p95 wait,
    and DART. The fastest swept attacker sets the DART spacing bound a_min.
    """
    profiles = build_measured_profiles(results_dir)
    a_min = min(intervals)
    rows: list[HeadToHeadRow] = []
    for key in ("s3", "eb"):
        measured = profiles[key]
        static_w_t = round(measured.mean_min, 2)
        rows.extend(
            run_head_to_head(
                measured.profile,
                static_w_t=static_w_t,
                attacker_intervals=list(intervals),
                n_trials=n_trials,
                epsilon=epsilon,
                a_min_min=a_min,
                seed=seed,
                include_no_defense=True,
                safe_delete_latency_min=SAFE_DELETE_LATENCY_MIN,
            )
        )
    return profiles, rows


def run_grace_period(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    latencies: tuple[float, ...] = GRACE_LATENCIES_MIN,
    attacker_interval_min: float = 0.25,
    n_trials: int = 4000,
    seed: int = 7,
) -> tuple[dict[str, MeasuredProfile], dict[str, list[tuple[float, float]]]]:
    """Sweep the safe-delete / re-secure responder latency ``L`` per service.

    For each service, report the takeover rate under the worst (fastest) swept
    attacker as ``L`` grows. Takeover stays at zero while ``L`` is below the
    measured deallocation delay ``D`` and climbs toward the no-defense rate once
    ``L`` exceeds it: the measured per-service ``D`` is the responder's deadline.
    """
    profiles = build_measured_profiles(results_dir)
    series: dict[str, list[tuple[float, float]]] = {}
    for key in ("s3", "eb"):
        profile = profiles[key].profile
        rng = random.Random(seed)
        d_draws = [profile.sample_deallocation(rng) for _ in range(n_trials)]
        points: list[tuple[float, float]] = []
        for latency in latencies:
            taken = sum(
                1
                for d in d_draws
                if simulate_safe_delete(
                    d, latency, attacker_interval_min, profile.horizon_min
                ).taken
            )
            points.append((latency, taken / n_trials if n_trials else 0.0))
        series[key] = points
    return profiles, series


def write_csv(rows: list[HeadToHeadRow], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(
            [
                "profile",
                "policy",
                "attacker_interval_min",
                "takeover_rate",
                "takeover_ci95",
                "permanent_rate",
                "mean_tau_min",
                "mean_defender_attempts",
            ]
        )
        for row in rows:
            writer.writerow(
                [
                    row.profile,
                    row.policy,
                    row.attacker_interval_min,
                    f"{row.takeover_rate:.4f}",
                    f"{row.takeover_ci95:.4f}",
                    f"{row.permanent_rate:.4f}",
                    f"{row.mean_tau_min:.4f}",
                    f"{row.mean_defender_attempts:.2f}",
                ]
            )


def write_table(
    profiles: dict[str, MeasuredProfile],
    rows: list[HeadToHeadRow],
    path: Path,
    grace: dict[str, list[tuple[float, float]]] | None = None,
) -> None:
    label = {"s3_name_measured": "S3 name", "eb_cname_measured": "Elastic Beanstalk CNAME"}

    def interval_label(interval: float) -> str:
        return f"{interval * 60:.0f} s" if interval < 1 else f"{interval:.0f} min"

    lines: list[str] = []
    lines.append("Measured deallocation delays (bracket-midpoint estimate):")
    lines.append("")
    lines.append("| Cell | n | mean D | sd | p95 D | horizon |")
    lines.append("| --- | ---: | ---: | ---: | ---: | ---: |")
    for key in ("s3", "eb"):
        m = profiles[key]
        unit = "min"
        lines.append(
            f"| {label[m.profile.name]} | {m.n} | {m.mean_min:.2f} {unit} | "
            f"{m.sd_min:.2f} {unit} | {m.p95_min:.2f} {unit} | "
            f"{m.profile.horizon_min:.0f} {unit} |"
        )
    lines.append("")
    lines.append(
        "Head-to-head (takeover rate / permanent-takeover rate / defender attempts). "
        f"Safe-delete responder latency L = {SAFE_DELETE_LATENCY_MIN:.0f} min:"
    )
    lines.append("")
    lines.append(
        "| Cell | Attacker poll | No defense | Static w_t (tuned to mean D) | "
        "Blind p95 | Safe-delete | DART |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- |")
    by_cell: dict[str, dict[float, dict[str, HeadToHeadRow]]] = {}
    for row in rows:
        by_cell.setdefault(row.profile, {}).setdefault(row.attacker_interval_min, {})[
            row.policy
        ] = row
    for name in ("s3_name_measured", "eb_cname_measured"):
        for interval in sorted(by_cell[name], reverse=True):
            cell = by_cell[name][interval]

            def fmt(policy: str) -> str:
                r = cell[policy]
                return f"{r.takeover_rate:.0%} / {r.permanent_rate:.0%} / {r.mean_defender_attempts:.0f}"

            lines.append(
                f"| {label[name]} | {interval_label(interval)} | "
                f"{fmt('no defense')} | {fmt('static w_t (paper)')} | "
                f"{fmt('blind p95')} | {fmt('safe-delete')} | {fmt('DART')} |"
            )

    if grace is not None:
        lines.append("")
        lines.append(
            "Grace-period budget -- safe-delete / re-secure takeover rate vs responder "
            "latency L (worst-case 15 s attacker). Takeover is 0 while L < measured D:"
        )
        lines.append("")
        lines.append("| Responder latency L | S3 name (D~60 min) | Elastic Beanstalk CNAME (D~3 min) |")
        lines.append("| ---: | ---: | ---: |")
        s3_points = dict(grace["s3"])
        eb_points = dict(grace["eb"])
        for latency in sorted({*s3_points, *eb_points}):
            lines.append(
                f"| {latency:.2f} min | {s3_points.get(latency, 0.0):.0%} | "
                f"{eb_points.get(latency, 0.0):.0%} |"
            )

    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_grace_csv(
    grace: dict[str, list[tuple[float, float]]], path: Path
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["service", "responder_latency_min", "takeover_rate"])
        for key in ("s3", "eb"):
            for latency, rate in grace[key]:
                writer.writerow([key, f"{latency:.2f}", f"{rate:.4f}"])


def generate_outputs(
    results_dir: Path = DEFAULT_RESULTS_DIR,
    n_trials: int = 4000,
    seed: int = 7,
) -> tuple[dict[str, MeasuredProfile], list[HeadToHeadRow]]:
    profiles, rows = run_measured_comparison(
        results_dir=results_dir, n_trials=n_trials, seed=seed
    )
    _, grace = run_grace_period(results_dir=results_dir, n_trials=n_trials, seed=seed)
    write_csv(rows, results_dir / "headtohead-measured.csv")
    write_grace_csv(grace, results_dir / "grace-period-measured.csv")
    write_table(profiles, rows, results_dir / "measured-dart-table.md", grace=grace)
    return profiles, rows


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--n-trials", type=int, default=4000)
    argument_parser.add_argument("--seed", type=int, default=7)
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    profiles, rows = generate_outputs(
        results_dir=arguments.results_dir, n_trials=arguments.n_trials, seed=arguments.seed
    )
    for key in ("s3", "eb"):
        m = profiles[key]
        print(
            f"{m.profile.name}: n={m.n} mean={m.mean_min:.2f}min sd={m.sd_min:.2f} "
            f"p95={m.p95_min:.2f}min horizon={m.profile.horizon_min:.0f}min"
        )
    print(f"wrote headtohead-measured.csv ({len(rows)} rows) + measured-dart-table.md")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
