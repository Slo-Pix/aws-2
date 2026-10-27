"""Command-line demo.

Run with:  python -m exposure_sim

It (1) reproduces the thesis Table 4 V-shape, (2) shows how an aggressive
attacker polling rate collapses the "safe" wait window, and (3) demonstrates
the adaptive wait-time policy. All output is local; no AWS or network calls.
"""

from __future__ import annotations

import csv
from pathlib import Path

from .experiment import SweepRow, adaptive_w_t, monte_carlo, sweep_w_t
from .dart import HeadToHeadRow, run_head_to_head
from .model import ResourceProfile

# Illustrative deallocation profiles calibrated to reproduce thesis Table 4
# (deterministic D). Real distributions must be MEASURED on AWS -- that is the
# planned empirical contribution, not these placeholder numbers.
EBS_LIGHT = ResourceProfile("ebs_light", dealloc_mean_min=3.0, dealloc_sd_min=0.0)
EBS_HEAVY = ResourceProfile("ebs_heavy", dealloc_mean_min=7.5, dealloc_sd_min=0.0)
# Stochastic heavy profile used only for the adaptive-policy demo.
EBS_HEAVY_STOCHASTIC = ResourceProfile("ebs_heavy_stoch", 7.5, 2.0)
# Stochastic light profile for the head-to-head.
EBS_LIGHT_STOCHASTIC = ResourceProfile("ebs_light_stoch", 3.0, 1.0)

W_T_GRID = [0.0, 5.0, 10.0, 15.0, 20.0, 25.0, 30.0]


def _ascii_bar(value: float, width: int = 40) -> str:
    filled = int(round(value * width))
    return "#" * filled + "." * (width - filled)


def _print_reproduction() -> list[SweepRow]:
    light = sweep_w_t(EBS_LIGHT, W_T_GRID, attacker_interval_min=5.0, n_trials=1)
    heavy = sweep_w_t(EBS_HEAVY, W_T_GRID, attacker_interval_min=5.0, n_trials=1)
    by_w_light = {r.w_t_min: r.alpha_mean for r in light}
    by_w_heavy = {r.w_t_min: r.alpha_mean for r in heavy}

    print("=" * 60)
    print("1) REPRODUCTION OF THESIS TABLE 4  (attacker polls every 5 min)")
    print("=" * 60)
    print(f"{'w_t':>5} {'alpha light':>12} {'alpha heavy':>12}")
    for w in W_T_GRID:
        print(f"{w:>5.0f} {by_w_light[w]:>12.2f} {by_w_heavy[w]:>12.2f}")
    print("\nExpected from paper: light ideal w_t=5, heavy ideal w_t=10 -> alpha=0")

    print("\nHeavy-workload V-shape (attacker success vs wait time):")
    for r in heavy:
        print(f"  w_t={r.w_t_min:>4.0f}  alpha={r.alpha_mean:4.2f}  {_ascii_bar(r.alpha_mean)}")
    return light + heavy


def _print_attacker_rate() -> list[SweepRow]:
    print("\n" + "=" * 60)
    print("2) AGGRESSIVE POLLING BREAKS THE 'IDEAL' WAIT TIME")
    print("=" * 60)
    print("Heavy EBS, defender uses the thesis 'ideal' w_t = 10 min.")
    rows: list[SweepRow] = []
    for interval in (5.0, 1.0, 0.25):
        row = sweep_w_t(EBS_HEAVY, [10.0], attacker_interval_min=interval, n_trials=1)[0]
        rows.append(row)
        print(
            f"  attacker polls every {interval:>4} min -> alpha = {row.alpha_mean:4.2f}"
        )
    print("\nTakeaway: the paper's alpha=0 is an artifact of a slow (5-min)")
    print("attacker. A faster attacker re-opens the window -> w_t must hug D.")
    return rows


def _print_adaptive() -> None:
    print("\n" + "=" * 60)
    print("3) ADAPTIVE WAIT-TIME POLICY (data-driven, replaces hand-tuned w_t)")
    print("=" * 60)
    import random

    rng = random.Random(42)
    samples = [EBS_HEAVY_STOCHASTIC.sample_deallocation(rng) for _ in range(2000)]
    w_star = adaptive_w_t(samples, percentile=95.0)
    print(f"Observed deallocation delay D: mean={sum(samples)/len(samples):.2f} min, "
          f"n={len(samples)}")
    print(f"Adaptive w_t (95th percentile of D) = {w_star:.2f} min\n")

    # The dangerous outcome is a PERMANENT takeover: the defender fires before
    # deallocation (w_t < D), its reclaim fails, and the attacker keeps the name.
    # Transient attempts in [D, w_t) are bounded and end when the defender acts,
    # so the metric that matters is the permanent-takeover rate and the bounded
    # exposure duration tau -- not whether any single attempt ever lands.
    print(f"{'policy':<22}{'w_t':>7}{'permanent':>12}{'mean tau (min)':>16}")
    policies = [
        ("static too-early", 5.0),
        ("static thesis-ideal", 10.0),
        ("adaptive p95", w_star),
    ]
    for label, w in policies:
        row = monte_carlo(
            EBS_HEAVY_STOCHASTIC, w, attacker_interval_min=1.0, n_trials=2000, seed=7
        )
        print(f"{label:<22}{w:>7.2f}{row.permanent_rate:>11.1%}{row.tau_mean_min:>16.2f}")
    print("\nTakeaway: a too-early static w_t loses the name permanently in most")
    print("episodes; the adaptive w_t hits the 5% target miss rate by construction")
    print("while keeping the bounded exposure tau short.")


def _write_csv(rows: list[SweepRow], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["profile", "attacker_interval_min", "w_t_min",
             "alpha_mean", "alpha_ci95", "tau_mean_min", "permanent_rate"]
        )
        for r in rows:
            writer.writerow(
                [r.profile, r.attacker_interval_min, r.w_t_min,
                 f"{r.alpha_mean:.4f}", f"{r.alpha_ci95:.4f}",
                 f"{r.tau_mean_min:.4f}", f"{r.permanent_rate:.4f}"]
            )
    print(f"\nWrote results to {path}")


def _print_head_to_head() -> list[HeadToHeadRow]:
    print("\n" + "=" * 60)
    print("4) HEAD-TO-HEAD: PAPER STATIC w_t  vs  BLIND p95  vs  DART")
    print("=" * 60)
    print("Attacker intervals 5 min / 1 min / 15 s. Illustrative stochastic D.")
    intervals = [5.0, 1.0, 0.25]
    all_rows: list[HeadToHeadRow] = []
    for profile, static_w in ((EBS_LIGHT_STOCHASTIC, 5.0), (EBS_HEAVY_STOCHASTIC, 10.0)):
        print(
            f"\n{profile.name}: D~N(mean={profile.dealloc_mean_min}, "
            f"sd={profile.dealloc_sd_min}); paper static w_t={static_w:.0f}"
        )
        rows = run_head_to_head(profile, static_w, intervals, n_trials=4000, seed=7)
        all_rows += rows
        print(
            f"  {'attacker':>8}  {'policy':<20}{'takeover':>9}{'permanent':>11}"
            f"{'tau(min)':>10}{'attempts':>10}"
        )
        for r in rows:
            label = (
                f"{r.attacker_interval_min * 60:.0f}s"
                if r.attacker_interval_min < 1
                else f"{r.attacker_interval_min:.0f}min"
            )
            print(
                f"  {label:>8}  {r.policy:<20}{r.takeover_rate:>8.1%}"
                f"{r.permanent_rate:>10.1%}{r.mean_tau_min:>10.2f}"
                f"{r.mean_defender_attempts:>10.1f}"
            )
    print("\nTakeaway: only DART keeps takeover low as the attacker speeds up; the")
    print("single-shot paper w_t and blind p95 both collapse at 15 s, while DART")
    print("removes the permanent-takeover tail entirely (retry until success).")
    return all_rows


def _write_h2h_csv(rows: list[HeadToHeadRow], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="") as fh:
        writer = csv.writer(fh)
        writer.writerow(
            ["profile", "policy", "attacker_interval_min", "takeover_rate",
             "takeover_ci95", "permanent_rate", "mean_tau_min",
             "mean_defender_attempts"]
        )
        for r in rows:
            writer.writerow(
                [r.profile, r.policy, r.attacker_interval_min,
                 f"{r.takeover_rate:.4f}", f"{r.takeover_ci95:.4f}",
                 f"{r.permanent_rate:.4f}", f"{r.mean_tau_min:.4f}",
                 f"{r.mean_defender_attempts:.2f}"]
            )
    print(f"Wrote head-to-head results to {path}")


def main() -> None:
    rows = _print_reproduction()
    rows += _print_attacker_rate()
    _print_adaptive()
    results_dir = Path(__file__).resolve().parents[2] / "results"
    _write_csv(rows, results_dir / "sweep.csv")
    h2h = _print_head_to_head()
    _write_h2h_csv(h2h, results_dir / "headtohead.csv")


if __name__ == "__main__":
    main()
