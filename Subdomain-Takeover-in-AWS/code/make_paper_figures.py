"""Generate additional bar/line figures for the manuscript from the measured result CSVs.

Reads the immutable result CSVs under ``results/`` and emits publication
figures next to them. Pure/offline; no network. Run: ``python make_paper_figures.py``.
"""

from __future__ import annotations

import csv
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

RESULTS = Path(__file__).resolve().parents[1] / "results"
BLUE, ORANGE = "#3366aa", "#cc5500"


def _read(name: str) -> list[dict[str, str]]:
    with (RESULTS / name).open(newline="", encoding="utf-8") as stream:
        return list(csv.DictReader(stream))


def grace_period() -> None:
    rows = _read("grace-period-measured.csv")
    fig, ax = plt.subplots(figsize=(6.6, 3.1))
    for service, label, color, marker in (
        ("s3", "S3 name ($D_{cross}\\approx60$ min)", BLUE, "o"),
        ("eb", "EB CNAME ($D_{cross}\\approx3$ min)", ORANGE, "s"),
    ):
        pts = [(float(r["responder_latency_min"]), float(r["takeover_rate"]) * 100)
               for r in rows if r["service"] == service]
        pts.sort()
        ax.plot([x for x, _ in pts], [y for _, y in pts], marker=marker,
                color=color, label=label, linewidth=2)
    ax.set_xscale("log")
    ax.set_xlabel("Responder latency $L$ (minutes, log scale)")
    ax.set_ylabel("Takeover rate (%)")
    ax.set_ylim(-5, 105)
    ax.set_title("Simulated idealized DNS containment (not owner reclaim)", fontsize=9)
    ax.legend(loc="upper left", fontsize=9)
    ax.grid(True, which="both", ls=":", alpha=0.4)
    fig.tight_layout()
    fig.savefig(RESULTS / "paper-grace-period.png", dpi=150)
    plt.close(fig)


def head_to_head() -> None:
    rows = _read("headtohead-measured.csv")
    policies = [
        "no defense", "static w_t (paper)", "blind p95",
        "immediate owner reclaim", "safe-delete", "DART",
    ]
    short = ["none", "static", "blind $p95$", "immed.", "safe-del.", "DART"]
    intervals = [(5.0, "5 min"), (1.0, "1 min"), (0.25, "15 s")]
    colors = ["#9ecae1", "#4292c6", "#08519c"]
    fig, axes = plt.subplots(1, 3, figsize=(10.5, 3.7), sharey=True)
    for ax, profile, title in (
        (axes[0], "s3_name_measured", "S3: immediate owner approximation"),
        (axes[1], "eb_cname_measured", "EB: equal-delay assumption"),
        (axes[2], "eb_owner_immediate_sensitivity", "EB: immediate-owner sensitivity"),
    ):
        width = 0.26
        for i, (iv, lbl) in enumerate(intervals):
            vals = []
            for pol in policies:
                match = [r for r in rows if r["profile"] == profile
                         and r["policy"] == pol
                         and abs(float(r["attacker_interval_min"]) - iv) < 1e-6]
                if len(match) != 1:
                    raise ValueError(f"expected one simulated cell for {profile}, {pol}, {iv}")
                vals.append(float(match[0]["takeover_rate"]) * 100)
            ax.bar([x + (i - 1) * width for x in range(len(policies))], vals,
                   width, label=lbl, color=colors[i])
        ax.set_xticks(range(len(policies)))
        ax.set_xticklabels(short, rotation=25, ha="right", fontsize=8)
        ax.set_title(title, fontsize=9)
        ax.grid(True, axis="y", ls=":", alpha=0.4)
    axes[0].set_ylabel("Takeover rate (%)")
    axes[0].legend(title="Attacker poll", fontsize=8, title_fontsize=8)
    fig.suptitle("SIMULATED policy outcomes; assumed E = 1 min", fontsize=10)
    fig.tight_layout(rect=(0, 0, 1, 0.93))
    fig.savefig(RESULTS / "paper-headtohead.png", dpi=150)
    plt.close(fig)


def latency() -> None:
    rows = [r for r in _read("latency-decomposition.csv")
            if r["measured"] == "True" and int(r["n"]) > 0]
    label = {
        "deletion_api_latency_s": "Delete API",
        "detection_latency_s": "Detect$\\rightarrow$reclaim\n(deployed)",
        "dns_observation_latency_s": "DNS publish",
        "containment_latency_s": "Owner reclaim",
    }
    names = [label.get(r["field"], r["field"]) for r in rows]
    means = [float(r["mean_s"]) for r in rows]
    p95 = [float(r["p95_s"]) for r in rows]
    x = range(len(names))
    fig, ax = plt.subplots(figsize=(6.6, 3.2))
    ax.bar([i - 0.2 for i in x], means, 0.4, label="mean", color=BLUE)
    ax.bar([i + 0.2 for i in x], p95, 0.4, label="p95", color="#9ecae1")
    ax.axhline(180, color=ORANGE, ls="--", lw=1.3, label="EB release $D\\approx180$ s")
    ax.axhline(3600, color="#8b0000", ls="--", lw=1.3, label="S3 release $D\\approx3600$ s")
    ax.set_yscale("log")
    ax.set_ylabel("Seconds (log scale)")
    ax.set_xticks(list(x))
    ax.set_xticklabels(names, fontsize=8)
    ax.legend(fontsize=8, ncol=2)
    ax.grid(True, axis="y", which="both", ls=":", alpha=0.4)
    fig.tight_layout()
    fig.savefig(RESULTS / "paper-latency.png", dpi=150)
    plt.close(fig)


def region() -> None:
    # Median release brackets [last-reserved, first-available] (s), from Experiment 4
    # per-region campaigns (done.md 17; results/experiment-4-{,aps1,euw1}-table).
    data = [
        ("us-east-1", 183.8, 229.3),
        ("ap-south-1", 181.5, 226.7),
        ("eu-west-1", 137.7, 183.0),
    ]
    fig, ax = plt.subplots(figsize=(6.0, 3.0))
    xs = range(len(data))
    lowers = [lo for _, lo, _ in data]
    heights = [hi - lo for _, lo, hi in data]
    ax.bar(list(xs), heights, 0.5, bottom=lowers, color=BLUE, alpha=0.85)
    for i, (_, lo, hi) in zip(xs, data):
        ax.plot([i, i], [lo, hi], color="black", lw=1)
        ax.text(i, hi + 4, f"[{lo:.0f}, {hi:.0f}]", ha="center", fontsize=8)
    ax.set_xticks(list(xs))
    ax.set_xticklabels([r for r, _, _ in data])
    ax.set_ylabel("Median release bracket (s)")
    ax.set_ylim(0, 260)
    ax.grid(True, axis="y", ls=":", alpha=0.4)
    fig.tight_layout()
    fig.savefig(RESULTS / "paper-region.png", dpi=150)
    plt.close(fig)


def main() -> int:
    grace_period()
    head_to_head()
    latency()
    region()
    print("wrote paper-grace-period.png, paper-headtohead.png, paper-latency.png, paper-region.png")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
