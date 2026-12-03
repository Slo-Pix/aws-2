"""E9 Phase B: analytical timing comparison (no AWS, no live tool measurement).

Compares *modelled* scheduled-scanner tools (AWS dangling-DNS sample, OWASP
Domain Protect) with this framework's *measured* event-driven behaviour, using
only inputs measured in this revision:

  D_cross  cross-account release   EB: E3 brackets (15 trials)
                                   S3: E7 second-account acquisitions with 60 s
                                       polling -> bracket [t - 60, t] (15 trials)
  ours     E6 stage timings, E4 live race outcomes (quoted, not modelled)

Scanner model (see ../comparison.md Section 3, Phase B):
  * the scanner evaluates the record at instants U + k*I (k integer),
    U ~ Unif[0, I] (deletion phase uniform within the period). A fixed scan
    runtime only shifts this phase, so it cancels in steady state. What can
    delay detection is a lag L (stale inventory, scheduler delay): the
    first evaluation that can see the deletion is the first instant >= L.
  * Domain Protect's protective resource lives in a different (security)
    account, so its CreateBucket/CreateEnvironment can only succeed once the
    name is released cross-account, i.e. at or after D_cross.
      R1 (optimistic): it re-attempts at every scan while the record is
         vulnerable -> first attempt time >= D_cross.
      R2 (pessimistic): it attempts once, on first detection only.
    A = protective-action duration after detection (unmeasured; 0 baseline).
  * Attacker polls every p seconds; it acquires at D_cross + V, V ~ Unif[0, p].
    The defender protects iff its successful attempt precedes the attacker's.
  * The AWS sample has no protective action: only "alert before the name is
    claimable", P(first detection < D_cross), is reported.

Everything here is a model output, never a live result. Deterministic: fixed
seed; summary.json regenerates byte-identically.

    python results/e9/phase-b/model.py
"""

from __future__ import annotations

import csv
import hashlib
import json
from pathlib import Path

import numpy as np

HERE = Path(__file__).resolve().parent
RESULTS = HERE.parent.parent
E3 = RESULTS / "e3/e3-use1-20261028/trials.csv"
E6 = RESULTS / "e6/e6-use1-20261028/trials.csv"
E7 = RESULTS / "e7/e7-use1-20261119-rerun-20261119T062528Z/trials.csv"
E4 = RESULTS / "e4/e4-use1-20261028/summary.json"

SEED = 20261121
N = 200_000
BOOTSTRAP = 200
BOOT_N = 20_000
E7_POLL_S = 60.0  # E7 second-account polling interval (E7 findings)

# Scanner schedules (seconds): DP production example 10 min (D6), both tools
# at 1 h (AWS minimum, A2) and 24 h (both defaults, A2/D2).
SCHEDULES = {"10min": 600.0, "1h": 3600.0, "24h": 86400.0}
TOOL_SCHEDULES = {"aws_sample": ["1h", "24h"], "domain_protect": ["10min", "1h", "24h"]}
ATTACKER_POLL_S = {"15s_E4": 15.0, "20s_E3": 20.0, "60s_E7": 60.0}
DETECT_LAG_S = [0.0, 60.0, 300.0]  # L: unmeasured; 0 favours the scanner
ACTION_S = [0.0, 60.0]  # A: unmeasured; 0 favours Domain Protect
MISSED_EVENT = [0.0, 0.01, 0.05]  # our sensitivity: deletion event never delivered


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def rows(path: Path) -> list[dict]:
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def load_dcross() -> dict[str, np.ndarray]:
    """Per-trial (lower, upper) release brackets, seconds after deletion."""
    eb = [
        (float(r["release_lower_bound_s"]), float(r["release_upper_bound_s"]))
        for r in rows(E3)
        if not r["trial_id"].startswith("canary") and r["release_upper_bound_s"]
    ]
    s3 = [
        (float(r["acquisition_offset_s"]) - E7_POLL_S, float(r["acquisition_offset_s"]))
        for r in rows(E7)
        if r["service"] == "s3"
        and r["scenario"] != "benign_control"
        and not r["trial_id"].startswith("canary")
        and r["acquisition_offset_s"]
    ]
    assert len(eb) == 15 and len(s3) == 15, (len(eb), len(s3))
    return {"eb": np.array(eb), "s3": np.array(s3)}


def sample_dcross(br: np.ndarray, rng: np.random.Generator, n: int, mode: str) -> np.ndarray:
    pick = br[rng.integers(0, len(br), n)]
    if mode == "uniform":
        return rng.uniform(pick[:, 0], pick[:, 1])
    if mode == "lower":
        return pick[:, 0]
    if mode == "upper":
        return pick[:, 1]
    return pick.mean(axis=1)  # midpoint


def first_grid_at_or_after(t: np.ndarray, u: np.ndarray, interval: float) -> np.ndarray:
    """First evaluation instant u + k*I (k integer) that is >= t (t >= 0, u in [0, I])."""
    k = np.maximum(0.0, np.ceil((t - u) / interval))
    return u + k * interval


def race(d: np.ndarray, rng: np.random.Generator, interval: float, lag: float, a: float,
         poll: float, retry: str) -> dict[str, np.ndarray]:
    """A protective CreateBucket/CreateEnvironment started at time t succeeds iff
    t >= D_cross; the resource is then held at t + A. The attacker holds it at
    D_cross + V. Domain Protect protects iff t + A < D_cross + V."""
    n = len(d)
    u = rng.uniform(0.0, interval, n)
    v = rng.uniform(0.0, poll, n)
    detect = first_grid_at_or_after(np.full(n, lag), u, interval)
    if retry == "R1":
        start = first_grid_at_or_after(np.maximum(d, lag), u, interval)
        ok = start + a < d + v
    else:  # R2: single attempt on first detection
        start = detect
        ok = (start >= d) & (start + a < d + v)
    return {"protected": ok, "detect": detect, "attempt": start + a, "alert_before": detect < d}


def q(x: np.ndarray) -> dict[str, float]:
    return {"p50": float(np.percentile(x, 50)), "p95": float(np.percentile(x, 95))}


def boot_ci(br: np.ndarray, interval: float, poll: float, retry: str, seed: int) -> list[float]:
    """Input-sampling uncertainty: resample the 15 trials, recompute P(protect)."""
    rng = np.random.default_rng(seed)
    vals = []
    for _ in range(BOOTSTRAP):
        b = br[rng.integers(0, len(br), len(br))]
        d = sample_dcross(b, rng, BOOT_N, "uniform")
        vals.append(race(d, rng, interval, 0.0, 0.0, poll, retry)["protected"].mean())
    return [float(np.percentile(vals, 2.5)), float(np.percentile(vals, 97.5))]


def ours() -> dict:
    """Measured, not modelled: E6 timings and E4 live outcomes."""
    e6 = [r for r in rows(E6) if r["is_canary"] == "False" and r["status"] == "valid"]
    out = {}
    for svc in ("s3", "eb"):
        rs = [r for r in e6 if r["service"] == svc]
        out[svc] = {
            "n_e6": len(rs),
            "deletion_to_first_action_s": q(np.array([float(r["deletion_to_first_action_s"]) for r in rs])),
            "deletion_to_acquisition_s": q(np.array([float(r["deletion_to_acquisition_s"]) for r in rs])),
        }
    e4 = json.loads(E4.read_text(encoding="utf-8"))
    out["e4_live_reference"] = "results/e4/e4-use1-20261028/summary.json"
    out["e4_live_takeovers"] = {
        f"{c['service']}-{c['policy']}": f"{c['takeover']}/{c['valid']}"
        for c in _cells(e4)
    }
    out["missed_event_sensitivity"] = {
        f"{m:.2f}": "P(protect) <= (1 - m) x live rate; a missed deletion event is never retried "
        "(no discovery): the record stays unprotected"
        for m in MISSED_EVENT
    }
    return out


def _cells(e4: dict) -> list[dict]:
    """Cells are keyed ``e4-<service>-<policy>-<region>``."""
    cells = []
    for key, c in sorted(e4["cells"].items()):
        _, service, rest = key.split("-", 2)
        policy = rest.rsplit("-", 3)[0]  # strip "-us-east-1"
        cells.append({"service": service, "policy": policy,
                      "takeover": c["takeover"], "valid": c["valid"]})
    return cells


def run() -> dict:
    rng = np.random.default_rng(SEED)
    dc = load_dcross()
    summary: dict = {
        "status": "MODEL OUTPUT - analytical comparison, not a live measurement",
        "seed": SEED, "n": N, "bootstrap": {"replicates": BOOTSTRAP, "n_each": BOOT_N},
        "inputs": {
            "dcross_eb": "E3 release brackets (15 trials)",
            "dcross_s3": f"E7 second-account acquisition offset t, bracket [t-{E7_POLL_S:.0f}, t] (15 trials)",
            "dcross_bracket_ranges_s": {
                k: [float(v[:, 0].min()), float(v[:, 1].max())] for k, v in dc.items()
            },
            "sha256": {p.relative_to(RESULTS).as_posix(): sha256(p) for p in (E3, E6, E7, E4)},
        },
        "assumptions": {
            "scan_phase": "deletion uniform within the scan period",
            "detection_lag_L_s": DETECT_LAG_S, "action_A_s": ACTION_S,
            "attacker_poll_s": ATTACKER_POLL_S,
            "retry": {"R1": "attempt at every scan (optimistic)",
                      "R2": "single attempt on first detection (pessimistic)"},
            "domain_protect_eligibility": "D_cross (protective resource in a separate security account)",
        },
        "ours_measured": ours(),
        "aws_sample": {}, "domain_protect": {}, "sensitivity": {},
    }
    for svc, br in dc.items():
        d = sample_dcross(br, rng, N, "uniform")
        for tool, names in TOOL_SCHEDULES.items():
            for name in names:
                interval = SCHEDULES[name]
                base = race(d, rng, interval, 0.0, 0.0, 15.0, "R1")
                cell = {
                    "detection_s": q(base["detect"]),
                    "P_alert_before_claimable": float(base["alert_before"].mean()),
                }
                if tool == "domain_protect":
                    cell["protection_time_no_attacker_R1_s"] = q(base["attempt"])
                    cell["P_protect_vs_attacker"] = {}
                    for pname, poll in ATTACKER_POLL_S.items():
                        for retry in ("R1", "R2"):
                            r = race(d, rng, interval, 0.0, 0.0, poll, retry)
                            cell["P_protect_vs_attacker"][f"{pname}_{retry}"] = float(r["protected"].mean())
                    cell["P_protect_15s_R1_bootstrap95"] = boot_ci(
                        br, interval, 15.0, "R1", SEED + hash_name(svc, name))
                else:
                    cell["protection"] = "not applicable: detection and alerting only (A1)"
                summary[tool].setdefault(svc, {})[name] = cell
        # sensitivity for Domain Protect at its production example (10 min), attacker 15 s
        sens = {}
        for lag in DETECT_LAG_S:
            for a in ACTION_S:
                for mode in ("uniform", "lower", "upper", "midpoint"):
                    dd = sample_dcross(br, rng, N, mode)
                    sens[f"L{lag:.0f}_A{a:.0f}_{mode}"] = float(
                        race(dd, rng, 600.0, lag, a, 15.0, "R1")["protected"].mean())
        summary["sensitivity"][svc] = {"domain_protect_10min_attacker15s_R1": sens}
    return summary


def hash_name(*parts: str) -> int:
    return int(hashlib.sha256("|".join(parts).encode()).hexdigest()[:8], 16)


def _round(x):
    if isinstance(x, float):
        return round(x, 4)
    if isinstance(x, dict):
        return {k: _round(v) for k, v in x.items()}
    if isinstance(x, list):
        return [_round(v) for v in x]
    return x


def _pct(x: float) -> str:
    return "<0.01%" if 0 < x < 1e-4 else f"{100 * x:.2f}%"


def table(sm: dict) -> str:
    """Paper-ready markdown, generated from summary.json values only."""
    o = sm["ours_measured"]
    lines = [
        "# E9 Phase B: analytical timing comparison (MODEL OUTPUT)",
        "",
        "Generated by `model.py` from `summary.json`. Scanner rows are model outputs",
        "under the stated assumptions; rows marked *measured* quote E4/E6. Not a live",
        "head-to-head. Attacker polls every 15 s (E4) unless stated; no detection lag",
        "or action time (both favour the scanner tools).",
        "",
        "| Service | System | Schedule | Detection p50 / p95 (s) | P(alert before name is claimable) | P(protected) vs attacker, R1 [95% bootstrap] | R2 |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    for svc in ("s3", "eb"):
        m = o[svc]
        fa, ac = m["deletion_to_first_action_s"], m["deletion_to_acquisition_s"]
        live = {k: v for k, v in o["e4_live_takeovers"].items() if k.startswith(svc)}
        lines.append(
            f"| {svc.upper()} | **This framework (measured)** | event-driven | "
            f"first action {fa['p50']:.1f} / {fa['p95']:.1f}; acquisition {ac['p50']:.1f} / {ac['p95']:.1f} (E6) | "
            f"n/a | live E4 takeovers: "
            + ", ".join(f"{k.split('-', 1)[1]} {v}" for k, v in sorted(live.items()))
            + " | - |")
        for tool, label in (("aws_sample", "AWS sample"), ("domain_protect", "Domain Protect")):
            for sch, c in sm[tool][svc].items():
                det = c["detection_s"]
                if "P_protect_vs_attacker" in c:
                    pp, ci = c["P_protect_vs_attacker"], c["P_protect_15s_R1_bootstrap95"]
                    prot = f"{_pct(pp['15s_E4_R1'])} [{_pct(ci[0])}-{_pct(ci[1])}]"
                    r2 = _pct(pp["15s_E4_R2"])
                else:
                    prot, r2 = "n/a (detection only)", "-"
                lines.append(
                    f"| {svc.upper()} | {label} (model) | {sch} | {det['p50']:.0f} / {det['p95']:.0f} | "
                    f"{_pct(c['P_alert_before_claimable'])} | {prot} | {r2} |")
    lines += [
        "",
        "R1: Domain Protect re-attempts at every scan (optimistic). R2: one attempt on",
        "first detection (pessimistic). Domain Protect is modelled with cross-account",
        "eligibility (security-account design, D3); attacker polling 20 s / 60 s and",
        "detection-lag / action-time sensitivity are in `summary.json`.",
        "",
    ]
    return "\n".join(lines)


def main() -> None:
    summary = _round(run())
    (HERE / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (HERE / "table.md").write_text(table(summary), encoding="utf-8")
    print((HERE / "table.md").read_text(encoding="utf-8"))


if __name__ == "__main__":
    main()
