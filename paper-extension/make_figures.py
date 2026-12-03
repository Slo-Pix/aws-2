import csv, json, math, ast
from pathlib import Path
import numpy as np
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

R = Path(__file__).resolve().parent.parent / "results"
OUT = Path(__file__).resolve().parent / "figs"
plt.rcParams.update({"font.size": 8, "font.family": "serif", "axes.grid": True,
                     "grid.alpha": .3, "figure.dpi": 200})

def rows(p): return list(csv.DictReader(open(p)))
def f(x): return float(x) if x not in ("", None) else None

# ---- E1: S3 owner recreation latency + EB owner eligibility intervals
s3 = rows(R/"e1/s3-20261027-run02/trials.csv")
s3 = [r for r in s3 if r["label"] == "confirmatory" and r["status"] == "success"]
eb = rows(R/"e1/eb-20261027T064926Z/trials.csv")
fig, ax = plt.subplots(1, 2, figsize=(7, 2.6))
regs = ["us-east-1", "ap-south-1", "eu-west-1"]
data = [[f(r["request_origin_completion_s"]) for r in s3 if r["region"] == g] for g in regs]
ax[0].boxplot(data, tick_labels=regs, widths=.5)
for i, d in enumerate(data, 1):
    ax[0].scatter(np.random.default_rng(1).normal(i, .04, len(d)), d, s=6, alpha=.6)
ax[0].set_ylabel("delete request → recreate done (s)")
ax[0].set_title("(a) S3 same-account recreate, n=15/region")
eb_sorted = sorted(eb, key=lambda r: f(r["eligibility_upper_s"]))
for i, r in enumerate(eb_sorted):
    ax[1].plot([f(r["eligibility_lower_s"]), f(r["eligibility_upper_s"])], [i, i], lw=3, color="C1")
ax[1].set_yticks([]); ax[1].set_xlabel("owner eligibility interval (s after termination)")
ax[1].set_title("(b) EB owner recreate, n=10 (interval-censored)")
fig.tight_layout(); fig.savefig(OUT/"e1_owner.pdf"); plt.close(fig)

# ---- E2: deployed EB restoration milestones
e2 = rows(R/"e2/eb-20261027T164400Z/trials.csv")
keys = [("deletion_to_execution_start_s", "workflow start"),
        ("deletion_to_acquisition_s", "CNAME acquired"),
        ("deletion_to_workflow_success_s", "workflow success"),
        ("deletion_to_verified_ready_s", "verified Ready")]
fig, ax = plt.subplots(figsize=(3.4, 2.4))
ax.boxplot([[f(r[k]) for r in e2] for k, _ in keys], tick_labels=[l for _, l in keys], orientation="horizontal", widths=.5)
ax.set_xlabel("seconds since termination request"); ax.set_title("EB restoration, n=15")
fig.tight_layout(); fig.savefig(OUT/"e2_restoration.pdf"); plt.close(fig)

# ---- E3: EB cross-account release bounds + time to content control
e3 = rows(R/"e3/e3-use1-20261028/trials.csv")
e3 = [r for r in e3 if r["status"] == "content_control_verified"]
lo = np.array([f(r["release_lower_bound_s"]) for r in e3]); hi = np.array([f(r["release_upper_bound_s"]) for r in e3])
ctl = np.array([f(r["containment_latency_s"]) for r in e3])
fig, ax = plt.subplots(1, 2, figsize=(7, 2.6))
order = np.argsort(hi)
for i, j in enumerate(order):
    ax[0].plot([lo[j], hi[j]], [i, i], lw=3, color="C3")
ax[0].set_yticks([]); ax[0].set_xlabel("cross-account release interval (s)")
ax[0].set_title(f"(a) EB D_cross, n={len(e3)}")
x = np.sort(hi); ax[1].step(x, np.arange(1, len(x)+1)/len(x), where="post", label="release (upper)")
x = np.sort(ctl); ax[1].step(x, np.arange(1, len(x)+1)/len(x), where="post", label="marker served")
ax[1].set_xlabel("seconds since deletion"); ax[1].set_ylabel("CDF"); ax[1].legend()
ax[1].set_title("(b) release vs. content control")
fig.tight_layout(); fig.savefig(OUT/"e3_takeover.pdf"); plt.close(fig)
mid = (lo+hi)/2
e3stats = dict(n=len(e3), lo_min=lo.min(), hi_max=hi.max(), mid_mean=mid.mean(), mid_p50=float(np.median(mid)),
               hi_p95=float(np.percentile(hi, 95)), ctl_med=float(np.median(ctl)), ctl_max=ctl.max())
json.dump(e3stats, open(OUT/"e3_stats.json", "w"), indent=1)

# ---- E4: live policy race
def wilson(k, n, z=1.96):
    p = k/n; d = 1+z*z/n; c = p+z*z/(2*n); a = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))
    return (c-a)/d, (c+a)/d
pol = ["no_defence", "static_wait", "p95_wait", "immediate", "adaptive"]
live = {"eb": [8, 8, 8, 5, 0], "s3": [0]*5}
fig, ax = plt.subplots(figsize=(3.4, 2.5))
w = .38
for off, svc, c in ((-w/2, "eb", "C3"), (w/2, "s3", "C0")):
    v = live[svc]; ci = [wilson(k, 8) for k in v]; p = np.array(v)/8
    ax.bar(np.arange(5)+off, p, w, label=svc.upper(), color=c,
           yerr=[p-[a for a, _ in ci], [b for _, b in ci]-p], capsize=2)
ax.set_xticks(range(5)); ax.set_xticklabels(["none", "static", "p95", "imm.", "DART"])
ax.set_ylabel("permanent-takeover rate"); ax.set_ylim(0, 1.05); ax.legend(); ax.set_title("Live race, n=8/cell")
fig.tight_layout(); fig.savefig(OUT/"e4_race.pdf"); plt.close(fig)

# ---- E5: simulator vs live
c5 = rows(R/"e5/e5-use1-20261028/comparisons.csv")
fig, ax = plt.subplots(figsize=(3.4, 2.7))
for i, r in enumerate(c5):
    ci = ast.literal_eval(r["live_takeover_wilson95"]); lv = f(r["live_takeover_rate"]); sm = f(r["simulated_takeover_rate"])
    ax.errorbar(sm, lv, yerr=[[lv-ci[0]], [ci[1]-lv]], fmt="o" if r["service"] == "eb" else "s",
                color="C3" if r["service"] == "eb" else "C0", ms=4, capsize=2, alpha=.8)
ax.plot([0, 1], [0, 1], "k--", lw=.6)
ax.set_xlabel("simulated takeover rate"); ax.set_ylabel("live takeover rate (95% Wilson)")
ax.scatter([], [], marker="o", color="C3", label="EB"); ax.scatter([], [], marker="s", color="C0", label="S3"); ax.legend()
fig.tight_layout(); fig.savefig(OUT/"e5_validation.pdf"); plt.close(fig)

# ---- E6: latency breakdown
e6 = [r for r in rows(R/"e6/e6-use1-20261028/trials.csv") if r["is_canary"] == "False" and r["status"] == "valid"]
fig, ax = plt.subplots(1, 2, figsize=(7, 2.6))
for a, svc, lab in ((ax[0], "s3", "(a) S3, n=%d"), (ax[1], "eb", "(b) EB, n=%d")):
    rs = [r for r in e6 if r["service"] == svc]
    st = [("cloudtrail_to_workflow_start_s", "CloudTrail→workflow"), ("first_action_to_accepted_s", "action→accepted"),
          ("accepted_to_verified_ready_s", "accepted→Ready")]
    left = 0
    for k, l in st:
        m = np.median([f(r[k]) for r in rs if f(r[k]) is not None]); a.barh(0, m, left=left, label=f"{l} ({m:.1f}s)"); left += m
    a.set_yticks([]); a.set_xlabel("median seconds after deletion"); a.set_title(lab % len(rs)); a.legend(fontsize=6, loc="upper right")
fig.tight_layout(); fig.savefig(OUT/"e6_latency.pdf"); plt.close(fig)
for svc in ("s3", "eb"):
    rs = [r for r in e6 if r["service"] == svc]
    for k in ("deletion_to_first_action_s", "deletion_to_acquisition_s", "deletion_to_verified_ready_s"):
        v = [f(r[k]) for r in rs]; print(svc, k, len(v), np.median(v), np.percentile(v, 95))
print(e3stats)

# ---- E7: post-takeover containment latency (corrected rerun)
e7 = json.load(open(R/"e7/e7-use1-20261119-rerun-20261119T062528Z/stage-latencies.json"))
cells = [("eb-takeover-event", "EB event"), ("eb-takeover-sweep", "EB sweep"),
         ("s3-takeover-event", "S3 event"), ("s3-takeover-sweep", "S3 sweep")]
stages = [("activation_to_decision_start_s", "decision start", "C7"),
          ("activation_to_first_cessation_s", "first cessation", "C1"),
          ("activation_to_sustained_cessation_s", "sustained cessation", "C3")]
fig, ax = plt.subplots(figsize=(3.4, 2.6))
h = .26
for j, (k, lab, c) in enumerate(stages):
    for i, (cell, _) in enumerate(cells):
        s = e7[cell][k]
        y = i + (j - 1) * h
        ax.barh(y, s["p50"], h, color=c, label=lab if i == 0 else None)
        ax.plot([s["p50"], s["p95"]], [y, y], color="k", lw=.7)
ax.set_yticks(range(len(cells)))
ax.set_yticklabels([f"{l} (n={e7[c]['activation_to_sustained_cessation_s']['n']})" for c, l in cells])
ax.invert_yaxis(); ax.set_xlabel("s after activation (bar p50, line to p95)")
ax.legend(fontsize=6, loc="lower center", bbox_to_anchor=(.42, 1.0), ncol=3,
          frameon=False, handlelength=1, columnspacing=.8)
fig.tight_layout(); fig.savefig(OUT/"e7_containment.pdf"); plt.close(fig)
