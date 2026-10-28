# E6: Latency breakdown

Status: **complete** (campaign `e6-use1-20261028`, 2026-10-29). Covers B7 / RQ2.
Measures the DEPLOYED responder's per-stage latency from resource deletion to
verified reclaim, on ONE authorized owner account (063693212554, us-east-1). No
attacker account is involved.

Headline (confirmatory, n=18/service, all valid): responder **reactive latency**
(deletion -> first reclaim action) **S3 p50 7.6 s, EB p50 21.2 s**; verified-ready
S3 p50 33.1 s, EB p50 389.9 s. Full min/p50/p95/max stage tables, accounting,
safety margins and limitations in [summary.json](e6-use1-20261028/summary.json)
and [findings.md](e6-use1-20261028/findings.md). Free-tier note: the run crossed
the Step Functions free allowance by **7 transitions** (~$0.0002) due to a budget
undercount of cleanup executions; documented in findings and `summary.json`.

## Scope and key design choices

- **Isolated `team-e6` deployment** (separate Terraform state, resource names and
  CloudTrail trail), using the E6 state-machine variant
  [`statemachine-e6.asl.json`](../../Subdomain-Takeover-in-AWS/framework/statemachine-e6.asl.json),
  which stops the EB reclaim at **creation-accepted**; the runner measures
  verified-Ready externally. This keeps Step Functions state transitions inside
  the **free-tier allowance** (the binding constraint this run was sized to).
- **Free-tier-constrained sample.** The confirmatory sample is sized from
  canary-measured transitions so the worst case never crosses 3960/4000
  transitions. This puts it **below the 30/service target** — a documented,
  operator-imposed deviation (see protocol/findings), not a measurement failure.
- **Route 53 is not applicable**: the preventive reclaim recreates the resource
  under the same name and makes no DNS change, so there is no INSYNC stage. No
  synthetic DNS change is introduced.

## Artifacts (`e6-use1-20261028/`)

| File | Contents |
| --- | --- |
| [protocol.md](e6-use1-20261028/protocol.md) | Frozen protocol: stages, clocks, outcomes, gates, budget guard |
| [configuration.json](e6-use1-20261028/configuration.json) | Account/region, schedules, free-tier guard params |
| [run_e6.py](e6-use1-20261028/run_e6.py) | Live runner: canary gate + free-tier-guarded confirmatory |
| [analyze.py](e6-use1-20261028/analyze.py) | Deterministic regenerator of summary.json from trials.csv |
| [trials.csv](e6-use1-20261028/trials.csv) | Per-trial stages, durations, transitions, correlation ids |
| [summary.json](e6-use1-20261028/summary.json) | Per-stage min/p50/p95/max with counts, margins, provenance |
| [findings.md](e6-use1-20261028/findings.md) | Reviewer-facing results, limitations, accounting |
| [raw/](e6-use1-20261028/raw/) | Per-trial sfn-history.json, cloudtrail.json, lambda-logs.json, result.json |
| [deployment/](e6-use1-20261028/deployment/) | Isolated team-e6 Terraform (framework module, E6 ASL variant) |
| cleanup-inventory-final.json + cleanup-evidence/ | Post-final-trial read-only residual verification (added at close) |

The pure stage-extraction and summary logic is unit-tested in
[`tests/test_e6_stages.py`](../../Subdomain-Takeover-in-AWS/code/tests/test_e6_stages.py)
(`exposure_sim/e6_stages.py`). E6 is a latency measurement only — it makes no
policy-superiority or post-takeover-containment claim (those are E4 / E7).
