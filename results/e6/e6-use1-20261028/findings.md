# E6 findings - latency breakdown of the deployed responder

Campaign `e6-use1-20261028` (2026-10-29), owner account 063693212554, us-east-1,
one account, against the isolated `team-e6` deployment. Covers B7 / RQ2. This is
a latency MEASUREMENT; it makes no policy-superiority or containment claim.


> **Correction (2026-12-03).** The acquisition stage originally came from Lambda log
> lines, and for 8 of 18 EB trials (eb-006, 007, 009, 010, 013, 014, 015, 017) the
> matched line belonged to a concurrent invocation (stored 4.75-24.79 s). Acquisition
> is now the completion of the last successful `Reclaim` task in each trial's own
> Step Functions history (`correct_acquisition.py`; uncorrected data kept in
> `trials.pre-correction.csv`). EB deletion->acquisition changed from
> 4.75 / 250.32 / 274.05 / 274.80 s to 246.90 / 264.58 / 274.05 / 274.82 s
> (min / p50 / p95 / max); S3 moved by at most 0.05 s. The tables below and
> `summary.json` are regenerated; no other stage changed.

## Definition of E (t0) and the stages

`E` (t0) is the owner's delete API request start, measured on the runner (one
host, UTC + monotonic). All "deletion-to-X" figures are from that t0. Workflow
start, handler entry and action-ready are reported separately, never conflated.

Per-stage latency, seconds, with each stage's count of COMPLETE observations
(n). Confirmatory trials only (canaries excluded); every reported trial is
`valid` (see accounting).

### S3 (n=18 valid)

| stage | n | min | p50 | p95 | max |
| --- | --- | --- | --- | --- | --- |
| delete_api | 18 | 0.51 | 0.54 | 0.59 | 0.59 |
| delete -> CloudTrail eventTime | 18 | -1.08 | -0.70 | -0.16 | -0.10 |
| CloudTrail -> workflow start | 18 | 4.92 | 8.11 | 10.17 | 11.75 |
| first reclaim action -> accepted | 18 | 0.53 | 0.56 | 1.11 | 1.14 |
| accepted -> verified ready | 18 | 19.10 | 24.29 | 35.92 | 37.57 |
| **deletion -> first action** | 18 | 4.81 | **7.55** | 9.79 | 11.10 |
| **deletion -> acquisition** | 18 | 5.36 | **8.19** | 10.33 | 11.66 |
| **deletion -> verified ready** | 18 | 27.60 | **33.08** | 45.12 | 46.72 |

### EB (n=18 valid)

| stage | n | min | p50 | p95 | max |
| --- | --- | --- | --- | --- | --- |
| delete_api | 18 | 0.42 | 0.47 | 0.50 | 0.50 |
| delete -> CloudTrail eventTime | 18 | -0.99 | -0.50 | -0.17 | -0.10 |
| CloudTrail -> workflow start | 18 | 3.46 | 21.54 | 30.22 | 31.15 |
| first reclaim action -> accepted | 18 | 243.24 | 243.50 | 243.93 | 244.14 |
| accepted -> verified ready | 18 | 36.57 | 128.91 | 156.11 | 156.95 |
| **deletion -> first action** | 18 | 3.55 | **21.16** | 29.99 | 31.18 |
| **deletion -> acquisition** | 18 | 246.90 | **264.58** | 274.05 | 274.82 |
| **deletion -> verified ready** | 18 | 306.23 | **389.87** | 417.86 | 428.51 |

## What the measurements establish

- **Reactive latency (deletion -> first reclaim action)** is the responder's
  genuine reaction speed and is dominated by CloudTrail->EventBridge->Step
  Functions ingestion: **S3 p50 7.55 s, EB p50 21.16 s** (EB's ~21 s matches the
  ~17-21 s event-ingestion latency seen in E2/E4). The reclaim Lambda is invoked
  and the first reclaim API call is issued within this window.
- **Acquisition and verified-ready are bounded by physics, not responder speed.**
  S3: the owner recreates the bucket almost immediately (accepted p50 8.19 s,
  usable p50 33.08 s). EB: the CNAME does not free until the terminating
  environment releases it (~195-211 s, E3/E4 D_cross/D_owner), so no one can
  acquire before then; the responder, polling, re-creates one poll after release
  (acquisition p50 264.58 s with this run's 240 s delta; every trial needed
  exactly two attempts) and the new environment reaches Ready ~129 s later (verified-ready p50 389.87 s).

## Safety margin vs D_cross (cross-campaign comparison; interval-aware)

Compared against E4's D_cross (the cross-account re-registration delay). Positive
margin = the responder acted before the cross-account window. These are
cross-campaign comparisons, not a single-experiment guarantee.

- **S3**: D_cross is a right-censored **lower bound** (>= 3600 s; 310/310
  OperationAborted over 1 h). Deletion->first-action p50 7.55 s gives a margin of
  **>= 3592 s** (a lower bound; never an exact delay, never a population
  guarantee).
- **EB**: D_cross midpoint 162.54 s (p95 195.73 s). Deletion->first-action p50
  21.16 s gives a margin of **~141 s** (vs mean) to **~175 s** (vs p95): the
  responder is attempting reclaim well within the exposure window. Acquisition
  (250 s) is *later* than D_cross only because the CNAME cannot be re-registered
  by anyone until it releases (~195 s); this is a property of EB release timing,
  not responder slowness, and is not presented as a takeover margin.

## Route 53

**Not applicable.** The preventive reclaim recreates the resource under the same
name and makes no DNS change, so there is no Route 53 submission or INSYNC stage
on this remediation path. No synthetic DNS change was introduced. A DNS-timing
experiment, if the proposal needs one, is separate work and is not part of E6.

## Limitations (stated, not hidden)

- **CloudTrail eventTime has 1-second granularity**, so `delete -> CloudTrail`
  is reported as a small negative (p50 -0.5 to -0.7 s): the truncated eventTime
  can precede the runner's sub-second delete timestamp. These values are
  **flagged, not clamped** (`durations_s.negative_or_unordered`), and bracket the
  true value within +/-1 s.
- **Lambda handler-entry stages are low-confidence** and are excluded from the
  headline. The reclaim Lambda is shared and runs concurrently (parallelism 4),
  so a `START RequestId` line matched from its shared log group can belong to
  another trial or to the `plan` invocation; `workflow_start -> handler_entry`
  consequently shows cross-trial contamination (negative values). The reliable
  stages come from per-execution Step Functions history, the Step Functions input
  (EB CloudTrail eventTime/eventID), CloudTrail lookup, and external Ready polling.
- **EB deletion->acquisition is config-dependent**: the 240 s poll delta (chosen
  to bound Step Functions transitions) means the responder acquires at the first
  poll after release, not at the earliest physically possible instant. The
  reactive-latency and verified-ready figures are not affected.
- **Scope**: one region, one account, n=18 per service, deployed responder.

## Trial accounting

- Confirmatory: **S3 18 valid / 0 censored / 0 invalid / 0 stale-correlation**;
  **EB 18 valid / 0 censored / 0 invalid / 0 stale-correlation**. All 36 reported
  trials are valid.
- **Below the 30/service target**: the confirmatory sample was sized to the
  operator's strict free-tier constraint (Step Functions state-transition
  allowance). This is a documented, operator-imposed deviation, not a measurement
  failure.
- Canaries (excluded): `eb-canary` valid; `s3-canary` recorded as a
  stale-correlation artifact (it reused a prior smoke-run name, and the old code
  matched a stale same-name execution). This exposed and fixed a correlation bug:
  `_find_execution` now matches only executions started at/after the trial's t0
  (regression tests in `tests/test_e6_live.py`); `analyze.py` additionally
  excludes any trial whose first action precedes its deletion. Confirmatory
  trials use unique names and were unaffected (0 stale-correlation).
- An earlier `--smoke` run (2 canaries) validated both paths; its executions are
  retained. The CloudTrail trail's cold start (~16 min) censored that smoke S3
  canary only; once warm, all confirmatory trials fired within seconds.

## Free-tier outcome (honest)

The confirmatory sample was sized to stay under 4000 Step Functions transitions,
but the live budget guard tracked only each trial's observed reclaim execution
and undercounted the per-trial **cleanup NoAction** executions (the disarmed
teardown delete routes to NoAction: 40 such executions, ~200 transitions). The
authoritative reconciliation (all 79 team-e6 executions) is **572 transitions ->
total 4007/4000**, i.e. the free-tier line was **crossed by 7 transitions**.
Financial impact: **~$0.0002** ($0.025 / 1000 transitions); the allowance resets
at month start. The strict-free-tier goal was therefore missed by a hair; the
sizing shortfall is documented here and in `summary.json -> free_tier`.

## Cleanup

Post-final-trial, read-only residual verification
(`cleanup-inventory-final.json`, raw under `cleanup-evidence/`) after
`terraform destroy`: **zero team-e6 residuals** in the owner account across EB
environments/applications, EC2, S3, Lambda, DynamoDB, Step Functions,
EventBridge, IAM roles, and log groups (`fully_clean: true`). The CloudTrail
trail-logs bucket (`coll-trail-logs-...-team-e6`, outside the team-e6 prefix) and
the `team-e6-trail` were separately confirmed destroyed. Each confirmatory trial
also cleaned up its own resources (0 live environments/buckets at close).

## Reproducibility

`python results/e6/e6-use1-20261028/analyze.py` regenerates `summary.json` from
`trials.csv` and `budget-reconciliation.json`, with source revision, git HEAD and
input SHA-256 hashes in `summary.json -> provenance`. The live runner is
`run_e6.py`; the deployed variant is `statemachine-e6.asl.json`; stage-extraction
logic is unit-tested in `tests/test_e6_stages.py` and correlation in
`tests/test_e6_live.py`.
