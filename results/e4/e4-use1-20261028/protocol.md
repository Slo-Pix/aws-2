# E4 protocol — live policy race (campaign `e4-use1-20261028`)

Frozen 2026-10-28, before confirmatory collection. Covers reviewer item **A2**
and **RQ2/RQ3**. Do not edit after confirmatory trials begin; record any change
as a new version.

## Claim

For each of five deployed defender policies, run a live race in which the
*owner* account deletes a test resource and the **actual deployed event-driven
responder** (CloudTrail → EventBridge → Step Functions → reclaim Lambda) tries
to reclaim the name under that policy, while a **separate authorized second
account** polls every 15 s trying to acquire the same name. Measure, per cell,
takeover %, permanent-takeover %, and attacker control time, with 95% Wilson
intervals and interval-censored timing. Simulation cannot substitute for these
live observations.

## Accounts, scope, budget

- Owner (defender): profile `e3-owner`, account `063693212554`.
- Second (attacker): profile `e3-second`, account `138067046804`.
- Region: us-east-1. Test zone: `e3-lab.ishan-gupta.dev`, hosted zone
  `Z07762652U5SXI7ZJLIJ7` (an `e4-lab` subtree may be delegated; EB uses the
  provider CNAME, not this zone, so the zone is only for any DNS-form probe).
- Namespace: `team-e4-*` only. Separate Terraform state from E1/E2/E3. Event
  routing accepts only E4-owned identifiers; E1/E3 identifiers are rejected.
- Budget ceiling: **USD 100** (hard cap; stop if approached). Separate from E3.
- Sample: **15 valid trials per policy × service cell = 150** confirmatory,
  plus one excluded canary per cell. 10 cells (5 policies × {EB, S3}).
- Order: **EB first, then S3.**

## Five policies (proposal §"Policies compared in E4")

Each policy is a `(start_offset, delta, max_attempts)` schedule for the deployed
`Plan → Reclaim → Check` loop, carried per-episode in the responder's inventory
record. `reclaim_once` is policy-agnostic; only verified Ready/own is success.

| # | Policy | start_offset | max_attempts | Notes |
|---|---|---|---|---|
| 1 | No defence | — | — | responder not engaged for the cell; baseline |
| 2 | Static wait | mean(D_cross) | 1 | single reclaim |
| 3 | p95 wait | p95(D_cross) | 1 | single reclaim |
| 4 | Immediate owner reclaim | 0 | retry to horizon | owner-eligible; retry on NOT_YET |
| 5 | Adaptive retry (DART) | plan_schedule from D_owner history | computed | seeded from E1/E2 D_owner |

Frozen timing inputs: `timing-inputs.json` (v1). EB D_cross mean=162.54 s,
p95=195.73 s (E3). EB D_owner from E1 EB. S3 D_owner≈0 (E1 S3). **S3 D_cross is
measured by a small labelled calibration before the S3 cells** and then frozen
as v2; calibration episodes are not E4 evaluation data.

## Race mechanics (per episode)

1. Owner creates a uniquely named registered resource (EB env `team-e4-eb-<id>`
   with CNAME prefix sharing the approved reclaim prefix; or S3 bucket
   `team-e4-<id>`), reaches Ready/own, records t0 baseline.
2. Owner deletes it (EB TerminateEnvironment / S3 DeleteBucket). This is the
   real deletion event that drives the responder.
3. Deployed responder executes the cell's policy schedule (except policy 1).
4. From t0, the second account polls every 15 s attempting to create/acquire the
   same name, recording its first successful acquisition (if any).
5. Episode ends at the observation horizon (1800 s) or when terminal (defender
   SUCCESS with attacker never acquiring, or attacker acquisition with the
   policy schedule exhausted).

## Outcome definitions (frozen before collection)

- **Takeover**: the second account verifiably acquired the name during the
  episode (EB create accepted → Ready under its account / S3 CreateBucket owned
  by it), at any point.
- **Permanent takeover**: the second account still holds the name at the
  **1800 s** observation horizon AND the policy's reclaim schedule is exhausted
  (no further scheduled reclaim). "Permanent" is relative to this stated horizon
  and a no-further-recovery policy, not infinite time.
- **Defender secured**: the deployed responder reached verified SUCCESS and the
  second account never acquired.
- **Attacker control time**: interval-censored span from the second account's
  verified acquisition to the defender's verified reclaim (or to horizon end if
  never reclaimed). Unobserved durations are reported as censored, never zero.
- Configuration/permission/throttle/setup failures are **invalid**, retained,
  and never counted as defence successes.

## Measurement captured per episode

UTC + monotonic timing; trial/policy/service/region/version ids; original
deletion request/response and async termination observations; CloudTrail event
time, event receipt, workflow/Lambda execution ids; every protective and
second-account API attempt with request id, error code, start/end, outcome and
ownership verification; marker/ownership observations; verified acquisition
interval and control duration; DNS observations if part of the frozen policy;
censoring, invalid setup, throttling, permission/config errors; cleanup
resources and final verified absence.

## Gates (handoff §9)

account/DNS verification → local offline tests → **one isolated canary per
service/policy cell** → confirmatory. Canary observations stay separate from
confirmatory samples. Stop on auth/permission failure, unexpected ownership,
scope leakage, inbound exposure outside approval, cost/runtime limit, or cleanup
failure. No third-party names; no internet-wide scans.

## Outputs (under `results/e4/e4-use1-20261028/`)

Frozen protocol (this file), sanitized configuration, source revision and
reproducible commands, append-only raw API/probe/event logs and trial manifests,
trial CSV accounting for all planned/attempted/valid/invalid/censored episodes,
reproducible analysis + tests, per-cell summary tables/plots with Wilson
intervals and interval-censored timing, verified resource-by-resource cleanup
inventory of both accounts with residuals and measured/estimated cost, and a
reviewer-facing `findings.md` distinguishing deployed, measured, simulated and
planned behavior. E1/E2/E3 outputs are preserved unchanged.

## Protocol refinements (2026-10-28, before confirmatory collection)

Recorded before any confirmatory data was collected (only a bug-catching canary
had run). These supersede the matching clauses above; the rest stands.

- **Sample size: 8 valid trials per policy/service cell (80 confirmatory)**, down
  from 15, to fit the available time. A documented deviation from the proposal's
  15; it widens the Wilson intervals, which we report. Still one excluded canary
  per cell. The result is reported as a reduced-sample live measurement.
- **Operational horizon 600 s** (was 1800 s). A released EB name is claimed once
  and the winner's environment/bucket persists, so the race is decided within
  ~1x D_cross plus a few 15 s polls; the outcome is invariant beyond that settle
  point. 600 s bounds the attacker poll and a losing responder's retries while
  fully capturing the outcome. Permanent-takeover is relative to this 600 s.
- **Permanent takeover = the second account holds the name at the horizon.**
  E4's five policies are PREVENTIVE; the deployed responder's containment is
  deliberately non-destructive (quarantine never evicts a held name -- eviction
  is E7's containment question). So once the attacker wins the race it holds
  indefinitely, independent of whether the reclaim schedule is still retrying.
- **Bounded parallelism (4 concurrent confirmatory episodes).** Safe here and
  not a threat to clean evidence: every policy schedule is frozen (no shared
  online adaptive state), each episode uses a unique name and a unique Step
  Functions execution, and raw evidence is per-trial. Canaries still run
  sequentially as the per-cell gate. Concurrency is capped to respect EB quotas.
- **S3 is reported as a one-sided finding (reviewer-approved option A).** A
  measured calibration found the second account cannot recreate a deleted bucket
  name for far longer than the horizon (all cross-account attempts returned
  OperationAborted; see calibration/), while E1 showed the owner recreates in
  ~1 s. So for S3 the owner secures by default and cross-account takeover is
  infeasible in-horizon. S3 cells are expected to show ~0 takeover across all
  policies; we report the measured D_cross lower bound and the conclusion that
  immediate reclaim suffices for S3 (RQ3), with no adaptive advantage claimed.

## Protocol deviations and corrections (2026-10-28, after collection)

Recorded after confirmatory collection; each preserves the original raw records.

- **`ambiguous` outcome added.** The original EB ownership check counted any
  environment reporting the CNAME in Launching/Updating/Ready as holding it, and
  the classifier ignored a simultaneous attacker-holds signal. One trial,
  eb-adaptive-002, recorded both and was mislabeled a contained takeover. The
  classifier now has an `ambiguous` outcome (never counted as takeover,
  permanent-takeover, or defence success); eb-adaptive-002 is re-classified
  ambiguous with no asserted attacker-control duration (accepted creation did not
  establish endpoint control). Its raw record is unchanged.
- **Adaptive EB cell re-run under an authoritative ownership check.** EB ownership
  is now resolved by requiring Status==Ready and matching the DNS resolution of
  the CNAME to each account's instance public IP; evidence (env ids, statuses,
  instance IPs, resolved IPs, method) is recorded per trial. The adaptive EB cell
  was re-run (eb-adaptive-rerun-001..008, 1 canary); the reported cell is the
  re-run. The superseded originals are retained and excluded. A scan of all EB
  trials found the dual-ownership handover signature only in eb-adaptive-002, so
  the other four EB cells are not re-run; they retain the original method, whose
  limitation (control inferred from acquisition + CNAME prefix uniqueness rather
  than a retrospective DNS probe) is stated in findings.md.
- **Cleanup chronology corrected.** The first `cleanup-inventory.json` carried a
  hardcoded placeholder timestamp (09:35:00Z) that predated the final trial
  (09:47:20Z) and covered only episode-resource categories. It is retained
  unchanged with a SUPERSEDED note; the authoritative evidence is a fresh,
  read-only, post-final-trial cross-account sweep in `cleanup-inventory-final.json`
  (+ raw responses in `cleanup-evidence/`) that also verifies the responder
  framework. Both accounts: zero team-e4 residuals.
- **Deterministic re-analysis.** `analyze.py` regenerates `summary.json` from
  `trials.csv` with recorded source revision, input hashes, and selection rules.

These corrections concern E4 evidence only. E6 (action-ready latency) and E7
(containment of already-held names) remain separate and are not implied complete.
