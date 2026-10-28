# E6 protocol - latency breakdown of the deployed responder (frozen)

Campaign `e6-use1-20261028`. Covers B7 / RQ2. Measures the DEPLOYED responder's
per-stage latency from resource deletion to verified reclaim, on ONE authorized
owner account. No attacker account is involved.

## Account, region, scope

- Owner/defender account **063693212554**, profile `e3-owner`, region **us-east-1**.
- Isolated namespace **team-e6** (separate Terraform state, resource names, and
  CloudTrail trail from E1-E5). The E6 stack is the framework module with
  `statemachine_definition_file = statemachine-e6.asl.json`.
- Resources per trial: one SingleInstance EB environment (t3.micro, no ingress)
  or one empty S3 bucket, both named `team-e6-eb-<trial>` / `team-e6-s3-<trial>`.
- E1-E5 outputs and unrelated resources are preserved; E6 writes only under
  `results/e6/e6-use1-20261028/`.

## Budget and free-tier guard (binding constraint)

- Spending: well under $1 (t3.micro minutes + Step Functions transitions). No
  attacker infrastructure.
- **Hard constraint chosen by the operator: stay inside the AWS Free Tier Step
  Functions allowance (4000 state transitions/month).** At campaign start 3435
  were already used (E4), leaving ~565. The runner queries current usage, runs
  one excluded canary per service to measure actual transitions, then sizes the
  confirmatory sample so the worst-case total never crosses a 3960 ceiling (40
  margin under 4000). Consequence: the confirmatory sample is **below the 30/service
  target** (a documented, operator-imposed free-tier deviation; see findings).
- Each EB reclaim is ~11 transitions (two attempts: action-ready at t=0, then the
  accepted create after the name releases), each S3 reclaim ~8-11.

## Responder policy / configuration (frozen)

Per-trial policy record registered before deletion (keyed by resource name):

- **EB**: `start_offset_seconds=0` (so the first reclaim attempt measures the true
  earliest action-ready time, not a scheduled delay), `delta_seconds=240`,
  `max_attempts=5`. The E6 state machine stops at the accepted create
  (`AcceptedForE6`); verified-Ready is measured externally by the runner.
- **S3**: `start_offset_seconds=0`, `delta_seconds=20`, `max_attempts=5`. The
  owner recreates the bucket on the first available attempt (`Done`).

The policy record is overwritten with `max_attempts=0` (disarm) before teardown,
so the teardown deletion is not re-reclaimed (the E4-corrected approach).

## Stages measured (UTC epoch unless noted)

1. **Delete API start / response** - runner-side, wall-clock UTC plus a monotonic
   span; this is t0 for the roll-ups.
2. **CloudTrail eventTime + eventID** - EB: copied into the Step Functions input by
   the router (authoritative, immediate). S3: fetched via `cloudtrail:LookupEvents`
   (eventually consistent, bounded; may be null during the trial and backfilled).
3. **EventBridge envelope time** - the event `time` in the Step Functions input
   (`started_at`). Recorded as distinct from (2): it is the envelope time, not the
   CloudTrail eventTime, and not the actual target-receipt time.
4. **Workflow start** - Step Functions `ExecutionStarted` / execution `startDate`.
5. **Lambda handler entry + requestId** - from the reclaim function's CloudWatch
   log `START RequestId:` line (best-effort; may be null).
6. **Action-ready / first reclaim attempt** - the first `Reclaim` state entry and
   its first Lambda `TaskStarted`. This is the responder's earliest reclaim action,
   NOT the workflow start.
7. **Reclaim accepted / verified ready** - EB: create accepted (Lambda
   `CreateEnvironment` response, or the execution output `acquired_at`) is kept
   SEPARATE from verified Ready (runner polls `describe_environments` for the
   placeholder env's `Status==Ready`). S3: the recreated bucket is usable
   immediately (`head_bucket`), so accepted and ready coincide.
8. **Route 53 submission / INSYNC** - **not applicable.** The preventive reclaim
   recreates the resource under the same name and makes NO DNS change, so there is
   no Route 53 stage on this path. No synthetic DNS change is introduced. A
   separate DNS-timing experiment, if the proposal needs one, is defined and
   labelled separately (not part of E6).

### Clock sources and uncertainty

- Runner spans use a monotonic clock; cross-service stages use UTC wall clocks.
- CloudTrail `eventTime` has **1-second** granularity, so any bracket that starts
  or ends on it is read as +/-1 s. Step Functions / Lambda / EventBridge times are
  sub-second. Cross-host comparisons assume AWS-synchronized clocks; residual skew
  is not separately bounded.
- **Negative or out-of-order cross-service durations are reported and flagged,
  never clamped to zero** (`durations_s.negative_or_unordered`). Missing stages are
  `null`, never treated as zero.

## Correlation

Each trial is correlated end to end by: `trial_id`, resource name / environment id,
CloudTrail eventID + (EB) the router-propagated event id, Step Functions execution
ARN, and Lambda requestId. Raw per-stage records (Step Functions history,
CloudTrail lookup, Lambda logs, result) are persisted per trial under `raw/`.

## Outcomes

- **valid**: workflow started, reclaim accepted, and verified-ready all observed.
- **censored**: the workflow or verified-ready did not complete within the horizon
  (workflow 900 s; EB readiness 1200 s). Partial stages are retained.
- **invalid**: the trial raised an error (recorded) or cleanup could not verify
  absence. Retained and excluded from stage summaries.
- **canary**: one excluded gate trial per service; not in the reported summaries.

Each reported stage states its own count of complete observations; a stage is not
presented as n=30 if fewer trials observed it.

## Gates and cleanup

Identity/scope verification -> offline tests -> one canary per service (must be
valid and clean) -> confirmatory under the free-tier guard. Stop on scope leakage,
permission/config error, cleanup failure, or approaching the transition ceiling.
After all trials: `terraform destroy`, then a read-only post-final-trial residual
inventory of both episode resources and the responder framework, with real UTC
start/end and supporting API responses. E6 is complete only when collection,
analysis, accounting and cleanup are verified.

## Analysis

`python results/e6/e6-use1-20261028/analyze.py` regenerates the per-trial table and
`summary.json` (min/p50/p95/max with per-stage counts) from `trials.csv` and the
raw records, plus the deletion-to-first-action / acquisition / verified-ready
roll-ups and the interval-aware safety margin against E4's censored D_cross
(labelled a cross-campaign comparison; S3's D_cross stays a right-censored lower
bound, never an exact delay or a population guarantee). E6 is a latency
measurement only - no policy-superiority or post-takeover-containment claim.
