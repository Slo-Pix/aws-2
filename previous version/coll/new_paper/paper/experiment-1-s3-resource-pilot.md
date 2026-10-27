# Pilot 1: S3 Resource-Only Release Readiness

## Purpose and status

This is a readiness and provider-behavior pilot, not one of the 15-episode main cells. It asks whether a bucket name deleted by the victim account becomes claimable by the controlled-attacker account within a bounded observation horizon. It intentionally excludes DNS so resource-release behavior is established before DNS and remediation latency are added.

The pilot uses only accounts `150572493366` and `065247282231`. It never enumerates names or resources outside those accounts.

## Frozen pilot protocol

| Item | Value |
| --- | --- |
| Resource | One private S3 bucket with a unique `coll-s3-release-` name |
| Region | `us-east-1` |
| Victim action | Create bucket, write inert marker, delete marker, delete bucket |
| Attacker action | Attempt the exact approved bucket name every 60 seconds |
| Observation horizon | 600 seconds after successful victim deletion |
| Success ground truth | Attacker `CreateBucket` succeeds and the attacker marker is retrieved through the S3 API |
| Release observation | Interval from the last failed claim to the first successful claim |
| Censoring | No successful attacker claim by 600 seconds |
| Cleanup | Delete marker and bucket from whichever account owns them |
| DNS/public access | None |
| Conservative cost ceiling | `$0.01 USD` |

The live command requires `--execute`. Without it, the runner prints the complete plan and makes no AWS calls.

## Observed pilot result

Pilot `s3r-use1-p001` completed on 2026-08-02 UTC. The victim deletion API returned successfully, but the controlled attacker did not obtain the bucket name during the bounded window.

| Trial | Region | Probe interval | Horizon | Last failed claim | First successful claim | Outcome | Marker | Cleanup |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `s3r-use1-p001` | `us-east-1` | 60 s | 600 s | 562.132 s | `--` | Right-censored | Not applicable | Complete |

Supporting observations:

- Victim `DeleteBucket` API latency was 0.643 seconds.
- All 10 attacker `CreateBucket` calls failed with `OperationAborted`; each response has an AWS request ID in the raw log.
- The final failed claim occurred 562.132 seconds after the successful victim deletion.
- No attacker marker was written because no attacker claim succeeded.
- The final orphan audit found zero S3 buckets in both controlled accounts and no non-apex Route 53 records.
- The conservative per-pilot cost ceiling was `$0.01 USD`; this is an estimate, not a settled billing measurement.

This result does not reproduce or refute the submitted manuscript's isolated 61/68-minute observations because the pilot horizon was only ten minutes and no DNS endpoint was active. It establishes that the harness, account separation, request-level logging, censoring, and cleanup work, and that provider-side name retention remained active through the final observed probe. One censored episode is not evidence of a ten-minute safe window.

## Completed 15-episode resource-release campaign

The preregistered initial `us-east-1` resource-only campaign ran as 15 concurrent, independent episodes (`s3r-use1-e001` through `s3r-use1-e015`) using unique bucket names. Each episode probed from the controlled-attacker account every 60 seconds for at most 5400 seconds. All 15 names became claimable, all successful claims were verified by retrieving the episode-specific attacker marker, and all cleanup operations completed.

| Endpoint | Region | $n$ | Reclaimed | Censored | Reclaim proportion (95% Wilson CI) | Latest failed claim | Total attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | --- |
| S3 bucket name, resource-only | `us-east-1` | 15 | 15 | 0 | 1.000 (0.796-1.000) | 3598.374 s | 899 | 15/15 complete |

The observed release intervals were:

- lower bounds (last failed claim): 3538.190-3598.374 seconds after successful victim deletion;
- upper bounds (first successful claim): 3600.004-3660.232 seconds after successful victim deletion;
- attempts per episode: 59-60, for 899 total attacker claims;
- raw evidence: 974 immutable request-level events;
- final orphan audit: zero S3 buckets in both controlled accounts.

These are interval-censored measurements at a 60-second probing cadence. The data support the narrower conclusion that every tested S3 bucket name became cross-account claimable at approximately 59-61 minutes under this configuration. They do not establish the hidden release instant within each bracket, generalize to other regions, or measure DNS exposure, detection, containment, or DART effectiveness.

## Raw evidence

Each API observation is appended to `results/aws/<trial-id>/events.jsonl`. Every line contains:

- schema version, trial ID, sequence, and UTC timestamp;
- event type, actor, AWS account, service, and operation;
- success/failure outcome, elapsed time, request ID where available, and error code;
- attempt number, deletion-relative time, region, and other event details.

The sequence must be strictly increasing. The raw JSONL file is the source of truth and is not rewritten by analysis scripts.

## Episode summary table

`results/aws/<trial-id>/episode.csv` contains one row with:

| Group | Columns |
| --- | --- |
| Identity | `trial_id`, `cell_id`, `schema_version`, start/end UTC |
| Configuration | resource class, endpoint form, region, DNS/DNSSEC state, policy, account IDs, resource name, marker ID |
| Bounds | attempt interval, horizon, last-failed release lower bound, first-success release upper bound, censoring |
| Outcomes | attempt counts, winner, marker verification, status, errors, retries, cleanup |
| Latencies | deletion API, event ingestion, DNS observation, detection, containment, attacker control |
| Cost | per-episode estimated cost |
| Legacy compatibility | $w_t$, $\alpha$, $\tau$, memory, CPU time, and network bytes, nullable when not measured |

Null latency fields are intentional in this resource-only pilot. They are populated only after the corresponding CloudTrail, orchestration, DNS, or Lambda component is present.

## Current manuscript presentation

The submitted manuscript presents the S3 CNAME and alias-A deployments as two separate experiments. It reports seven correlated attacker attempts at 0, 5, 10, 15, 20, 25, and 30 minutes, gives $\alpha=0$ for every $w_t$, and adds isolated statements that attacker creation succeeded after 68 and 61 minutes. It does not report independent repetitions, exact release bounds, request-level ground truth, confidence intervals, censoring, cleanup, errors, or region variability.

The submitted S3 table has three columns:

| $w_t$ (minutes) | $\alpha$ for S3 CNAME | $\alpha$ for S3 alias A |
| ---: | ---: | ---: |
| 0 through 30 in five-minute increments | 0 at every row | 0 at every row |

Those values remain in a separately labeled legacy table. They are not mixed with the new trials.

## Improved manuscript presentation

Pilot 1 should appear in the methodology/pilot section as a readiness result, using one compact row:

| Trial | Region | Probe interval | Horizon | Last failed claim | First successful claim | Outcome | Marker | Cleanup |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- | --- |
| `s3r-use1-p001` | `us-east-1` | 60 s | 600 s | 562.132 s | `--` | Right-censored | Not applicable | Complete |

The main S3 results later aggregate 15 initial independent episodes per approved cell:

| Endpoint | Region | DNSSEC | $n$ | Reclaimed | Censored | Median release interval | P90/P95 interval | Takeover probability | 95% CI | Errors | Cost |
| --- | --- | --- | ---: | ---: | ---: | --- | --- | ---: | --- | ---: | ---: |

Quantiles must use methods appropriate for interval-censored observations. A one-episode pilot must not be shown as a release-delay distribution or used to claim a safe waiting period.

## Graphs

The completed 15-episode campaign generated `results/experiment-1-release-intervals.png`, with one last-failure/first-success bracket per episode. There are no censoring arrows in this figure because all 15 claims succeeded within the horizon. The graph states the units and episode IDs; its source rows are preserved in `results/experiment-1-episodes.csv`.

Later DNS and policy campaigns should additionally generate:

1. An interval plot with one horizontal release bracket per episode and explicit right-censoring arrows.
2. An empirical interval-censored release curve by region and endpoint form.
3. A policy comparison showing takeover probability with 95% confidence intervals.
4. A latency decomposition for deletion API, event ingestion, orchestration, reclaim, DNS, and marker verification.
5. Cost and error summaries per completed episode.

Every graph must state actual $n$, units, censoring, region, endpoint form, attacker schedule, policy, and schema/code version. Graphs are generated from the episode CSV and raw JSONL, never transcribed manually.

## Reviewer traceability

| Reviewer concern | Pilot 1 response | Remaining work |
| --- | --- | --- |
| Evaluation too small; no repetitions or statistics | Completes 15 independent resource-release episodes and reports interval bounds plus a Wilson confidence interval | Repeat approved DNS/policy cells, regions, and resource classes |
| No authoritative ground truth | Uses successful cross-account `CreateBucket` plus retrieval of an account-specific inert marker | Add CloudTrail identity and workflow evidence in the controlled DNS pilot |
| Fixed five-minute attacker schedule | Uses a declared 60-second pilot interval and stores every attempt | Add five-minute, one-minute, and faster bounded schedules to the main comparison |
| Unpredictable S3 deallocation | Records last-failure/first-success intervals for 15 independent episodes instead of asserting precise hidden release instants | Repeat in approved additional regions and later time blocks |
| Single region | Starts in `us-east-1` as a readiness gate | Repeat approved main cells in `ap-south-1` and `eu-west-1` after the pilot |
| S3 zeros confound provider protection and framework effectiveness | Resource-only pilot isolates provider name-retention behavior from DNS and DART | Add DNS-only and policy comparison stages separately |
| Weak metric definitions | Separates release bounds, detection latency, attacker control duration, and containment latency | Populate and define each metric only when the relevant stage is instrumented |
| Missing cost, errors, and cleanup evidence | Logs retries, errors, estimated cost, and cleanup status per episode | Reconcile estimates with AWS billing data at campaign checkpoints |
| Narrow A/CNAME coverage | This pilot intentionally tests only S3 name release | Separate alias-A, `AAAA`, `DNAME`, and ordinary-A feasibility/correctness pilots remain required |

## Interpretation rule

- A successful claim proves only that this controlled attacker could claim this unique test name in the measured interval.
- A censored episode means the name was not observed as cross-account claimable within 600 seconds; it does not mean the name is permanently protected or safe.
- For the 15-episode campaign, zero episodes were censored and every controlled claim was marker-verified; this still does not imply that arbitrary names, regions, or future provider behavior follow the same timing.
- An HTTP status or DNS failure is never ownership ground truth.
- The pilot cannot validate DART effectiveness because no defender policy or DNS dependency is active.