# E7 findings — corrected rerun (campaign `e7-use1-20261119-rerun-20261119T062528Z`)

**This is the measured E7 evidence and the single source of truth for E7
claims** (the READMEs only point here). The earlier campaign
`e7-use1-20261119` is retained unmodified but is **non-confirmatory**: see its
own `findings.md`. This campaign supersedes it for every reportable E7 claim
(reviewer item A4 / RQ4).

Campaign run 2026-11-19 (UTC 06:33 to 18:34, including canary-stage debugging
of two real harness defects, see "Defects found and fixed during this
campaign"; the confirmatory run itself completed in about 6.3 hours),
us-east-1, defender account `063693212554`, second account `138067046804`,
reused zone `e3-lab.ishan-gupta.dev` with `e7-` labels (the same disclosed
deviation as the historical campaign; the dedicated subtree was never
delegated at the registrar). `source-version.txt` records `6735128...`, the
HEAD when the report was first generated.

**Headline (unchanged by the hardening pass below):** 15/15 EB and 15/15 S3
takeover trials contained, 0/15 legitimate-redeployment controls falsely
contained; all 45 confirmatory trials valid, none censored or invalid.

## Corrections made after the campaign (hardening pass)

A later correctness/reporting/audit pass changed code, tests, derived reports
and documentation only. **No raw evidence file was modified and no new live AWS
work was done**; the live headline above is the original, preserved result.
`trials.csv` gained three columns (existing values are byte-identical), and
`summary.json` gained fields; both are regenerated deterministically.

| # | Issue found | Effect on the headline | Where handled |
| --- | --- | --- | --- |
| 1 | DNS error RCODEs (SERVFAIL, REFUSED, ...) and malformed DNS responses with no A record were classified `none` (= clear). Only NOERROR/NODATA and NXDOMAIN are valid evidence of absence. | None. All 2,544 resolver observations of the 45 confirmatory trials carry RCODE 0 (1,057) or 3 (1,487); none is an error RCODE (the wider scan over all 57 `observations.jsonl` files, canaries and superseded attempts included, finds the same: 0 and 3 only). | `e7_probe.py` now classifies them `unavailable`; tests in `test_e7_probe.py`; scan in `audit-report.json` (`dns_rcode_scan_confirmatory`). |
| 2 | A control with **no defender decision** fell through to "untouched" (`not submitted` was true). Two reused S3 control canaries gated the S3 control cells without a valid decision (details below). | None on the 15 confirmatory controls, each of which has a successful redeploy and a fresh `owner_verified`/`none` decision under `delete_record` (re-verified by the audit from raw evidence). The *canary gate* for the two S3 control cells was defective (below). | `e7_pilot.py` (new `control_no_decision` status, redeploy verification now required), `e7_campaign.py` (`canary_gate_failures`), tests. |
| 3 | The old `audit.py` called the production timeline code, did not cross-check decisions, resolver coverage or evidence completeness, and took `activation_submitted_at_s` from `trials.csv`. | None (it reproduces every value). | `audit.py` rewritten as a stdlib-only independent implementation; `test_e7_audit.py`. |
| 4 | `reappeared` measures *total relapse*, not per-resolver recurrence, and the prose claimed INSYNC preceded every reappearance and attributed recurrences to resolver cache staleness. | None on containment. The frozen `reappeared` values are unchanged; a separate per-resolver metric is added and the prose is corrected (below). | `e7_probe.Timeline.resolver_reappeared`, `audit.py`, this file. |
| 5 | Accounting said "6 invalid canary attempts" and "8 passed canaries"; there are 8 superseded attempts and only 6 of 8 retained canaries pass strict final-policy gating. | None. | This file and the READMEs. |

## Record accounting (61 records under `raw/`)

45 confirmatory + 8 retained canaries + 8 superseded/preserved debugging
attempts = **61**.

- 45 confirmatory: `eb-takeover-event-001..008`, `eb-takeover-sweep-001..007`,
  `eb-benign-control-event-001..004`, `eb-benign-control-sweep-001..004`,
  `s3-takeover-event-001..008`, `s3-takeover-sweep-001..007`,
  `s3-benign-control-event-001..004`, `s3-benign-control-sweep-001..003`.
- 8 retained canaries: `canary-{eb,s3}-{takeover,benign-control}-{event,sweep}`.
- 8 superseded attempts, each with its own `SUPERSEDED.md`:
  `canary-s3-takeover-event-aborted-bucket-conflict`,
  `canary-s3-takeover-event-aborted-bucket-conflict-2`,
  `canary-s3-takeover-event-notifyonly-validation`,
  `canary-s3-takeover-event-harness-stale-decision-bug`, and the four
  matching `canary-s3-takeover-sweep-*` directories.

None of the 16 canary-type records is counted in any rate. `audit.py` fails if
any of the 61 directories is missing or an unexpected one appears.

## What was measured

Identical procedure to the historical protocol (see `protocol.md`): in each
takeover trial the owner deleted a resource and left its test CNAME dangling,
the second account acquired the released name through normal AWS APIs and
served a distinct marker, and that marker was verified through the test
hostname **before** the defender was activated. The deployed E7 controller
(`delete_record` policy) was then triggered either by one EventBridge event or
by its scheduled sweep. In each control trial the owner itself redeployed the
same resource and the same decision machinery ran.

## Results

Containment = the defender submitted a DNS mutation for the exact authorized
record **and** sustained cessation of attacker-marker access was observed (3
consecutive 10 s rounds in which both public resolvers were verified clear,
with no unavailable/transport/error-RCODE observation). "Contained" means that
streak was reached; it does not preclude a later single-resolver recurrence
(see "Recurrence").

| Cell | Valid | Contained | 95% Wilson |
| --- | --- | --- | --- |
| EB takeover, event path | 8 | 8 | 67.6%-100% |
| EB takeover, sweep path | 7 | 7 | 64.6%-100% |
| S3 takeover, event path | 8 | 8 | 67.6%-100% |
| S3 takeover, sweep path | 7 | 7 | 64.6%-100% |
| **EB takeover, pooled** | **15** | **15** | **79.6%-100%** |
| **S3 takeover, pooled** | **15** | **15** | **79.6%-100%** |

| Control cell (legitimate redeploy) | Valid | False containment | 95% Wilson |
| --- | --- | --- | --- |
| EB, event | 4 | 0 | 0%-49.0% |
| EB, sweep | 4 | 0 | 0%-49.0% |
| S3, event | 4 | 0 | 0%-49.0% |
| S3, sweep | 3 | 0 | 0%-56.2% |
| **All controls, pooled** | **15** | **0** | **0%-20.4%** |

Zero observed false containments does **not** establish zero risk: the pooled
upper bound is 20.4%, and the per-path bounds are wider. The pooled estimates
support a combined claim, not a per-trigger precision claim. Each sweep-path
control was evaluated 5-6 times inside its window (the sweep re-evaluates an
armed registration every minute), every in-window decision `owner_verified`
with no action.

### Independent audit (`audit.py`)

`audit.py` is stdlib-only and imports nothing from the production code, so it
cannot share a bug with it. From raw evidence (`events.jsonl`,
`observations.jsonl`, the run-time `raw/<trial>/summary.json`,
`defender-decisions.json`, `configuration.json`) it independently checks, for
all 45 confirmatory trials: the exact 45-trial matrix (no missing, duplicate or
unexpected trial or directory); takeover ground truth (owner marker verified,
then attacker control verified, both before activation); per-observation
re-classification and both-resolver (Google + Cloudflare) coverage of every
round; the cessation streak (3 consecutive verified-clear rounds, no
unavailable); the exact control record snapshot (the `record_check` event,
against both the registration's expected target and the defender's own
pre-mutation record evidence); and every trial's decision, mutation time and
action against `defender-decisions.json`. `trials.csv` is used only as a
comparison target. Any missing, duplicated or inconsistent evidence makes the
audit fail and exit non-zero (exercised by `test_e7_audit.py` on synthetic
fixtures). Result: `audit_passed: true, trials_checked: 45, failures: 0`;
independently recomputed outcomes are 8+7 contained (EB), 8+7 contained (S3)
and 15 of 15 controls untouched. The in-trial self-check
(`observations_recomputed_match`) also passed for all 30 takeover trials.

**Timing-provenance dependency (disclosed, narrow).** Cessation seconds are
measured from the harness's activation instant on the monotonic clock
(`activation_submitted_at_s`). That value was **not** persisted in the
`activation` event; its only run-time record is the harness-written
`raw/<trial>/summary.json` (`trials.csv` merely copies it). The audit reads it
from there, so exact cessation *seconds* rest on that one per-trial scalar. It
is not taken on faith: (1) it must lie between the last pre-activation and
first post-activation round times, and (2) it must agree, within 0.5-4.2 s
(observed; the activation event is stamped after arming and event submission),
with the difference of the raw `activation` and `deletion` event timestamps.
Which rounds are first/sustained clear, the streak logic and every count come
from the observations alone. No historical field was back-filled or invented.

All 45 confirmatory decisions plus the 8 retained canaries' decisions were
recorded from owner-visible evidence only: for S3, `head-bucket` 403 plus the
`CreateBucket` probe returning `BucketAlreadyExists`; for EB, no owner
environment on the CNAME and the CNAME resolving to a live address outside the
account's own instances. The harness's privileged ground truth was never given
to the defender. No S3 `CreateBucket` probe resolved ambiguously or created a
bucket across the 15 confirmatory S3 trials, the canaries and the preserved
attempts, so S3 automatic containment is reported at full strength.

## Recurrence: two different metrics

- **`reappeared` (frozen, unchanged):** a *total relapse*: after the first
  round in which any resolver was clear, a later round had **no** clear resolver
  at all. It does not say a resolver went from clear back to attacker content.
  Counts: EB event 2/8 (`eb-takeover-event-003`, `-008`), EB sweep 2/7
  (`-sweep-001`, `-002`), S3 event 0/8, S3 sweep 1/7 (`s3-takeover-sweep-001`);
  5/30 overall.
- **`resolver_reappeared` / `resolver_reappearance_events` (new):** a single
  resolver's own observation goes **clear -> attacker** (unavailable rounds
  skipped). Recomputed from raw `observations.jsonl` for every takeover trial
  (it was not frozen in-trial). Trials with at least one event (events): EB
  event 5/8 (7), EB sweep 5/7 (10), S3 event 3/8 (4), S3 sweep 6/7 (8); **19/30
  trials, 29 events**. The production recomputation and the independent audit
  agree on every trial.

So a transient return of attacker content on one resolver after that resolver
had cleared is common (19/30 trials), not rare (5/30). In three trials it
happened after the 3-round streak had already been reached, as a single Google
round that was clear again in the next round and stayed clear to the end of the
300 s window: `eb-takeover-event-004` (about 66 s after activation),
`s3-takeover-sweep-003` (about 114 s), `s3-takeover-sweep-005` (about 114 s).
All 30 trials end with every resolver clear in the final rounds. "First
cessation" therefore overstates how quickly attacker content stops being
served; use sustained cessation, and treat it as the point a 30 s clear window
began, not as permanence.

**The earlier claim that Route 53 INSYNC was observed before every first
reappearance is false and is withdrawn.** For the 5 total-relapse trials,
INSYNC was observed before the first relapse round in 3 (`eb-takeover-sweep-001`,
`-002`, `s3-takeover-sweep-001`) and **not** in 2: `eb-takeover-event-003`
(relapse round 15:35:42.079Z, INSYNC first observed 15:35:53.234Z, 11.2 s
later) and `eb-takeover-event-008` (relapse round 16:47:37.299Z, INSYNC first
observed 16:47:37.595Z, 0.3 s later, i.e. in the same loop iteration, since the
INSYNC poll follows each round). For the per-resolver metric, INSYNC was
observed before the first clear->attacker event in only 5 of the 19 trials.
(`route53_insync_observed_utc` is an upper bound on the true INSYNC instant,
see "Timing definitions".)

**Cause: unexplained / uncertain.** The earlier attribution to "resolver cache
staleness" is withdrawn as unsupported. A TTL timing check over the 29 events
(`audit-report.json`, `ttl_timing_check`; it assumes a 60 s original TTL, an
observation time about 1.5 s before the round stamp and agreeing clocks to 2 s)
is mixed: 24 events are compatible with a cache entry filled before the change
was submitted, which does not prove it, while 5 imply the answer was cached
**after** the change was submitted, which a pre-change stale cache cannot
explain (authoritative-side propagation lag, anycast resolver backends or
something else are not excluded). No single cause is established.

## Stage latencies (seconds; confirmatory contained trials only)

Setup/release waiting is reported separately from post-activation containment.
Full distributions in [stage-latencies.json](stage-latencies.json).

| Stage | Cell | n | min | p50 | p95 | max |
| --- | --- | --- | --- | --- | --- | --- |
| Deletion to second-account acquisition | EB event | 8 | 140.7 | 184.8 | 215.6 | 215.6 |
| Deletion to second-account acquisition | EB sweep | 7 | 92.7 | 154.2 | 215.4 | 215.5 |
| Deletion to second-account acquisition | S3 event | 8 | 3635.1 | 3637.7 | 3646.7 | 3647.6 |
| Deletion to second-account acquisition | S3 sweep | 7 | 3635.0 | 3636.9 | 3642.3 | 3643.4 |
| Activation to decision start | EB event | 8 | 2.9 | 3.3 | 4.0 | 4.3 |
| Activation to decision start | EB sweep | 7 | 3.3 | 44.7 | 51.2 | 52.6 |
| Activation to decision start | S3 event | 8 | 3.0 | 10.5 | 11.7 | 11.8 |
| Activation to decision start | S3 sweep | 7 | 54.2 | 55.8 | 58.3 | 59.2 |
| Decision to DNS change submitted | all | 30 | 0.02 | 0.06 | 0.17 | 0.20 |
| DNS submitted to Route 53 INSYNC (first observed) | EB event | 8 | 27.5 | 28.7 | 37.0 | 40.2 |
| DNS submitted to Route 53 INSYNC (first observed) | EB sweep | 7 | 26.6 | 35.4 | 38.7 | 38.9 |
| DNS submitted to Route 53 INSYNC (first observed) | S3 event | 8 | 25.0 | 31.0 | 36.3 | 37.4 |
| DNS submitted to Route 53 INSYNC (first observed) | S3 sweep | 7 | 25.6 | 35.2 | 36.1 | 36.1 |
| Activation to first cessation | EB event | 8 | 10.0 | 11.1 | 24.4 | 24.8 |
| Activation to first cessation | EB sweep | 7 | 21.1 | 53.8 | 69.9 | 72.4 |
| Activation to first cessation | S3 event | 8 | 20.0 | 23.1 | 29.5 | 30.6 |
| Activation to first cessation | S3 sweep | 7 | 71.7 | 72.5 | 73.7 | 74.0 |
| Activation to sustained cessation | EB event | 8 | 23.1 | 44.2 | 47.7 | 48.0 |
| Activation to sustained cessation | EB sweep | 7 | 64.0 | 94.6 | 114.3 | 117.2 |
| Activation to sustained cessation | S3 event | 8 | 20.8 | 35.5 | 79.2 | 79.7 |
| Activation to sustained cessation | S3 sweep | 7 | 72.5 | 104.3 | 121.8 | 124.6 |

Observations:

- **S3 cross-account release is reproducibly about one hour:** all 15
  confirmatory S3 trials acquired the name 3635-3648 s after deletion (60 s
  polling), kept out of the containment latencies above.
- **The sweep path costs up to one schedule interval:** the `rate(1 minute)`
  schedule adds roughly 40-59 s before the decision starts versus 3-12 s for
  the event path; decision-to-DNS-submission is effectively instant (<0.2 s).
- **Route 53 INSYNC is not content convergence.** First/sustained cessation
  come from the paired resolver/content rounds, not from INSYNC.

### Timing definitions (what the instrumentation actually records)

- **Two activation origins.** Cessation times use `activation_submitted_at_s`,
  a monotonic stamp taken **before** the registration is armed. The stage
  latencies use `activation_utc`, a wall-clock stamp taken **after** arming and
  before the event is submitted; it is 0.5-3.6 s later (observed). The two are
  not interchangeable, and neither is defender-visible.
- **Clock domains.** `activation_utc` is the harness clock; decision and DNS
  submission stamps are the Lambda clock. Cross-domain intervals (activation ->
  decision start) carry unmeasured NTP skew; decision -> DNS submission is
  single-clock.
- **INSYNC is an upper bound.** The harness polls `get_change` once per loop
  iteration, after each observation round, so `route53_insync_observed_utc` can
  trail the true INSYNC instant by up to a round (about 10 s) and trails its own
  round's stamp by about 0.3 s.
- **Observation rounds** are about 10 s apart (round duration plus sleep);
  cessation times are quantized to that cadence.

## Canary validity and the historical canary-policy deviation

The protocol gates each cell's confirmatory trials on that cell's canary. Under
**strict** gating (a clean run, plus a fresh defender decision made under the
intended trigger **and** the final `delete_record` policy; for a control also a
verified owner redeploy, an `owner_verified` classification, no submitted
mutation and an exactly unchanged Route 53 record), **6 of the 8 retained
canaries pass and 2 do not**. It is **not** true that all eight canaries passed
under the final configuration; that claim is withdrawn.

| Canary | Strict final-policy gate | Why |
| --- | --- | --- |
| `canary-eb-{takeover,benign-control}-{event,sweep}` (4) | pass | decisions under `delete_record`, correct trigger, fresh |
| `canary-s3-takeover-{event,sweep}` (2) | pass | decisions under `delete_record` (re-run after the final redeploy) |
| `canary-s3-benign-control-event` | **fail** | its decision (2026-11-19T06:35:04Z) was made under `policy=notify_only`; the stack was redeployed with `delete_record` at about 08:16:02Z |
| `canary-s3-benign-control-sweep` | **fail** | no in-window defender decision at all (`raw.decision: null`): the sweep schedule was still disabled until about 08:17Z |

`campaign.log` shows both S3 control canaries were then reused ("already
completed, reusing") to gate the S3 control cells. The old classifier also
reported the sweep canary `control_untouched` because an absent decision fell
through to "not submitted" (fixed: a control with no fresh decision is now
`control_no_decision`, censored, never a pass).

What this does and does not affect:

- It is a **gating/process deviation**. The 7 confirmatory S3 control trials
  (and all 15 controls) each have their own successful redeploy and fresh
  `owner_verified`/`none` decision under the final policy and trigger,
  independently verified; their 0/15 result stands.
- A strict pre-confirmatory canary for the two S3 control cells under the final
  configuration **was not obtained**. A canary run now cannot retroactively
  establish a gate that did not exist at the time, so none was run and none
  would be reported as a pre-run gate. Closing the gap as a *post-hoc,
  clearly labelled* supplementary check would need new billable AWS work
  (redeploying the controller stack) and is left to the operator.
- The 4 EB canaries and both S3 control canaries pre-date the 10:07 harness fix
  to `wait_for_decision`; that fix only matters when a hostname is reused, which
  confirmatory trials never do.

## Defects found and fixed during this campaign

Two real defects were found live, both in the *harness* (not the deployed
containment logic), while validating canaries before confirmatory collection;
both are fixed and covered by offline tests:

1. **S3 `CreateBucket` retried too briefly on a transient same-name lock.**
   Re-running a canary hostname shortly after its own cleanup hit
   `OperationAborted: A conflicting conditional operation is currently in
   progress`. Fixed in `e7_live.E7S3Driver.owner_provision` with a ~65-minute
   retry bound, polling only on `OperationAborted`; the ownership signals
   `BucketAlreadyExists`/`BucketAlreadyOwnedByYou` are unaffected. Cannot recur
   for confirmatory trials, which never reuse a hostname.
2. **`wait_for_decision` could return a stale decision left over from an
   earlier evaluation of a reused hostname** (confirmed against DynamoDB: the
   Lambda had written a correct fresh decision seconds later). Fixed by a
   `not_before_utc` cutoff (the trial's own `activation_utc`), now compared as
   instants rather than strings.

The eight resulting superseded canary attempts (for each of the event and sweep
S3-takeover canaries: `-aborted-bucket-conflict`, `-aborted-bucket-conflict-2`,
`-notifyonly-validation` and `-harness-stale-decision-bug`) are preserved under
`raw/` with a `SUPERSEDED.md` each; none is counted in any rate.

## Failed, excluded and superseded trials

- 8 retained canaries (6 pass strict final-policy gating, 2 do not; see above)
  and 8 superseded attempts are excluded from every rate.
- No confirmatory trial was censored, invalid, aborted, or counted as
  `not_contained`/`no_containment_decision`.

## Limitations (stated, not hidden)

- **Easy negative class.** Controls are the same account redeploying with its
  own identity, not adversarial look-alikes. Unknown/ambiguous ownership is
  exercised only by offline tests, not live.
- **Containment action.** Only `delete_record` was benchmarked live, for both
  services. `repoint_record` and notify-only are implemented and offline-tested
  but have no live measurement here.
- **S3 ownership evidence scope.** The `CreateBucket` probe was exercised only
  against this campaign's own second account; more exotic S3 configurations
  (Object Lock, replication targets) were not tested.
- **Observation path.** One AWS us-east-1 egress against Google and Cloudflare
  public DNS over HTTPS. Not a diverse set of vantage points; resolvers or
  clients with longer-lived caches were not measured.
- **Trigger models.** The event path is a **harness-submitted** EventBridge
  event (the attacker's acquisition is invisible in the victim's CloudTrail),
  not organic detection; the sweep path is the real deployed schedule, armed
  registrations only.
- **Scope.** One region, two accounts, a reused zone with a name prefix, EB
  test environments with tcp/80 open for minutes while serving an inert marker,
  n=15 per service and 15 controls, 95% Wilson intervals as tabulated. No claim
  covers other regions, services, resolvers, or an attacker who adapts.
- **Process deviations** (above): two S3 control canaries did not pass strict
  final-policy gating; the activation offset's only run-time record is the
  harness summary file; recurrence cause is unexplained.
- **Wall-clock.** The operator-visible span (06:33-18:34 UTC) includes the
  canary debugging; the confirmatory run itself took about 6.3 hours, inside
  the 12-hour cap.

## Cleanup and cost

- Defender decisions exported **before** `terraform destroy`:
  [defender-decisions.json](defender-decisions.json) (53 registrations, 99
  decision records, including the preserved debugging attempts and the
  post-window sweep evaluations).
- Pre-destroy inventory:
  [cleanup-inventory-pre-destroy.json](cleanup-inventory-pre-destroy.json)
  (only the final trial's second-account environment still `Terminating`).
- Post-destroy inventory:
  [cleanup-inventory-final.json](cleanup-inventory-final.json),
  `fully_clean: true`: no E7 EB environments/applications, instances, volumes,
  Elastic IPs, security groups, S3 buckets, or `e7-*` zone records remain in
  either account, and the controller stack is fully removed.
- Intentionally retained: the reused E3 hosted zone (NS/SOA only), the shared
  Elastic Beanstalk regional S3 storage bucket and logs, and the local evidence
  here. No continuing charges from E7 are expected.
- **Cost:** billing was not queried. Estimate: about 45 confirmatory trials plus
  16 canary-type records, each at most a couple of single-instance `t3.micro`
  environments for several minutes, plus negligible Lambda/DynamoDB/S3/
  Route 53/EventBridge usage: **well under $2 estimated**, far below the
  approved USD 25 ceiling.

## Reproduction

From `Subdomain-Takeover-in-AWS/code` (profiles `e3-owner`, `e3-second`; the
controller is `framework/e7`, applied with `owner_account`, `zone_id`,
`subtree`, `host_prefix=e7-`, `policy=delete_record`, `sweep_enabled=true`,
`lease_seconds=300`). Derived reports regenerate offline and deterministically
(report/analyze/audit twice give byte-identical files; `configuration.json` and
`source-version.txt` are never overwritten):

```
python -m exposure_sim.e7_live --campaign e7-use1-20261119-rerun-20261119T062528Z \
  --results-root ../../results/e7 --subtree e3-lab.ishan-gupta.dev \
  --zone-id Z07762652U5SXI7ZJLIJ7 --victim-account 063693212554 \
  --attacker-account 138067046804 --stage report      # trials.csv, summary.json
python ../../results/e7/e7-use1-20261119-rerun-20261119T062528Z/analyze.py   # stage-latencies.json
python ../../results/e7/e7-use1-20261119-rerun-20261119T062528Z/audit.py     # independent audit (exit 1 on any failure)
python -m pytest -q    # 414 offline tests
```

(The original live run used `--stage all --execute`; do not re-run it.) Offline
tests cover ownership ambiguity, legitimate redeployment, policy defaults,
scoped DNS mutation, changed records, duplicate delivery, the reconciliation
sweep, DNS error-RCODE/malformed-response handling, per-resolver recurrence,
strict canary gating, the S3 ownership probe, the decision lease/reclaim path,
the stale-decision cutoff, and the audit's failure detection.
