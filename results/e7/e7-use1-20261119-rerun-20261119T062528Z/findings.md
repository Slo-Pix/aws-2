# E7 findings — corrected rerun (campaign `e7-use1-20261119-rerun-20261119T062528Z`)

**This is the measured E7 evidence.** The earlier campaign
`e7-use1-20261119` is retained unmodified for comparison but is
**non-confirmatory**: see its `findings.md` for the disclosed defects. This
campaign supersedes it for every reportable E7 claim (reviewer item A4 / RQ4).

Campaign run 2026-11-19 (UTC 06:33 to 18:34, including canary-stage debugging
of two real harness/deployment defects discovered and fixed live -- see
"Defects found and fixed during this campaign" below; the confirmatory run
itself, once started, completed in about 6.3 hours), us-east-1, defender
account `063693212554`, second account `138067046804`, reused zone
`e3-lab.ishan-gupta.dev` with `e7-` labels (the same disclosed deviation as the
historical campaign; the dedicated subtree was never delegated at the
registrar). Source revision: see `source-version.txt` (commit `1872c5f...`
plus the additional fixes described below, all committed together with this
campaign).

The frozen sample was reached in full: **15 valid takeover trials per service
and 15 legitimate-redeployment controls** (8 EB / 7 S3), plus 8 passed
canaries (one per service x scenario x trigger cell). All 45 confirmatory
trials were valid; none were censored or invalid.

## What was measured

Identical procedure to the historical protocol (see `protocol.md`'s
"Corrections versus the historical campaign" table), with the real defects
fixed: in each takeover trial the owner deleted a resource and left its test
CNAME dangling, the second account acquired the released name through normal
AWS APIs and served a distinct marker, and that marker was verified through
the test hostname **before** the defender was activated. The deployed E7
controller (`delete_record` policy) was then triggered either by one
EventBridge event or by its scheduled sweep. In each control trial the owner
itself redeployed the same resource and the same decision machinery ran.

## Results

Containment = the defender submitted a DNS mutation for the exact authorized
record **and** sustained cessation of attacker-marker access was observed (3
consecutive 10 s rounds with no attacker marker and no unavailable/transport-
failure round, on both public resolvers).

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
support a combined claim, not a per-trigger precision claim.

**Independent reproducibility audit (`audit.py`):** all 45 confirmatory trials
recomputed from raw evidence alone (`observations.jsonl` for takeover
timelines; the persisted `record_check` event snapshot for control
`record_unchanged` verdicts) **exactly match** the reported `trials.csv`
fields -- `trials_checked: 45, trials_with_mismatch: 0, all_reproduced: true`.
See `audit-report.json`. The in-trial self-check
(`observations_recomputed_match`) also passed for all 30 takeover trials
(`reproducibility_audit` in `summary.json`).

All 45 confirmatory decisions plus 8 canary decisions were recorded with the
owner-visible evidence only: for S3, `head-bucket` 403 plus the corrected
`CreateBucket` probe returning `BucketAlreadyExists` (a name held by a
genuinely different account, not merely a permissions loss); for EB, no owner
environment on the CNAME and the CNAME resolving to a live address outside the
account's own instances. The harness's privileged ground truth (the second
account's own API acquisition and marker) was never given to the defender.
**No S3 trial's `CreateBucket` probe ever resolved ambiguously or
unexpectedly created a bucket** -- the live ownership signal held up exactly
as designed across all 15 confirmatory trials, 8 canaries, and the 6
preserved debugging attempts (see below), so S3 automatic containment is
reported here at full strength, not narrowed to notify-only.

### Stage latencies (seconds; confirmatory contained trials only)

Setup/release waiting is reported separately from post-activation containment.
`activation` is the harness timestamp when the trigger path is armed (and, for
the event path, the event is submitted); it is not a defender-visible
quantity. Full distributions in [stage-latencies.json](stage-latencies.json).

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
| DNS submitted to Route 53 INSYNC (observed) | EB event | 8 | 27.5 | 28.7 | 37.0 | 40.2 |
| DNS submitted to Route 53 INSYNC (observed) | S3 event | 8 | 25.0 | 31.0 | 36.3 | 37.4 |
| Activation to first cessation | EB event | 8 | 10.0 | 11.1 | 24.4 | 24.8 |
| Activation to first cessation | EB sweep | 7 | 21.1 | 53.8 | 69.9 | 72.4 |
| Activation to first cessation | S3 event | 8 | 20.0 | 23.1 | 29.5 | 30.6 |
| Activation to first cessation | S3 sweep | 7 | 71.7 | 72.5 | 73.7 | 74.0 |
| Activation to sustained cessation | EB event | 8 | 23.1 | 44.2 | 47.7 | 48.0 |
| Activation to sustained cessation | EB sweep | 7 | 64.0 | 94.6 | 114.3 | 117.2 |
| Activation to sustained cessation | S3 event | 8 | 20.8 | 35.5 | 79.2 | 79.7 |
| Activation to sustained cessation | S3 sweep | 7 | 72.5 | 104.3 | 121.8 | 124.6 |

Reappearance: EB event 2/8, EB sweep 2/7, S3 event 0/8, S3 sweep 1/7 trials
showed a later round where the attacker marker transiently reappeared after
first cessation before the sustained-clear streak was reached (resolver cache
staleness during TTL convergence, not a failed mutation -- Route 53 INSYNC was
already observed in every contained trial before the first reappearance).

Observations:

- **S3 cross-account release is reproducibly about one hour**, consistent
  with the historical campaign and with E4's calibration: all 15 confirmatory
  S3 trials acquired the name at 3635-3648 s after deletion (60 s polling).
  Release/setup waiting is kept out of the containment latencies above.
- **The sweep path costs up to one schedule interval**, same pattern as the
  historical campaign: the `rate(1 minute)` schedule adds roughly 40-59 s
  before the decision starts versus 3-12 s for the event path; the
  decision-to-DNS-submission step is effectively instant (<0.2 s) on both.
- **Route 53 INSYNC is not content convergence.** INSYNC was observed 25-40 s
  after submission, and first/sustained cessation times above come from the
  paired resolver/content rounds, not from INSYNC.

## Defects found and fixed during this campaign

Two real defects were found live, both in the *harness* (not the deployed
containment logic), while validating canaries before confirmatory collection,
and both are fixed and covered by new offline tests before any confirmatory
trial ran:

1. **S3 `CreateBucket` retried too briefly on a transient same-name lock.**
   Re-running the same canary hostname shortly after its own cleanup hit
   `OperationAborted: A conflicting conditional operation is currently in
   progress` -- an S3-internal name-state lock, not an ownership conflict.
   Fixed in `e7_live.E7S3Driver.owner_provision` with a ~65-minute retry
   bound (matching the documented ~3600 s S3 release figure), polling only on
   `OperationAborted`; `BucketAlreadyExists`/`BucketAlreadyOwnedByYou` (the
   actual ownership signals) are unaffected. This cannot recur for
   confirmatory trials, which never reuse a hostname.
2. **`wait_for_decision` could return a stale decision left over from an
   earlier evaluation of a reused hostname.** It accepted *any* DynamoDB
   decision item matching the hostname prefix as proof of this trial's own
   result; confirmed directly against DynamoDB that the containment Lambda
   had, in fact, written a correct fresh decision a few seconds after the
   stale one was returned. Fixed by adding a `not_before_utc` cutoff (this
   trial's own `activation_utc`) to `e7_pilot.wait_for_decision`; covered by
   `test_stale_decision_from_a_reused_hostname_is_never_picked_up`. This can
   only arise when a hostname is reused across separate trial attempts within
   the lease window, which confirmatory trials never do (each uses a unique
   hostname); it was only reachable here because of repeated canary debugging
   on fixed canary names.

Both fixes raised the offline suite to **358 passing tests** (from the
baseline 356 after the Phase-1 fixes). All six resulting invalid canary
attempts (2 x `-aborted-bucket-conflict[-2]`, 2 x `-notifyonly-validation`,
2 x `-harness-stale-decision-bug`) are preserved under `raw/` with an explicit
`SUPERSEDED.md` in each, not deleted; none are counted in any rate above.

## Failed, excluded and superseded trials

- 8 canaries (one per service x scenario x trigger) are excluded from every
  rate; all ultimately passed under the corrected code.
- 6 earlier canary attempts for the two S3-takeover cells (see above) are
  preserved under `raw/canary-s3-takeover-{event,sweep}-*` with explicit
  `SUPERSEDED.md` notes and are excluded from every rate and from the
  reproducibility audit (the audit script skips any `trial_id` starting with
  `canary-`).
- No confirmatory trial was censored on acquisition, invalid, aborted, or
  counted as `not_contained`/`no_containment_decision`.

## Limitations (stated, not hidden; unchanged from the historical campaign
except where corrected)

- **Easy negative class.** Controls are the same account redeploying with its
  own identity; they do not probe adversarial look-alikes. Unknown/ambiguous
  ownership is exercised only by the offline tests, not live.
- **Containment action.** Only `delete_record` was benchmarked live for both
  services, as the frozen primary action. `repoint_record` and notify-only are
  implemented and offline-tested but have no live measurement here.
- **S3 ownership evidence scope.** The `CreateBucket` probe is a correct,
  AWS-documented positive signal, but it was exercised only against this
  campaign's own second account as the sole adversary; it has not been tested
  against more exotic S3 configurations (e.g. Object Lock, cross-region
  replication targets) that might alter `CreateBucket`'s error behavior.
- **Observation path.** Cessation is observed from a single AWS us-east-1
  egress against Google and Cloudflare public DNS over HTTPS. This is not a
  diverse set of public vantage points; other resolvers/clients with
  longer-lived caches were not measured.
- **Trigger models.** The event path is a harness-submitted EventBridge event
  (the attacker's acquisition is invisible in the victim's CloudTrail), not
  organic detection; the sweep path is the real deployed schedule, but armed
  registrations only.
- **Scope.** One region, two accounts, a reused zone with a name prefix, EB
  test environments with tcp/80 open for minutes while serving an inert
  marker, n=15 per service and 15 controls. No claim covers other regions,
  services, resolvers, or an attacker who adapts to the defender.
- **Operational wall-clock.** The full operator-visible span (06:33-18:34 UTC)
  includes the canary-stage debugging above; the confirmatory run itself,
  once started cleanly, completed in about 6.3 hours, well inside the 12-hour
  cap.

## Cleanup and cost

- Defender decisions exported **before** `terraform destroy`:
  [defender-decisions.json](defender-decisions.json) (53 registrations, 99
  decision records -- includes the 6 preserved debugging canary attempts).
- Pre-destroy inventory:
  [cleanup-inventory-pre-destroy.json](cleanup-inventory-pre-destroy.json)
  (caught only the final trial's second-account environment still
  `Terminating`, the known async-EB-termination pattern).
- Post-destroy inventory, generated after that environment finished
  terminating: [cleanup-inventory-final.json](cleanup-inventory-final.json),
  `fully_clean: true` -- no E7 EB environments/applications, instances,
  volumes, Elastic IPs, security groups, S3 buckets, or `e7-*` zone records
  remain in either account, and the controller stack (both Lambdas, table,
  both rules, both roles, both log groups, SNS topic) is fully removed.
- Intentionally retained: the reused E3 hosted zone (its NS/SOA only), the
  shared Elastic Beanstalk regional S3 storage bucket and deployment logs, and
  the local sanitized evidence in this folder. No continuing charges from E7
  are expected.
- **Cost:** billing was not queried. Estimate: comparable to the historical
  campaign (about 45 confirmatory EB/S3 trials plus 14 canary/debugging
  attempts, each at most a couple of single-instance `t3.micro` environments
  for several minutes, plus negligible Lambda/DynamoDB/S3/Route 53/EventBridge
  usage): **well under $2 estimated**, far below the approved USD 25 ceiling.

## Reproduction

From `Subdomain-Takeover-in-AWS/code` (profiles `e3-owner`, `e3-second`; the
controller is `framework/e7`, applied with `owner_account`, `zone_id`,
`subtree`, `host_prefix=e7-`, `policy=delete_record`, `sweep_enabled=true`,
`lease_seconds=300`):

```
python -m exposure_sim.e7_live --campaign e7-use1-20261119-rerun-20261119T062528Z \
  --results-root ../../results/e7 --subtree e3-lab.ishan-gupta.dev \
  --zone-id Z07762652U5SXI7ZJLIJ7 --victim-account 063693212554 \
  --attacker-account 138067046804 --stage all --execute      # live run
python -m exposure_sim.e7_live ... --stage report            # trials.csv, summary.json
python ../../results/e7/e7-use1-20261119-rerun-20261119T062528Z/analyze.py   # stage-latencies.json
python ../../results/e7/e7-use1-20261119-rerun-20261119T062528Z/audit.py     # independent recompute
python -m exposure_sim.e7_cleanup_inventory --zone-id Z07762652U5SXI7ZJLIJ7 \
  --after-destroy --out ../../results/e7/e7-use1-20261119-rerun-20261119T062528Z/cleanup-inventory-final.json
python -m pytest -q    # 358 offline tests
```

Source revision: see `source-version.txt`. Offline tests cover ownership
ambiguity, legitimate redeployment, policy defaults, scoped DNS mutation,
changed records, duplicate delivery, the reconciliation sweep, the
unavailable-vs-clear observation distinction, the S3 ownership probe, the
decision lease/reclaim path, and the stale-decision cutoff fixed in this
campaign.
