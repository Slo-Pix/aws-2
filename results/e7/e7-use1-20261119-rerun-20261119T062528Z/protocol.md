# E7 protocol — corrected rerun (campaign `e7-use1-20261119-rerun-20261119T062528Z`)

Frozen before confirmatory collection. Covers reviewer item **A4** and **RQ4**.
This campaign **supersedes** `e7-use1-20261119` for the purpose of reportable
E7 evidence. That earlier campaign is retained unmodified as **non-confirmatory
historical evidence**; its own `findings.md` discloses the defects that make it
unsuitable as a measured result (see "Corrections versus the historical
campaign" below). Do not edit either campaign's raw evidence after this file is
frozen; record any protocol change as a new version.

## Source revision

- Commit: `1872c5f3ad59602285b387279f4cb367f4a3dcae` (branch `main`) was the
  base revision frozen with this protocol; `source-version.txt` records
  `6735128...`, the HEAD when the report was first generated (it also contains
  the two live-found harness fixes described in `findings.md`). The
  post-collection hardening pass is a later commit; see "Amendments after
  collection" below. Raw evidence was never modified by it.
- The base commit contains the Phase-1 correctness fixes (see its commit message)
  applied *before* any trial in this campaign ran: the unavailable/clear
  observation fix, the S3 CreateBucket ownership probe, the stale-decision
  lease reclaim, exact Route 53 record comparison for controls, and persisted
  per-round observations with an in-trial reproducibility self-check.

## Claim

Demonstrate the deployed framework's response AFTER a controlled second account
already holds a formerly victim-owned resource and serves an inert marker
through an authorized test hostname. Failed reclamation, HTTP 403/404, DNS
availability, or environment Ready alone are never treated as proof of attacker
ownership or verified content control. An observation failure (DNS or HTTP
transport error) is never treated as cessation.

## Identities and scope (sanitized)

- Owner / defender account: ends `...12554` (profile `e3-owner`).
- Second account: ends `...46804` (profile `e3-second`). Distinct from the
  owner account; both re-verified via STS immediately before use.
- DNS: the previously-authorized reused zone `e3-lab.ishan-gupta.dev`
  (hosted zone `Z07762652U5SXI7ZJLIJ7`) in the owner account, with every
  hostname scoped to the `e7-` label prefix. This is the same deviation
  recorded in the historical campaign's protocol (the dedicated `e7-lab`
  subtree was never delegated at the registrar); it is not a new deviation.
- Region: `us-east-1`. EB: single-instance `t3.micro`, no load balancer, no
  SSH, tcp/80 open only for the few minutes each environment serves its inert
  marker (verified by `_assert_http_only`). S3: private bucket + website
  hosting, public only via the bucket's own policy.
- Both account identities are re-verified by STS before every episode; a
  mismatch aborts before any mutation.

## Corrections versus the historical campaign (`e7-use1-20261119`)

| Defect in the historical campaign | Correction applied here |
| --- | --- |
| A DNS/HTTP transport failure (timeout, connection refused, DNS resolver error) was recorded as content `none`, which `containment_timeline` treated as "clear" -- an observation FAILURE could count toward first/sustained cessation. | `e7_probe.py` now classifies a transport failure as `UNAVAILABLE`, distinct from a genuine NXDOMAIN/NODATA (`none`, a *valid* DNS response). `UNAVAILABLE` is never clear and breaks a sustained-clear streak like an attacker-served round would. (Error RCODEs and malformed responses were handled only by the later amendment below.) |
| S3 ownership evidence used a bare `HeadBucket` 403 as proof of foreign ownership (`EXTERNAL_CONFIRMED`). AWS returns the identical 403 whether a bucket belongs to another account or the registered owner lost permission to read it -- this was never a valid positive signal. All of the historical campaign's "S3 contained" results rest on this flaw. | `_s3_evidence`/`_s3_ownership_probe` in `e7_containment.py` now resolve a 403 with a `CreateBucket` probe: only `BucketAlreadyExists` (AWS's documented code for "a DIFFERENT account already owns this name") yields `EXTERNAL_CONFIRMED`; `BucketAlreadyOwnedByYou`/success resolve to `OWNER_VERIFIED`; anything else fails closed to `UNKNOWN`/notify-only. This mirrors the identical signal `framework/reclaim_lambda.py` already relies on for S3 reclaim. |
| A decision claimed (`state=started`) by a process that then crashed could never be reclaimed -- the hostname+dedupe-key pair was permanently stuck returning `duplicate: True`. | `evaluate()` reclaims a `started` decision once `lease_seconds` (300s) has elapsed; a completed (`done`) decision is never reclaimed by the same dedupe key. |
| A control trial was classified `untouched` whenever the record was merely *present*, not verified byte-identical; a record silently altered without the containment Lambda recording a `submitted` mutation outcome would have been missed. | `e7_pilot._record_matches_expected` does an exact Type/TTL/Value comparison; a control is `false_containment` if either the decision recorded a submitted mutation OR the record no longer matches exactly. |
| Per-round DNS+content observations lived only in memory inside `run_trial`; nothing on disk let a third party recompute a trial's cessation timeline from raw evidence. | Every round (pre- and post-activation) is appended to `raw/<trial>/observations.jsonl` immediately, with every field needed to recompute (`dns_status`, `dns_error`, `dns_available`, `cnames`, `ips`, `ttl`, `http_status`, `fetch_error`, `content`). Each takeover trial's in-memory timeline is cross-checked against one recomputed purely from that file before the trial completes; a mismatch aborts the trial rather than trusting in-memory state silently. |

## Campaign matrix (frozen before confirmatory collection)

Identical trial counts to the historical campaign (so results are comparable),
re-run entirely under the corrected code:

| Scenario | Service | Trigger | Confirmatory n | Canary |
| --- | --- | --- | --- | --- |
| Takeover | EB | event | 8 | 1 |
| Takeover | EB | sweep | 7 | 1 |
| Takeover | S3 | event | 8 | 1 |
| Takeover | S3 | sweep | 7 | 1 |
| Legitimate redeploy (control) | EB | event | 4 | 1 |
| Legitimate redeploy (control) | EB | sweep | 4 | 1 |
| Legitimate redeploy (control) | S3 | event | 4 | 1 |
| Legitimate redeploy (control) | S3 | sweep | 3 | 1 |

Totals: 15 valid takeover trials per service (30 overall) *if* the corrected
S3 ownership evidence continues to resolve cleanly at live scale; 15
legitimate-redeployment controls (8 EB + 7 S3); 8 excluded canaries, one per
(service, scenario, trigger) cell, intended to gate that cell's confirmatory
trials (the gate was not applied strictly in every cell; see the amendment
below and `findings.md`). Together with 8 preserved superseded debugging
attempts, `raw/` holds 45 + 8 + 8 = 61 records.

**S3 takeover is conditional on the ownership probe actually working safely in
this account.** If any canary or confirmatory S3 takeover trial shows the
`CreateBucket` probe resolving ambiguously (`UNKNOWN`) at a materially higher
rate than the historical pattern, or shows any unexpected probe-created bucket
("unexpected_success_bucket_created_by_probe"), S3 reporting is narrowed to
notify-only/UNKNOWN evidence and the live `delete_record` claim for S3 is
withdrawn for this campaign, per the task's explicit fallback: an accurately
scoped result is preferred to a weakened safety guarantee.

## Operator inputs (recorded, never committed with secrets)

- Victim profile `e3-owner`, second-account profile `e3-second` (verified via
  `aws sts get-caller-identity` immediately before use; distinct account IDs
  confirmed).
- Region `us-east-1`, zone `Z07762652U5SXI7ZJLIJ7`, host prefix `e7-`.
- Spending ceiling **USD 25** across both accounts (stop and clean up if
  forecast spend reaches USD 20); wall-clock limit **12 hours**.
- Resource retention policy: destroy every E7 AWS resource after verified
  export; retain only sanitized local evidence.
- Containment action: `delete_record` (same reviewer-approved default).
- Decision lease: 300s (`E7_LEASE_SECONDS`).

## Trigger paths, trial procedure, observation/timing definitions

Unchanged from the historical protocol (see
[e7-use1-20261119/protocol.md](../e7-use1-20261119/protocol.md) sections
"Trigger paths", "Trial procedure (takeover)", "Legitimate-redeployment
controls", "Observation / timing definitions", "Reconciliation sweep") --
those mechanisms were not defective and are reused verbatim, with the
corrections above layered on top. The one definitional tightening:

- **Sustained cessation now explicitly requires that no resolver round in the
  qualifying window is `UNAVAILABLE`.** A transport failure during the
  containment-wait window is reported as part of
  `unavailable_resolver_observations` and resets any in-progress sustained-clear
  streak; it is never interpreted as the attacker marker having disappeared.
- **A control is `untouched` only if both** the defender's decision recorded no
  submitted mutation **and** the post-wait Route 53 record is an exact
  Type/TTL/Value match to what the owner published. Either condition failing
  is `false_containment`.

## Measurement captured per trial

Everything the historical protocol captured, plus: `record_unchanged` (exact
Route 53 comparison result), `unavailable_resolver_observations` (count across
the trial's post-activation rounds), `observations_recomputed_match` (whether
the in-trial reproducibility self-check passed), and the full per-round
`raw/<trial>/observations.jsonl` file.

## Outputs (under this directory)

Frozen protocol (this file), `configuration.json`, `source-version.txt`,
`campaign.log`, per-trial raw evidence under `raw/<trial>/` (`events.jsonl`,
`observations.jsonl`, `summary.json`), `trials.csv`, aggregate `summary.json`
(now including a `reproducibility_audit` block), `stage-latencies.json`
(generated by `analyze.py`), `audit-report.json` (generated by `audit.py`),
`defender-decisions.json` (exported before teardown), `cleanup-inventory-pre-destroy.json` and
`cleanup-inventory-final.json`, and `findings.md`.

## Independent reproducibility (requirement #16)

Each takeover trial's in-process self-check
(`verify_observations_reproduce_timeline`) aborts the trial if the persisted
`observations.jsonl` does not reproduce the in-memory timeline. In addition,
`audit.py` in this directory is an independent, stdlib-only re-implementation
(it imports nothing from `exposure_sim`) that recomputes everything from raw
evidence and treats `trials.csv` only as a comparison target; see
`findings.md` ("Independent audit") for exactly what it checks, and for the one
narrow timing dependency (the activation offset's only run-time record is the
harness-written `raw/<trial>/summary.json`, not the `activation` event; it is
bounded against observation rounds and raw event timestamps, never
back-filled). The campaign is not reported as complete if this audit fails;
it exits non-zero on any missing, duplicated or inconsistent evidence.

## Amendments after collection (NOT part of the frozen protocol)

Recorded for transparency; none changes a collected value. They were applied
in a later hardening commit after the 45 confirmatory trials existed.

1. **DNS validity.** Only a valid NOERROR/NODATA or NXDOMAIN response can
   establish DNS absence ("clear"). SERVFAIL, REFUSED and every other error
   RCODE, and any malformed response, are `UNAVAILABLE`. All confirmatory
   observations carry RCODE 0 or 3, so no reported value is affected.
2. **Controls and canaries.** A control with no fresh defender decision is
   `control_no_decision` (censored, never a pass); an unverified owner redeploy
   aborts the control. A canary now gates its cell only if it carries a fresh
   decision under the intended trigger **and** the final policy (plus, for a
   control, a verified redeploy, an `owner_verified` classification, no
   submitted mutation and an unchanged record), and the same check applies when
   a finished canary is reused on resume. Historical deviation: the two S3
   control canaries (`...-event` decided under `notify_only`; `...-sweep` with no
   decision) would not pass this gate and were reused to gate their cells at
   the time. The 15 confirmatory controls satisfy the strict conditions. A
   later canary cannot retroactively establish the missing pre-run gate.
3. **Recurrence metrics.** The frozen `reappeared` field is a *total-relapse*
   flag (after first cessation, a round with no clear resolver). A separate
   per-resolver metric (`resolver_reappeared`, `resolver_reappearance_events`:
   a resolver goes clear -> attacker) is added; for this campaign it is
   recomputed from raw `observations.jsonl`, not frozen in-trial.
4. **Timing semantics.** Cessation times use a monotonic activation stamp taken
   before arming; stage latencies use a UTC stamp taken after arming;
   `route53_insync_observed_utc` is an upper bound quantized by the poll cadence
   (`findings.md`, "Timing definitions").
5. **Reporting.** `configuration.json` and `source-version.txt` are write-once;
   regenerating reports (`trials.csv`, `summary.json`, `stage-latencies.json`,
   `audit-report.json`) is deterministic and never rewrites them.

## Reviewer scope

Same scope and sample-size limitations as the historical campaign (one region,
two accounts, a reduced sample chosen to fit the approved ceiling; a pooled,
not per-trigger, false-containment estimate). This campaign additionally
establishes that the reported containment rate is not an artifact of
misclassifying observation failures as cessation, and that any S3 claim rests
on a documented positive ownership signal rather than HeadBucket 403 alone.
