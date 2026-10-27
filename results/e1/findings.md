# E1 findings and reviewer-facing interpretation

Date: 27 October 2026.

**Status: E1 complete in the approved reduced scope: 45 S3 + 10 EB trials.**
EB analysis and independent cleanup audit are complete; see
[final EB findings](eb-findings.md). This is not completion of E2-E4.

## What was measured

One authorized research account created, deleted, and immediately recreated
45 distinct empty, private, global-namespace S3 bucket names. There were
15 confirmatory trials per region in us-east-1, ap-south-1, and eu-west-1.
The same authenticated session was used for both creation and recreation.
Each successful recreation was checked with HeadBucket using ExpectedBucketOwner.
All four S3 public-access-block settings were required before measured deletion
and after recreation. No objects, public policies, website hosting, or DNS records
were created. Operations were sequential, with SDK retries disabled.

| Region | First-attempt success | 95% Wilson CI | Completion min/p50/p95/max (s) |
| --- | --- | --- | --- |
| us-east-1 | 15/15 | 79.6%-100% | 1.010 / 1.023 / 1.156 / 1.228 |
| ap-south-1 | 15/15 | 79.6%-100% | 1.144 / 1.228 / 1.423 / 1.637 |
| eu-west-1 | 15/15 | 79.6%-100% | 1.093 / 1.126 / 1.228 / 1.228 |

Completion spans deletion-request start through successful recreation-response
completion, including API/network latency. All 45 observations are left-censored:
the conservative observed interval is [0, completion latency]. These are not
exact D_owner values or an exact-zero distribution. Quantiles use linear
interpolation at index (n-1)*p.

The [generated table](s3-20261027-run02/table.md),
[interval plot](s3-20261027-run02/owner-intervals.png),
[trial CSV](s3-20261027-run02/trials.csv), and
[summary JSON](s3-20261027-run02/summary.json) contain the results.
Each trial directory also retains its manifest, API event log, and result.
Timing spans, HTTP statuses, SDK retry counts, reclaim ownership verification,
and cleanup observations were checked against all 45 CSV rows.

## Failures and sample accounting

- Run 01: one successful us-east-1 canary, excluded from inference. Its first
  confirmatory trial failed at setup CreateBucket with AWS InternalError,
  HTTP 500, request ID R98V13SSDFPQ7MAB. No measured deletion/reclaim occurred.
  The campaign stopped; an immediate prefix audit returned no buckets.
- Run 02: three successful regional canaries, excluded from inference, followed
  by 45 successful confirmatory trials. No measured retry or timeout occurred.
- Across both runs: four successful canaries, 45 valid confirmatory trials, and
  one setup-invalid confirmatory attempt. Do not describe this as 46/46 measured
  successes or silently hide the setup failure.
- The original Run 01 result labeled the setup failure's cleanup `not_required`.
  An HTTP 500 is actually ambiguous until audited. This report supersedes that
  label with the observed empty inventory; the original raw file is preserved.
  The runner now explicitly labels ambiguous server-side setup failures.

## Cleanup and cost

Every successfully created bucket has per-trial verified-absence evidence.
The [final prefix audit](s3-20261027-run02/cleanup-prefix-audit.json)
also returned an empty list. No E1 residual buckets were found.
Existing non-E1 buckets were untouched.

EB compute was subsequently provisioned and removed for the reduced campaign.
The final independent audit found no scoped E1 trial resources. Shared regional
EB storage, including deployment logs, was retained and inventoried in
[the cleanup audit](eb-20261027T064926Z/cleanup-audit.json).
Billing was not queried, so no exact dollar spend or zero-cost claim is made.
The E1 approval was USD 10; it is not an unlimited future-work budget.

## Reviewer disposition

### A3: owner's immediate S3 reclaim ignored

The expanded S3 sample requirement is met: 15 trials in each of three regions,
not only the four historical owner trials. This is direct owner-side evidence
consistent with immediate reclaim, with completed-call timing rather than only
attempt-start offsets.

The offline two-delay model and immediate-owner baseline were corrected earlier.
Together, these support correcting the paper's treatment of S3. They do not
establish that adaptive retry beats immediate owner reclaim. D_owner = 0 remains
a modeling approximation, not an exact empirical estimate.

Suggested response:

> We distinguish owner and cross-account eligibility and include immediate
> owner reclaim as a baseline. We additionally ran 45 same-account S3
> delete/recreate trials, 15 in each of three regions. All succeeded on the
> first recreate attempt (per-region 95% Wilson interval 79.6%-100%).
> Completed-call observations bound eligibility from zero to at most 1.637 s
> from deletion-request start in this sample; they do not prove exact-zero
> release time. We therefore do not claim an adaptive-policy advantage for S3.

This closes the expanded S3 measurement component of A3, not every requirement
of A3 or of the revision.

### B2 and EB-related A3 interpretation

EB owner eligibility was measured in 10 confirmatory trials in us-east-1.
All ten reclaimed and reached verified Ready; none was accepted on the first
attempt. The observed request-to-acceptance median was 132.726 s, with maximum
198.657 s, and all release observations are interval-censored. Verified-reclaim
95% Wilson CI is 72.2%-100%. See [EB findings](eb-findings.md) for lower/upper
bounds, readiness latency, exclusions, prior blockers, and cleanup inventory.
These observations show that immediate attempts encountered unavailable names
in this configuration; they do not prove that adaptive retry outperforms
fixed retries, or compare the owner to another account.

E2-E4 remain necessary for the deployed EB responder, controlled content
verification, and live policy comparison. E1 S3 observations do not close B2.

### A2 and other reviewer issues

These are live resource-lifecycle trials, not deployed defender-versus-attacker
races. They do not close A2's live policy evaluation, A4's containment, or
the tool, namespace, and prevalence requests.

## Limitations

One account, one date, 15 S3 trials per region and 10 EB trials in one region,
private empty buckets/no-ingress EB environments, no concurrent
claimants, and a sequential workload limit generalization. API/network latency
is included. First-attempt success does not prove a guaranteed owner-only
window, universal availability, exact-zero timing, or defence effectiveness.
Existing cross-account datasets are separate and were not rerun here.
The manuscript PDF and deployed controller were not changed.

## Reproduction and verification

Analyze existing records without creating resources:

```bash
/home/slopixel/aws/.venv/bin/python results/e1/analyze_s3.py
/home/slopixel/aws/.venv/bin/python -m unittest discover \
  -s results/e1 -p test_run_s3.py -v
```

Run these commands from the workspace root. The live invocation used:

```bash
# Creates/deletes new resources: do not rerun without authorization.
/home/slopixel/aws/.venv/bin/python results/e1/run_s3.py \
  --profile coll-attacker --expected-account YOUR_AUTHORIZED_ACCOUNT_ID \
  --output results/e1/NEW_UNIQUE_RUN_DIRECTORY --confirmatory
```

The saved configuration records boto3 version, account fingerprint, regions,
retry settings, and sample plan. Source hashes are retained in Run 02.
The seven focused tests cover parameter construction, quantiles, Wilson bounds,
successful lifecycle cleanup, permission-denied stopping, non-retry of unexpected
ownership, and ambiguous setup outcomes. Pylance syntax validation passed for
the runner and analyzer.
