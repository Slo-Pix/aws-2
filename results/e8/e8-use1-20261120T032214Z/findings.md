# E8 findings: S3 account regional namespace (campaign `e8-use1-20261120T032214Z`)

**This file is the single source of truth for E8 claims.** The README pages
only summarize and link. Covers RQ5 and reviewer points A1/B9. Run 2026-11-20
(UTC 03:23 to 07:11 for the final canary + trial run, preceded by two
superseded canary attempts), us-east-1, owner account `063693212554`, second
account `138067046804`, reused zone `e3-lab.ishan-gupta.dev` with `e8-*` labels.
Protocol: [protocol.md](protocol.md) (frozen before the first mutation, with two
dated amendments).

## Answers

**E8a. Can a second authorized account recreate the exact owner-qualified name
of a deleted account-regional namespace bucket?** In this campaign: **no, in
0 of 15 valid trials** (95% Wilson interval for the acquisition rate 0%-20.4%),
over a 549-608 s window after each verified deletion. Every one of the 146
second-account attempts that used the documented namespace parameter on the
exact deleted name was rejected immediately (HTTP 400, error code
`InvalidBucketNamespace`), starting 1.7-5.1 s after the owner's deletion was
verified. In every trial the same second account, with the same credentials,
header, region and prefix shape, **could** create and delete its OWN correctly
qualified namespaced bucket both before and after the window (15/15 start, 15/15
end), and the owner **could** recreate the exact name after the window (15/15).
Scope: this is a measured rejection behaviour of one structural rule in one
region and one account pair over a 10-minute window; it is **not** a proof that
the name can never be recreated, and the 15 trials are not 15 independent tests
of universal security.

**E8b. Can a namespaced bucket serve an inert static website through an
authorized custom hostname?** Split by access path (3 confirmatory checks plus
the canary, all valid):

| Path | Result |
| --- | --- |
| A. Website configuration accepted (public-access relaxation at bucket level, `PutBucketWebsite`, marker object, single-key public-read policy) | accepted 3/3 |
| B. Marker through the **native** S3 website endpoint `<bucket>.s3-website-us-east-1.amazonaws.com` | **served** (HTTP 200, exact marker bytes, hash-verified) 3/3, at the first poll |
| C. Marker through an **authorized custom hostname** `e8-w-...-ns.e3-lab.ishan-gupta.dev` CNAME'd to that bucket's website endpoint (real in-AWS DNS, Host = that hostname) | **not served**: HTTP 404 from S3 in 87/87 polls over about 15 minutes in each of the 3 checks (and the canary). The error body (retained) names the failure: `Code: NoSuchBucket`, `BucketName: <the hostname itself>`. |
| Positive control: an ordinary bucket named exactly like its hostname, direct CNAME | **served** (exact marker) 3/3, at the first poll after the CNAME was INSYNC |

A native 200 does not establish custom-hostname compatibility, and it did not
here. The CNAME path fails because S3 derives the bucket name from the Host
header and AWS requires the bucket name to equal the CNAME, while an
account-regional name must end in `-<account>-<region>-an`. A hostname under the
authorized domain ends in `.dev`, so no hostname under it can equal a
namespaced bucket name. The naming probes confirm
S3 enforces both directions: the namespace header with a hostname-style name
lacking the suffix is rejected (`InvalidNamespaceHeader`, 3/3), and a `-an` name
without the header is rejected (`MissingNamespaceHeader`, 3/3). The hostname was
never rewritten away from the requested host (audit-checked) and the bucket name
was never presented as the Host to fake a success.

Not measured (kept as such): HTTPS, CloudFront or any proxy/CDN in front of a
namespaced bucket (not authorized or deployed; no claim is made about them), the
S3 REST endpoint with a custom domain, other regions/domains, and the
shared-global-namespace deletion/recreation case (not re-measured; AWS
documents re-creation by anyone, and E4/E7 measured a ~3600 s release).

## Scenario matrix

| Scenario | Namespace | Access path | Evidence status |
| --- | --- | --- | --- |
| Delete, then cross-account exact-name recreation | account-regional | S3 API | **measured**: 0/15 acquired |
| Delete, then cross-account recreation | shared global | S3 API | not re-measured; documentation plus earlier E4/E7 evidence |
| Website | account-regional | native website endpoint | **measured**: served 3/3 |
| Website | account-regional | direct CNAME custom hostname under the authorized domain | **measured**: not served 3/3 (NoSuchBucket); structural naming incompatibility |
| Website (positive control) | global, bucket named = hostname | direct CNAME custom hostname | **measured**: served 3/3 |
| Website | account-regional | HTTPS / CloudFront / proxy | **unmeasured** (documentation only; not authorized) |

## Counts, errors and exclusions

- 15 confirmatory namespace trials (`ns-001..015`): all `rejected_control_validated`,
  0 `acquired`, 0 censored, 0 invalid. 146 primary-mode attempts (9 or 10 rounds
  per trial, every 60 s): 146 x HTTP 400 `InvalidBucketNamespace`; no retryable
  or request-error codes occurred; no `OperationAborted` lock was seen.
- Same 146 attempts in the other two modes, kept as separate observations: no
  header -> `MissingNamespaceHeader` 146/146; header `global` ->
  `InvalidNamespaceHeader` 146/146. These are request-shape rejections of a
  `-an` name and are **not** evidence of protection by themselves; they show the
  name cannot be created outside namespace mode either.
- Trial status uses the controls, not the error-code name. The only code AWS's
  cited pages describe ("name not available", `BucketAlreadyExists`) never
  occurred, so no trial counts as `rejected_documented_unavailable`. The
  observed code names `InvalidBucketNamespace`, `MissingNamespaceHeader` and
  `InvalidNamespaceHeader` are **not** in the AWS pages cited in the protocol
  (third-party write-ups corroborate `InvalidBucketNamespace`; they are not AWS
  documentation), so they are reported as observed codes only.
- 3 confirmatory website checks (`web-001..003`): all valid.
- Canaries retained: `canary-ns`, `canary-web` (attempt 3, both passed strict
  gating). Superseded and preserved with a `SUPERSEDED.md` each (4):
  `canary-ns-superseded-1` (passed; superseded by a code change),
  `canary-web-superseded-1` (failed: control got HTTP 307),
  `canary-ns-superseded-2` (passed; superseded by a code change),
  `canary-web-superseded-2` (failed: see below). Records: 15 + 3 confirmatory,
  2 retained canaries, 4 superseded = 24 summaries.

## Gates, revisions and the vantage problem (full accounting)

| Attempt | Revision / code fingerprint | Outcome |
| --- | --- | --- |
| 1 | `3b73c31` / `7104e507...`, web poll horizon 120 s | `canary-ns` passed; `canary-web` failed its gate: the positive control returned HTTP 307, `Location` not captured. Superseded. |
| 2 | `5863503` / `a30f976f...`, horizon 900 s, headers captured | `canary-ns` passed; `canary-web` failed: the captured `Location` header showed a **campus web-filter block redirect** (`gateway.iiitm.ac.in`, `webcat`) for every plain-HTTP request whose Host is under the test domain, both for the namespaced hostname and for the ordinary-bucket control: those 87 polls x 2 were never S3 results. The native `amazonaws.com` endpoint was not intercepted. Superseded. |
| 3 (final) | `63fb2b0` / `4d143f2d...` | All custom-hostname and native fetches go through a minimal in-AWS prober Lambda (operator-approved on 2026-11-20); both canaries passed; confirmatory trials ran under these fingerprints. |

The same filter was the reason E7 used an in-AWS prober. Every confirmatory
website observation records `vantage = aws-lambda:e8-prober`, the in-AWS
resolver's answer and the response headers; the audit rejects any observation
not fetched from that vantage. The DoH answers from the operator network are kept
only as DNS evidence. The prober (function, role, role policy, log group) was
deleted after the run and verified absent.

Post-run changes: only `write_reports` in `e8_live.py` (superseded attempt
directories are listed separately and no longer mixed into the retained-trial
CSVs, which had duplicated the canary ids) and the audit/tests. The
evidence-producing code (`e8_namespace.py`, `e8_prober.py`) is unchanged since
`63fb2b0`; `summary.json` records the trials' own code/config fingerprints
(`trial_fingerprints`), not a hash of the code that regenerates the report.
The recorded `4d143f2d...` is `63fb2b0` hashed from a CRLF checkout; the
fingerprint function now normalises line endings (see the
[results README](../../README.md#reproducibility-status-2026-11-21)).

## Independent audit

`audit.py` is stdlib-only and imports nothing from the production code. From
`raw/*/events.jsonl` it re-derives, for all 15 namespace trials and 4 website
runs: the exact matrix (no missing, duplicate or unexpected directory; every
superseded attempt carries its note); namespace creation (parameter
`account-regional`, name `<prefix>-<owner>-us-east-1-an`); owner verification
with `ExpectedBucketOwner`; deletion and a clean not-found afterwards (a 403
would mean someone else holds the name); the second account's exact-name
attempts in all three modes in every round across the window; its own-name
start/end controls; each attempt's category from the raw error codes; the trial
status from those attempts (a stored status or "protected" flag is never
trusted); owner recreation strictly after the window; cleanup per bucket; scope
(nothing outside the trial's names); and, for the website runs, the marker-hash
match, real Host headers, the in-AWS vantage, valid DNS, the naming probes and
the custom-hostname error bodies. `trials.csv`, `website.csv` and the per-trial
summaries are comparison targets only. Result: `audit_passed: true`, 0 failures
(`audit-report.json`); `test_e8_audit.py` shows it fails loudly on missing,
duplicated, tampered or insufficient evidence.

Disclosed limits of the evidence: no namespace field is returned by
`HeadBucket`/`ListBuckets`, so "namespace evidence" is the recorded parameter
plus the documented name format and the naming probes. The frozen
`ns_custom_consistent_negative` flag is 0/3 because S3's website 404 body is
HTML and the production parser read only XML error codes; the audit extracts the
code and bucket name from the retained 300-byte body head independently and
finds `404 / NoSuchBucket / BucketName = the hostname` in 87/87 polls of every
check. Timestamps are harness-clock; `since_delete_s` is monotonic from the
verified deletion.

## Reproducibility and cleanup

`trials.csv`, `website.csv`, `summary.json` and `audit-report.json` regenerate
twice byte-identically; `configuration.json` and `source-version.txt` are
write-once (the superseded originals are kept). Final inventory
`cleanup-inventory-final.json`: `fully_clean: true` in both accounts: no `e8-*`
buckets, no prober function/role/log group, no `e8-*` records in the preserved
zone. Estimated cost: well under USD 1 (a few thousand S3 requests, several
hundred Lambda invocations, 24 short-lived records); billing was not queried.

## Limitations

n = 15, one region, one account pair, one 10-minute window per trial, one
structural rule; no claim about permanence, other regions or accounts, other
bucket configurations, or an attacker who adapts. The error-code names are
observed, not AWS-documented here. Website result C is specific to direct CNAME
hosting under the authorized domain over plain HTTP from an in-AWS vantage.
HTTPS/CDN/proxy paths are unmeasured. The global-namespace baseline is
documentation plus earlier campaigns, not a new measurement. Public-read access
was granted only to the single marker key of each test bucket and removed with
the bucket.

## Reproduction

From `Subdomain-Takeover-in-AWS/code` (profiles `e3-owner`, `e3-second`):

```
python -m exposure_sim.e8_live --campaign e8-use1-20261120T032214Z --results-root ../../results/e8 \
  --subtree e3-lab.ishan-gupta.dev --zone-id Z07762652U5SXI7ZJLIJ7 \
  --owner-account 063693212554 --second-account 138067046804 --stage report   # offline
python ../../results/e8/e8-use1-20261120T032214Z/audit.py                         # exit 1 on any failure
python -m pytest -q
```

(The live run used `--stage prober-deploy`, `--stage all --canary-attempt 3
--execute`, `--stage prober-delete`, `--stage inventory`; do not repeat it.)
