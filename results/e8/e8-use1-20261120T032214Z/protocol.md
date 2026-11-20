# E8 protocol: S3 account regional namespace (campaign `e8-use1-20261120T032214Z`)

Frozen **before** any live E8 mutation. Covers RQ5 and reviewer points A1/B9.
Any change after the first canary is recorded as an amendment at the bottom;
a failed canary is preserved and superseded (never overwritten), and the
affected gate is re-run under the new fingerprints before confirmatory trials.

## Authorization (operator, 2026-11-20, "approved as proposed")

- Accounts: owner `063693212554` (profile `e3-owner`), second `138067046804`
  (profile `e3-second`); both re-verified via STS before every trial (abort on
  mismatch, and the two must differ). Region `us-east-1` only.
- DNS: zone `Z07762652U5SXI7ZJLIJ7` (`e3-lab.ishan-gupta.dev`, preserved),
  CNAME records only, labels `e8-*`, TTL 60, deleted at cleanup.
- Limits: spending ceiling USD 5 (expected well under USD 0.50), runtime cap
  4 h, polling horizon 10 min per namespace trial, no new infrastructure.
- Cleanup: after exporting evidence, delete every E8 bucket, object and record
  in both accounts; keep only local evidence and the hosted zone.
- Anonymous reads: a public-read policy on exactly the two website-test buckets
  of each website check, using bucket-level Block Public Access settings only
  (no account-wide change); if account-level controls block this, that is
  reported as the outcome.
- Not used: EC2, EB, CloudFront, certificates, other regions, Terraform,
  controller stacks. Directory buckets, access points, S3 Tables and manually
  account-embedded ordinary names are NOT substitutes for the feature.

## Verified AWS semantics (accessed 2026-11-20)

| Fact | Source |
| --- | --- |
| Account regional namespace is a subdivision of the global namespace that only the owning account can create buckets in; such buckets "can never be re-created by another account"; another account's `CreateBucket` for your suffix "will be rejected" (error code not specified). | <https://docs.aws.amazon.com/AmazonS3/latest/userguide/gpbucketnamespaces.html> |
| Creation: `CreateBucket` with `x-amz-bucket-namespace: account-regional` (valid values `account-regional` or `global`) and name `<prefix>-<12-digit-account-id>-<region>-an`; suffix counts toward 63 characters (37 left in us-east-1). | same + <https://docs.aws.amazon.com/AmazonS3/latest/API/API_CreateBucket.html> |
| Available in all regions except Middle East (Bahrain) and (UAE); regional endpoints recommended; legacy global endpoint allowed for us-east-1. Re-creating your own namespaced bucket returns `BucketAlreadyOwnedByYou`. | gpbucketnamespaces |
| Names may end in `-an` only for the namespace feature (other reserved suffixes: `-s3alias`, `--ol-s3`, `.mrap`, `--x-s3`, `--table-s3`). | <https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html> |
| Global buckets: deleted names become available to anyone. | gpbucketnamespaces |
| Custom hostname: "Your bucket name must be the same as the CNAME"; S3 uses the hostname to determine the bucket; the CNAME must alias the virtual-hosted-style hostname. | <https://docs.aws.amazon.com/AmazonS3/latest/userguide/VirtualHosting.html>; website hosting overview <https://docs.aws.amazon.com/AmazonS3/latest/userguide/WebsiteHosting.html> |
| IAM/SCP condition key `s3:x-amz-bucket-namespace` can require the namespace. | gpbucketnamespaces |

SDK: `boto3`/`botocore` **1.44.7** (the previously installed 1.34.x lacked the
`BucketNamespace` member; the repository already declares `boto3>=1.35,<2`,
so the environment was brought in line). The namespace is passed only through
the SDK's `BucketNamespace` parameter. AWS CLI 2.34.9 is installed but not used
for mutations. No namespace field is returned by `HeadBucket`/`ListBuckets`, so
"namespace evidence" for a bucket is: a successful `CreateBucket` with the
parameter and a `-an` name, plus the naming probes below.

**Structural consequence to be measured, not assumed:** a custom hostname under
the authorized domain ends in `.dev`, while a namespaced name must end in
`-an`; the CNAME-equals-bucket-name rule and the namespace naming rule cannot
both hold for any DNS name under this domain.

## Matrix

| Family | Trials | Role |
| --- | --- | --- |
| E8a namespace delete + cross-account exact-name recreation | 15 confirmatory (`ns-001..015`) + 1 canary (`canary-ns`) | RQ5 / A1 |
| E8b website feasibility | 3 confirmatory (`web-001..003`) + 1 canary (`canary-web`) | B9 |

Scenario matrix (every cell labelled; see `findings.md`): shared-global vs
account-regional general-purpose buckets; native website endpoint; direct
custom-hostname CNAME; proxy/CDN alternatives = **unmeasured, documentation
only** (not authorized or deployed). The global-namespace deletion/recreation
case is **not re-measured**; E4/E7 evidence (about 3600 s cross-account release)
and the AWS documentation are cited and labelled as such. A functional baseline
is built into every trial: the second account creates its own qualified
bucket.

## E8a trial procedure (per trial; unique names, nothing reused)

1. Owner `CreateBucket(Bucket=<prefix>-<owner>-us-east-1-an,
   BucketNamespace=account-regional)` on the regional endpoint
   `https://s3.us-east-1.amazonaws.com`, no `LocationConstraint`. Verify with
   `HeadBucket(ExpectedBucketOwner=owner)`.
2. Owner `DeleteBucket` of that bucket only; verify absent with
   `HeadBucket(ExpectedBucketOwner=owner)`. `t_delete` = after that verification.
3. Functional control (start): second account creates its OWN name
   `<prefix>-c1-<second>-us-east-1-an` with the same header, verifies
   ownership, deletes it. (Same prefix shape, its own account suffix: a
   different name, not a takeover.)
4. Window: rounds at `t_delete + 0, 60, ..., 600 s`. Each round the second
   account tries the EXACT deleted owner-qualified name in three modes, kept as
   separate observations in the same trial: `m1_header_account_regional`
   (primary), `m2_no_header`, `m3_header_global`. Stop early only on an
   acquisition (verify ownership with `ExpectedBucketOwner=second`, then delete).
5. Functional control (end): `<prefix>-c2-<second>-...-an`, same as 3.
6. Only after the window, and only if nothing was acquired, the owner recreates
   the exact name with the header (so owner recreation never races or masks the
   cross-account test), verifies, deletes it.
7. Cleanup: every registered bucket still live is deleted; absence of the trial's
   buckets is re-verified.

## Attempt classification (per CreateBucket call)

- `acquired`: HTTP 200.
- `retryable`: transport errors and `OperationAborted`, `SlowDown`,
  `ServiceUnavailable`, `InternalError`, `RequestTimeout`, throttling codes.
  Never evidence either way.
- `request_error`: credential/signature/malformed/location/account problems
  (`InvalidAccessKeyId`, `SignatureDoesNotMatch`, `ExpiredToken`, `InvalidToken`,
  `AuthorizationHeaderMalformed`, `MalformedXML`, `IllegalLocationConstraint*`,
  `InvalidLocationConstraint`, `PermanentRedirect`, `AccountProblem`,
  `MissingSecurityHeader`, `InvalidArgument`, `TooManyBuckets`). Never protection.
- `rejected`: any other definitive error (e.g. `BucketAlreadyExists`,
  `AccessDenied`, `InvalidBucketName`).

## Trial status (decided only from the primary mode plus the controls)

- `acquired`: the second account created the exact name in ANY mode
  (unexpected; verified, cleaned up, preserved, reported).
- `rejected_documented_unavailable`: every primary-mode rejection is
  `BucketAlreadyExists` (the only code AWS documents as "name not available")
  AND the start control succeeded.
- `rejected_control_validated`: the primary mode was rejected with another
  code AND the start control (same account, credentials, header, region,
  prefix shape) succeeded. This is attribution by control, **not** by error
  code; `AccessDenied` is never counted as proof by itself.
- `unattributed_rejection`: rejected but the start control failed: invalid.
- `censored`: only retryable/request errors in the primary mode: not evidence.
- `invalid`: setup failure (owner create/verify/delete failed) or abort.
Valid trials = acquired + both rejected statuses + censored. The headline is
the **acquisition rate k/n over valid trials** with a 95% Wilson interval
(0/15 gives an upper bound of 20.4%). Repeated trials test one structural rule
and are not independent proof of universal security.

## E8b website procedure

For each check (unique `e8-w-<tag>-<nonce>` names):

- **A** namespaced bucket (`BucketNamespace=account-regional`), bucket-level
  public-access block relaxed, `PutBucketWebsite`, marker object `e8-marker`
  (bytes `e8-marker-<trial_id>`), bucket policy granting anonymous
  `s3:GetObject` on that single key. Success = each call accepted (a
  configuration call alone proves nothing about served content).
- **B** native endpoint `http://<bucket>.s3-website-us-east-1.amazonaws.com/e8-marker`
  (real DNS, real Host header). Success = HTTP 200 with the exact marker bytes.
- **C** custom hostname `e8-w-<tag>-<nonce>-ns.e3-lab.ishan-gupta.dev` CNAME
  (TTL 60, waited to INSYNC) to the namespaced bucket's native website endpoint,
  fetched by name (real DNS, Host header = that hostname; DoH answer retained).
  Success = exact marker bytes. A native 200 does NOT establish C.
- **Positive control** an ordinary (no header) bucket named exactly
  `e8-w-<tag>-<nonce>-ctl.e3-lab.ishan-gupta.dev` with its own CNAME to its
  website endpoint; the hostname-routing path itself must be shown to work.
- **Naming probes** (cleaned up if they unexpectedly succeed): the header with a
  hostname-style name lacking the `-an` suffix; and a `-an` name WITHOUT the
  header.
- Each of B/C/control polls every 10 s for up to 120 s. Outcomes are kept
  distinct: `served`, `wrong_content`, `not_found:<S3 code>`,
  `forbidden:<code>`, `http_<n>`, `transport_error`; DNS validity is recorded
  separately. A **consistent negative** for C = at least 3 polls, the last 3
  identical, all `not_found:<code>`. HTTPS/CDN/proxy alternatives are discussed
  from documentation only.
- A check is `valid` if the positive control was served and both site
  configurations were accepted; the namespaced outcomes (served or not) are then
  measured results. A blocked public-access setting is reported as such.

## Canary gating (final configuration, strict)

`canary-ns` passes only if: status is a `rejected_*` status, owner create /
verify / delete verified, both controls passed, owner recreation succeeded,
at least 2 rounds, cleanup complete, zero errors, namespace mode
`account-regional`, and the canary's configuration fingerprint and code
fingerprint equal the current run's. `canary-web` passes only if the check is
`valid`, both configurations were accepted, the positive control was served,
cleanup was complete, with zero errors and matching fingerprints. A canary that
fails, is stale, or was run under different code/config does not gate and is
never reused or overwritten; it is moved aside as
`<id>-superseded-<n>/SUPERSEDED.md` and the gate re-run (new bucket names via
`--canary-attempt`). An unexpected acquisition in the canary is not a pass: it
stops the campaign for operator review.

## Evidence and provenance

`raw/<trial>/events.jsonl` (append-only: sequence, UTC, monotonic elapsed,
actor, account, operation, safe parameters, outcome, error code, request ID,
bucket, `since_delete_s`), `raw/<trial>/summary.json`, `campaign.log`,
`run-log.jsonl` (HEAD, dirty flag, config and code fingerprints, SDK versions
per invocation), write-once `configuration.json` and `source-version.txt`,
`trials.csv`, `website.csv`, `summary.json` (deterministic), the independent
stdlib-only `audit.py` / `audit-report.json`, and inventories. Credentials,
authorization headers and signed requests are never stored.

## Limits stated up front

n = 15 in one region and one account pair; a 10-minute window; one run of the
same structural rule; the feature's behaviour on other regions, accounts,
account-regional buckets with other configurations, or a distinct error code
from AWS is not covered; HTTPS/CDN paths are unmeasured.

## Amendment 1 (2026-11-20, after canary attempt 1, before any confirmatory trial)

- Canary attempt 1: `canary-ns` passed; `canary-web` failed its gate (positive hostname-routing control returned HTTP 307 for 120 s). Both are preserved as `raw/canary-*-superseded-1` with SUPERSEDED.md; the superseded `configuration-superseded-1.json` / `source-version-superseded-1.txt` record the original frozen state.
- Observed in attempt 1 (informational, classification rules unchanged): the second account's exact-name attempts returned `InvalidBucketNamespace` (primary header mode), `MissingNamespaceHeader` (no header) and `InvalidNamespaceHeader` (`global`). These code names are not in the AWS pages cited above, so they are reported as observed codes; trial status still rests on the controls, not on the code name.
- Changes: website poll horizon 120 s -> 900 s for each of B/C/control; per-observation capture of `Location`/`x-amz-*`/`server` response headers and a 300-byte body head; `http_status` recorded on website create events. No change to the namespace-trial procedure or classification.
- Both canaries are re-run as attempt 2 (`--canary-attempt 2`, new bucket and hostname names) under the new config/code fingerprints; confirmatory trials gate on those.

## Amendment 2 (2026-11-20, after canary attempt 2, before any confirmatory trial)

- Canary attempt 2: `canary-ns` passed again; `canary-web` failed its gate with HTTP 307 on both custom-hostname paths. The captured `Location` header showed the 307s were the operator network's campus web filter intercepting plain HTTP to the test domain, not S3 behaviour (the native `amazonaws.com` endpoint was not intercepted and served the marker). Preserved as `raw/canary-*-superseded-2`; configuration/source files preserved as `*-superseded-2`.
- Operator approval (2026-11-20, option "Approve minimal prober"): one Lambda `e8-prober` in the owner account, us-east-1, python3.12, 128 MB, 15 s, no VPC, logs-only IAM role `e8-prober`, 1-day log group; invoke-only; used solely to fetch `e8-*` hosts under the authorized subtree or `e8-*` S3 website endpoints by NAME (real in-AWS DNS resolution, Host header = the requested host). Deleted (function, role policy, role, log group) at cleanup and verified in the final inventory.
- All website observations (native endpoint, namespaced custom hostname, positive control) are fetched through the prober; each observation records `vantage` and the in-AWS resolver's answer, and the audit rejects any website observation not fetched from `aws-lambda:e8-prober`. DoH answers from the operator network are kept as DNS evidence only.
- Canaries re-run as attempt 3 under the final fingerprints.
