# E8: S3 account regional namespace

Status: **complete and measured** via campaign `e8-use1-20261120T032214Z` (run 2026-11-20,
us-east-1). Covers RQ5 and reviewer points A1/B9. The single source of truth for
every E8 claim, count, deviation and limitation is
[findings.md](e8-use1-20261120T032214Z/findings.md); this page only summarizes and links. See also
the frozen [protocol](e8-use1-20261120T032214Z/protocol.md) (two dated amendments),
[trials.csv](e8-use1-20261120T032214Z/trials.csv), [website.csv](e8-use1-20261120T032214Z/website.csv),
[summary.json](e8-use1-20261120T032214Z/summary.json), the independent
[audit report](e8-use1-20261120T032214Z/audit-report.json) and the
[final cleanup inventory](e8-use1-20261120T032214Z/cleanup-inventory-final.json). See also
[the proposal](../../proposal.md).

- **Namespace deletion / cross-account recreation:** the real feature
  (`BucketNamespace=account-regional`, `<prefix>-<account>-<region>-an`) was
  used. **0 of 15** valid trials let a second authorized account recreate the
  exact deleted owner-qualified name (95% Wilson 0%-20.4%): 146 of 146 attempts
  were rejected (`InvalidBucketNamespace`), while the same account could create
  its own qualified name (15/15 before and after) and the owner could recreate
  its own name after the window (15/15). One structural rule, one region and
  account pair, a 10-minute window: not a proof of permanence, and the trials
  are not independent tests of universal security.
- **Website:** the namespaced bucket serves the exact marker through the
  **native** S3 website endpoint (3/3), but **not** through a direct
  custom-hostname CNAME under the authorized domain (HTTP 404 `NoSuchBucket`,
  87/87 polls in each of 3 checks): S3 routes by the Host name, the bucket name
  must equal the hostname, and a namespaced name must end in `-an`, so the two
  cannot both hold. An ordinary bucket named exactly like its hostname works
  (positive control, 3/3). HTTPS, CloudFront and proxy paths are **unmeasured**.
- **Accounting and deviations (details in findings):** 15 + 3 confirmatory,
  2 retained canaries and 4 superseded canary attempts (24 summaries). The
  first two canary attempts were superseded after the website canary failed;
  the second failure was the operator network's web filter redirecting the test
  domain, so all website fetches went through a minimal, operator-approved
  in-AWS prober Lambda (deleted afterwards). Observed error-code names are not
  AWS-documented in the cited pages. The global-namespace case was not
  re-measured.
- **Independence and cleanup:** the stdlib-only audit passes (0 failures) and
  reports regenerate byte-identically (true after the 2026-11-21 line-ending
  and fingerprint fix; see the [results README](../README.md)); the final inventory reports
  `fully_clean: true` in both accounts (no `e8-*` buckets, prober resources or
  records; the reused zone is preserved).
