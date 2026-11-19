# E7: Post-takeover containment

Status: **complete and measured** via the corrected campaign
`e7-use1-20261119-rerun-20261119T062528Z` (run 2026-11-19): **15/15 verified
takeover trials per service were contained** (95% Wilson 79.6%-100% each), and
**0/15 legitimate-redeployment controls were falsely contained** (upper bound
20.4%; a zero observed rate is not a zero-risk claim). An independent
post-campaign audit (`audit.py`) recomputed every one of the 45 confirmatory
trials from raw evidence alone and found zero mismatches
(`trials_checked: 45, trials_with_mismatch: 0`). See
[findings](e7-use1-20261119-rerun-20261119T062528Z/findings.md), the frozen
[protocol](e7-use1-20261119-rerun-20261119T062528Z/protocol.md),
[trials.csv](e7-use1-20261119-rerun-20261119T062528Z/trials.csv),
[summary.json](e7-use1-20261119-rerun-20261119T062528Z/summary.json), and the
[cleanup inventory](e7-use1-20261119-rerun-20261119T062528Z/cleanup-inventory-final.json).
See also [the proposal](../../proposal.md).

The earlier campaign `e7-use1-20261119` is retained unmodified for comparison
but is **non-confirmatory**: its headline numbers rested on (1) a probe defect
that could count a DNS/HTTP transport failure as cessation, and (2) an S3
"foreign ownership" signal (`HeadBucket` 403 alone) that AWS also returns when
the owner merely lost permissions -- so no S3 "contained" result in that
campaign is valid positive-ownership evidence. Both defects (plus a
decision-dedup lease gap and an un-persisted-observations gap) are fixed in
the code that produced the corrected rerun; see that campaign's protocol for
the full defect-to-fix mapping, and its findings for two further defects
(an S3 retry-window gap and a stale-decision-acceptance bug) found and fixed
live while validating canaries, before any confirmatory trial ran. **Do not
cite the historical campaign's containment rates; cite only the corrected
rerun above.**

Covers A4 and RQ4. The deployed containment/reconciliation controller
(`Subdomain-Takeover-in-AWS/framework/e7_containment.py` +
`framework/e7/main.tf`) is isolated from the preventive DART stack: its own
Terraform state, its own `team-e7-*` namespace, no shared event rules, and an
IAM policy that scopes DNS mutation to `e7-*` CNAMEs in the authorized zone.
Notify-only is the default; DNS mutation requires explicit policy opt-in and a
positive external-ownership finding (for S3, a `CreateBucket` probe resolving
to `BucketAlreadyExists`, not a bare `HeadBucket` 403). A failed reclaim, HTTP
403/404, DNS availability, or Ready alone never counts as proof of external
ownership.

Key limits (details in the findings): only `delete_record` was measured live;
controls are the easy same-account redeploy class and unknown/ambiguous
ownership is covered only by offline tests; cessation is observed from one AWS
egress through Google and Cloudflare DoH; the zone was the reused E3 zone with
an `e7-` prefix; S3 cross-account release took about 3600-3650 s, so S3
takeover trials ran as one concurrent batch. The controller stack was
destroyed after the campaign, after the defender's decision records were
exported; the post-destroy cleanup inventory reports `fully_clean: true`.

Covers A4 and RQ4. The deployed containment/reconciliation controller
(`Subdomain-Takeover-in-AWS/framework/e7_containment.py` +
`framework/e7/main.tf`) is isolated from the preventive DART stack: its own
Terraform state, its own `team-e7-*` namespace, no shared event rules, and an
IAM policy that scopes DNS mutation to `e7-*` CNAMEs in the authorized zone.
Notify-only is the default; DNS mutation requires explicit policy opt-in and a
positive external-ownership finding. A failed reclaim, HTTP 403/404, DNS
availability, or Ready alone never counts as proof of external ownership.

Key limits (details in the findings): only `delete_record` was measured live;
controls are the easy same-account redeploy class and unknown/ambiguous
ownership is covered only by offline tests; cessation is observed from one AWS
egress through Google and Cloudflare DoH; the zone was the reused E3 zone with an
`e7-` prefix; S3 cross-account release took about 3600 s, so S3 takeover trials
ran as one concurrent batch. The controller stack was destroyed after the
campaign, after the defender's decision records were exported.
