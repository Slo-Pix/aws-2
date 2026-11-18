# E7: Post-takeover containment

Status: **complete in the frozen scope** (campaign `e7-use1-20261119`, run
2026-11-18): 15/15 verified takeover trials per service were contained
(95% Wilson 79.6%-100% each), and 0/15 legitimate-redeployment controls were
falsely contained (upper bound 20.4%; a zero observed rate is not a zero-risk
claim). See [findings](e7-use1-20261119/findings.md), the frozen
[protocol](e7-use1-20261119/protocol.md) (with recorded deviations),
[trials.csv](e7-use1-20261119/trials.csv),
[summary.json](e7-use1-20261119/summary.json), and the
[cleanup inventory](e7-use1-20261119/cleanup-inventory-final.json). See also
[the proposal](../../proposal.md).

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
