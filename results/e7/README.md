# E7: Post-takeover containment

Status: **complete and measured** via the corrected campaign
`e7-use1-20261119-rerun-20261119T062528Z` (run 2026-11-19): **15/15 verified
takeover trials per service were contained** (95% Wilson 79.6%-100% each), and
**0/15 legitimate-redeployment controls were falsely contained** (upper bound
20.4%; a zero observed rate is not a zero-risk claim).

[findings.md](e7-use1-20261119-rerun-20261119T062528Z/findings.md) is the
single source of truth for every E7 claim, number, correction and limitation;
this page only summarizes and points. See also the frozen
[protocol](e7-use1-20261119-rerun-20261119T062528Z/protocol.md) (with its
post-collection amendments), [trials.csv](e7-use1-20261119-rerun-20261119T062528Z/trials.csv),
[summary.json](e7-use1-20261119-rerun-20261119T062528Z/summary.json), the
[audit report](e7-use1-20261119-rerun-20261119T062528Z/audit-report.json), the
[cleanup inventory](e7-use1-20261119-rerun-20261119T062528Z/cleanup-inventory-final.json)
and [the proposal](../../proposal.md). Covers A4 and RQ4.

What the audit does and does not say: an independent, stdlib-only audit
(`audit.py`, no import of the production code) recomputed all 45 confirmatory
trials from raw run evidence plus the defender's exported decisions and found
zero mismatches. `trials.csv` is a comparison target, not evidence. One narrow
dependency is disclosed: the activation offset behind the cessation *seconds*
was not persisted in the activation event; it comes from the harness's per-trial
summary file and is bounded against the raw observations and event timestamps.

Process deviations (disclosed in the findings; they do not change the live
headline): (1) only **6 of the 8** retained canaries pass strict final-policy
gating; the two S3 control canaries were decided under `notify_only` or have no
decision, yet were reused to gate their cells, and a pre-run gate cannot be
re-established retroactively; (2) transient single-resolver recurrences of
attacker content are common (19/30 takeover trials; the frozen total-relapse
flag `reappeared` is 5/30) and their cause is unexplained; (3) 61 records are
under `raw/`: 45 confirmatory + 8 retained canaries + 8 superseded attempts.

The earlier campaign `e7-use1-20261119` is retained unmodified but is
**non-confirmatory**: its headline rested on (1) a probe defect that could count
a DNS/HTTP transport failure as cessation, and (2) an S3 "foreign ownership"
signal (`HeadBucket` 403 alone) that AWS also returns when the owner merely
lost permissions, so no S3 "contained" result there is valid positive-ownership
evidence. **Do not cite the historical campaign's containment rates; cite only
the corrected rerun above.**

The deployed containment/reconciliation controller
(`Subdomain-Takeover-in-AWS/framework/e7_containment.py` +
`framework/e7/main.tf`) is isolated from the preventive DART stack: its own
Terraform state, its own `team-e7-*` namespace, no shared event rules, and an
IAM policy that scopes DNS mutation to `e7-*` CNAMEs in the authorized zone.
Notify-only is the default; DNS mutation requires explicit policy opt-in and a
positive external-ownership finding (for S3, a `CreateBucket` probe resolving
to `BucketAlreadyExists`, not a bare `HeadBucket` 403). A failed reclaim, HTTP
403/404, DNS availability, or Ready alone never counts as proof of external
ownership.

Bounded scope: only `delete_record` was measured live; controls are the easy
same-account redeploy class (not adversarial look-alikes) and unknown/ambiguous
ownership is covered only by offline tests; one region (us-east-1) and two
accounts; cessation is observed from a single AWS egress through Google and
Cloudflare DoH; the event trigger path is harness-simulated (a
harness-submitted EventBridge event, not organic detection); the zone was the
reused E3 zone with an `e7-` prefix; S3 cross-account release took about
3600-3650 s, so S3 takeover trials ran as one concurrent batch. The controller
stack was destroyed after the campaign, after the defender's decision records
were exported; the post-destroy cleanup inventory reports `fully_clean: true`.
