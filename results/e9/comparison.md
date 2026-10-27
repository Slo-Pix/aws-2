# E9: Sourced tool comparison and evaluation plan

Source inspection date: 27 October 2026.

**Status:** documented/source-backed capabilities compared; no new comparative
performance measurement. Do not describe this as a live head-to-head experiment.

## 1. Scope and source identity

Compare:

1. The local event-driven framework in its current implementation, not the
   proposed final system.
2. AWS's `aws-samples/sample-dangling-dns-detection` reference sample. This is a
   concrete AWS-published comparison candidate; the exact artifact intended by
   the reviewer's unspecified reference has not been independently confirmed.
   Do not imply this is every AWS dangling-DNS mitigation.
3. Current OWASP Domain Protect Terraform module, not its superseded repository.

Pinned source revisions:

| ID | Source | Revision / locator |
| --- | --- | --- |
| A1 | AWS sample README | [a37142a README](https://github.com/aws-samples/sample-dangling-dns-detection/blob/a37142afd872ab9793bcca4ddf431dab2eb4d2d6/README.md) |
| A2 | AWS sample trigger configuration | [a37142a template](https://github.com/aws-samples/sample-dangling-dns-detection/blob/a37142afd872ab9793bcca4ddf431dab2eb4d2d6/infrastructure/template.yaml) |
| D1 | Current Domain Protect README | [8ec92d0 README](https://github.com/domain-protect/terraform-aws-domain-protect/blob/8ec92d0568bfe375e7942528df8446e142a044aa/README.md) |
| D2 | Current Domain Protect defaults | [8ec92d0 variables](https://github.com/domain-protect/terraform-aws-domain-protect/blob/8ec92d0568bfe375e7942528df8446e142a044aa/variables.tf) |
| D3 | Domain Protect automated protection documentation | [Automated takeover](https://domainprotect.cloud/automated-takeover/) (live documentation; accessed on inspection date) |
| D4 | Domain Protect documented coverage | [Vulnerability types](https://domainprotect.cloud/vulnerability-types/) (live documentation) |
| D5 | Old repository relocation notice | [d906ea9 README](https://github.com/domain-protect/domain-protect/blob/d906ea91444e93d6f589da1be3921de3a311601c/README.md) |
| L1 | Current local responder implementation | [reclaim Lambda](../../Subdomain-Takeover-in-AWS/framework/reclaim_lambda.py) |
| L2 | Current local workflow | [state machine](../../Subdomain-Takeover-in-AWS/framework/statemachine.asl.json) |
| L3 | Historical local measurements and caveats | [artifact results](../../Subdomain-Takeover-in-AWS/results/README.md) |
| L4 | New owner-only S3 observations | [E1 findings](../e1/findings.md) |

These are paraphrased findings with source links, not republished upstream code
or documentation. External repository code was read, not executed or deployed.

## 2. Feature comparison

Here "not documented" means not established by the inspected sources, not proof
that a feature is impossible. "Planned" means not available as a demonstrated
capability of the current local system.

| Dimension | Our current framework | AWS reference sample | OWASP Domain Protect |
| --- | --- | --- | --- |
| Trigger | Resource-deletion events through CloudTrail/EventBridge and workflow execution (L1/L2) | AWS Config scheduled custom-rule notification (A2) | Scheduled organizational DNS scanning; configurable scan schedule (D1/D2/D3) |
| Default schedule | Event-driven rather than fixed scan interval | README states default evaluation every 24 h; template has ScheduledNotification (A1/A2) | `scan_schedule = "24 hours"` and `update_schedule = "24 hours"` in pinned code; configurable, including 1 h example (D1/D2) |
| Discovery basis | Deletion-event resource identifiers and framework matching; not demonstrated organization-wide periodic discovery (L1/L2) | Route 53 CNAME targets matched to AWS resource types and AWS Config inventory (A1) | Route 53 across an AWS Organization, with additional Cloudflare support (D1/D4) |
| S3 / EB coverage | S3 reclaim implemented; EB defender reclaim raises NotImplementedError (L1) | Detection of S3, CloudFront, EB CNAMEs documented (A1); do not infer alias coverage | S3/EB CNAME and alias checks documented, plus broader vulnerability classes (D4) |
| Automatic protective resource creation | Same-owner S3 reclaim implemented (L1) | Not established; documented outputs are compliance/findings/alerts (A1) | Optional resource creation in a security account for S3/EB; CloudFormation-based flow documented (D3) |
| Protection enabled by default | Depends on deployed event rules/configuration; do not infer deployment status from source alone | No reclaim capability established | Current pinned `takeover` default is false; production-environment gating also applies (D2) |
| Original-owner eligibility | Explicitly modeled separately from cross-account eligibility; E1 measures same-owner S3 behavior (L4) | No explicit owner-window mechanism documented in inspected sources | Documented security-account acquisition is not an explicit same-owner priority-window method (D3); do not claim it cannot be configured in other ways |
| After external ownership | Current code records quarantine and leaves DNS unchanged; DNS containment is planned, not demonstrated (L1) | Can flag inventory mismatch; no demonstrated external-owner attribution or automatic DNS containment in inspected sources (A1) | Successful resource creation is not possible if another party already holds the name; automatic post-hijack DNS containment is not established by inspected docs (D3) |
| Existing dangling records | Periodic reconciliation is planned, not yet demonstrated by the inspected responder | Scheduled discovery can inspect pre-existing CNAMEs in covered zones (A1) | Scheduled discovery can inspect pre-existing supported DNS records (D1/D4) |
| Alert/report outputs | DynamoDB timing/quarantine records in inspected responder (L1) | AWS Config compliance, Security Hub findings, optional SNS, CloudWatch metrics (A1) | Notifications/reporting and optional bug-bounty integrations documented (D1/D3) |
| Measured comparable latency | Not yet a common comparative dataset | No live measurements collected here | No live measurements collected here |

### Documentation conflict

D3 says automated protection is enabled by default in production. D2's current
module code instead defaults `takeover` to false. Report the pinned module
default and disclose the conflict; never repeat the older documentation claim
as an unconditional current default. Explicitly record the flag and production
environment in any future deployment.

### Fair positioning

Domain Protect already automates both discovery and protective resource
creation: do not call it notify-only or claim automated reclamation is new.
The AWS sample provides inventory-backed scheduled detection and reporting:
do not equate its detection time with protection time.

Our candidate distinction is deletion-triggered, original-owner S3 reclamation
with explicit owner/cross-account timing and a live evaluation to be completed.
It is not proof of superior protection, unique automation, deployed EB support,
or existing post-takeover containment. Scheduled discovery also has an advantage
for records that predate deployment or whose deletion events were missed.

## 3. Quantitative comparison plan

### Phase A: finish source-grounded positioning

- Check each feature against pinned docs/configuration and record unresolved
  distinctions, including alias handling, resource creation location, defaults,
  false-positive handling, and already-owned names.
- Use the table above in the revision with citations and explicit planned versus
  implemented labels.
- No extra AWS infrastructure or account access is needed for this phase.

### Phase B: analytical timing comparison, not a measured benchmark

Define distinct quantities:

- I: configured scanner interval.
- U: residual time until the next scan.
- S: scan runtime and position of the record within that scan.
- A: protective-action completion time after detection.
- E: event readiness latency after deletion.
- C: event-driven reclaim action duration.
- D_owner and D_cross: owner and cross-account eligibility respectively.

Under reliable periodic execution and deletion phases uniform within a period,
U is uniform on [0, I] and its mean is I/2. Scanner detection delay is U + S,
not simply I/2. Scheduler delays, failures, scan queuing and inventory staleness
can exceed the idealized interval. Do not describe I as a guaranteed upper bound.

Event-driven protective completion is E + C if an eligible first reclaim
succeeds; retries, missed events, and prior competing acquisition alter it.
If protection uses a different account, D_cross rather than D_owner governs
eligibility. Failed protective acquisition and subsequent retries require an
explicit model: max(detection time, D_cross) is not automatically an implemented
retry algorithm.

The AWS detector has no established automatic protective action here, so its
protection latency is **not applicable / unmeasured**, not equal to detection
latency or a fabricated human response time.

Illustrate at 1 h and 24 h scanner schedules, but label I/2 values (30 min and
12 h) as idealized residual waiting only. Include a tunable faster schedule
where supported rather than presenting defaults as an inherent limitation.
Do not announce a speedup ratio from our measured duration versus these idealized
numbers. No synthetic calculation becomes a live result.

Historical local documentation reports median 18.7 s for 15 S3 responder
episodes from event/deletion timestamp to reclaim. Its "detection" naming is
misleading: it is not isolated event delivery or Lambda-start latency.
Audit its raw timestamps and definition before using it as E or E+C.
E1's roughly one-second direct API loop is not a deployed event-pipeline latency.

Require E6 for stage-specific measured inputs. Use only separately verified
D_cross data; E1 does not measure D_cross. Include uncertainty and sensitivity
to scan phase, retries, missed events, and input sampling.

### Phase C: optional live head-to-head, separately approved

Not required to execute the analytical E9 described in the proposal, but needed
before claiming measured comparative superiority:

- Pin tool versions and give each tool its documented prerequisites.
- Use authorized isolated zones, matched services and synthetic resources.
  Separate episodes to avoid one defender invalidating another's measurement.
- Evaluate defaults and a matched-budget/frequency configuration separately.
- Randomize deletion phase relative to scans; distinguish warm scans, forced
  evaluation, and normal scheduled operation.
- Record deletion, detection, first protective attempt, verified protection,
  retries, failures, censoring, and final cleanup.
- Report detection-only tools as such, with no automatic-protection rate.
- Record false alerts on resources that still exist and legitimate redeploys.
- No organizational deployment, public bucket configuration, account-wide
  public-access change, or other new billable tool infrastructure is authorized
  by this analytical comparison. Domain Protect's documented public-bucket
  requirements require separate safety review/approval before a live test.

### Cost comparison

First provide architecture-level cost drivers, not unsourced monthly totals:

| System | Relevant cost drivers |
| --- | --- |
| Our framework | CloudTrail configuration, event/workflow executions, Lambda, DynamoDB, logs, reclaimed resources, DNS actions where used |
| AWS sample | Config evaluations/inventory prerequisites, Lambda, logs/metrics, KMS, Security Hub where enabled, SNS/SQS (A1) |
| Domain Protect | Scheduled Lambda/workflow executions, organizational scanning, DynamoDB, notifications, protective S3/EB resources (D1/D3) |

For dollar estimates, fix region, hosted-zone/record/account counts, interval,
event volume, resource retention, pricing date, and optional services. Report
incremental cost separately from prerequisites and free-tier credits.
Actual measured cost is unavailable until a bounded deployment has run.

## 4. Acceptance criteria and reviewer coverage

| Reviewer item | E9 deliverable | Remaining boundary |
| --- | --- | --- |
| B6: missing Domain Protect comparison | Current module identified; existing automatic protection acknowledged; sourced side-by-side table | No live comparative performance claim until a deployment experiment |
| B1: novelty/positioning | Narrow event/owner-window distinction and explicit limitations | Broader prior measurement literature still needs its separate related-work review |
| A1: AWS reference | Named AWS sample and version, documented detector architecture and outputs | Reviewer-intended artifact identity remains to confirm; E8 addresses namespace behavior separately |
| RQ5 | Documented feature/configuration matrix plus explicitly analytical timing model | Quantitative input audit, calculations and final manuscript integration pending |

Final E9 requires a claim-to-source checked table, reproducible analytical
calculations/tests with fixed assumptions and sensitivity cases, scoped cost
estimates if dollar values are reported, and matching manuscript/response edits.
Do not mark all these requirements complete from this initial comparison draft.
