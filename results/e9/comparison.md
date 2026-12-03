# E9: Sourced tool comparison and evaluation plan

Source inspection: 27 October 2026; **re-inspected and re-pinned 21 November
2026 (Phase A complete)**.

**Status:** Phase A (source-grounded positioning) is complete: every table cell
below is checked against a pinned source (Section 2.1). No new comparative
performance measurement exists. Do not describe this as a live head-to-head
experiment. Phases B (analytical timing) and C (optional live deployment) are
not done.

## 1. Scope and source identity

Compare:

1. The local framework **as implemented and measured in this revision** (E2
   EB reclaim, E7 containment controller), not a proposed final system.
2. AWS's `aws-samples/sample-dangling-dns-detection` reference sample. This is a
   concrete AWS-published comparison candidate; the exact artifact intended by
   the reviewer's unspecified reference has not been independently confirmed.
   Do not imply this is every AWS dangling-DNS mitigation.
3. Current OWASP Domain Protect Terraform module, not its superseded repository.

Pinned source revisions:

| ID | Source | Revision / locator |
| --- | --- | --- |
| A1 | AWS sample README | [a37142a README](https://github.com/aws-samples/sample-dangling-dns-detection/blob/a37142afd872ab9793bcca4ddf431dab2eb4d2d6/README.md) (still the latest commit on 21 Nov 2026) |
| A2 | AWS sample trigger configuration | [a37142a template](https://github.com/aws-samples/sample-dangling-dns-detection/blob/a37142afd872ab9793bcca4ddf431dab2eb4d2d6/infrastructure/template.yaml) |
| A4 | AWS sample IAM permissions | IAM statements in the [a37142a template](https://github.com/aws-samples/sample-dangling-dns-detection/blob/a37142afd872ab9793bcca4ddf431dab2eb4d2d6/infrastructure/template.yaml) (A2) |
| A3 | AWS sample record discovery | [a37142a src/discovery.py](https://github.com/aws-samples/sample-dangling-dns-detection/blob/a37142afd872ab9793bcca4ddf431dab2eb4d2d6/src/discovery.py) |
| D1 | Current Domain Protect README | [115438c README](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/README.md) |
| D2 | Current Domain Protect defaults | [115438c variables.tf](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/variables.tf) and [main.tf](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/main.tf) |
| D3 | Domain Protect automated-takeover documentation | [115438c docs/automated-takeover.md](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/docs/automated-takeover.md) (source of the domainprotect.cloud page; previously cited as the live page) |
| D4 | Domain Protect documented coverage | [115438c docs/vulnerability-types.md](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/docs/vulnerability-types.md) |
| D5 | Old repository relocation notice | [d906ea9 README](https://github.com/domain-protect/domain-protect/blob/d906ea91444e93d6f589da1be3921de3a311601c/README.md) |
| D7 | Domain Protect takeover implementation | [s3.yaml](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/lambda_code/takeover/s3.yaml), [eb-vpc.yaml](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/lambda_code/takeover/eb-vpc.yaml), [takeover.py](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/lambda_code/takeover/takeover.py) at 115438c |
| D8 | Domain Protect cross-account audit policy | [domain-protect-audit.json](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/aws-iam-policies/domain-protect-audit.json) at 115438c |
| D6 | Domain Protect production example | [115438c examples/prd/main.tf](https://github.com/domain-protect/terraform-aws-domain-protect/blob/115438c/examples/prd/main.tf) |
| L1 | Local reclaim responder (S3 and EB) | [reclaim Lambda](../../Subdomain-Takeover-in-AWS/framework/reclaim_lambda.py), [deployment and event rules](../../Subdomain-Takeover-in-AWS/framework/main.tf) |
| L2 | Local reclaim workflow | [state machine](../../Subdomain-Takeover-in-AWS/framework/statemachine.asl.json) |
| L3 | Historical local measurements and caveats | [artifact results](../../Subdomain-Takeover-in-AWS/results/README.md) |
| L4 | Owner-only release observations | [E1 S3 findings](../e1/findings.md), [E1 EB findings](../e1/eb-findings.md) |
| L5 | Deployed EB reclaim | [E2 findings](../e2/findings.md) |
| L6 | Containment controller and its measurement | [controller](../../Subdomain-Takeover-in-AWS/framework/e7_containment.py), [stack](../../Subdomain-Takeover-in-AWS/framework/e7/main.tf), [E7 findings](../e7/e7-use1-20261119-rerun-20261119T062528Z/findings.md) |
| L7 | Cross-account release measurements | [E3 findings](../e3/e3-use1-20261028/findings.md) (EB), [E4 findings](../e4/e4-use1-20261028/findings.md) (S3 calibration) |
| L9 | Local IAM scoping | [reclaim stack](../../Subdomain-Takeover-in-AWS/framework/main.tf), [containment stack](../../Subdomain-Takeover-in-AWS/framework/e7/main.tf) |
| L8 | S3 account regional namespace | [E8 findings](../e8/e8-use1-20261120T032214Z/findings.md) |

**Domain Protect re-pin (8ec92d0 -> 115438c).** The 12 commits in between change
only dependency pins, CI workflows and the deploy IAM policy
(`aws-iam-policies/domain-protect-deploy.json`); none touches `README.md`,
`variables.tf`, `main.tf` behaviour cited here, or `docs/`. Every cited value
was re-read at 115438c.

These are paraphrased findings with source links, not republished upstream code
or documentation. External repository code was read, not executed or deployed.

## 2. Feature comparison

Here "not established" means not established by the inspected sources, not
proof that a feature is impossible.

| Dimension | Our framework (this revision) | AWS reference sample | OWASP Domain Protect |
| --- | --- | --- | --- |
| Trigger | Reclaim: CloudTrail `DeleteBucket` / `TerminateEnvironment` -> EventBridge -> Step Functions (L1/L2). Containment: an EventBridge event per registered hostname, plus a scheduled sweep (L6) | AWS Config custom rule, `ScheduledNotification` (A2) | Scheduled organization-wide scan (D1/D2) |
| Schedule | Reclaim is event-driven. Containment sweep is configurable; `rate(1 minute)` default and as measured in E7 (L6) | `EvaluationFrequency` One_Hour to TwentyFour_Hours, **default 24 h**; 1 h is the fastest allowed (A2) | `scan_schedule` and `update_schedule` default `"24 hours"` (D2); the project's own production example uses **`"10 minutes"`** (D6) |
| Discovery basis | Identifiers from deletion events (reclaim); an explicit hostname registry (containment). No zone- or organization-wide discovery (L1/L6) | Route 53 **CNAME** records only (non-CNAME record sets are skipped, A3), matched to S3/CloudFront/EB patterns and checked against inventory (A1) | Route 53 across an AWS Organization plus Cloudflare; CNAME and alias records (D1/D4) |
| S3 / EB coverage | S3 and EB reclaim implemented; EB reclaim deployed and measured: 15/15 restorations (L1/L5) | Detects dangling CNAMEs to S3, CloudFront and EB (A1). **Alias records are not evaluated** (A3) | S3 and EB CNAME and alias checks, plus broader classes (A records, NS delegations, other clouds) (D4) |
| Automatic protective resource creation | Same-owner reclaim of S3 bucket or EB CNAME (L1) | **None**: the README states it "does not perform automated remediation" (A1) | Optional creation of S3 buckets / EB environments **in a separate security account** via CloudFormation (D3) |
| Protection enabled by default | Reclaim: depends on the deployed event rules. Containment: `policy` default `notify_only`; DNS mutation needs explicit opt-in (L6) | Not applicable (detection only) | Module `takeover` default **`false`**; resources are created only when `var.takeover` is true (D2). The production example sets `takeover = true` (D6). The docs say otherwise; see the conflict below |
| Which release delay governs protection | **Owner eligibility** $D_{owner}$: S3 recreate within 1.64 s (45/45); EB first reclaim fails, eligibility p50 114-133 s (lower-upper bracket) (L4) | Not applicable | **Cross-account eligibility** $D_{cross}$, because the protective resource is created in another account (D3): EB 123-206 s (L7, E3); S3 about 3600 s (L7, E4 calibration; E7 3635-3648 s). This is an inference from the documented design, not a measurement of Domain Protect |
| After the name is already held by another party | Containment controller: positive ownership evidence, then deletes or repoints the authorized DNS record. **Measured** with `delete_record`: 15/15 contained per service, 0/15 false containment on legitimate redeploys (L6). Reclaim cannot evict | Reports `NON_COMPLIANT` to Config / Security Hub / SNS; DNS fix is manual (A1) | Alerts; DNS correction and stack deletion are manual steps (D3). Behaviour of an attempted takeover on an already-held name is reported as success/failure notifications (D3); automatic DNS containment is not established |
| Pre-existing dangling records | Only registered hostnames: the containment sweep re-evaluates them, including those dangling before deployment (L6). Unregistered records are not found | Yes, within scanned zones: scheduled evaluation covers existing CNAMEs (A1) | Yes, organization-wide: scheduled scans cover existing records (D1/D4) |
| False-positive handling | Fails closed: an ambiguous S3 403 stays UNKNOWN unless a `CreateBucket` probe returns `BucketAlreadyExists`; unknown evidence is only notified (L6) | Findings "require manual review before action" (A1) | Not established in the inspected sources |
| Coverage breadth | S3 buckets, EB CNAMEs, Route 53 records; Elastic IP path implemented but cannot succeed cross-account (L1, L3). Measured in this revision: S3 and EB | Dangling CNAMEs to S3, CloudFront and EB (A1) | S3, EB, CloudFront-with-missing-S3-origin (CNAME and alias), A records to released IPs, NS delegations, missing hosted zones, Azure and GCS CNAMEs, Cloudflare (D4). **Broadest of the three** |
| Permissions needed | Single account. Reclaim: `s3:CreateBucket`, `route53:ChangeResourceRecordSets`, Elastic IP calls; EB only via an administrator-reviewed provisioning policy (opt-in). Containment: `route53:ChangeResourceRecordSets` restricted by IAM condition to record names under the authorised prefix and subtree (L9) | Read-only for DNS and resources (`route53:List*`, `config:SelectResourceConfig`); writes only Config evaluations, Security Hub findings, SNS, metrics (A4) | Read-only audit role assumed in every member account (`route53:List*`, `ec2:Describe*`, `organizations:ListAccounts`, ...) (D8); resource creation via CloudFormation in the security account when takeover is on (D3/D7) |
| Safety controls on automatic actions | Containment: notify-only default; DNS change needs opt-in policy **and** positive external-ownership evidence; ambiguous evidence fails closed; record re-read before an exact-match change (L6). EB reclaim refuses to deploy without a no-ingress security group (L9) | Not applicable: no automatic action (A1) | `takeover` flag (default false) and production-environment gating (D2); success checked by fetching the hostname over HTTP/HTTPS (D7) |
| Exposure of the protective resource | Empty **private** S3 bucket; EB: single instance, no load balancer, **no-ingress** security group (L1, L5) | Not applicable | S3: **public** website bucket (public-access block disabled, `s3:GetObject` to `*`) serving a notice page; EB: **load-balanced** environment with tcp/80 open to `0.0.0.0/0` (D7) |
| Legitimate-redeploy handling (false positives) | Measured: 0/15 false containment on owner redeploys (L6, E7) | Not established | Not established |
| Cleanup after protection | Reclaimed resource stays in the owner's account until the owner removes it; for EB that includes a running instance's cost (L1, L5) | Nothing is created; stack deletion only (A1) | Manual: correct DNS, empty the S3 bucket, delete the CloudFormation stack; daily report of takeover resources (D3) |
| Outputs | DynamoDB decision/timing records; SNS alerts for containment (L1/L6) | Config compliance, Security Hub findings, optional SNS, CloudWatch metrics (A1) | Slack/SNS notifications, reports, DynamoDB, optional bug-bounty integration (D1/D3) |
| Measured comparable latency | Our own pipeline only (E2, E6, E7); no common dataset with the other tools | No live measurement collected here | No live measurement collected here |

### 2.1 Claim-to-source check (Phase A)

Every cell above was re-read at the pinned revision on 21 November 2026.
Changes from the 27 October draft:

| Cell | Was | Now | Evidence |
| --- | --- | --- | --- |
| Ours: EB coverage | "EB defender reclaim raises NotImplementedError" | Implemented, deployed and measured 15/15 | L1 (`route_eb_deletion`, `_reclaim_ebs`), L5 |
| Ours: after external ownership | "Records quarantine; DNS containment planned, not demonstrated" | Measured `delete_record` containment, 15/15 per service, 0/15 false containment | L6 |
| Ours: pre-existing records | "Periodic reconciliation planned" | Implemented and measured for **registered** hostnames only | L6 |
| AWS: alias coverage | "Do not infer alias coverage" | Alias records are not evaluated | A3 (`discovery.py` skips non-CNAME record sets) |
| AWS: protective action | "Not established" | Explicitly none | A1 ("does not perform automated remediation") |
| AWS: schedule range | 24 h default | 24 h default, 1 h minimum | A2 (`AllowedValues`) |
| DP: production schedule | 24 h default, 1 h example | 24 h module default; the project's production example scans every 10 minutes | D2, D6 |
| DP: which delay governs | Not covered | $D_{cross}$, inferred from the security-account design | D3 + L7 |
| All: coverage, permissions, safety controls, resource exposure, false positives, cleanup | Not covered | Six rows added | L1/L5/L6/L9, A1/A4, D2-D4/D7/D8 |
| DP: D3/D4 sources | Live website | Pinned repository `docs/` at 115438c | D3, D4 |

### Documentation conflict (still present at 115438c)

D3 says automated takeover is an "optional feature turned on by default in
production" and "automatically enabled for the `prd` terraform workspace",
switchable via a `production_workspace` variable. The code (D2) instead defaults
`takeover` to `false`, creates takeover resources only when `var.takeover` is
true, and names the variable `production_environment`, not
`production_workspace`. Report the code default, disclose the conflict, and
never state the documentation claim as the current default. In any future
deployment, record the flag and the production environment explicitly.

### Fair positioning

Domain Protect already automates both organization-wide discovery and protective
resource creation, and its production example scans every 10 minutes: do not
call it notify-only, do not present its 24 h module default as typical, and do
not claim automated reclamation is new. The AWS sample provides inventory-backed
scheduled detection and reporting only: do not equate its detection time with
protection time. Both tools find records that predate deployment or whose
deletion events were missed; our framework finds only those it receives events
for or that are registered.

Our evidence-backed distinctions are narrower:

1. **Owner-window reclaim.** We reclaim as the original owner, so protection is
   bounded by $D_{owner}$, not $D_{cross}$. For S3 this is the decisive
   difference: the owner recreated 45/45 names within 1.64 s (E1), while a
   different account, such as a security account, could not acquire the name
   for about an hour (E4, E7). The E4 live race shows owner reclaim prevents S3
   takeover under every tested policy. For EB both delays are minutes, and
   only the adaptive policy prevented takeover in the live race (E4).
2. **Measured post-takeover containment** of registered hostnames (E7), which
   neither inspected tool documents.

This is not evidence of superior detection coverage, which both tools have and
we lack, and not a measured comparative latency. The $D_{cross}$ argument for
Domain Protect is an inference from its documented design plus our
measurements of the AWS release behaviour, not a measurement of Domain Protect.
E8 adds that S3 account regional namespaces, which the AWS sample's README
recommends as a complementary layer (A1), blocked cross-account recreation of
namespaced names (0/15) but cannot back a custom-hostname website.

## 3. Quantitative comparison plan

### Phase A: source-grounded positioning (complete, 21 November 2026)

- Done: every feature re-checked against pinned docs/configuration/code,
  including alias handling, resource-creation location, defaults,
  false-positive handling and already-owned names (Section 2.1).
- The table above is ready to insert into the revision with citations.
- No AWS infrastructure or account access was used.
- Carry into Phase B: model Domain Protect at its 10-minute production example
  as well as the 24 h default, and the AWS sample at 1 h and 24 h; model
  Domain Protect's protective acquisition with $D_{cross}$, not $D_{owner}$.

### Phase B: analytical timing comparison, not a measured benchmark (complete, 21 November 2026)

Results: [Section 3.1](#31-phase-b-results-model-output). Below is the frozen plan the model follows.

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

### 3.1 Phase B results (model output)

**Everything in this subsection is a model output under stated assumptions,
except rows marked measured.** It is not a live head-to-head and must not be
described as one. Code: [phase-b/model.py](phase-b/model.py); results:
[phase-b/summary.json](phase-b/summary.json) and the paper-ready
[phase-b/table.md](phase-b/table.md); checks:
[phase-b/test_model.py](phase-b/test_model.py) (14 tests against closed-form
results). Deterministic: two runs give byte-identical output.

**Inputs (all measured in this revision):** cross-account release $D_{cross}$
for EB from the 15 E3 brackets (123.1-206.3 s); for S3 from the 15 E7
second-account acquisitions with 60 s polling, as brackets $[t-60, t]$
(3575-3648 s). Our framework's numbers are E6 timings and E4 live outcomes,
quoted and not modelled. The historical "18.7 s" figure is **not used**
(superseded by E6, as the plan requires).

**Model.** A scanner evaluates the record at instants with a uniformly random
phase, every $I$ seconds. Domain Protect creates its protective resource in a
separate account, so an attempt succeeds only at or after $D_{cross}$. R1
(optimistic) re-attempts at every scan; R2 (pessimistic) attempts once, on
first detection. The attacker polls every $p$ seconds from deletion and holds
the name at $D_{cross} + V$, $V \sim U[0, p]$. Closed form for R1 with no lag:
$P(\text{protected}) = p / (2I)$; the simulation reproduces it.

Results with $p = 15$ s (E4), no detection lag, instant action (both favour the
scanners):

| | S3 | EB |
| --- | --- | --- |
| **Ours, measured:** deletion to first action, p50 (E6) | 7.5 s | 21.2 s |
| **Ours, measured:** deletion to acquisition, p50 (E6) | 8.2 s | 264.6 s |
| **Ours, measured:** live takeovers, best policy (E4) | 0/8 under every policy | 0/8 adaptive (immediate 5/8) |
| Domain Protect 10 min (prod example), P(protected), R1 / R2 | 1.24% / 0.00% | 1.25% / 1.24% |
| Domain Protect 1 h, P(protected), R1 | 0.19% | 0.20% |
| Domain Protect 24 h (default), P(protected), R1 | 0.01% | 0.01% |
| AWS sample 1 h: P(alert before the name is claimable) | 99.89% | 4.60% |
| AWS sample 24 h: P(alert before the name is claimable) | 4.25% | 0.20% |

Full rows, with detection-time percentiles and bootstrap intervals, are in
[phase-b/table.md](phase-b/table.md).

**Findings (state these, with these qualifiers).**

1. **Against an attacker who is already racing for the name, a scheduled
   cross-account protector almost always loses.** Under the model, P(protected)
   is about $p/(2I)$: 1.2% at Domain Protect's 10-minute production schedule,
   0.2% at 1 h and 0.01% at 24 h, for both services. The result is driven by
   the schedule, not by the measured inputs: the bootstrap over the 15 trials
   moves it by about ±0.15 percentage points. Attacker polling of 20 s or 60 s
   raises it to about 1.7% or 5% at 10 minutes.
2. **For S3, the single-attempt variant (R2) never protects:** its first
   detection (within one scan interval) always precedes the ~1 h cross-account
   release, so its one attempt fails. Only re-attempting at every scan gives
   any protection.
3. **Our framework avoids this race on S3 by reclaiming as the owner:** it
   acquires the name at a p50 of 8.2 s (E6), about an hour before any other
   account could (E4/E7), and E4 measured 0/8 takeovers under every policy. On
   EB both delays are minutes; only the adaptive policy measured 0/8 takeovers
   (E4).
4. **Detection-only (AWS sample):** at a 1 h schedule an alert arrives before an
   S3 name becomes claimable in 99.9% of deletions, but before an EB name does
   in only 4.6%. At 24 h, 4.3% and 0.2%. Its protection latency is not
   applicable; no human response time is assumed.
5. **Sensitivity** (Domain Protect at 10 min, attacker 15 s, in `summary.json`):
   a detection lag of 60 s changes nothing; a lag of 300 s drives EB
   protection to 0 (it exceeds the EB release time) but not S3. Any protective
   action slower than the attacker's poll interval (A = 60 s against p = 15 s)
   gives 0. Using lower, upper or midpoint bracket values instead of
   uniform sampling changes results by under 0.1 percentage points.

**What this does not show.** The race assumes an attacker who polls this exact
name from the moment of deletion (the threat model of this paper; E3/E4 show it
is feasible). Without such an attacker, Domain Protect does protect: its R1
protection time is about $D_{cross}$ plus up to one scan interval (p50
3909 s for S3 and
462 s for EB at 10 minutes). Both scanners also
find long-lived dangling records and records whose deletion event was missed,
which our framework does not (missed-event sensitivity: our protection is at
most $(1-m)$ times the live rate, for missed-event rate $m$). Domain Protect's
retry behaviour, detection lag and action time were not measured: R1 and R2
bound the behaviour, and zero lag/action favour it. No speed-up ratio is
claimed.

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
| B6: missing Domain Protect comparison | **Done (Phase A):** current module re-pinned (115438c); automatic protection, 10-minute production example and security-account design acknowledged; claim-checked side-by-side table | Phase B done (model output, Section 3.1); no live comparative performance claim until a deployment experiment |
| B1: novelty/positioning | Narrow event/owner-window distinction and explicit limitations | Broader prior measurement literature still needs its separate related-work review |
| A1: AWS reference | Named AWS sample and version, documented detector architecture and outputs; CNAME-only and no-remediation now source-verified | Reviewer-intended artifact identity remains to confirm; E8 addresses namespace behavior separately |
| RQ5 | Documented feature/configuration matrix plus explicitly analytical timing model | **Phase B complete:** model, tests and results (Section 3.1); manuscript integration pending; live head-to-head (Phase C) not done |

Final E9 requires a claim-to-source checked table, reproducible analytical
calculations/tests with fixed assumptions and sensitivity cases, scoped cost
estimates if dollar values are reported, and matching manuscript/response edits.
Do not mark all these requirements complete from this initial comparison draft.
