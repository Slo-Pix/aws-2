# E1: Original-owner release window

## Status

**S3 COMPLETE; FULL E1 PARTIAL.**

Current attempt superseding all launch notes below:
`eb-20261027T064926Z` started at 06:49:29 UTC (12:19:29 IST).
The prior managed-policy canary launched successfully, but exposed a runner
bug: AWS says "DNS name ... is not available", while the classifier expected
"cname". The exact trial-specific error is now retryable, with regression tests;
other errors still stop collection. Prior cleanup was independently verified.
See [current status](eb-20261027T064926Z/status.json) and
[current log](eb-background-classifier-fix-20261027.log).
Process, AWS Launching state, and five-minute monitor were verified.
This is not yet a completed EB measurement.

Current attempt (supersedes historical statuses below): the user attached
AdministratorAccess-AWSElasticBeanstalk, verified through IAM. Campaign
`eb-20261027T064254Z` started at 06:42:58 UTC (12:12:58 IST), with the approved
no-ingress configuration. Process heartbeat, Launching canary, and five-minute
monitor were verified. See [current status](eb-20261027T064254Z/status.json)
and [current log](eb-background-managed-policy-20261027.log).
Collection limit is approximately 18:12:58 IST; cleanup may extend afterward.
The broad temporary managed policy must be removed after final cleanup.
No successful EB measurement is claimed from the launch alone.

Latest verified outcome: attempt `eb-20261027T063428Z` has stopped with a
setup-invalid canary and zero confirmatory EB trials. The provider explicitly
denied cloudformation:GetTemplate on the generated experiment stack. The runner
records cleanup completed; provider events record EIP deletion. The following
launch status is historical, not evidence of an active campaign.

Current attempt: after verifying SuspendProcesses/ResumeProcesses permissions
and reviewing the prior instance bootstrap log, a new campaign started at
06:34:31 UTC (12:04:31 IST). Process and AWS Launching state were verified.
See [current live status](eb-20261027T063428Z/status.json),
[current background log](eb-background-retry2-20261027.log), and
[five-minute monitor observations](eb-five-minute-monitor.jsonl).
Six-hour collection limit: approximately 18:04:31 IST. This start is not a
valid EB result; all outcomes below describe historical attempts.

Latest outcome: the retry below has now stopped. AWS denied
`autoscaling:SuspendProcesses` during canary setup; zero confirmatory EB trials
ran. Cleanup completed, and independent AWS checks confirmed the environment
Terminated and no active trial compute. See [EB findings](eb-findings.md).
The following start/monitoring details are historical, not a running-status claim.

Latest execution: the consolidated CloudFormation/Auto Scaling permission update
was verified. The previous failed environment terminated, its application and
security group were removed, and its runner exited. A new detached campaign
started at 06:22:53 UTC (11:52:53 IST) on 27 October 2026. Its process was verified
running and AWS reported the new canary Launching. This is progress, not
successful measurement evidence.
See [live campaign status](eb-20261027T062249Z/status.json) and
[persistent background log](eb-background-retry-20261027.log).
Status includes heartbeat timestamp and last operation; readiness/termination
polls run every 15 seconds. The six-hour collection deadline is approximately
17:52:53 IST; cleanup can extend beyond collection. This is automated polling,
not a guarantee against process/host failure or an external monitoring service.
Historical blocked attempts remain part of sample accounting.

On 27 October 2026, 45 confirmatory S3 owner-reclaim trials completed:
15 per region across us-east-1, ap-south-1, and eu-west-1. All succeeded on the
first recreate attempt, with verified cleanup. Four canaries across two runs
are excluded; one earlier setup failed with AWS HTTP 500 and is disclosed.
See [findings and reviewer mapping](findings.md) and the
[generated table](s3-20261027-run02/table.md).

EB scope was reduced by the user to 10 confirmatory trials in us-east-1 plus
one excluded canary, with a six-hour limit. The provisioned canary failed
because the role lacks CloudFormation CreateStack; no valid EB trials ran.
Application/security-group cleanup and absence of trial compute were verified;
an empty EB regional support bucket remains. See [EB findings](eb-findings.md).
Do not mark E1 complete or claim three-region EB evidence.

### Preparation history (superseded where noted above)

On 27 October 2026, the local profile listing did not include `e1-owner`.
An identity check using that profile failed because the profile was absent.
The previously configured victim credentials also failed authentication.
This is not evidence that a different account can or cannot create resources.
No resources were created or deleted during this preparation.

Subsequent read-only checks authenticated `coll-attacker` to the existing
research account and successfully listed S3 buckets and EB applications in
`us-east-1`. The EB application listing was empty. These checks do not establish
permission to create/delete resources or that the account is unrestricted.
Attempts to inspect role-policy names through the bootstrap profile returned
AccessDenied; no permissions were changed or bypassed.

The user initially approved the full 90-trial scope and later reduced EB to
10 trials in one region. The USD 10 ceiling remains. Outbound-only public IPv4
and a six-hour EB collection limit were approved. The attempted canary is
blocked by deployment permissions; no permission escalation was performed.

## Safety and ethics boundaries

E1 is a same-account resource-lifecycle measurement, not a public takeover
exercise. A profile historically named `coll-attacker` does not change the
role of that account in E1: it creates, deletes, and recreates only its own
fresh test resources.

- Use only an account whose owner authorizes these operations and whose AWS
  status permits them. Do not bypass suspension, verification requirements,
  service restrictions, or platform safeguards.
- No third-party resource names, hostname claims, DNS changes, public scans,
  cross-account claiming, exploit payloads, credential collection, or traffic
  sent to unrelated systems.
- S3 buckets stay private with public access blocked. Do not configure website
  hosting, public policies, or public object access for E1.
- Do not deploy public-facing EB applications for this measurement. First
  establish whether an isolated, non-public configuration can measure the
  intended lifecycle without changing the research question. If it cannot be
  provisioned safely within the budget, stop and report EB as incomplete.
- Use only synthetic identifiers and inert test data; collect no personal,
  customer, or production data.
- Generate fresh unique names, record them in a campaign manifest, and verify
  ownership before deletion. Never delete existing resources discovered by
  listing or use a broad prefix match as the sole deletion authorization.
- Start with one isolated canary and one active trial at a time. Fix retry
  frequency and timeouts before confirmatory collection; do not generate
  unbounded requests or launch the campaign concurrently.
- Stop on authentication/authorization errors, account restrictions, unexpected
  ownership, production dependencies, cleanup failures, or uncertain costs.
  Do not broaden IAM permissions automatically or retry around access controls.
- Before billable EB provisioning, document regional prices, associated
  resources, maximum runtime, and a conservative allowance below USD 10.
  AWS billing is delayed and budget alerts are not hard spending caps; if the
  ceiling cannot reasonably be respected, do not launch the campaign.
- Verify cleanup after every trial and retain any residual resource inventory.
  Publish only sanitized logs; exclude credentials, tokens, private data, and
  unnecessary identifying account details.

These are execution requirements, not a claim that an implementation has
already enforced them. No live campaign should run until its runner implements
and validates the applicable checks. Research approval, where institutionally
required, remains the researcher's responsibility.

## Question and reviewer coverage

How soon after deletion can the original account reclaim the same S3 bucket
name or Elastic Beanstalk CNAME prefix? This is D_owner, not D_cross.

| Item | What E1 contributes | What E1 cannot establish alone |
| --- | --- | --- |
| A3: owner's immediate S3 reclaim ignored | Expanded owner trials, observed timing bounds, immediate-reclaim baseline input | Exact-zero eligibility or live policy superiority |
| RQ1: owner versus cross-account eligibility | Owner-side measurements per service and region | Cross-account release delay without a separate campaign |
| B2: EB path not deployed | EB owner-eligibility evidence, supporting part of the concern | Deployed Lambda reclaim, full content takeover, or defender-attacker races; these require E2-E4 |
| RQ3: when adaptive retry is needed | Empirical input to subsequent policy evaluation | An adaptive advantage without E4/E5 |

Sources: [proposal](../../proposal.md),
[reviewer response](../../response.md), and [issue breakdown](../../fix.md).

## Existing evidence and limits

The proposal and reviewer response describe four historical S3 owner trials
with first-attempt success. They explicitly state that the sidecars captured
attempt-start offsets rather than completed-call latency. This is a documented
historical claim, not a new verification of those four raw trials here.
It does not establish D_owner = 0 or a precise upper-bound distribution.
EB owner eligibility remains unmeasured according to those documents.

The [original artifact results](../../Subdomain-Takeover-in-AWS/results/README.md)
also contain deployed-responder measurements and cross-account datasets.
Responder latency is not the intrinsic owner-release delay, and EB cross-account
availability is not proof of same-owner creation. Do not relabel these as E1.

## Planned scope

- S3 global-namespace bucket names and EB CNAME prefixes.
- Original proposal: 15 valid trials per service per region across
  `us-east-1`, `ap-south-1`, and `eu-west-1`: 90 trials in six cells.
- User-approved reduced execution: S3 45 trials in three regions (complete);
  EB 10 valid trials in us-east-1 (blocked). Target: **55 valid trials** in
  four cells, with regional generalization restricted accordingly.
- Unique experiment-owned names, with no third-party names or existing workloads.
- S3 account regional namespaces belong to E8, not the E1 global-name baseline.
- Elastic IPs are not included in the E1 table. The broader contribution text
  must not imply that E1 supplies new Elastic IP owner-window measurements.
- A smaller pilot is a pilot, not completion of this scope.

## Prerequisites before execution

1. Working local authentication to an authorized, unrestricted account. Verify
   the intended account using STS; never infer identity from a profile name.
2. Explicit approval of the three regions, resource prefix, cost ceiling,
   maximum runtime, and cleanup operations.
3. Scoped S3 and EB permissions and required EB infrastructure permissions.
   Do not grant blanket administrator access to bypass a failed permission check.
4. An approved EB application, supported platform/version, service role,
   instance profile, network configuration, and minimal placeholder deployment.
5. A bounded retry schedule and per-trial timeout fixed before confirmatory
   data collection. Record throttling, SDK retries, and any backoff.
6. Disable or isolate any automated responder for these names so that another
   process cannot reclaim them and confound the measurement.

DNS changes and an attacker account are not required for this owner-only test.
EB resources may incur EC2 and related charges; budget alerts are not hard caps.

## Measurement protocol

1. Run a separately labeled canary for each service-region configuration.
   Confirm creation, deletion, recreation, and cleanup before expanding.
2. Create and verify a fresh test resource in the owner account.
3. Record UTC and monotonic timestamps at deletion request start and response
   completion, API request ID, resource identity, and deletion outcome.
4. Immediately attempt actual same-owner recreation of the S3 name or EB CNAME
   prefix. Log every API call's start/end, request ID, error code, and outcome.
   An EB availability check alone is not a successful owner reclaim.
5. For EB, retain both termination-request timing and observations of asynchronous
   termination. Distinguish accepted CreateEnvironment/CNAME acquisition from
   environment readiness and working content. Verify the resulting environment
   and CNAME; record delayed creation failures explicitly.
6. Retry only classified transient or not-yet-released failures under the
   predeclared schedule. Authentication, permission, quota, platform, network,
   and unrelated configuration errors are not release-delay observations.
7. Verify ownership of successful recreations. At timeout, preserve the record
   as censored, not a success or a fabricated exact delay.
8. Clean up only the campaign's tracked resources. Verify deletion and retain
   an inventory of anything remaining, including associated billable resources.

## Timing and analysis

Report deletion-request-to-reclaim and deletion-response-to-reclaim separately;
do not silently equate an asynchronous EB termination request with release.
Use monotonic timing for elapsed durations and UTC for audit correlation.

API calls take time, so record call spans rather than only poll offsets.
With a fixed deletion-request origin and a justified monotonic-eligibility
assumption, a conservative bound uses the last qualifying failed call's start
and the first successful call's completion. With no qualifying failure, report
a left-censored bound from zero to success completion, not an exact zero.
Preserve the observation spans and state the assumption; non-monotonic failures
and unrelated errors do not establish this bound.

For each service-region cell, report:

- planned, attempted, valid, failed/configuration-invalid, and censored counts;
- first-attempt verified reclaim rate with a 95% Wilson interval;
- per-trial eligibility bounds, attempts, and call durations;
- min/p50/p95/max for explicitly named observed completion latencies, with
  sample size and quantile method; do not label them exact D_owner quantiles;
- timeout counts and bounds without silently dropping censored observations;
- limitations from polling resolution, asynchronous APIs, and account effects.

If S3 or EB is immediately reclaimable in the observed trials, report that
honestly. E1 must not manufacture an adaptive-policy benefit. A single-account
campaign does not establish an account-independent provider guarantee.

## Required deliverables to mark E1 complete

- Frozen protocol/configuration and reproducible runner/analysis commands.
- Sanitized append-only raw attempt logs with timestamps, errors, request IDs,
  ownership checks, and deletion/creation readiness observations.
- Trial manifest and summary CSV for the approved service-region cells;
  canaries kept separate.
- Generated tables/figures with units, timing origin, intervals, and sample sizes.
- Reviewer-facing findings separating observations from assumptions.
- Verified cleanup report and explicit residual costs/resources.
- Corresponding updates to the proposal and reviewer response, based only on
  collected evidence.

The S3 subset now has live logs, verified analysis, a table/plot, and cleanup
evidence. The reduced-scope deliverable set remains incomplete without EB.
