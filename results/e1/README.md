# E1: Original-owner release window

## Status

**COMPLETE IN THE APPROVED REDUCED SCOPE: 45 S3 + 10 EB valid trials.**
Both services are analyzed, and an independent AWS residual-resource audit
found no scoped E1 trial resources. This is 55 trials in four service/region
cells, not the original 90-trial six-cell design.

EB campaign [eb-20261027T064926Z](eb-20261027T064926Z/status.json)
completed at 08:40:54 UTC (14:10:54 IST). All 10 confirmatory reclaims reached
verified Ready; none was accepted on the first attempt. Request-to-acceptance
median/p95/max were 132.726/198.055/198.657 s, with interval-censored
eligibility. One successful canary and five earlier invalid/runner-error
canaries are excluded. See [EB findings](eb-findings.md),
[generated analysis](eb-20261027T064926Z/table.md), and
[independent cleanup inventory](eb-20261027T064926Z/cleanup-audit.json).
Shared EB regional storage and deployment logs remain intentionally retained;
actual billing was not queried. No three-region EB, deployed Lambda, public
content, cross-account advantage, or policy-superiority claim is established.

On 27 October 2026, 45 confirmatory S3 owner-reclaim trials completed:
15 per region across us-east-1, ap-south-1, and eu-west-1. All succeeded on the
first recreate attempt, with verified cleanup. Four canaries across two runs
are excluded; one earlier setup failed with AWS HTTP 500 and is disclosed.
See [findings and reviewer mapping](findings.md) and the
[generated table](s3-20261027-run02/table.md).

### Preparation and excluded attempts

The original victim credentials could not authenticate. Both services used
the separately authorized working account in the original-owner role.
The user reduced EB from the original three-region design to ten valid
us-east-1 trials, with outbound-only public IPv4, no inbound access, a
six-hour collection guard and the shared E1 USD 10 budget.

Five earlier EB campaigns stopped during excluded canaries: four encountered
provisioning/permission problems and one exposed an overly narrow retry
classifier. The user/administrator supplied the permission changes; the agent
did not broaden its own role. The corrected classifier accepts only the exact
trial-specific unavailable-name error. Prior raw evidence and the chronological
permission/debugging history are preserved in [EB findings](eb-findings.md)
and each archived campaign directory. They do not contribute confirmatory data.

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
The new EB campaign above supersedes the earlier unmeasured-owner status.

The [original artifact results](../../Subdomain-Takeover-in-AWS/results/README.md)
also contain deployed-responder measurements and cross-account datasets.
Responder latency is not the intrinsic owner-release delay, and EB cross-account
availability is not proof of same-owner creation. Do not relabel these as E1.

## Planned scope

- S3 global-namespace bucket names and EB CNAME prefixes.
- Original proposal: 15 valid trials per service per region across
  `us-east-1`, `ap-south-1`, and `eu-west-1`: 90 trials in six cells.
- User-approved reduced execution: S3 45 trials in three regions (complete);
  EB 10 valid trials in us-east-1 (complete). Total: **55 valid trials** in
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
