
## 1. Objectives and sample sizes

| Experiment | Required evidence | Proposal sample |
| --- | --- | --- |
| E3 | A second authorized account deploys inert, unique marker content served through a test-owned dangling EB hostname | 15 valid episodes |
| E4 | Five deployed defender policies versus an authorized second-account process, for S3 and EB | 15 per policy/service cell: 150 episodes |

E3 addresses reviewer B2's missing full-content demonstration.
E4 addresses A2's simulation-only defence evaluation and RQ2/RQ3.
E1's reduction to 10 EB trials does **not** reduce E3/E4 sample sizes.
Any further reduction requires an explicit protocol/claim change.

## 2. Account and authorization prerequisites

- Updated assignment: the teammate will use **their own AWS accounts** for both
  roles. Do not configure this workspace's account IDs or profiles as their
  execution targets. Local account details below are historical context only.
- Confirm they have two distinct, active, authorized accounts, not merely two
  IAM users/roles in one account. Use their own research domain/delegated test
  zone, regional configuration, permissions, and independently approved budget.
- Replace every account ID, role ARN, hosted-zone ID, domain, profile, subnet,
  VPC, security group, application name, and state/backend setting with verified
  teammate-owned configuration. Fail preflight on leftover local identifiers;
  do not rely on historical defaults.
- Two distinct AWS accounts whose owners explicitly authorize the work.
- The working local account is `065247282231`, profile `coll-attacker`.
  It currently acts as the **owner** for E1, irrespective of its historical name.
- The historical victim role targets account `150572493366` through
  `coll-controller-victim`, sourced from `default`. Earlier authentication failed
  and that victim account was reported suspended. Do not rely on it or bypass
  account restrictions. An alternate account needs independent authorization.
- Account `588804759481` shown earlier had failed customer verification;
  no usable local credentials were established for it.
- Recommended: two dedicated teammate profiles, `e34-owner` and
  `e34-second-account`, acquired using approved SSO/temporary roles.
- Existing pilots default to `coll-controller-victim` and `coll-attacker`; they
  do not automatically use those recommended profile names. Parameterize and
  test profile selection before execution rather than assuming environment
  account-ID overrides also change credentials.
- Before setup, verify both with `aws sts get-caller-identity --profile ...`.
  Confirm distinct IDs and intended role permissions. Authentication alone
  does not establish service usability.
- Never send access keys, root passwords, MFA codes, or session tokens in the
  handoff or commit them. Teammate should authenticate on their own machine.
- The current account temporarily has
  `AdministratorAccess-AWSElasticBeanstalk` on `coll-attacker`, plus local inline
  policies. It is broad and is not a recommended teammate credential handoff.
  Administrator should provision a separate reviewed experiment role.

The existing USD 10 ceiling was approved for the ongoing E1 work. **There is
no separate E3/E4 spend approval.** Obtain a budget/runtime/resource-concurrency
limit before any teammate provisioning.

## 3. Do not interfere with the active E1 campaign

- Current E1 runner: `results/e1/run_eb.py`.
- Current result directory at handoff: `results/e1/eb-20261027T064926Z/`.
  Read its current status rather than assuming it still runs.
- E1 application: `coll-e1-eb-20261027`.
- E1 configuration template: `e1-no-ingress`.
- E1 current security group: `sg-030db65f2f0678e3d` in us-east-1.
- E1 prefixes: `e1-*` environment names and `coll-e1-*` CNAME prefixes.
- Existing E1 EC2 instance profile: `aws-elasticbeanstalk-ec2-role`.
  Do not modify shared roles or account-wide security settings during E1.
- Do not terminate E1 resources, apply this workspace's Terraform against
  existing state, or enable any responder on E1's deletion events.
- Use a separate working copy, Terraform state/backend, names, test DNS subtree,
  application, security groups, instance profiles, and log groups for E3/E4.
  Suggested naming families: `team-e3-*` and `team-e4-*`.
- Event routing must explicitly allow only E4-owned resource identifiers and
  reject E1/E3 identifiers. Names alone are insufficient without scope checks.

## 4. Local project and tooling

Workspace: `/home/slopixel/aws`.
Main artifact: `Subdomain-Takeover-in-AWS/`.

Relevant files:

- `proposal.md`: E3/E4 designs and five-policy definitions.
- `response.md`, `fix.md`: reviewer obligations.
- `Subdomain-Takeover-in-AWS/code/pyproject.toml`: Python >=3.11;
  boto3, dnspython, matplotlib; pytest configuration.
- `Subdomain-Takeover-in-AWS/code/exposure_sim/eb_cname_pilot.py`:
  historical two-account EB/CNAME harness.
- `Subdomain-Takeover-in-AWS/code/exposure_sim/s3_cname_pilot.py`:
  historical test DNS configuration and S3 helper.
- `Subdomain-Takeover-in-AWS/code/exposure_sim/experiment_records.py`:
  existing raw/summary formats.
- `Subdomain-Takeover-in-AWS/framework/main.tf`,
  `reclaim_lambda.py`, `statemachine.asl.json`: current deployed-framework source.
- `results/e1/`: current same-account measurements, safety/cost assumptions,
  EB platform/configuration, and encountered errors.
- `results/e3/`, `results/e4/`: new outputs, not the legacy numbered experiments.

Use the project's dependency manifest in an isolated teammate environment.
Run focused tests before cloud execution. Do not copy this machine's
`.aws/`, `.venv/`, Terraform state, plan files, or credentials into a shared repo.
Review any shared artifact for account identifiers and sensitive state.

## 5. DNS and EB configuration

- Use a test domain/subdomain controlled by the researchers, with explicit
  owner approval for DNS changes.
- Confirm authoritative delegation, hosted-zone account, region-specific EB
  hostname format, TTL, and DNS record ownership before any trial.
- Historical defaults in `s3_cname_pilot.py` are `slopixel.site` and
  `Z045903426ZKGQDW93H9U`. These are **not verified usable today** and do not
  authorize the teammate to use them.
- Historical code reads `TEST_DOMAIN`, `HOSTED_ZONE_ID`, `VICTIM_ACCOUNT_ID`,
  and `ATTACKER_ACCOUNT_ID` from the environment, but profile/hostname defaults
  are also embedded in several configurations. Audit all of them before use.
- Start with us-east-1 unless an expanded regional design is approved.
- Currently advertised E1 platform:
  `64bit Amazon Linux 2023 v4.13.11 running Python 3.12`.
  Recheck availability in both accounts. The old EB harness defaults to an older
  Docker platform; do not assume that default is available.
- Configure and validate instance profile, service-role behavior, subnet route,
  DNS support, outbound bootstrap access, instance type/volume, and cleanup.
- E1 uses no inbound access. **E3 requires marker retrieval through the hostname
  and therefore needs a separately approved restricted ingress/probe design.**
  Do not open E1's group or disable account-wide S3 Block Public Access.
  Use inert content and the narrowest approved probe-source access. No secrets,
  cookies, user data, third-party traffic, or production integrations.

## 6. Permission review: avoid repeating E1's piecemeal failures

An administrator should review the complete caller, service-role, and instance-
profile chain for both accounts before provisioning. Scope to authorized
experiment resources wherever the AWS action supports it.

Confirmed E1 dependencies included:

- EB application/environment/template create, describe, termination, deletion.
- CloudFormation stack creation/deletion, Describe/List, and GetTemplate.
- Auto Scaling Describe APIs and generated-group create/update/delete/tagging,
  SuspendProcesses and ResumeProcesses.
- EC2 provisioning and inspection, launch templates, instances, security groups,
  volumes, addresses, and actual verified teardown.
- PassRole restricted to the designated experiment instance/service roles;
  service-linked roles where required.
- Platform bootstrap access through the instance profile.

E3/E4 additionally need scoped test Route 53 changes/GetChange and probes.
E4 deployment needs Lambda, EventBridge, Step Functions, DynamoDB, logs, and
CloudTrail configuration as appropriate to the existing framework design.

This is a dependency checklist, not a complete universal IAM policy. Do not use
unrestricted administrator access as an unreviewed shortcut. Organisation SCPs,
boundaries, quotas, and region restrictions still apply. Verify cleanup actions,
not just creation. Do not self-escalate on AccessDenied.

## 7. Existing code gaps that must be fixed

### E3

The historical `--claim-environment` path creates an environment and verifies
its CNAME ownership and DNS target. Its `claim_verified` value does **not** prove
unique marker bytes were served through the research hostname.

Required additions before claiming full content demonstration:

1. Deploy a unique inert per-trial marker to the second account's application.
2. Verify initial owner control and later second-account ownership through
   authenticated APIs and logs.
3. Retrieve the exact marker through the unchanged test hostname using the
   correct Host header/routing, with cache controls and timestamped evidence.
4. Record failed retrievals and configuration failures, not just DNS success.
5. Wait for actual teardown; DeleteApplication acceptance is not cleanup proof.

Do not run the old pilot unchanged and label it E3-complete. Its embedded
cost estimate is not a validated upper bound.

### E4

- Current `_reclaim_ebs` raises NotImplementedError. **E2's deployed EB path is
  a prerequisite for the EB portion of E4.**
- Current Terraform event rule is S3 DeleteBucket with the `coll-dart-` prefix;
  an EB event pattern alone does not wire a usable EB responder.
- Add explicit policy selection, correct event identifier extraction, scoped
  events, per-stage timestamps, and end-to-end deployment tests.
- No complete five-policy live race runner has been verified for this handoff.
  Audit/reuse helpers, but do not assume old CSVs establish a new race.
- Current quarantine leaves DNS unchanged. Do not claim implemented containment
  or use planned containment as if deployed.

## 8. E4 policies and fair measurement

1. No defence.
2. Static wait at measured mean D_cross.
3. p95 wait at measured p95 D_cross.
4. Immediate owner reclaim after event/action readiness.
5. Owner-aware adaptive retry derived from D_owner history.

Freeze versioned timing inputs and retry rules before confirmatory trials.
E1's final EB dataset is not available yet. Planning and implementation can
start now; do not invent its values. Cross-account eligibility requires separate
verified D_cross input, not E1 owner observations.

Use 15-second second-account polling as proposed. Record the starting phase
and maintain comparable schedules. Run independent, isolated episodes; avoid
concurrent policies acting on the same name. Cap concurrency by budget/quotas.
Use the actual deployed responder, not an in-process simulation.

Capture for every episode:

- UTC plus monotonic timing, trial/policy/service/region/version identifiers.
- Original deletion request/response, asynchronous termination observations.
- CloudTrail event time, event receipt, workflow/Lambda execution IDs.
- Every protective and second-account API attempt, request ID, error code,
  call start/end, outcome, and ownership verification.
- Marker observations, verified acquisition interval, control duration.
- DNS changes/resolver observations if part of the frozen policy.
- Censoring, invalid setup, throttling, permission/configuration errors,
  cleanup resources and final verified absence.

Define takeover and permanent takeover before collection. "Permanent" must
refer to a stated observation horizon and recovery policy, not infinite time.
Do not set a duration to zero when it is unobserved, or count configuration
failures as defence successes.

Report per-cell rates with 95% Wilson intervals and interval-censored timing.
Compare policy effectiveness with uncertainty; no automatic adaptive-superiority
claim if immediate owner reclaim performs equally well.

## 9. Stop conditions and output contract

Stop collection on auth/permission failure, unexpected ownership, scope leakage,
inbound exposure outside approval, cost/runtime limit, or cleanup failure.
Do not try third-party names or perform internet-wide scans.

Deliver under `results/e3/<campaign>/` and `results/e4/<campaign>/`:

- Frozen protocol, approvals/scope/budget (no credentials), sanitized configuration.
- Source revision and reproducible commands.
- Append-only raw API/probe/event logs and trial manifests.
- Trial CSV with all planned/attempted/valid/invalid/censored episodes accounted for.
- Reproducible analysis/tests, summary tables/plots and confidence intervals.
- Verified resource-by-resource cleanup inventory, residuals, and measured or
  explicitly estimated costs.
- Reviewer-facing findings distinguishing deployed, measured, simulated,
  and planned behavior.

Gate progression: account/DNS verification -> local tests -> one isolated E3
canary -> E3 campaign; E2 validation -> one E4 canary per service/policy -> E4
campaign. Canary observations remain separate from confirmatory samples.

Do not mark B2 closed without E2 plus E3 evidence, or A2 closed without actual
live E4 measurements. Do not claim three-region EB or cross-provider validation.
