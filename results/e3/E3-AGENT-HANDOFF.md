n# E3 only: two-account setup and agent execution handoff

Give this document and an authorized copy of the project source to the teammate's
agent. It is an implementation specification, not an already tested deployment.
Do not execute the legacy harness unchanged.

## Copyable task for the teammate's agent

Implement and validate **E3: full Elastic Beanstalk content control through an
authorized test-owned dangling hostname**. Use only my own two AWS accounts and
my authorized research DNS zone. Build the local setup and resource provisioning
from scratch, adapting existing project helpers where appropriate.

Do not use the original author's AWS accounts, credentials, DNS, roles,
subnets, security groups, state, or live resources. Do not perform E4, broad
scanning, third-party claims, or production testing.

First inspect the project, gather the non-secret inputs listed below, and
present the scoped resource plan, permission requirements, costs, maximum
runtime, and cleanup plan. Do not provision until I approve that plan.
Fail closed on identity mismatch, missing authorization, scope leakage,
permission errors, unapproved exposure, budget uncertainty, or cleanup failure.
Never silently substitute accounts, resource names, platforms, or outcomes.

Implement code, automated local tests, deployment configuration, one excluded
end-to-end canary, and then 15 valid confirmatory episodes only after the canary
passes. Preserve failures and censored observations. Finish with reproducible
analysis, a reviewer-facing report, and verified cleanup.

The success criterion is **unique marker bytes served from the second account's
application through the original test hostname**, plus authenticated ownership
evidence. Name availability, DNS resolution, accepted CreateEnvironment, or
environment Ready alone is insufficient.

## 1. Human actions: establish two accounts

Use two existing active accounts you own, or create two accounts through the
official AWS signup process if AWS permits it. The human handles email,
payment details, phone/identity verification, account activation, and support.
An agent must not create accounts to bypass suspensions, verification failures,
organization policies, or other AWS restrictions.

Suggested role labels:

- **Owner account:** initially owns the EB resource and research DNS record.
- **Second account:** subsequently creates a different EB environment with the
  released prefix and serves the inert marker.

The accounts must have different 12-digit account IDs. Two IAM users, roles,
profiles, regions, or VPCs within one account do not meet this requirement.

For both accounts:

1. Confirm account activation, permitted research use, region access, and billing.
2. Enable root MFA, secure root recovery, and do not create root access keys.
3. Use an administrator identity to establish the limited experiment access.
   Prefer IAM Identity Center/SSO or temporary assumed roles.
4. Configure cost alerts and a cleanup deadline. Alerts are not a hard spend cap;
   do not assume new-account credits or Free Tier eliminate charges.
5. Confirm EB/EC2 quotas for one original and one recreated environment as
   needed by the protocol; do not request large concurrency.

AWS Organizations is optional. Do not enable organization-wide services just
for E3 without a reason and explicit approval.

## 2. Inputs the agent must request

Collect only non-secret configuration:

| Input | Requirement |
| --- | --- |
| Owner account ID | Verified by STS |
| Second account ID | Verified by STS; different from owner |
| Local owner profile | Suggested `e3-owner` |
| Local second-account profile | Suggested `e3-second` |
| Region | Start with `us-east-1`; other regions out of scope unless approved |
| Research DNS subtree | Owned or explicitly delegated to the researcher |
| Public Route 53 hosted-zone ID | Confirm authoritative delegation and intended account |
| Probe source | Fixed trusted egress IPv4 `/32` or another approved restricted probing design |
| Budget | Separate explicit currency/ceiling; original author's E1 budget does not apply |
| Runtime | Campaign limit, per-stage limits, and cleanup allowance |
| Platform | Supported EB platform advertised in both accounts |
| Resource scope | Dedicated prefix and project tag for this campaign |
| Approved sample | 15 valid episodes, plus one excluded canary |

Never request credentials, MFA codes, identity documents, or payment details in
chat, source files, committed configuration, logs, or result artifacts.

## 3. Local computer setup

Install Git, AWS CLI v2, Python >=3.11, and the project's chosen provisioning
tool if needed. Use the actual project version supplied by the research team;
do not guess a public repository URL or download an unrelated namesake.

Create a separate working copy. Do not copy `.aws`, `.venv`, `.terraform`,
Terraform state/plan files, `.env` secrets, or credential-bearing archives.
Review the source package before sharing; templates should contain placeholders.

Example Linux/macOS setup from the supplied project root:

```bash
aws --version
python3 --version
python3 -m venv .venv-e3
. .venv-e3/bin/activate
python -m pip install -e ./Subdomain-Takeover-in-AWS/code
```

The agent should adjust paths to the actual checkout. On Windows, use the
equivalent Python virtual environment and activation commands. Do not assume
the original author's absolute filesystem paths exist.

Configure SSO profiles using the organization's actual access portal:

```bash
aws configure sso --profile e3-owner
aws sso login --profile e3-owner
aws configure sso --profile e3-second
aws sso login --profile e3-second
```

For independently managed accounts without SSO, the administrator should
configure approved short-lived role access. If IAM access keys are required,
enter them locally with `aws configure --profile PROFILE`; never use root keys
or paste keys into chat. Do not assume an AWS website login refreshes CLI keys.

Verify identity locally:

```bash
aws sts get-caller-identity --profile e3-owner --no-cli-pager
aws sts get-caller-identity --profile e3-second --no-cli-pager
```

The runner must repeat identity verification before every campaign and abort
on mismatches. Pin expected IDs in non-secret campaign configuration.

## 4. DNS setup from scratch

Use an existing domain you own or purchase one through an authorized registrar;
registration and hosted-zone charges need separate approval.

Preferred: delegate an isolated subtree such as `e3-lab.YOUR_DOMAIN` to a
dedicated public Route 53 hosted zone in the owner account.

1. Create the dedicated hosted zone after approval.
2. Add its NS delegation in the parent zone through the authorized DNS operator.
3. Verify authoritative NS resolution from the measurement machine.
4. Record the zone ID, delegation, TTL, and probe-source configuration.
5. Use one fresh child hostname per episode; never modify production records.
6. Publish only a CNAME to that episode's original EB endpoint.

Protective cleanup order: remove the dangling test CNAME and verify the
appropriate DNS observations **before** releasing the second account's
protective environment. Otherwise cleanup itself may leave an exposed record.
State resolver caching limits explicitly. Route 53 INSYNC is not proof every
public cache has expired.

No ownership of the original author's domain or hosted zone is implied.
Do not use embedded historical DNS defaults.

## 5. IAM, network, and EB prerequisites in both accounts

The account administrator must review complete creation, inspection, and
deletion permissions before provisioning. Separate the caller's permissions,
EB service-role permissions, and EC2 instance-profile permissions.

Required capability groups for the selected design:

- EB application/version/environment/configuration creation, description,
  events, termination, and deletion.
- CloudFormation stack lifecycle/read operations, including GetTemplate.
- Auto Scaling group lifecycle, tags, Describe APIs, SuspendProcesses, and
  ResumeProcesses where used by EB orchestration.
- EC2 launch templates, instances, security groups, volumes, public addresses,
  and scoped resource inspection/cleanup.
- PassRole restricted to the approved instance/service roles; service-linked
  role setup if needed.
- Private application-bundle storage and necessary bootstrap access.
- Owner profile only: changes to the dedicated DNS zone and GetChange.
- Required deployment/diagnostic logging, with retention and sanitization.

An action list is not a universally sufficient IAM policy. Derive and review
the policy against the selected supported EB configuration and AWS docs.
Do not repeatedly escalate permissions automatically on failure.
The author's `eb-consolidated-permissions.json` contains their account ID and
is a historical supplement, **not a portable complete policy** for this setup.

AWS provides `AdministratorAccess-AWSElasticBeanstalk`, but it is broad and is
not least privilege. Do not attach it or general AdministratorAccess without
the account owner's informed approval. Remove temporary elevated access only
after cleanup and access verification.

Provision distinct project-tagged EB applications and security groups in each
account. Validate:

- Supported platform/version in both accounts; no obsolete hardcoded platform.
- A small compatible instance type in the selected availability zone.
- Dedicated or reviewed VPC/subnet configuration, DNS support, internet route
  or approved endpoints, and outbound HTTPS for bootstrap.
- Instance profile and service-role trust/permissions.
- Single-instance deployment where appropriate; no unapproved load balancers,
  NAT gateways, database, or expensive ancillary services.
- IMDSv2 and no SSH ingress or SSH key requirement.

E3 needs controlled marker retrieval, unlike E1's no-inbound timing test.
Use a custom security group allowing HTTP only from the approved fixed probe
source (or an explicitly approved safer equivalent). Disable EB's default EC2
security group and inspect **all attached groups** before probing.
Do not permit unrestricted HTTP/SSH ingress by default. Keep application
source bundles private; do not disable account-wide S3 Block Public Access.
Never weaken network controls merely to make a health check pass.

Use a minimal inert web application exposing an unguessable trial-specific
path, returning the exact marker bytes and `Cache-Control: no-store`.
No authentication collection, browser exploits, cookies, phishing, customer
content, or requests to unrelated systems.

## 6. Existing project code: reusable parts and required changes

Inspect:

- `Subdomain-Takeover-in-AWS/code/exposure_sim/eb_cname_pilot.py`
- `Subdomain-Takeover-in-AWS/code/exposure_sim/s3_cname_pilot.py`
- `Subdomain-Takeover-in-AWS/code/exposure_sim/s3_resource_pilot.py`
- `Subdomain-Takeover-in-AWS/code/exposure_sim/experiment_records.py`
- Relevant tests in `Subdomain-Takeover-in-AWS/code/tests/`.

Important defects/limitations to handle:

1. Profiles default to the author's historical role names. Add explicit profile
   selection and expected-account checks; environment account-ID overrides do
   not automatically switch credentials.
2. Domain, hosted zone, platform, roles and networks have embedded defaults.
   Require explicit teammate configuration and reject leftover author IDs.
3. The old `--claim-environment` path proves environment/CNAME ownership,
   **not unique content retrieved through the original hostname**.
4. Availability checking alone is not acquisition. Use real creation and verify
   the environment, account, CNAME, instance readiness, and marker retrieval.
5. Existing application deletion acceptance is not final cleanup proof.
   Wait for termination and inventory associated resources.
6. Historical hardcoded cost estimates are not validated spending caps.
7. Record API call start/end; poll offsets alone are not precise release bounds.
8. Classify only the exact current prefix's AWS "DNS name (...) is not available"
   response as a retryable release condition. Auth/config/quota/network failures
   are not release delays and must not be hidden.

E3 does not require the deployed defensive Lambda, E2, E4, or E1 completion.
If a responder exists in either account, isolate/disable its handling of E3
names so the experiment is not confounded.

## 7. Canary and confirmatory protocol

Freeze a versioned protocol, API retry policy, timing origin, sampling interval,
timeouts, and cleanup manifest before confirmatory collection.

For each fresh episode:

1. Verify both identities, approved DNS scope, and budget/runtime allowance.
2. Create the original environment in the owner account with a fresh prefix.
   Deploy an owner marker distinct from the second account marker.
3. Verify ownership, no unexpected public ingress, instance readiness, and
   retrieval of the owner marker through the test CNAME.
4. Record the exact DNS record and leave it unchanged for the acquisition
   observation. Terminate only this trial's owner environment.
5. Record deletion request/response and asynchronous termination observations.
6. At the frozen bounded cadence, attempt authorized second-account creation
   with the same EB CNAME prefix. Record availability checks separately from
   actual creation attempts. Use the same region.
7. On accepted creation, verify eventual readiness and authenticated ownership;
   accepted requests that later fail are not successful content control.
8. Fetch the unique second-account marker through the **original research
   hostname**, not only the direct EB endpoint. Store exact comparison result,
   marker/hash, UTC, response status/headers, resolver observations, and request
   Host. Avoid proxies/caches; never disable TLS certificate verification and
   call it valid HTTPS. Explicitly document HTTP-only testing if selected.
9. Preserve acquisition and content-observation timing separately.
10. Remove the test DNS record, validate cleanup observations, terminate trial
    environments, delete application bundles/versions/apps and dedicated
    resources, and verify remaining inventory.

One canary must demonstrate both accounts, DNS, marker routing, logging,
termination, and cleanup. Exclude it from the 15 confirmatory episodes.
Start sequentially; do not increase concurrency without quota/cost review.
If the canary fails, fix the root cause and retest rather than launching a batch.

## 8. Required tests before cloud trials

Tests must prove:

- Same-account or mismatched identities stop before mutations.
- Non-owned names/zones and author-default IDs are rejected.
- Permission errors stop, not retry forever.
- Exact name-unavailable errors retry within the horizon.
- Wrong/stale/owner marker is rejected even when DNS and Ready look correct.
- Accepted creation followed by deployment failure is not counted as success.
- Deadline stops new work but still invokes cleanup.
- Cleanup handles partial provisioning and reports residual resources.
- CI/sample accounting retains invalid, failed, and censored episodes.

Use mocks/stubs for local tests. Run a dry plan with sanitized configuration
before the live canary. Do not invent a CLI invocation until the agent has
implemented and tested its actual arguments.

## 9. Metrics, evidence, and reviewer acceptance

E3's main endpoint is verified marker content through the unchanged test
hostname. Report:

- Planned/attempted/valid/successful/failed/setup-invalid/censored counts.
- Verified content-control rate with 95% Wilson interval.
- Per-trial acquisition bounds and API call spans.
- Deletion-to-accepted-creation, readiness, and first marker-observation times
  as separate quantities, with explicit origins and units.
- Retry counts, errors, failures, cleanup residuals and costs.
- Account/region/platform/network configuration, date, and source revision.

With 15/15 observed successes, the 95% Wilson interval is approximately
79.6%-100%, not proof of certainty or universal exploitability. A one-region
two-account experiment does not establish all-account/all-region behavior.

Store all E3 results under **`results/e3/<unique-campaign>/` relative to the
cloned repository root**. This is the same top-level `results/` directory that
contains `e1/` and `e2/`; do not use the legacy
`Subdomain-Takeover-in-AWS/results/` directory, a singular `result/` directory,
or an external output folder. Create the unique campaign subdirectory without
overwriting existing results. Leave `results/e1/` and `results/e2/` untouched.

Expected placement:

```text
<repository-root>/
  results/
    e1/                         # Existing E1 evidence: do not modify
    e2/                         # E2 evidence: do not modify
    e3/
      E3-AGENT-HANDOFF.md
      <unique-campaign>/        # Teammate's complete E3 result package
```

Inside that E3 campaign directory, retain:

```text
protocol.md
configuration.json
source-version.txt
trials.csv
summary.csv
findings.md
cleanup-inventory.json
raw/<trial-id>/manifest.json
raw/<trial-id>/api-events.jsonl
raw/<trial-id>/dns-observations.jsonl
raw/<trial-id>/marker-observations.jsonl
raw/<trial-id>/result.json
```

Use actual applicable files, not empty success-shaped placeholders.
Deliver runner/deployment code, focused tests, analysis and exact reproduction
commands in the project as well. Preserve raw records append-only, excluding
credentials and unnecessary personal data. Account IDs may be pseudonymized
in public outputs while retaining private provenance.

Reviewer-facing conclusion must be limited to what was observed:
E3 supports B2's full-content demonstration component. It does not establish a
deployed EB defender (E2), live policy superiority (E4), or containment (E7).
Do not claim the entire B2 concern closed by E3 alone.

## 10. Completion gate

E3 is complete only when:

- Both accounts and DNS ownership are verified.
- The approved canary passes and is separated from confirmatory data.
- The 15 valid episodes have actual marker evidence, or a formally approved
  revised scope is explicitly reported without fabricating missing observations.
- Analysis reproduces rates, timing metrics, uncertainty, and sample accounting.
- Cleanup verifies resources and discloses any service-managed residuals.
- The report and reviewer response match the evidence.

If blocked, return the exact error, saved evidence, remaining resources, and the
specific human/admin decision needed. Do not turn a blocked run into a claimed
success or silently change the research question.
