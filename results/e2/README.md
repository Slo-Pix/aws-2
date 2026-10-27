# E2: Deployed EB environment restoration

## Status

**Complete: 15/15 confirmatory deployed reclaims verified, analyzed and
independently cleanup-audited.** One successful canary is excluded; two prior
failed canary campaigns are preserved separately.

Completed campaign: [eb-20261027T164400Z](eb-20261027T164400Z/status.json),
started at **16:43:45 UTC / 22:13:45 IST on 27 October 2026**.
Final cleanup audit: **20:27:36 UTC / 01:57:36 IST on 28 October**.
See [findings and limitations](findings.md), [trial CSV](eb-20261027T164400Z/trials.csv),
[summary](eb-20261027T164400Z/summary.json), [table](eb-20261027T164400Z/table.md)
and [final cleanup audit](eb-20261027T164400Z/cleanup-audit.json).

Success Wilson 95% CI: **79.6%-100%**. Deletion-request-to-acquisition
median/p95: **189.223/207.098 s**; harness-observed verified Ready:
**314.693/350.691 s**. These are same-account, single-region restoration
results, not an attacker race or content-takeover demonstration.
The deployment user received AdministratorAccess from the account owner;
all 24 isolated Terraform resources then deployed successfully.
The Lambda uses the checked-in E2 runtime policy, not AdministratorAccess.
Read-only campaign probes succeeded for all four controller services.
The [live canary workflow](eb-20261027T164400Z/trial-00/execution.json) succeeded
after a genuine termination event. Both original and replacement reached
verified Ready with the same CNAME and required isolation. The runner verified
canary cleanup and started confirmatory trial 1 at approximately 16:59 UTC.

The [first excluded canary](eb-20261027T160500Z/status.json) demonstrated real
termination-event delivery and workflow startup, but EB replacement provisioning
failed at 16:09:30 UTC because the Lambda runtime lacked `s3:GetObjectAcl`.
Its workflow was manually stopped at 16:19:55 UTC; zero confirmatory trials ran.
The failure evidence is retained. The corrected runtime grants service-bucket
object/ACL reads, provider-sample reads and scoped generated notification-topic
operations; the runner and controller now stop on current-environment provider
errors instead of polling an environment that disappeared.

The first automatic teardown encountered a credential-export error (exit 253);
the same CLI identity subsequently authenticated without another login.
A [teardown retry](eb-20261027T160500Z/terraform-teardown-retry.log) destroyed
all 24 resources, and an [independent audit](eb-20261027T160500Z/cleanup-audit.json)
verified no scoped residuals at 16:26:09 UTC before redeployment.
Shared EB storage/logs remain intentionally retained; billing was not queried.

The [second excluded canary](eb-20261027T162800Z/status.json) passed initial
provisioning with the corrected S3 permissions, but its workflow rejected the
replacement's ownership metadata four seconds after creation at 16:33:26 UTC.
A [subsequent tag query](eb-20261027T162800Z/placeholder-tags-after-failure.json)
showed the correct tags. The initial rejected tag response was not logged, so
transient missing-tag visibility is an inference, not a directly saved response.
The controller now logs and waits for missing ownership tags only while
Launching, bounded by the existing workflow timeout. Explicitly conflicting
tags still fail immediately; Ready still requires all tags and isolation.
This behavior has regression tests; a new valid live canary was required
before confirmatory collection.
The third canary subsequently logged both ownership tags missing during
Launching at 16:48:43 UTC, then later passed strict ownership/isolation
verification. This directly confirms that missing-tag visibility can be
transient; the failed second canary's initial response remains unsaved.

Its teardown exposed a separate deterministic issue: detached credential
export had no region. Both export paths now explicitly specify us-east-1;
export was verified with inherited region variables removed. All 24 resources
were destroyed on retry, with [independent cleanup audit](eb-20261027T162800Z/cleanup-audit.json)
at 16:42:59 UTC before the third campaign was deployed.

The [supervisor](supervise.py) runs one excluded canary followed by 15
confirmatory trials, then exports evidence, analyzes completed collection,
attempts isolated Terraform teardown and independently audits residuals.
An internal five-minute status monitor and a separate [AWS/process watchdog](watch.py)
write snapshots to the campaign directory. The independent watchdog checks
current-trial AWS ERROR events and process/heartbeat health every 30 seconds;
historical/other-environment events do not invalidate the current trial.
The runner checks provider errors during original provisioning and workflow
polling every 15 seconds. A failed trial stops measurement for diagnosis and
cleanup; failed canaries are never counted as confirmatory results.
Process/host failure is not
automatically repaired or silently restarted. Logs:
[supervisor](eb-20261027T164400Z-supervisor.log),
[watchdog](eb-20261027T164400Z-watchdog.log).
The collection guard was 22:04:10 UTC / **03:34:10 IST on 28 October**.
Collection and cleanup finished before that cutoff. Restarts retained the
original cutoff rather than receiving another six-hour window. This was not
a hard monetary cap; actual billing was not queried.
The directory identifier was reserved before launch; the recorded start time
in status.json, not that identifier, is the authoritative timestamp.

The temporary AdministratorAccess on `e2-deployment-admin` should now be removed
by the account owner: final cleanup is verified. Account-level permissions
were not revoked by Terraform. No root CLI access or static
access keys were created. Historical blockers below are superseded by this run.

### Historical deployment attempts (excluded from measurement)

Second deployment attempt (15:45 UTC, 27 October): application and security
group creation succeeded after the administrator added the prerequisites.
EB CreateConfigurationTemplate then explicitly denied ec2:CreateLaunchTemplate
for the deployment user. The Lambda runtime policy already includes that
action, but runtime permissions do not authorize the deployment user.
All 15 created Terraform resources were destroyed afterward; no trial compute
was launched. Both policy JSONs below now include regional launch-template
lifecycle/tag permissions. The corrections were applied before the successful
deployment. A successful Terraform plan does not
validate service-side permission checks during resource creation.

At 15:24 UTC on 27 October 2026, the user-authenticated `e2-admin`
deployment session successfully created the isolated trail/table/log group,
roles, runtime policy and disabled event rules, but AWS rejected
CreateSecurityGroup on the approved VPC and CreateApplication's prerequisite
CreateBucket call on existing regional EB storage. No trial environment or
compute was launched. Terraform cleanup removed the partial deployment.

The original deployment policy incorrectly applied the security group's
request-tag condition to its VPC authorization as well. The corrected
[deployment policy](deployment-permissions.json) separates those resources and
adds regional EB bucket prerequisites. The administrator can instead attach
the compact [supplemental inline policy](deployment-prerequisites.json) to
`e2-deployment-admin`; it fits the IAM user inline-policy size limit.
The deployment session does not update its own permissions.

The checked-in [runtime policy](runtime-permissions.json) is now created by
Terraform when `eb_runtime_policy_arn` is empty. Its corrected version was
validated by the successful live canary and 15 confirmatory trials.
The installed Terraform provider does not read the
new AWS browser-login cache; [terraform_cli.py](terraform_cli.py) exports the
CLI's temporary credentials only into the child process's memory, without
printing or persisting them. Use it for plan/apply/destroy with `e2-admin`.

The user approved account `065247282231`, us-east-1, up to USD 10 additional
budget and six hours of collection plus cleanup. This is separate from E1.
The [pre-collection read-only probes](access-check.json) succeeded while the
controller was deployed. They are historical evidence, not current resource
availability: final teardown intentionally removed the controller.
The account owner explicitly created/authenticated the deployment user and
attached its policies. The deployed resources were confined to E2; the scoped
`E2CampaignControl` inline policy on the existing campaign role was removed
with the deployment.

This experiment covers B2's deployed EB restoration path and part of RQ1/RQ2.
E1's same-owner lifecycle timings are not deployed E2 evidence. E3's content
demonstration and E4's two-account policy comparisons remain separate.

Latest E2/controller validation: 50 tests and five subtests passed after the
provider-failure and deadline safeguards; E2 Terraform configuration validated.
Earlier validation: 52 focused tests passed across E1, E2 and the shared controller
(including nine subtests); both Terraform modules passed `terraform validate`.
The E2 analyzer's successful output shape and missing-evidence rejection were
tested with temporary synthetic data only. No synthetic data was written into
campaign results or represented as a live measurement.

## Implementation

- [Controller](../../Subdomain-Takeover-in-AWS/framework/reclaim_lambda.py):
  successful CloudTrail termination event -> validated original-environment
  inventory -> deterministic Step Functions execution -> bounded EB attempts.
- [State machine](../../Subdomain-Takeover-in-AWS/framework/statemachine.asl.json):
  creation acceptance is `PROVISIONING`, not terminal success. A later call
  must verify the expected CNAME, one running instance, no load balancer,
  the designated security group, and no inbound rules.
  Known invocation/service throttling failures have bounded, logged retries;
  they do not update a release-window lower bound. After accepted creation,
  temporary description invisibility never triggers another create request.
- [Isolated deployment](deployment/main.tf): `coll-e2` namespace and separate
  state, disabled S3 event rule, initially disabled EB event rule, dedicated
  application/template/no-ingress group, table, function, workflow and trail.
  E2 disables the shared module's unrelated S3, DNS and address-restoration
  primitive grants with `enable_legacy_reclaim=false`.
- [Runner](run_eb.py): checks identity and deployed source, creates originals,
  registers only those originals, requests their termination and observes the
  actual deployed workflow. It never directly invokes the restoration Lambda
  or manually starts an execution to substitute for event delivery.
- [Analyzer](analyze.py): corroborates raw deletion spans, execution input,
  output/history, controller readiness logs and stored timing observations.

Unknown/unregistered terminations explicitly fail routing. Only exact
name-unavailable errors for the approved prefix are retryable. Other errors
stop the workflow. No public application ingress, DNS change, third-party name,
customer traffic or credential collection is part of E2.

## Administrator deployment (required before live collection)

Use the account's normal authorized administrator session. Do not copy
credentials to this repository, and do not attach blanket administrator access
to the campaign operator.

1. Review [the deployment](deployment/main.tf) and the shared controller module.
   Verify that the existing VPC/subnet/instance profile belong to this approved
   test account and that the pinned EB platform is available.
2. Provide an administrator-reviewed **runtime policy for the new Lambda role**,
   including scoped EB create/read/tag operations, EC2 Describe operations,
   required EB-generated CloudFormation/Auto Scaling/EC2 provisioning actions,
   and PassRole only for the existing approved instance role. This is distinct
   from the campaign operator's permissions. Do not assume that EB's top-level
   CreateEnvironment permission alone permits successful provisioning.
3. By default Terraform creates the checked-in reviewed runtime policy.
   Alternatively, set `eb_runtime_policy_arn` to an administrator-provided
   policy ARN. It is attached only to the new `coll-e2-reclaim-lambda` role.
4. As that administrator, from the repository root:

   ```bash
   terraform -chdir=results/e2/deployment init
   .venv/bin/python -B results/e2/terraform_cli.py plan -input=false -out=e2.plan
   .venv/bin/python -B results/e2/terraform_cli.py apply -input=false e2.plan
   terraform -chdir=results/e2/deployment output -json campaign \
     > results/e2/deployment-config.json
   ```

   Review the plan before applying. This provisions only isolated E2 resources
   and an explicitly scoped `E2CampaignControl` inline policy on the existing
   campaign role. Execute only using the account owner's explicitly
   authenticated and authorized deployment identity.
   Keep Terraform state local and excluded from Git.
5. Re-run [the read-only access check](check_access.py). The runner also checks
   active CloudTrail logging, a disabled E2 event rule, no existing running E2
   workflows, exact deployment configuration, and the deployed source bytes.
   These checks do not replace the live canary.

## Confirmatory protocol

One excluded canary, then **15 valid sequential confirmatory episodes**.
The first failed canary or unexpected error stops new collection; do not
silently replace failures or extend the approved collection window.

```bash
.venv/bin/python -B -c "import boto3,runpy; runpy.run_path('results/e2/check_access.py',run_name='__main__')"
.venv/bin/python -B results/e2/run_eb.py \
  --deployment results/e2/deployment-config.json \
  --output results/e2/NEW_UNIQUE_CAMPAIGN \
  --profile coll-attacker --confirmatory
```

If direct script invocation in this environment fails to resolve boto3,
use the verified interpreter with `import boto3,runpy,sys` and
`runpy.run_path(...,run_name='__main__')`, preserving the same script arguments.
Do not install an alternative identity or bypass access denials.

Each episode creates one single-instance t3.micro original, verifies isolation,
registers both its ID and name, enables the scoped event router, terminates the
original, and waits for the real workflow and verified replacement.
Record deletion-request and response spans, CloudTrail event ID/time,
workflow start/end/history, observed CNAME acquisition, verified readiness,
errors, attempt counts, source hashes and cleanup.

The horizon is 1200 seconds for bounded workflow attempts and 1800 seconds
for one state machine. The runner gives event arrival plus execution at most
2100 seconds, also bounded by its six-hour campaign deadline. Cleanup may
continue after collection ends. This is a runtime guard, not a hard billing cap.
The EB-enabled Lambda timeout is 90 seconds; cleanup drain waits use the
verified deployed timeout plus five seconds, not a shorter fixed delay.

Costs reuse E1's configuration/rate assumptions: t3.micro, 8 GiB gp3, public
IPv4 for outbound provisioning, no load balancer/NAT/endpoints/database.
Allow USD 2 operating estimate plus USD 8 contingency for compute, API calls,
workflow transitions, trail delivery, logs, storage and cleanup tail. This is
not a provider quote or measured expenditure. Stop on configuration drift,
unexpected compute, failed cleanup or uncertain cost.

## Results placement and analysis

Write all evidence into **`results/e2/<unique-campaign>/`**, beside
`results/e1/` and `results/e3/`, never the legacy nested results directory.
Retain raw trial calls, environment observations, execution descriptions and
histories, controller logs, source snapshot/hash, stored timing observations,
status/cleanup failures, trial CSV, summary and table.

```bash
.venv/bin/python -B results/e2/analyze.py results/e2/YOUR_CAMPAIGN
```

Report success with 95% Wilson intervals. Distinguish:

- deletion-request -> workflow start (event delivery plus routing);
- deletion-request -> observed CNAME acquisition;
- deletion-request -> workflow-verified Ready;
- deletion-request -> harness-observed verified Ready.

Cross-host UTC stages include clock uncertainty; the harness's Ready latency
uses monotonic timing. CloudTrail's eventTime is not a precise request-start
timestamp. Creation acceptance is not content availability. No E2 result alone
demonstrates a two-account race, policy advantage or containment.

## Cleanup and completion gate

The runner disables E2 events and removes the original's inventory entries
before cleanup; it drains admitted router calls, stops running E2 executions,
waits for in-flight calls, then terminates only tracked, ownership-tagged
original/replacement environments. It records cleanup failures explicitly.
No failed/unknown environment may be treated as successfully restored.

After exporting evidence, the administrator must destroy the isolated
Terraform deployment using the **same local state and runtime-policy input**:

```bash
terraform -chdir=results/e2/deployment plan -destroy \
  -var='eb_runtime_policy_arn=YOUR_REVIEWED_POLICY_ARN'
terraform -chdir=results/e2/deployment destroy \
  -var='eb_runtime_policy_arn=YOUR_REVIEWED_POLICY_ARN'
```

Review the destroy plan. The dedicated trail bucket is configured for removal
with its logs, so export necessary evidence first. Do not delete shared EB
regional storage or pre-existing network/instance-role resources.
Independently audit tracked environments, instances, volumes, addresses,
ASGs/stacks, application/group, controller/table/rules/trail and retained
storage before marking E2 complete. The runner's trial cleanup alone is not
complete deployment teardown. Remove temporary EB permissions through the
administrator only after all EB resources are reconciled.
