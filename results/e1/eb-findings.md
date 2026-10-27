# Reduced EB E1 campaign: completed owner-reclaim measurements

## Final outcome (27 October 2026; supersedes historical blockers below)

Campaign [eb-20261027T064926Z](eb-20261027T064926Z/status.json) completed
at 08:40:54 UTC (14:10:54 IST). All **10 confirmatory trials** reached Ready
with the expected reclaimed CNAME, one instance, no load balancer, and the
designated no-ingress security group. The separately labeled canary also
succeeded and is excluded from statistics.

Verified reclaim was 10/10 (95% Wilson CI 72.2%-100%); first-attempt
acceptance was 0/10 (95% Wilson CI 0%-27.8%). Every confirmatory trial had
one or more exact, trial-specific DNS-name-unavailable responses before
CreateEnvironment was accepted. No unrelated AWS error was treated as a
release-window observation.

| Observed metric (seconds) | Min | p50 | p95 | Max |
| --- | --- | --- | --- | --- |
| Eligibility lower bound | 65.278 | 114.353 | 179.725 | 180.280 |
| Eligibility upper bound / request-to-acceptance | 83.557 | 132.726 | 198.055 | 198.657 |
| Termination-response-to-acceptance | 83.046 | 132.182 | 197.488 | 198.044 |
| Request-to-observed verified Ready | 212.998 | 275.966 | 334.410 | 342.012 |

These are interval-censored bounds and observed latencies, not exact
provider release times. The lower bound is the last unavailable call's
start; the upper bound is successful create response completion, relative
to termination request start. Endpoint quantiles do not identify exact
release-time quantiles. Polling sleeps were 15 seconds plus call overhead.
Ready includes provisioning and isolation checks; it is not content served
through a public hostname.

The [analyzer](analyze_eb.py) cross-checks the saved raw spans, attempt counts,
classified failures, expected Ready CNAMEs, environment IDs, terminal absence
observations, and successful post-create isolation-check calls. Reproduce:

```bash
.venv/bin/python -B -c "import boto3,runpy,sys; sys.path.insert(0,'results/e1'); runpy.run_path('results/e1/analyze_eb.py',run_name='__main__')"
.venv/bin/python -B -m unittest discover -s results/e1 -p 'test_*.py' -v
```

Outputs: [CSV](eb-20261027T064926Z/trials.csv),
[summary and raw-evidence hashes](eb-20261027T064926Z/summary.json),
[table](eb-20261027T064926Z/table.md), and
[interval plot](eb-20261027T064926Z/owner-intervals.png).
Raw response bodies for isolation checks were not retained; their successful
logged calls and the runner's fail-closed checks support that configuration
verification. Do not describe this as an independent replay of those bodies.

### Final cleanup and residuals

The runner completed cleanup without failures. An independent, read-only,
paginated [AWS inventory audit](eb-20261027T064926Z/cleanup-audit.json)
at 08:58:49 UTC found no scoped E1 applications, active environments,
security groups, non-terminated instances, volumes, addresses, Auto Scaling
groups, non-deleted recorded stacks, or S3 trial buckets. Scope is recorded
E1 names/IDs and propagated E1 tags, not an account-wide emptiness guarantee.

The regional shared EB support bucket was deliberately retained. It now
contains the service marker **and deployment log objects**, recorded in the
audit; earlier statements that it was empty describe earlier snapshots only.
No shared bucket, pre-existing VPC, subnet, or instance role was deleted.
Actual billing remains unqueried; do not claim zero cost or a measured spend.
The temporary broad EB policy should be removed by the administrator after
all authorized EB work, including any separately approved E2 run, is cleaned up.

### Reviewer disposition and exclusions

The approved reduced E1 scope is complete: 45 S3 trials across three regions
and 10 EB trials in us-east-1, not the original 90-trial six-cell design.
This closes E1's owner-window measurement work, including the EB measurement
input to A3/B2. It establishes neither a measured owner-versus-cross-account
advantage nor adaptive-policy superiority. E2, E3, and E4 remain separate
obligations for the deployed responder, content takeover, and live races.

Five earlier EB campaigns contain setup-invalid or runner-error canaries;
none contributes a confirmatory timing observation. Their raw status, event,
and provider evidence remains preserved. The final successful canary is also
excluded. Historical blockers below explain the sequence, not current status.

## Historical attempt notes (superseded)

## Managed-policy canary: launch succeeded, retry-classifier bug found

Attempt `eb-20261027T064254Z` successfully launched its original environment.
The runner verified one instance and the no-ingress security group before
requesting termination. The first owner recreation call returned
`InvalidParameterValue`: `DNS name (...) is not available.`

The runner incorrectly looked for the word "cname" in that error message and
stopped rather than retrying. This is a measurement-runner defect, not a new
permission failure, a measured terminal reclaim failure, or completed timing
evidence. The canary is excluded from confirmatory analysis. Its raw attempt
and timestamps remain preserved.

The classifier now accepts only that exact DNS-name-unavailable message for
the current trial's own prefix. Regression tests cover the actual AWS response,
permission failures, unrelated configuration errors, and other resource names.
All 13 focused tests passed. Independent checks confirmed the previous
environment Terminated, no live trial instances, no test security group, and
no application before rebuilding. No IAM update is needed for this defect.

## Latest attempt: GetTemplate permission blocker

Attempt `eb-20261027T063428Z` stopped at 06:39:18 UTC on 27 October 2026.
The provider ERROR event at 06:35:46 UTC explicitly denies
cloudformation:GetTemplate on its generated `awseb-e-ftxqwhb2ct-stack`.
Zero valid confirmatory trials ran; the canary failed before readiness.
The runner records successful cleanup with no cleanup failures, and provider
events record EIP deletion. See that attempt's status and provider-events files.
The supplemental policy file now includes GetTemplate within the existing
regional EB-stack scope; it has not been applied to AWS by the agent.
Earlier Auto Scaling permission fixes did not establish complete EB access.

## Approved revision scope

The user reduced EB E1 to 10 confirmatory trials in us-east-1, plus one
separately reported canary, with a six-hour collection limit and USD 10 ceiling.
The approved network design uses public IPv4 for outbound provisioning and
blocks all inbound traffic. This replaces the earlier EB plan of 15 trials
in each of three regions. S3 remains 15 per region across three regions.

## Setup performed

- Created an experiment-only security group and verified that it had no inbound
  rules.
- Created the `coll-e1-eb-20261027` application and validated an EB configuration
  template with EB's default security group disabled.
- Used an existing instance profile; no IAM permissions or existing roles were
  changed.
- Selected an existing us-east-1a subnet after EB validation showed t3.micro
  was unsupported in the initially selected us-east-1e subnet.
- Specified one Linux t3.micro, 8 GiB gp3, basic health reporting, IMDSv2,
  no load balancer, no database, no NAT gateway, and no new VPC endpoints.
- Saved [configuration](eb-options.json), [setup inventory](eb-setup.json),
  [cost/runtime assumptions](eb-cost-plan.md), and the [runner](run_eb.py).

## Canary outcome and root cause

CreateEnvironment was accepted at 05:55:46 UTC on 27 October 2026.
The original environment failed before readiness; **no delete/reclaim
measurement occurred** and no confirmatory trials ran.

The provider's ERROR event at 05:55:56.570 UTC states that the authenticated
experiment role is not authorized to perform **cloudformation:CreateStack**
on its EB-generated `awseb-e-5pddqymbvw-stack` stack.

Evidence:

- [Provider events](eb-20261027T055540Z/provider-events.json)
- [API timing/request log](eb-20261027T055540Z/events.jsonl)
- [Stopped campaign status](eb-20261027T055540Z/status.json)

The raw status labels the canary `setup`, with zero measured reclaim attempts.
This means setup-invalid, not a successful owner-window observation.
CreateEnvironment returning HTTP 200 is not sufficient evidence of a usable
environment or owner-reclaim timing.

## Cleanup and residual inventory

Automatic cleanup deleted the application/template and the experiment security
group. Independent checks confirmed:

- [Application absent](eb-20261027T055540Z/cleanup-applications.json).
- [Canary environment Terminated](eb-20261027T055540Z/cleanup-environments.json).
- [Security group absent](eb-20261027T055540Z/cleanup-security-groups.json).
- [No non-terminated trial EC2 instances](eb-20261027T055540Z/cleanup-instances.json).

EB created its regional service-managed storage bucket,
`elasticbeanstalk-us-east-1-065247282231`. It was retained rather than deleting
regional shared service storage or changing its policy. Its listing contained
only the zero-byte `.elasticbeanstalk` marker, with no truncation; no application
objects were observed. This is a residual resource even though no trial compute
remains. Do not describe cleanup as removal of every AWS resource.
Actual billing has not been queried.

## Required next action

An administrator for this authorized account must review and grant an
appropriately scoped EB deployment policy to the experiment role (or provide
an approved deployment role). The confirmed missing permission is
cloudformation:CreateStack on EB-generated experiment stacks. This is the first
confirmed blocker, **not a guarantee that granting only this action will suffice**:
stack lifecycle/read operations, PassRole, EC2/Auto Scaling and other downstream
permissions must be reviewed against the intended EB configuration as well.
Do not grant AdministratorAccess as a shortcut.

The experiment did not self-escalate privileges or attempt another identity
after the permission failure. The runner must not be rerun as-is: its recorded
application, template, and security group were deliberately deleted. Reprovision
and revalidate these under the approved identity and permission policy first.
The original six-hour attempt ended on failure; do not silently start a new
six-hour campaign without confirming the execution window.

### Permission verification after the administrator's update

The newly created `E1EBStackCreation` policy was read back successfully and
allows CreateStack on EB-generated stacks in us-east-1. The existing
`coll-attacker-experiment` policy was also read successfully. It grants
CloudFormation Describe/List but not DeleteStack. The new policy likewise omits
DeleteStack. Thus the inspected identity policies do not provide stack cleanup
permission. This is a static policy observation, not a new live denial or a
complete effective-permissions simulation.

No second canary was launched with this known cleanup gap.
[The proposed stack lifecycle policy](eb-stack-lifecycle-policy.json) adds
DeleteStack to the administrator's existing CreateStack statement, keeping its
regional EB-stack scope. An administrator must review and apply it; the agent
does not modify its own execution role. Other policies, permission boundaries,
organization policies, and downstream deployment permissions can still affect
execution. These two stack actions are not claimed to be a complete EB policy.

After the user reported saving the update, two subsequent policy reads still
returned only CreateStack. Role policy listing showed the same two inline
policies and no attached managed policies. DeleteStack has not been verified.
A replacement no-ingress security group created during the retry preparation
(`sg-00f7c3f0369863f9d`) was immediately deleted, and a follow-up query returned
an empty group list. No second application or environment was created.

### Second canary and consolidated permission correction

The administrator's CreateStack/DeleteStack update was subsequently verified.
The rebuilt canary in `eb-20261027T060932Z` failed during Auto Scaling group
provisioning with denied autoscaling:DescribeAutoScalingGroups. EB still reported
Ready despite the failed CloudFormation stack, so Ready alone is not a valid
success criterion. The runner's instance/isolation verification correctly
prevented a measured trial from starting.

The same denied action prevented stack deletion, confirmed by CloudFormation
DELETE_FAILED events and EB termination error events. A subsequent manual
TerminateEnvironment request was accepted but did not solve that permission
failure. Cleanup is pending until the authorized administrator fixes access.
No claim of complete cleanup is appropriate for this attempt.

[Consolidated supplemental policy](eb-consolidated-permissions.json) retains
the stack actions, adds regional read-only Auto Scaling inspection, and scopes
group creation/update/deletion/tagging to EB-generated group names in us-east-1.
It supplements, not replaces, the existing main experiment role policy.
It affects other matching EB groups, not exclusively this campaign.
This is a reviewed set for the selected single-instance launch-template design,
not a guarantee against every possible downstream denial or organization policy.

The consolidated policy was subsequently verified. Retried termination succeeded;
the failed environment is Terminated, its application and security group were
confirmed absent, and the old runner exited with cleanup recorded completed.
New campaign `eb-20261027T062249Z` started after isolated setup was rebuilt.
Its PID and Launching canary were verified. Its heartbeat/last-operation status
is updated on API calls and 15-second lifecycle polls. No successful measurement
is implied by this start; inspect its live status for actual trial outcomes.

### Latest retry outcome

Campaign `eb-20261027T062249Z` stopped at 06:26:37 UTC with a setup-invalid
canary and zero measured trials. Provider events confirm a further denied
`autoscaling:SuspendProcesses` action on the generated experiment group.
A later event also reports that instances failed to communicate with EB;
that generic message does not independently establish a network root cause.
The earlier consolidated policy was therefore insufficient for this launch path.

Cleanup completed. A separate AWS query confirmed the environment Terminated
and no pending/running/stopping/stopped/shutting-down instances for its name.
The runner recorded successful application and security-group deletion.
Provider events record release of the canary EIP. The service-managed regional
S3 bucket remains as previously disclosed.

Do not restart automatically or widen IAM access based on this failure.
Review the remaining EB orchestration actions, including scoped process
suspension/resumption, and diagnose the communication event before the next
approved canary. Evidence is retained in
[provider events](eb-20261027T062249Z/provider-events.json) and
[final status](eb-20261027T062249Z/status.json).

## Reviewer disposition

EB E1 remains incomplete: 0/10 valid trials, 1 setup-invalid canary.
No EB D_owner distribution, first-attempt success rate, or adaptive-policy
conclusion can be reported. A3's EB evidence and B2 remain open.

Even a completed ten-trial, one-region campaign must disclose that limited
sample and cannot support three-region EB claims. It supplies owner-window
evidence only; the deployed EB responder and full-content verification remain
separate experiments.
