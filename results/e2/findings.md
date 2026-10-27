# E2 findings: deployed EB restoration

## Outcome

E2 completed in the approved account and us-east-1 region: **15/15
confirmatory trials** reached verified replacement Ready after a genuine
termination event triggered the deployed controller. The 95% Wilson success
interval is **79.6%-100%**. This is a sample result, not a guarantee of
universal success.

The [completed campaign](eb-20261027T164400Z/status.json) started on
27 October 2026 at 16:43:45 UTC. Final trial cleanup completed at approximately
20:24:42 UTC. Controller teardown completed, and the independent final audit
verified no scoped residuals at **20:27:36 UTC / 01:57:36 IST on 28 October**.

The campaign includes one successful **excluded canary** followed by 15
confirmatory trials. Two earlier failed canary campaigns are preserved
separately and are not counted as successful measurements.

## Measured results

All values below are seconds from the harness's measured termination-request
start. Percentiles summarize 15 confirmatory trials, excluding the canary.

| Endpoint | Min | Median | p95 | Max |
| --- | --- | --- | --- | --- |
| Workflow start | 3.920 | 17.357 | 27.787 | 33.432 |
| CNAME acquisition accepted | 130.476 | 189.223 | 207.098 | 207.857 |
| Workflow success after readiness/isolation verification | 245.641 | 305.852 | 328.837 | 340.994 |
| Harness-observed verified Ready | 265.379 | 314.693 | 350.691 | 362.654 |

Acquisition is the observed successful creation response, not the exact instant
the CNAME became eligible. Acquisition and workflow endpoints use UTC timestamps
across hosts; harness-observed Ready latency uses monotonic spans. CloudTrail's
event time is not the precise API-request origin. These are end-to-end
restoration measurements, not isolated CloudTrail/EventBridge latency estimates
or a replacement for E6's planned stage-by-stage study.

## What was verified

- Successful original termination -> CloudTrail -> EventBridge -> inventory
  router Lambda -> deterministic Standard Step Functions workflow -> replacement.
  The harness did not manually invoke the defender or start the workflow.
- Replacement used the original CNAME prefix, with strict ownership tags,
  exactly one running instance, no load balancer, the approved security group
  and no inbound security-group rules.
- Creation acceptance remained PROVISIONING; success required actual Ready and
  isolation checks. Accepted acquisition was carried forward without creating
  another environment when descriptions/tags were temporarily incomplete.
- Trial originals, replacements and registrations were cleaned up. The event
  rule was disabled during cleanup; admitted invocations were drained before
  final environment removal.

## Failed canaries and corrections

1. [First excluded canary](eb-20261027T160500Z/status.json): the real event
   triggered the workflow, but replacement provisioning failed because the
   runtime lacked `s3:GetObjectAcl`. Its workflow was manually stopped.
   Scoped service-bucket object/ACL and sample reads were corrected, with
   explicit provider-error detection. Cleanup was independently audited.
2. [Second excluded canary](eb-20261027T162800Z/status.json): ownership-tag
   validation failed four seconds after replacement creation; a later tag
   query showed the expected values. The rejected initial response was not
   saved. The corrected controller waits for missing tags only while Launching,
   still rejecting explicit conflicting values and requiring complete tags
   before Ready success. The successful campaign directly logged both required
   tags missing during Launching before later verification succeeded.
3. Teardown from detached processes exposed missing region configuration in
   credential export. Both export paths now explicitly select us-east-1, and
   export was tested without inherited region variables. Earlier teardown
   retries and independent audits remain saved with their failed campaigns.

## Cleanup and retained items

The [final supervisor status](eb-20261027T164400Z/supervisor-status.json)
records `complete`, successful analysis, completed teardown and
`verified_no_scoped_residuals`. The [independent audit](eb-20261027T164400Z/cleanup-audit.json)
found no scoped applications, environments, security groups, active instances,
volumes, addresses, Auto Scaling groups, live stacks or Lambda log groups.
Eleven controller-absence checks passed, and Terraform state was empty.

The shared regional EB support bucket and its retained deployment objects/logs
were intentionally not deleted. Local evidence remains saved. Billing was not
queried: the USD 10 authorization is a budget, not measured expenditure.
The account owner should now remove temporary AdministratorAccess from
`e2-deployment-admin` and review other temporary EB permissions before reuse.
This report does not claim that account-level IAM access has been revoked.

## Reviewer mapping and limits

This closes **E2's deployed EB restoration portion of B2** and supplies
end-to-end timing evidence relevant to RQ1/RQ2. It does **not** close B2's
full-content requirement (E3), two-account races/policy comparisons (E4),
simulator validation (E5), the full latency breakdown (E6), or containment (E7).

Scope is a same-account, sequential lifecycle experiment in one region with an
isolated single-instance sample environment. No attacker race, customer DNS
change, marker served through a research hostname, cross-account eligibility,
policy superiority or containment was tested by E2. E1's owner-window
observations remain a separate dataset. The manuscript PDF was not rebuilt.

## Reproducible evidence

- [Per-trial CSV](eb-20261027T164400Z/trials.csv)
- [Machine-readable summary](eb-20261027T164400Z/summary.json)
- [Generated table](eb-20261027T164400Z/table.md)
- [Saved Lambda source](eb-20261027T164400Z/defender-source.py), SHA-256:
  `2a2ab2192ca4e4192a86da262889fa85412fed91bd248bd0c0cbf5a4834d2cbb`
- Trial directories contain raw harness calls, execution descriptions and
  histories. Campaign files retain environment observations, controller logs,
  DynamoDB timing observations, monitor snapshots and teardown logs.

Re-run analysis from the repository root:

```bash
.venv/bin/python -B results/e2/analyze.py results/e2/eb-20261027T164400Z
```

Analysis validates saved evidence only; read the separate supervisor status
and cleanup audit before claiming full campaign closure.
