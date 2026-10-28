# E4: Live policy race

Status: **complete** (campaign `e4-use1-20261028`, 2026-10-28). Covers A2 and
RQ2/RQ3. See [the proposal](../../proposal.md) and the
[teammate E3/E4 handoff](../e3/TEAMMATE-HANDOFF.md) for setup requirements.
Five policies x {EB, S3}, two authorized accounts, us-east-1, n=8 confirmatory
per cell, 600 s horizon, raced against the deployed responder.

## Campaign artifacts (`e4-use1-20261028/`)

| File | Contents |
| --- | --- |
| [findings.md](e4-use1-20261028/findings.md) | 10-cell results, ownership re-verification, cross-cell ownership analysis, cleanup, scope/limitations |
| [summary.json](e4-use1-20261028/summary.json) | Per-cell counts + Wilson 95% intervals, trial accounting, provenance (source rev + input hashes) |
| [trials.csv](e4-use1-20261028/trials.csv) | All 99 rows: 80 reported confirmatory + 11 canaries + 8 superseded original adaptive-EB (incl. 1 ambiguous) |
| [analyze.py](e4-use1-20261028/analyze.py) | Deterministic regenerator of summary.json from trials.csv (selection rules + hashes) |
| [protocol.md](e4-use1-20261028/protocol.md) | Frozen protocol + refinements + post-collection deviations/corrections |
| [timing-inputs.json](e4-use1-20261028/timing-inputs.json) | Frozen calibration inputs (EB D_cross/D_owner; S3 one-sided) |
| [cleanup-inventory-final.json](e4-use1-20261028/cleanup-inventory-final.json) + [cleanup-evidence/](e4-use1-20261028/cleanup-evidence/) | Authoritative post-final-trial read-only cross-account cleanup (both accounts clean) |
| [raw/](e4-use1-20261028/raw/) | Per-trial api-events.jsonl, attacker-attempts.jsonl, responder-observation.json, result.json |

Headline: for EB, only the adaptive (DART) policy prevents permanent takeover
(0/8) and shows no verified takeover under the authoritative DNS+instance-IP
ownership check; fixed-wait and no-defence are taken over 8/8; immediate is
unreliable (5/8 permanent). For S3, cross-account takeover is infeasible
in-horizon under every policy; the two active policies also return the name to
the owner (8/8 secured). E5 (simulator agreement), E6 (action-ready latency) and
E7 (containment) are separate and not part of E4.

Retained per the handoff: five-policy configurations, two-account trial logs,
takeover and permanent-takeover definitions, control durations, Wilson
intervals, and verified cleanup. Simulation results cannot replace live race
observations.

## Start here: completed E2 inputs for E4

E2 completed on 28 October 2026: 15/15 measured EB restorations passed,
with one successful excluded canary. Two earlier failed canaries are preserved
separately. The controller was then removed and cleanup independently audited.
**There is no running E2 deployment for the teammate to connect to.**

Pull the latest `main` from the private `Slo-Pix/aws-2` repository into the
teammate's own checkout. The E2 source, evidence and documentation were
published in commit `d26ef539dac8dc03baa9dcee8b1cdc0a6d9577ba`.

### Read and reuse

| Material | Purpose for E4 |
| --- | --- |
| [E2 findings](../e2/findings.md) and [protocol](../e2/README.md) | Validated scope, failures, timing definitions and limitations |
| [E2 trial CSV](../e2/eb-20261027T164400Z/trials.csv), [summary](../e2/eb-20261027T164400Z/summary.json) and [campaign evidence](../e2/eb-20261027T164400Z/) | Observed deployed-restoration baseline; raw calls, workflow histories, logs and source snapshot |
| [Final status](../e2/eb-20261027T164400Z/supervisor-status.json) and [cleanup audit](../e2/eb-20261027T164400Z/cleanup-audit.json) | Evidence that E2 finished and its scoped deployment was removed |
| [Controller](../../Subdomain-Takeover-in-AWS/framework/reclaim_lambda.py), [workflow](../../Subdomain-Takeover-in-AWS/framework/statemachine.asl.json) and [shared deployment module](../../Subdomain-Takeover-in-AWS/framework/main.tf) | Tested EB event routing, bounded retries, acquisition tracking and strict readiness/isolation verification |
| [E2 deployment example](../e2/deployment/main.tf) and [runtime permissions](../e2/runtime-permissions.json) | Reviewed dependency chain for the E2 configuration; not portable account defaults |
| [Runner](../e2/run_eb.py), [supervisor](../e2/supervise.py) and [watchdog](../e2/watch.py) | Reference patterns for evidence capture, error detection, cleanup ordering and independent audit |
| [Controller tests](../../Subdomain-Takeover-in-AWS/code/tests/test_reclaim_lambda.py) and [E2 tests](../e2/test_e2.py) | Regression coverage to preserve during E4 implementation |
| [E1 S3 findings](../e1/findings.md) and [EB findings](../e1/eb-findings.md) | Separate owner-window measurements; do not substitute E2 response latency for release-time bounds |

### Required adaptation before provisioning

- Use the teammate's **two distinct authorized AWS accounts**, their own
  authenticated profiles, test DNS, and separately approved budget/runtime
  and concurrency limits. E2's spending authorization does not authorize E4.
- Create a separate E4 deployment/state and naming namespace. Replace and
  validate account IDs, region, profiles, role ARNs, instance profile, VPC,
  subnet, security group, application/template, bucket names and event filters.
  E2 runners, audit code and policies deliberately contain E2-specific guards;
  they are reference implementations, not a ready-to-run E4 command.
- The saved E2 deployment configuration identifies resources that were
  deleted. Generate new configuration from the teammate's deployment.
  Do not copy credentials, Terraform state, plan files or this machine's
  environment. Authenticate independently; runtime roles do not need blanket
  AdministratorAccess.
- Preserve successful-event validation, registered-resource scope, bounded
  service retries and the distinction between creation acceptance and verified
  Ready. Missing ownership tags may be transient during Launching; explicit
  conflicting tags must still fail and Ready must require complete validation.
- Preserve actual AWS error monitoring, source/configuration provenance and
  cleanup of both accounts. Credential exports must specify a region explicitly
  when used from detached processes.
- E2 allowed no inbound access and measured restoration, not marker content.
  Any E4 content probe needs its own approved configuration and evidence;
  do not weaken E2's saved isolation checks or rewrite its historical results.

### What E2 does not implement for E4

E4 still needs the five-policy, two-account experiment harness described in
[the proposal](../../proposal.md): no defence, static wait, p95 wait, immediate
owner reclaim and the timing-aware policy. Implement and validate policy
selection, second-account polling, outcome classification, trial timing and
both-account cleanup before collection.

The planned sample remains **15 trials per policy/service cell for S3 and EB
(150 total)** unless explicitly revised. E2's 15 same-account EB observations
are not E4 trials and cannot establish comparative policy performance.
Choose and record policy parameters before confirmatory collection; distinguish
calibration inputs from evaluation data.

Write new outputs to **`results/e4/<unique-campaign>/`**, beside E1/E2/E3,
not inside E2 or the legacy artifact results. Preserve E2 evidence unchanged.
Retain account/region and deployed-source provenance, policy configuration,
both-account raw events, timing spans, outcome definitions, failures/exclusions,
summary statistics and independently verified cleanup.

### Offline regression check

After installing the repository's declared dependencies in the teammate's
own environment, run from the repository root:

```bash
python -B -m pytest -q \
  results/e2/test_e2.py \
  Subdomain-Takeover-in-AWS/code/tests/test_reclaim_lambda.py
```

E2/controller validation passed 50 tests and five subtests at closure.
Passing these tests does not validate the new E4 harness, account permissions
or live event flow; E4 requires its own tests and excluded live canary.
