# Experiment 4: Elastic Beanstalk CNAME Exposure

## Purpose and status

This experiment measures whether the AWS-assigned Elastic Beanstalk environment CNAME (`<prefix>.us-east-1.elasticbeanstalk.com`) becomes reclaimable by a different account after the owning environment is terminated, and how long that release takes. It moves the program beyond S3 website endpoints to a second, structurally different service: the takeable identifier is a provider-assigned environment hostname reserved through the Elastic Beanstalk control plane, not a customer-chosen S3 bucket name. The measured quantity is provider-confirmed reclaimability of the Elastic Beanstalk CNAME after victim termination.

The experiment uses only accounts `150572493366` (victim, controller, and DNS owner) and `065247282231` (controlled attacker), and only the owned public hosted zone `Z045903426ZKGQDW93H9U` for domain `slopixel.site`. It never enumerates, resolves, or targets names, records, or resources outside those accounts and that zone.

## Frozen protocol

| Item | Value |
| --- | --- |
| Resource | One single-instance Elastic Beanstalk environment per episode reserving a unique `coll-ebc-e0NN` CNAME prefix |
| Region | `us-east-1` |
| Solution stack | `64bit Amazon Linux 2023 v4.13.5 running Docker` |
| Environment type | `SingleInstance` with instance profile `aws-elasticbeanstalk-ec2-role` |
| DNS record | One CNAME `<host>.slopixel.site` -> `<prefix>.us-east-1.elasticbeanstalk.com`, TTL 60 |
| Controller/victim action | Create application and environment, wait for `Status=Ready`, publish the CNAME, wait for Route 53 `INSYNC`, verify the host resolves to the environment CNAME, terminate the environment while leaving the CNAME dangling |
| Attacker action | Call `check-dns-availability` for the exact released prefix from the attacker account every 45 seconds |
| Success ground truth | The provider `check-dns-availability` response for the released prefix flips to `Available` (provider-authoritative reclaimability) |
| Release observation | Interval from the last still-reserved probe to the first available probe, relative to victim termination |
| Observation horizon | 1200 seconds after victim termination |
| Censoring | Prefix never reported available within the horizon |
| Cleanup | Force-terminate any attacker and victim environments, delete both applications, and delete the CNAME from the controller account |
| DNSSEC | `not_enabled` for the zone |
| Conservative cost ceiling | `$0.05 USD` per episode |

The live command requires `--execute`. Without it, the runner prints the complete plan and makes no AWS calls.

## Ground-truth design: provider-confirmed reclaimability

Elastic Beanstalk reserves the environment CNAME through its own control plane, and the provider exposes an authoritative reservation oracle: `elasticbeanstalk:CheckDNSAvailability` returns `Available=false` while a prefix is held and `Available=true` once it is released for any account to claim. Because the controlled-attacker account calls this API from account `065247282231` — a *different* account from the victim — an `Available=true` response is a cross-account, provider-authoritative statement that the released prefix is now reclaimable. This is the ground-truth signal scored per episode as `release_observed`.

This test is deliberately narrower than the S3 experiments' ground truth, and the manuscript states the limit honestly. In Experiments 2 and 3 the controlled attacker actually re-created the released resource and retrieved its own marker through the S3 API, proving live cross-account control of served content. Here the attacker does **not** stand up a replacement environment on the released prefix, so the experiment does **not** claim a live content takeover. The reported quantity is provider-confirmed reclaimability, i.e. the moment AWS itself declares the dangling CNAME's target reclaimable by another account.

### Why the full cross-account claim was dropped

A full-claim canary — the attacker creating an environment that reserves the released prefix and serving verifiable content — was designed but not run, for a least-privilege reason that is itself a finding. Elastic Beanstalk provisions every environment through a CloudFormation stack (`awseb-e-*-stack`) backed by a size-1 Auto Scaling group, so the *calling* role, not only the service-linked role, needs `cloudformation` and `autoscaling` permissions to launch or tear down an environment. The controlled-attacker role holds `elasticbeanstalk:*` and `ec2:*` but only `cloudformation:Describe*`/`List*` (no `CreateStack`/`DeleteStack`) and no `autoscaling:*`, and its self-service `iam:PutRolePolicy` is scoped to `role/coll-attacker-*`, which does not match the attacker role itself. An attacker environment would therefore fail to launch and leave an un-cleanable stuck stack. Rather than widen the attacker's privileges purely to produce a canary, the experiment relies on the provider's own cross-account reclaimability oracle as ground truth and records this scope explicitly. The manuscript table reports `Full cross-account claim = 0` for exactly this reason.

## Operational note: the CloudFormation dependency

The same CloudFormation/Auto Scaling dependency shaped the controller side. The controller role's original experiment policy granted `elasticbeanstalk:*` and `ec2:*` but not `cloudformation:*`/`autoscaling:*`, so environments failed to launch and could not be terminated (they hung at `Status=Ready`, `Health=Grey`). Adding an additive inline policy granting `cloudformation:*`, `autoscaling:*`, and `elasticloadbalancing:*` (permitted because the controller's role-management permission is scoped to `role/coll-*`) fixed both launch and teardown: environments then created real security groups and a CloudFormation stack, reached health `Ok`, and terminated cleanly.

## Piloting

Pilot `ebc-use1-p001` created a healthy single-instance environment (Elastic Beanstalk logged `Successfully launched environment: v-ebc-use1-p001`; health moved Pending -> Ok in about three minutes), published a real dangling CNAME, verified victim resolution, and terminated the environment. The controlled attacker's `check-dns-availability` probe flipped the prefix to available after 6 probes, bounding release between 184.1 and 229.5 seconds after termination, with a DNS-observation latency of 0.35 seconds and complete cleanup leaving zero orphans. The pilot confirmed both the ground-truth oracle and the full create/terminate/reclaim/cleanup path before the campaign. Its result directory is retained separately and is excluded from campaign aggregation.

## Completed 15-episode campaign

The `us-east-1` Elastic Beanstalk CNAME campaign ran as 15 concurrent, independent episodes (`ebc-use1-e001` through `ebc-use1-e015`) with unique hostnames `ebc-e001.slopixel.site` through `ebc-e015.slopixel.site` and prefixes `coll-ebc-e001` through `coll-ebc-e015`. Each episode probed from the controlled-attacker account every 45 seconds for at most 1200 seconds after victim termination. All 15 prefixes were reported reclaimable by the provider oracle, and all cleanup operations completed.

| Endpoint | Region | $n$ | Reclaimable observed | Censored | Reclaimable probability (95% Wilson CI) | Full cross-account claim | Last still-reserved probe | Attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| Elastic Beanstalk CNAME | `us-east-1` | 15 | 15 | 0 | 1.000 (0.796-1.000) | 0 | 185.025 s | 84 | 15/15 complete |

The observed release intervals were:

- lower bounds (last still-reserved probe): 138.4-185.0 seconds after victim termination;
- upper bounds (first available probe): 183.8-230.5 seconds after victim termination, i.e. approximately 3.1-3.8 minutes;
- attempts per episode: 5-6, for 84 total attacker probes;
- raw evidence: 204 immutable request-level events;
- DNS-observation latency: 0.324-0.519 seconds (median 0.364);
- final orphan audit: zero non-terminated Elastic Beanstalk environments and zero `coll-eb` applications in both controlled accounts, and no `ebc-` Route 53 records in the zone.

These are interval-censored measurements at a 45-second probing cadence. The data support the conclusion that every tested Elastic Beanstalk environment CNAME became provider-reclaimable at approximately 3-4 minutes after environment termination under this configuration. This is more than an order of magnitude faster than the S3 name-retention window measured in Experiments 1-3 (approximately 59-61 minutes): S3 holds a released bucket name for about an hour, whereas Elastic Beanstalk releases the environment CNAME almost as soon as the environment finishes terminating. The measurements do not establish the hidden release instant within each 45-second bracket, do not generalize to other regions, stacks, or environment types, and — as noted above — do not assert a live content takeover, only provider-confirmed reclaimability.

## Raw evidence

Each API observation is appended to `results/aws/<trial-id>/events.jsonl`, with the same schema as Experiments 1-3. The raw JSONL file is the source of truth and is not rewritten by analysis scripts; `results/aws/<trial-id>/episode.csv` holds the derived one-row summary. The interruption and recovery of five episodes (see below) did not alter this schema; the re-run episodes reuse their original trial identifiers.

## Reproducing the artifacts

The manuscript table, aggregate CSV, and interval plot are regenerated from the immutable raw records by `exposure_sim.eb_cname_analysis.generate_outputs`, reading `results/aws/ebc-use1-e*` and writing `experiment-4-episodes.csv`, `experiment-4-table.md`, and `experiment-4-release-intervals.png` under `results/`. The live campaign is driven by `exposure_sim.eb_cname_campaign` and a single episode by `exposure_sim.eb_cname_pilot`; both require `--execute`.
