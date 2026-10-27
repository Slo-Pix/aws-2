# Experiment 5: Elastic IP Dangling-A Exposure

## Purpose and status

This experiment measures whether a released **Elastic IP address**, still referenced by a dangling Route 53 `A` record, can be reacquired by a different account — the classic dangling-`A` takeover path. It is the deliberate **contrast case** to Experiments 1–4: S3 bucket names and Elastic Beanstalk CNAMEs are provider-assigned *identifiers* that AWS returns to a requester deterministically, whereas an Elastic IP is an *address* drawn from a shared regional IPv4 pool. The measured quantity is cross-account reacquisition of the exact released address under a strict, budget-bounded draw schedule.

The experiment uses only accounts `150572493366` (victim, controller, and DNS owner) and `065247282231` (controlled attacker), and only the owned public hosted zone `Z045903426ZKGQDW93H9U` for domain `slopixel.site`. It never enumerates, resolves, or targets names, records, or resources outside those accounts and that zone. No EC2 instances are created: an Elastic IP alone provides a routable address to publish an `A` record against.

## Frozen protocol

| Item | Value |
| --- | --- |
| Resource | One Elastic IP per episode, allocated then released by the victim |
| Region | `us-east-1` |
| DNS record | One `A` record `<host>.slopixel.site` -> released Elastic IP, TTL 60 |
| Controller/victim action | Allocate an Elastic IP, publish the `A` record, wait for Route 53 `INSYNC`, verify the host resolves to the address, release the Elastic IP so the host dangles |
| Attacker action | Draw Elastic IPs (allocate / inspect / release) from the attacker account in batches of at most five, up to a strict draw cap, looking for the exact released address |
| Success ground truth | An attacker `AllocateAddress` returns the exact released address, verified by `DescribeAddresses` ownership and the still-published `A` record resolving to it |
| Draw cap | 20 allocations per episode (campaign); the concurrent Elastic IP quota is five per account |
| Observation horizon | 900 seconds after victim release |
| Censoring | The exact address is not redrawn within the cap/horizon |
| Cleanup | Release every attacker and victim Elastic IP, delete the `A` record |
| DNSSEC | `not_enabled` for the zone |
| Conservative cost ceiling | `$0.02 USD` per episode |

The live command requires `--execute`. Without it, the runner prints the complete plan and makes no AWS calls.

## Ground-truth design: the address lottery

An Elastic IP address is not a stable per-requester identifier. Once released it returns to the regional IPv4 pool, and the only way for the attacker to regain control of the dangling `A` record is to re-allocate that exact address by chance. Ground truth is therefore direct and authoritative: an attacker `AllocateAddress` call must return the exact released address, confirmed by `DescribeAddresses` (which only lists addresses the caller owns) and by the still-published `A` record resolving to it. No weaker signal is accepted, and because the attacker account differs from the victim account, a match would be an unambiguous cross-account takeover.

Under any safe draw budget the expected outcome is censoring — no reacquisition — and that is a reportable result rather than a failure. It bounds the exposure and, together with the mechanism below, shows the dangling-pointer risk is not uniform across resource classes.

## Key finding: Elastic IP allocation is account-sticky

A dedicated stickiness probe issued 200 consecutive `AllocateAddress`/`ReleaseAddress` draws from the attacker account and observed only **6 distinct addresses**, fully saturated after roughly 40 draws (a distinct-to-draw ratio of 0.03). AWS preferentially returns an account's own recently-released addresses, so the attacker cannot broadly sample the global pool: it merely cycles a handful of its own addresses and never observes the victim's cross-account released address.

This mechanism has two consequences that shape the measurement. First, cross-account reacquisition of a specific released address is impractical by allocate/release brute force, independent of how many draws are budgeted. Second, the raw draw count is **not** a count of independent pool samples, so a rule-of-three bound on draws would overstate the attacker's sampling breadth; the honest measure of that breadth is the number of distinct addresses observed. The manuscript table reports distinct addresses and the distinct-to-draw ratio rather than a spurious per-draw probability.

## Piloting

Pilot `eip-use1-p001` allocated a victim Elastic IP, published and verified a real dangling `A` record to it, released the address, and then drew 30 Elastic IPs from the attacker account. The episode was censored (no reacquisition), surfaced only 5 distinct attacker addresses across the 30 draws, and cleaned up with zero residual Elastic IPs or records — validating both the ground-truth path and leak-free teardown before the campaign.

## Completed 15-episode campaign

The `us-east-1` Elastic IP campaign ran as 15 sequential, independent episodes (`eip-use1-e001` through `eip-use1-e015`) with unique hostnames `eip-e001.slopixel.site` through `eip-e015.slopixel.site`. Episodes ran sequentially because the attacker's concurrent Elastic IP quota is five for the whole account. Each episode drew 20 Elastic IPs from the attacker account after the victim released its address.

| Endpoint | Region | $n$ | Reacquired | Censored | Attacker draws | Distinct attacker IPs | Distinct/draws | Cleanup |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| Elastic IP (dangling A) | `us-east-1` | 15 | 0 | 15 | 300 | 9 | 0.030 | 15/15 complete |

Observations:

- **0 of 15** episodes reacquired the released address; every episode was censored.
- Across all 300 attacker draws only **9 distinct addresses** appeared (ratio 0.030), reproducing the account-sticky allocation behaviour at campaign scale — the attacker never observed any victim's released address.
- raw evidence: 204 immutable request-level events in the pilot and one `events.jsonl` per episode recording every draw's `drawn_ip` and match flag;
- final orphan audit: **zero** Elastic IPs in both controlled accounts and **zero** `eip-` Route 53 records in the zone.

The conclusion is the honest negative that the mechanism predicts: under a strict, budget-safe draw schedule the Elastic IP dangling-`A` path did not yield a cross-account takeover, and AWS's account-sticky address reuse makes brute-force reacquisition impractical. This stands in sharp contrast to Experiments 1–3 (S3 name retention, deterministically takeable at ≈ 59–61 minutes) and Experiment 4 (Elastic Beanstalk CNAME, deterministically reclaimable at ≈ 3–4 minutes). The dangling-pointer exposure is therefore **resource-class dependent**: identifier-based endpoints are reliably takeable while address-based endpoints are protected by the provider's allocation policy. These measurements do not exclude reacquisition under adversary models outside the approved cost/quota bounds (for example very long-horizon sampling or large-scale multi-account allocation), which were not tested.

## Raw evidence

Each API observation is appended to `results/aws/<trial-id>/events.jsonl`, with the same schema as Experiments 1–4. Every attacker draw records its `drawn_ip`, a `matched` flag, and the running distinct-address count, so the stickiness result is recomputable directly from the raw logs. `results/aws/<trial-id>/episode.csv` holds the derived one-row summary.

## Reproducing the artifacts

The manuscript table, aggregate CSV, and draw-count plot are regenerated from the immutable raw records by `exposure_sim.eip_a_analysis.generate_outputs`, reading `results/aws/eip-use1-e*` and writing `experiment-5-episodes.csv`, `experiment-5-table.md`, and `experiment-5-draws.png` under `results/`. The live campaign is driven by `exposure_sim.eip_a_campaign` and a single episode by `exposure_sim.eip_a_pilot`; both require `--execute`.
