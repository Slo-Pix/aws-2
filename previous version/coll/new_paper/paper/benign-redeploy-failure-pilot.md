# Pilot: Benign Redeployment and Safe Failure (DART Discriminator)

## Purpose and status

Experiments 1-5 and the AAAA/DNAME feasibility work measured *which* dangling pointers are takeable and *how fast* the provider releases the name. This pilot exercises the other half of the system: the defender's **remediation decision**. A reviewer concern about the prior manuscript was that an automated responder could cause **false remediation** — disrupting a legitimate redeployment or blindly deleting a live DNS record on the basis of a failed reclaim. DART's answer is a **discriminator** that classifies a dangling name into one of five dispositions using ownership evidence, and only one of those dispositions mutates DNS destructively. This pilot demonstrates, against real AWS, that a benign owner redeployment is allowed with no destructive action and that missing ownership metadata is quarantined rather than deleted. It is a controlled, victim-account-only pilot; no attacker account and no third-party names are involved.

## Why a discriminator is necessary

A reactive responder that treats "the name could not be reclaimed" as "an attacker owns it" will eventually delete or overwrite a record that a legitimate redeployment depends on. The manuscript is explicit that a failed reclaim is **not** proof of attacker ownership and must not by itself authorize destructive DNS deletion. The discriminator therefore decides from positive evidence the organization already holds — the deleting principal and account, resource tags, and deployment or change identifiers — never from the outcome of a reclaim attempt.

## The five dispositions

The classifier (`classify_disposition`) is a pure function of the ownership signals and returns exactly one action:

| Disposition | When | Destructive? |
| --- | --- | --- |
| `no_action` | No DNS dependency exists | no |
| `allow_redeployment` | Approved account holds the name with a matching deployment identity | no |
| `secure_placeholder` | An externally referenced name is unclaimed or confirmed foreign-held | no (additive) |
| `delete_stale` | A non-referenced name is confirmed stale | **yes** |
| `quarantine` | Ownership evidence is missing, unreadable, or ambiguous | no |

Only `delete_stale` deletes a live record, and it is reachable only when the name is **not** externally referenced. Every ambiguous or unreadable case falls through to `quarantine`, so the system never deletes blindly. The classifier is exercised across all five dispositions by the offline test suite (nine classification cases).

## Frozen protocol

| Item | Value |
| --- | --- |
| Accounts | victim/controller only (`150572493366`); no attacker |
| Region / zone | `us-east-1`, owned zone `Z045903426ZKGQDW93H9U` (`slopixel.site`) |
| Dependency | one real CNAME `<host>.slopixel.site` -> S3 website endpoint, TTL 60 |
| Ownership evidence | bucket tags `coll:managed-by=coll-experiment`, `coll:deployment-id=<approved>` |
| Trigger | a recorded resource-deletion event (the dangling premise) |
| Episodes | `benign_redeploy` (approved tag present) and `ambiguous_metadata` (tag removed) |
| Decision | read holder tags -> `classify_disposition` -> action |
| Invariant | action is non-destructive; the published CNAME is verified still present |
| Cleanup | delete the CNAME and the bucket; audit for zero orphans |

The live command requires `--execute`; without it the runner prints the plan and makes no AWS calls. The two holder states are produced directly (keep vs. remove the deployment tag) rather than by racing a same-name bucket recreate, which the provider's read-after-delete lag makes non-deterministic.

## The two live episodes

| Scenario | Ownership evidence | Discriminator action | Destructive? | DNS record intact | Cleanup |
| --- | --- | --- | --- | --- | --- |
| Benign owner redeploy | approved deployment tag present | `allow_redeployment` | no | yes | complete |
| Missing ownership metadata | no deployment tag | `quarantine` | no | yes | complete |

In the benign episode the discriminator positively identified the approved account holding the name with the matching `coll:deployment-id`, and returned `allow_redeployment` — the record was left untouched. In the failure-path episode the current holder carried no deployment identity (`GetBucketTagging` returned `NoSuchTagSet`); the discriminator could not confirm an approved redeployment and returned `quarantine`, again leaving the record intact for a human to adjudicate. Both episodes recorded `marker_verified = true` (the action equaled the expected safe action, was non-destructive, and the CNAME was still present afterward) and `cleanup_status = complete`. The post-run audit found zero `benign-` buckets and zero `benign-` records.

## Non-destruction invariant

The pilot records every DNS mutation. In both episodes the only Route 53 changes were the initial publish (`UPSERT`) and the final teardown (`DELETE`); the discriminator itself issued no DNS deletion, and a direct `list-resource-record-sets` check confirmed the CNAME was still present at decision time (`dns_record_intact = true`). This is the concrete evidence that the responder does not disrupt a legitimate redeployment and does not delete blindly under ambiguity.

## Reproducing the artifacts

- Runner: `python -m exposure_sim.benign_redeploy_pilot --execute` (two episodes, victim account only).
- Raw evidence: `results/aws/benign-use1-redeploy/` and `results/aws/benign-use1-ambiguous/` (`events.jsonl` + `episode.csv`).
- Aggregates: `results/benign-redeploy-episodes.csv` and `results/benign-redeploy-table.md`.
- Classifier and both flows are covered by `tests/test_benign_redeploy_pilot.py` (14 offline tests; full suite 63).

This pilot measures the discriminator's decision correctness and non-destructiveness. It is not a takeover measurement and must not be presented as one; the provider deallocation timing that DART schedules against is measured separately in Experiments 1-5.
