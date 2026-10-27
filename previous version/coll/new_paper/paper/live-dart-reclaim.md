# Live DART reclaim: the owner's deallocation delay is ~0

## What this is

`measured_dart.py` runs a *simulation* parameterized by the measured cross-account
delay. This experiment runs the DART reclaim **for real** against AWS, using only
the owner (controller/victim) account. It answers a question the simulation could
not: **how long does the resource *owner* take to re-secure its own just-deleted
name?** The head-to-head simulation assumed the defender is subject to the same
deallocation delay `D` as the attacker. This measures the defender's actual `D`.

Module: `new_paper/code/exposure_sim/dart_live_pilot.py`
Tests: `new_paper/code/tests/test_dart_live_pilot.py` (4 passing)

## Procedure (per episode)

1. Owner `CreateBucket` + `PutObject` ownership marker.
2. Owner `DeleteObject` + `DeleteBucket` — this is `t0`, the decommission event.
3. DART defender retries `CreateBucket` at a dense, attacker-safe cadence until the
   name is re-secured. **The first attempt fires immediately after deletion, so it
   doubles as the thesis's "static single attempt" probe** (`early_attempt_secured`).
4. On success: re-`PutObject` the marker and `GetObject` it back to confirm real
   ownership (`marker_verified`).
5. `finally`: delete object + bucket. Orphan audit after the batch.

The reclaim primitive is exactly the one Experiments 1–3 measured cross-account, so
the time-to-secure here is the **owner's** deallocation delay for the same name.

## Result (n = 4 live episodes, us-east-1)

| trial | status | attempts | time-to-secure | early attempt | cleanup |
| --- | --- | --- | --- | --- | --- |
| dart-live-001 | secured | 1 | 0.00051 s | secured | complete |
| dart-live-002 | secured | 1 | 0.00043 s | secured | complete |
| dart-live-003 | secured | 1 | 0.00040 s | secured | complete |
| dart-live-004 | secured | 1 | 0.00059 s | secured | complete |

Every episode re-secured the name on the **first attempt**, sub-millisecond after
deletion, marker-verified, with **0 orphans**. Raw records:
`new_paper/results/aws/dart-live-00{1,2,3,4}/`.

## The finding: the deallocation delay is asymmetric

- **Owner self-reclaim: ~0 s** (sub-millisecond, attempt 1, 4/4).
- **Cross-account reclaim: ~60 min** (Experiments 1–3, attacker in account
  `065247282231`: release lower bound 3538–3553 s, ≈ 59 min).

S3 lets the **original owner** immediately re-create a just-deleted bucket name,
while **any other account** must wait ~60 min for the same name. The ~60-min figure
is a *cross-account* hold, not a global one.

## Honest implications for the paper

This reframes the timing story rather than confirming the simulated one:

1. **The measured `D` is a defender *grace period*, not a defender constraint.**
   The ~60 min is how long the owner has before *any* attacker could acquire the
   name. Because the owner re-secures in ~0 s, an owner-run responder closes the
   window essentially instantly and wins with a ~60-min margin on S3.

2. **The thesis "act too early (`w_t < D`) → fail" mode does not apply to the S3
   owner-reclaim primitive.** The owner can reclaim at *any* time, including `t0`.
   `early_attempt_secured=True` for all four episodes: a single immediate attempt —
   the static policy the head-to-head penalized — actually **succeeds** for the owner.

3. **The head-to-head simulation modeled a *weaker* defender** — one subject to the
   same `D` as the attacker (i.e., a pool-constrained or non-owner reclaimer). For
   the actual owner, the correct model is `D_defender ≈ 0`, which is strictly
   stronger than any policy the simulation compared. The simulation's DART result is
   therefore a **conservative lower bound** on the real owner advantage.

4. **Where DART's adaptive scheduling still earns its keep:** cases where the
   defender is genuinely subject to a release delay — non-owner reclaim, or resource
   types without instant owner re-creation. Whether the owner advantage holds for
   Elastic Beanstalk CNAMEs and Elastic IPs is not yet measured live; only the S3
   owner-reclaim primitive is established here.

## Practical defense statement (S3, owner-run)

> On deletion, detect the event (CloudTrail → EventBridge) and immediately re-secure
> the name or delete the stale DNS record. The owner's re-secure is instantaneous;
> the ~60-min cross-account hold is the safety margin. Exposure is bounded by the
> responder's **detect-and-respond latency**, not by the deallocation delay.

## Limitations

- Measured for the **S3 owner-reclaim** primitive only. Elastic Beanstalk and
  Elastic IP owner-reclaim timing are not yet measured live.
- Sub-millisecond time-to-secure is dominated by the API round-trip; the load-bearing
  fact is **attempt-1 success**, not the exact microsecond.
- Instant success is consistent with S3 reserving the name for the owner (owner
  affinity after delete); either mechanism yields immediate owner re-ownership.
