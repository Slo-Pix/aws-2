# DART vs Static Baselines on Measured Delays (attacker-rate & policy comparison)

## Purpose

This is the paper's central quantitative claim evaluated on **measured** deallocation delays rather than the illustrative numbers used to reproduce the thesis. It answers two coupled reviewer concerns at once: that the thesis's single hand-tuned wait time is fragile against a faster attacker, and that a defense contribution needs a real head-to-head against sensible baselines. Every delay here is fitted to the brackets recorded by Experiments 1-5; the simulation is local, deterministic given a seed, and reuses the same race model (`exposure_sim/dart.py`) that reproduces thesis Table 4.

## Measured delay profiles

Each episode brackets its deallocation delay `D` as `[release_lower_bound_s, release_upper_bound_s]` (last-still-reserved / first-available). `D` is estimated as the bracket midpoint and fitted to a per-cell profile. The three S3 record forms are pooled (name retention, not the record form, governs `D` -- Experiments 1-3 agree). Elastic IP is excluded: its cross-account delay is censored (allocation is account-sticky), so no reclaim-timing race applies.

| Cell | n | mean `D` | sd | p95 `D` | horizon |
| --- | ---: | ---: | ---: | ---: | ---: |
| S3 name | 45 | 60.09 min | 0.35 min | 60.45 min | 75 min |
| Elastic Beanstalk CNAME | 15 | 3.14 min | 0.37 min | 3.45 min | 20 min |

The two services differ by roughly 19x in mean delay, and both delays are **tight** (sd approx 0.35 min). The tightness matters: DART covers only the estimated support `[p1, p99]` of `D`, so a narrow distribution makes DART cheap.

## Policies compared

- **No defense** *(threat baseline)* -- the defender never acts; whatever the attacker acquires, it keeps.
- **Static w_t (thesis)** -- a single reclaim attempt at a hand-tuned wait, set here to the mean of the measured delay (the thesis's "tuned to typical `D`" choice).
- **Blind p95** -- a single reclaim attempt at the 95th percentile of the measured delay.
- **Safe-delete** *(reviewer baseline)* -- the defender removes the dangling DNS record (equivalently, re-secures the name) **once** at a responder latency `L` after the deletion. This is the "just delete the record" fix reviewers proposed. Re-securing the name has the identical takeover curve and differs only in side effects (a re-secure preserves the subdomain; a delete returns NXDOMAIN), so this row models the takeover dimension of both trivial remediations. Shown at `L = 1 min` (a fast event-driven responder; the live pilot measured the owner's re-secure at ~0 s).
- **DART** -- retries at an attacker-aware spacing `delta = epsilon * a_min` across `[p1, p99]` of the measured delay, stopping at the first success (`epsilon = 0.05`, `a_min` = the fastest swept attacker interval of 15 s).

The attacker polls periodically; we sweep its interval over 5 min, 1 min, and 15 s. Within each cell every policy sees the same `D` draws (paired), 4000 trials per cell.

## Head-to-head result

Each entry is **takeover rate / permanent-takeover rate / mean defender attempts**.

| Cell | Attacker poll | No defense | Static w_t (tuned to mean `D`) | Blind p95 | Safe-delete (`L`=1 min) | DART |
| --- | --- | --- | --- | --- | --- | --- |
| S3 name | 5 min | 100% / 100% / 0 | 91% / 51% / 1 | 46% / 6% / 1 | 0% / 0% / 1 | 1% / 0% / 74 |
| S3 name | 1 min | 100% / 100% / 0 | 90% / 50% / 1 | 46% / 7% / 1 | 0% / 0% / 1 | 1% / 0% / 74 |
| S3 name | 15 s | 100% / 100% / 0 | 90% / 49% / 1 | 94% / 6% / 1 | 0% / 0% / 1 | 4% / 0% / 73 |
| Elastic Beanstalk CNAME | 5 min | 100% / 100% / 0 | 51% / 51% / 1 | 6% / 6% / 1 | 0% / 0% / 1 | 0% / 0% / 78 |
| Elastic Beanstalk CNAME | 1 min | 100% / 100% / 0 | 85% / 50% / 1 | 41% / 7% / 1 | 0% / 0% / 1 | 1% / 0% / 78 |
| Elastic Beanstalk CNAME | 15 s | 100% / 100% / 0 | 85% / 49% / 1 | 89% / 6% / 1 | 0% / 0% / 1 | 4% / 0% / 77 |

Findings, all on measured data:

1. **No defense is the threat.** If the owner never acts, a polling attacker acquires the name once it is reclaimable and holds it permanently -- 100% takeover on both services. This is the exposure the remediation must close.
2. **The hand-tuned static loses the name permanently about half the time.** Firing a single attempt at the mean `D` misses every episode whose actual `D` exceeds the mean (roughly half), and a single early attempt that fails is never retried -- so the attacker holds the name permanently in ~50% of episodes, on both services and at every attacker speed.
3. **A blind p95 wait fixes the permanent tail but not a fast attacker.** Moving the single attempt to p95 cuts permanent takeover to the ~6% target, but a 15 s attacker reclaims the name in the `[D, p95]` gap in ~90% of episodes -- the single-shot defense cannot close a window a fast attacker exploits.
4. **Safe-delete (or re-secure) wins outright when the responder beats `D`.** A responder that removes the record (or re-secures the name) at `L = 1 min` reaches zero takeover on both services, because `1 min` is below both measured delays (60 min and 3 min). This is the honest force of the reviewer's "just delete the record" point -- and the live pilot measured the owner's re-secure at ~0 s, so the owner trivially satisfies this. **The catch is entirely in `L` vs `D`**, quantified next.
5. **DART bounds takeover without needing an instant responder.** Where safe-delete assumes the defender can act inside `D`, DART makes no such assumption: it holds takeover at or below the `epsilon = 0.05` target (1-4%) with **zero** permanent takeover across all attacker speeds, for both a 60-minute and a 3-minute service, without per-service re-tuning, at only ~74-78 reclaim attempts. It is the fallback for a defender that is *not* faster than `D`.

## Grace-period budget: the measured delay is the responder's deadline

Safe-delete and re-secure both win *only if* the responder acts within the deallocation delay `D`. Sweeping the responder latency `L` against the worst-case 15 s attacker shows exactly how much time the measurement buys, per service:

| Responder latency `L` | S3 name (`D`~60 min) | Elastic Beanstalk CNAME (`D`~3 min) |
| ---: | ---: | ---: |
| 0.25 min | 0% | 0% |
| 1 min | 0% | 0% |
| 2 min | 0% | 0% |
| 3 min | 0% | 15% |
| 4 min | 0% | 95% |
| 5 min | 0% | 100% |
| 10 min | 0% | 100% |
| 30 min | 0% | 100% |
| 60 min | 17% | 100% |
| 75 min | 100% | 100% |

Takeover stays at **zero while `L` is below the measured `D`** and climbs to the no-defense rate once `L` crosses it. The crossing tracks the measurement: S3 tolerates a responder up to ~60 min, Elastic Beanstalk only ~3 min. **A responder latency that is perfectly safe for S3 (say 5 min) already loses the race on Elastic Beanstalk**, whose name is reclaimable in ~3 min. This is the empirical argument for **deallocation-aware, per-service** remediation even for the trivial fix: the measured `D` is the responder's deadline, and it is an order of magnitude tighter on one service than the other.

## Why this needs the measurement

Every sane remediation here is gated on the per-service delay `D`. The static and p95 baselines need to know where to place their single attempt (60 min vs 3 min). Safe-delete and re-secure need to act *inside* `D`, and the measurement is what tells you the budget is 60 min on S3 but only 3 min on Elastic Beanstalk. DART consumes the measured support plus an attacker-rate bound and adapts automatically, and is the fallback where the responder cannot beat `D`. Either way the load-bearing input is the measured, per-service delay distribution -- the paper's core empirical contribution -- not an illustrative number.

## Scope and honest limitations

- `D` is estimated as the bracket midpoint; the brackets are narrow (sd approx 0.35 min) so the estimate is well constrained, but it is an estimate, not a point observation.
- The profile is Gaussian, matching the existing race model; the measured delays are unimodal and tight, so this is adequate, but a heavier-tailed provider behaviour would warrant an empirical-distribution profile.
- Only two cells have a finite delay to race against. Elastic IP is censored by construction and `AAAA`/`DNAME` are not takeable, so they carry no reclaim-timing comparison.
- Safe-delete and re-secure share one takeover curve in this model; their difference is a **side-effect** (NXDOMAIN vs preserved subdomain) that the reclaim-race does not score. The choice between them is the discriminator's job (see the benign-redeploy pilot), not the timing policy's.
- The safe-delete / re-secure responder latency `L` is treated as a single fixed input; in deployment it is the sum of detection latency (CloudTrail -> EventBridge) and action latency (the live-measured re-secure is ~0 s, so detection dominates).

## Reproducing

`python -m exposure_sim.measured_dart` reads `results/experiment-{1,2,3,4}-episodes.csv`, fits the profiles, runs the head-to-head with the no-defense and safe-delete baselines, sweeps the grace-period budget, and writes `results/headtohead-measured.csv`, `results/grace-period-measured.csv`, and `results/measured-dart-table.md`. Covered by `tests/test_measured_dart.py` (7 tests; full suite 78). The live owner re-secure timing that anchors the safe-delete latency is in [live DART reclaim](live-dart-reclaim.md).
