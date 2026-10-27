# Frozen Measurement Design (Gate 2 close-out)

## Purpose

This note freezes the experiment factors, observation horizons, service quotas/concurrency, and expected cost for the dangling-pointer measurement program, grounding every value in the completed pilot evidence (Experiments 1-5, the AAAA/DNAME feasibility probes, and the DART discriminator pilot). It is the Gate-2 deliverable that the Gate-3 preregistered campaign references; the full analysis plan and any additional cells are frozen separately at Gate 3. Nothing here is aspirational — each frozen value is justified by a measured pilot number.

All values are for domains and accounts controlled by the researchers (victim/controller `150572493366`, attacker `065247282231`, zone `Z045903426ZKGQDW93H9U` / `slopixel.site`).

## Factors and levels

| Factor | Frozen level(s) | Rationale / source |
| --- | --- | --- |
| Resource class x endpoint form | S3 resource-only, S3 website CNAME, S3 website alias-A, Elastic Beanstalk CNAME, Elastic IP ordinary-A | The in-scope takeover surface; `AAAA`/`DNAME` excluded by construction (feasibility note) |
| Region | `us-east-1` (frozen for the initial campaign) | All pilots ran here; other regions are a deferred factor (Gate 3+) |
| Episodes per cell | `n = 15` | Gives a 95% Wilson interval of width approx 0.20 at `p = 1.0` (all completed cells report `1.000 (0.796-1.000)`) |
| DNSSEC | `not_enabled` | Zone is unsigned; recorded per episode |
| Measurement sampling interval | 60 s (S3), 45 s (EB), draw-paced (EIP) | The reclaim/poll cadence used to *bracket* release; distinct from the attacker poll rate `a` swept in the Gate-3 policy evaluation |

The attacker poll rate `a` from the formal model is **not** frozen here: it is the swept factor in the Gate-3 attacker-rate sensitivity and DART policy comparison. This note freezes only the measurement of the deallocation delay `D` and the per-cell operating envelope.

## Per-cell frozen design

| Cell | resource_class / endpoint_form | Measured release delay `D` | Frozen horizon | Sampling interval | `n` | Concurrency | Cost/campaign |
| --- | --- | --- | --- | ---: | ---: | --- | ---: |
| S3 resource-only | `s3_bucket` / `resource_only` | approx 59.0-61.0 min (3538-3660 s) | 4500 s | 60 s | 15 | 15 parallel | ~$0.15 |
| S3 website CNAME | `s3_bucket` / `cname` | approx 59.2-60.3 min (3553-3619 s) | 4500 s | 60 s | 15 | 15 parallel | ~$0.30 |
| S3 website alias-A | `s3_bucket` / `alias_a` | approx 59.0-61.0 min (3539-3658 s) | 4500 s | 60 s | 15 | 15 parallel | ~$0.30 |
| Elastic Beanstalk CNAME | `eb_environment` / `cname` | approx 2.3-3.8 min (138-231 s) | 1200 s | 45 s | 15 | 5 parallel | ~$0.75 |
| Elastic IP ordinary-A | `elastic_ip` / `a_record` | censored (account-sticky; no cross-account release under budget) | 900 s + 20-draw cap | draw-paced | 15 | 1 (sequential) | ~$0.30 |

The three S3 forms share one release delay because **name retention, not the record form, governs** `D` (Experiments 1-3 agree to within their brackets). Elastic Beanstalk releases its CNAME an order of magnitude faster. Elastic IP has no finite cross-account `D`: allocation is account-sticky (a 200-draw probe surfaced only 6 distinct addresses), so the cell is a bounded-budget censored measurement, not a delay estimate.

## Observation horizons (frozen)

Each horizon is set to comfortably exceed the measured first-available (upper-bound) release time with margin:

- **S3 family: 4500 s (75 min).** Measured first-available is at most 3660 s (61 min); 4500 s leaves approx 14 min of margin. Experiment 1 used 5400 s, but 4500 s captured the full release in Experiments 2-3 and is frozen for all S3 cells.
- **Elastic Beanstalk: 1200 s (20 min).** Measured first-available is at most 231 s (3.8 min); 1200 s is roughly 5x the observed release with ample margin.
- **Elastic IP: 900 s (15 min) with a 20-allocation draw cap (batch 5).** The horizon and the cap jointly bound attacker effort; the expected and observed outcome is censoring.

## Quotas and concurrency (frozen)

| Service | Binding constraint | Frozen concurrency | Notes |
| --- | --- | --- | --- |
| S3 | Default 100-bucket soft limit (not binding at `n = 15`) | 15 parallel | No throttling observed across 899-900 reclaim attempts per campaign |
| Elastic Beanstalk | CloudFormation stack + AutoScaling group + EC2 vCPU per environment | 5 parallel (conservative) | Requires the additive `coll-eb-deploy` inline policy (`cloudformation:*`+`autoscaling:*`+`elasticloadbalancing:*`) on the controller role; kept for re-runs |
| Elastic IP | Concurrent Elastic IP quota = 5 per account (account-wide) | 1 (sequential) | Sequential execution keeps at most one dangling A record and <= 5 attacker EIPs live at any instant |

The Elastic IP quota is the only hard concurrency constraint; it forces sequential episodes. `servicequotas:GetServiceQuota` is denied to the controller role, so the default of 5 is assumed and respected.

## Expected cost (frozen from measured spend)

| Cell | Cost / episode | Cost / 15-episode campaign |
| --- | ---: | ---: |
| S3 (each of three forms) | ~$0.01-0.02 | $0.15-0.30 |
| Elastic Beanstalk CNAME | ~$0.05 | ~$0.75 |
| Elastic IP ordinary-A | ~$0.02 | ~$0.30 |
| DART discriminator pilot | ~$0.01/episode | ~$0.02 (2 episodes) |

Total measured spend across all five completed campaigns is approximately **$1.80**, plus a few cents for the pilots. Against the controller budget of $25 and the attacker budget of $5, this leaves ample headroom for the Gate-3 attacker-rate sweep (which re-runs cells at multiple poll rates) and the DART-vs-baseline policy comparison. Campaigns stop automatically at their configured episode count; the runners refuse to start if a trial directory already exists.

## Frozen vs deferred

- **Frozen now:** the five cells above, `n = 15`, `us-east-1`, the horizons, the concurrency/quota decisions, and the cost envelope.
- **Deferred to Gate 3+ (swept or added, not frozen here):** the attacker poll rate `a`; additional regions; workload/instance size for EB; multi-account and DNSSEC-signed variants; the DART/static/percentile/safe-delete/no-defense policy comparison; and any CloudFront or second-cloud cells.

## Ground-truth per cell (recap)

| Cell | Authoritative ground truth |
| --- | --- |
| S3 resource-only | Cross-account `CreateBucket` + S3 API marker |
| S3 CNAME | S3 API marker + dangling CNAME resolves to attacker endpoint |
| S3 alias-A | S3 API marker + alias-A resolvable into the S3 website fleet |
| Elastic Beanstalk CNAME | Provider `CheckDNSAvailability` flip to `Available` (provider-confirmed reclaimability) |
| Elastic IP ordinary-A | Attacker `AllocateAddress` returns the exact released IP + `DescribeAddresses` ownership (never matched -> censored) |
