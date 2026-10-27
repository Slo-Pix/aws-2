# Event-latency decomposition

## Purpose

The exposure window between a resource deletion and a possible takeover is a sum of
stages: the deletion API call, the responder's detection path, the remediation
action, and DNS propagation. The reviewers asked for this decomposition. This
analysis reports the latency of every stage the measurement harness actually
observes, pooled across all recorded episodes, and is explicit about the two stages
that a *deployed* responder would add but that were not deployed here.

Module: `new_paper/code/exposure_sim/latency_analysis.py`
Tests: `new_paper/code/tests/test_latency_analysis.py` (4 passing)

## Measured stages

Pooled across every recorded episode (`results/aws/<trial>/episode.csv`):

| Stage | Measured | n | mean | p50 | p95 | max |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Deletion API call | yes | 81 | 0.680 s | 0.597 s | 1.219 s | 1.332 s |
| CloudTrail -> EventBridge ingestion | **no (not deployed)** | 0 | - | - | - | - |
| Detector decision | **no (not deployed)** | 0 | - | - | - | - |
| DNS publish -> resolvable | yes | 47 | 0.379 s | 0.108 s | 1.030 s | 5.265 s |
| Owner reclaim / containment | yes | 6 | 0.462 s | 0.001 s | 1.563 s | 1.740 s |

Every observed stage is **sub-second to a few seconds**. The one outlier (DNS
resolvable at 5.265 s) is a single episode measured under 15-way concurrent
`dnspython` load; the median is 0.108 s.

## Honest gap: the un-deployed responder path

Two stages are **not populated**, and are reported as such rather than fabricated:

- **CloudTrail -> EventBridge ingestion** and **detector decision** require the
  event-driven responder in `aws-dart/` to be *deployed*, which it was not for these
  measurements (it is a validated scaffold: Terraform `fmt`/parse clean, ASL valid,
  Lambda AST clean, but never `apply`-ed).

AWS documents CloudTrail management-event delivery on the order of minutes, so this
is the stage that would dominate a real responder's reaction time. Stating it as
un-measured keeps the decomposition honest; quantifying it is future work that
requires deploying and billing the pipeline.

## The finding: defender action is negligible against the release delay

The dominant exposure term is the **cross-account release delay `D`** -- the time
before any *other* account can re-register the name. The defender's window-closing
action (owner reclaim / containment) is orders of magnitude smaller:

| Resource class | n | mean `D` | containment action (p95) | margin |
| --- | ---: | ---: | ---: | ---: |
| Elastic Beanstalk CNAME | 16 | 189.8 s | 1.563 s | 121x |
| S3 name (resource-only) | 15 | 3621.8 s | 1.563 s | 2318x |
| S3 name (website DNS) | 31 | 3597.2 s | 1.563 s | 2302x |

The remediation itself costs ~1.5 s at p95 against a delay of minutes to an hour --
a **121x to 2318x** margin. This is the latency-side confirmation of the
[grace-period budget](measured-dart-comparison.md) and the
[live owner reclaim](live-dart-reclaim.md): once detected, closing the window is
effectively instantaneous, so the exposure is governed by `D` (the grace period)
and by the un-deployed **detection** latency, not by the remediation action.

## Scope and honest limitations

- The decomposition pools pilots and campaign episodes; `n` is reported per stage.
- Containment latency has only `n = 6` (the owner-reclaim and benign-redeploy
  episodes); it is a small but consistent sample (sub-second to ~1.7 s).
- The two un-deployed stages are the honest gap; the qualitative AWS-documented
  bound (minutes) is stated, not measured.

## Reproducing

`python -m exposure_sim.latency_analysis` writes `results/latency-decomposition-table.md`
and `results/latency-decomposition.csv`. Covered by `tests/test_latency_analysis.py`.
