# E1: verified S3 owner-reclaim observations

Completion latency is measured from deletion request start to successful
recreation response completion, not exact provider release time.

| Region | n | First attempt | 95% Wilson CI | Min (s) | p50 (s) | p95 (s) | Max (s) |
| --- | --- | --- | --- | --- | --- | --- | --- |
| us-east-1 | 15 | 15/15 | 79.6%-100.0% | 1.010 | 1.023 | 1.156 | 1.228 |
| ap-south-1 | 15 | 15/15 | 79.6%-100.0% | 1.144 | 1.228 | 1.423 | 1.637 |
| eu-west-1 | 15 | 15/15 | 79.6%-100.0% | 1.093 | 1.126 | 1.228 | 1.228 |

All 45 observations are left-censored [0, observed completion].
No exact-zero eligibility or provider-wide guarantee is established.
Quantiles use linear interpolation at index (n-1)*p.
Canaries and the earlier setup-failed run are excluded and disclosed separately.
Raw API spans, request IDs, SDK retry counts, ownership checks, and cleanup
checks were cross-checked against the trial CSV.
