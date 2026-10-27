Measured cross-account delays D_cross (bracket-midpoint estimate):

| Cell | n (cross-account) | mean D_cross | sd | p95 D_cross | horizon |
| --- | ---: | ---: | ---: | ---: | ---: |
| S3 name (owner immediate approximation) | 45 | 60.09 min | 0.35 min | 60.45 min | 75 min |
| EB (owner equal to cross-account: assumption) | 15 | 3.14 min | 0.37 min | 3.45 min | 20 min |

**SIMULATED policy outcomes, not live policy races.** Cross-account delays are Gaussian fits to measured brackets. S3 D_owner=0 is an immediate-eligibility approximation supported by four owner-only first-attempt successes, not an expanded owner-delay measurement. EB owner eligibility has not been measured: equal-delay and immediate scenarios are assumptions, not findings.

All reclaim policies act at E+w, with assumed E=1 min. Eligibility requires E+w >= D_owner; attacker eligibility requires t >= D_cross. Ties favor the defender (model convention). The periodic attacker starts at t=0. Reclaim cannot evict an attacker; 'permanent' means no recovery under this policy, not a measured infinite duration.

Static and blind-p95 waits retain the original D_cross-based schedules as legacy comparators, not recommended owner policies. DART uses owner-delay history; for immediate eligibility it reduces to immediate reclaim. Safe-delete is idealized DNS containment, not resource reclaim; L includes cache expiry and is not a measured containment latency.

Head-to-head (takeover rate / permanent-takeover rate / defender attempts). Safe-delete responder latency L = 1 min:

| Cell | Attacker poll | No defense | Static w_t (tuned to mean D) | Blind p95 | Immediate owner reclaim | Safe-delete | DART |
| --- | --- | --- | --- | --- | --- | --- | --- |
| S3 name (owner immediate approximation) | 5 min | 100% / 100% / 0 | 39% / 39% / 1 | 39% / 39% / 1 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 |
| S3 name (owner immediate approximation) | 1 min | 100% / 100% / 0 | 100% / 100% / 1 | 100% / 100% / 1 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 |
| S3 name (owner immediate approximation) | 15 s | 100% / 100% / 0 | 99% / 99% / 1 | 100% / 100% / 1 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 |
| EB (owner equal to cross-account: assumption) | 5 min | 100% / 100% / 0 | 0% / 0% / 1 | 0% / 0% / 1 | 100% / 100% / 1 | 0% / 0% / 1 | 0% / 0% / 78 |
| EB (owner equal to cross-account: assumption) | 1 min | 100% / 100% / 0 | 99% / 99% / 1 | 99% / 99% / 1 | 100% / 100% / 1 | 0% / 0% / 1 | 1% / 1% / 78 |
| EB (owner equal to cross-account: assumption) | 15 s | 100% / 100% / 0 | 99% / 99% / 1 | 100% / 100% / 1 | 100% / 100% / 1 | 0% / 0% / 1 | 4% / 4% / 77 |
| EB (owner immediate: sensitivity only) | 5 min | 100% / 100% / 0 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 |
| EB (owner immediate: sensitivity only) | 1 min | 100% / 100% / 0 | 99% / 99% / 1 | 99% / 99% / 1 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 |
| EB (owner immediate: sensitivity only) | 15 s | 100% / 100% / 0 | 99% / 99% / 1 | 100% / 100% / 1 | 0% / 0% / 1 | 0% / 0% / 1 | 0% / 0% / 1 |

Grace-period budget -- simulated idealized DNS-removal takeover rate vs effective containment latency L (15 s periodic attacker). This does not model owner reclaim or DNS propagation:

| Responder latency L | S3 name (D~60 min) | Elastic Beanstalk CNAME (D~3 min) |
| ---: | ---: | ---: |
| 0.25 min | 0% | 0% |
| 1.00 min | 0% | 0% |
| 2.00 min | 0% | 0% |
| 3.00 min | 0% | 15% |
| 4.00 min | 0% | 95% |
| 5.00 min | 0% | 100% |
| 10.00 min | 0% | 100% |
| 30.00 min | 0% | 100% |
| 60.00 min | 17% | 100% |
| 75.00 min | 100% | 100% |
