# E1: verified EB owner-reclaim observations

us-east-1; 10 confirmatory trials; one excluded canary.
Verified reclaim 10/10 (95% Wilson CI 72.2%-100%); first-attempt acceptance
0/10 (95% Wilson CI 0%-27.8%). All ten eligibility intervals are interval-censored.

| Metric (seconds) | Min | p50 | p95 | Max |
| --- | --- | --- | --- | --- |
| eligibility_lower_s | 65.278 | 114.353 | 179.725 | 180.280 |
| eligibility_upper_s | 83.557 | 132.726 | 198.055 | 198.657 |
| termination_response_to_acceptance_s | 83.046 | 132.182 | 197.488 | 198.044 |
| ready_observed_s | 212.998 | 275.966 | 334.410 | 342.012 |

Eligibility lower and upper summaries are summaries of interval endpoints,
not identified quantiles of exact release times. Ready latency includes provisioning.
Quantiles use linear interpolation at index (n-1)*p.
No cross-account comparison, live race, public content, or policy advantage is established.
