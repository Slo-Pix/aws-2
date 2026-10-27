Deployed event-driven DART controller -- detection-to-reclaim latency (seconds), us-east-1, n=15:

| Metric | Value |
| --- | ---: |
| Episodes | 15 |
| Reclaim observed | 15 / 15 |
| Detection latency min (s) | 16.2 |
| Detection latency median (s) | 18.7 |
| Detection latency p95 (s) | 21.3 |
| Detection latency max (s) | 21.4 |

Detection is dominated by CloudTrail -> EventBridge delivery; the owner reclaim itself is sub-second (Experiments 1-3, latency decomposition). This is the deployed responder's exposure window from delete to automated re-secure.
