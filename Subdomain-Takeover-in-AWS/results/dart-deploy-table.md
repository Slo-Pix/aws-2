Deployed event-driven DART controller -- deletion-to-reclaim latency (seconds, from the DeleteBucket CloudTrail eventTime), us-east-1, n=15:

| Metric | Value |
| --- | ---: |
| Episodes | 15 |
| Reclaim observed | 15 / 15 |
| Deletion-to-reclaim min (s) | 16.2 |
| Deletion-to-reclaim median (s) | 18.7 |
| Deletion-to-reclaim p95 (s) | 21.3 |
| Deletion-to-reclaim max (s) | 21.4 |

This is not isolated detection latency: it spans CloudTrail -> EventBridge delivery, workflow start and the reclaim call, and is dominated by event delivery; the owner reclaim itself is sub-second (Experiments 1-3, latency decomposition). Per-stage timings are in revision experiment E6. This is the deployed responder's exposure window from delete to automated re-secure.
