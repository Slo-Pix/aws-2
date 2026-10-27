Event-latency decomposition (seconds), pooled across recorded episodes:

| Stage | Measured | n | mean | p50 | p95 | max |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| Deletion API call | yes | 113 | 0.572 | 0.519 | 1.035 | 1.332 |
| CloudTrail -> EventBridge ingestion (subsumed in deployed pipeline) | no (not separately isolated) | 0 | - | - | - | - |
| Delete event -> automated reclaim (deployed pipeline) | yes | 15 | 18.767 | 18.673 | 21.329 | 21.449 |
| DNS publish -> resolvable | yes | 79 | 0.310 | 0.162 | 0.550 | 5.265 |
| Owner reclaim / containment | yes | 6 | 0.462 | 0.001 | 1.563 | 1.740 |

Grace-period margin -- the dominant exposure term is the cross-account release delay `D`. The defender's window-closing action (owner reclaim / containment) is sub-second to ~1.5 s, so it is negligible against `D`. The deployed event-driven responder re-secures the name in a median of 18.7 s (p95 21.3 s, n=15), measured end-to-end from the delete event via the responder's own timestamps; together with the sub-second owner reclaim this remains negligible against `D`.

| Resource class | n | mean D | containment action (p95) | margin |
| --- | ---: | ---: | ---: | ---: |
| Elastic Beanstalk CNAME | 48 | 174.5 s | 1.563 s | 112x |
| S3 name (resource-only) | 15 | 3621.8 s | 1.563 s | 2318x |
| S3 name (website DNS) | 31 | 3597.2 s | 1.563 s | 2302x |
