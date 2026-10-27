# E2: deployed EB reclaim

15 confirmatory trials; one excluded canary.
15/15 verified reclaims (95% Wilson CI 79.6%-100%).

| Metric (seconds) | Min | p50 | p95 | Max |
| --- | --- | --- | --- | --- |
| deletion_to_execution_start_s | 3.920 | 17.357 | 27.787 | 33.432 |
| deletion_to_acquisition_s | 130.476 | 189.223 | 207.098 | 207.857 |
| deletion_to_workflow_success_s | 245.641 | 305.852 | 328.837 | 340.994 |
| deletion_to_verified_ready_s | 265.379 | 314.693 | 350.691 | 362.654 |

Acquisition and workflow stages use UTC across hosts; harness Ready latency uses monotonic spans. CloudTrail event time is not the precise API-request origin.
Deployed EB reclaim only, not public content, a cross-account race, policy superiority or containment
Measurement analysis only; final teardown and independent cleanup are recorded separately in supervisor-status.json and cleanup-audit.json.
