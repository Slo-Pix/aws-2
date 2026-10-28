# E4 findings - e4-use1-20261028

Live policy race: five deployed defender policies vs. an authorized
second-account process, for EB and S3. Success/failure is decided by the
DEPLOYED responder and authenticated ownership, not simulation. Takeover
and permanent-takeover are defined in protocol.md; permanent-takeover is
relative to a 600s observation horizon.

| Cell | n | takeover | 95% Wilson | permanent | 95% Wilson | secured |
| --- | --- | --- | --- | --- | --- | --- |
| e4-eb-no_defence-us-east-1 | 8 | 8 | 0.676-1.000 | 8 | 0.676-1.000 | 0 |
| e4-eb-static_wait-us-east-1 | 8 | 8 | 0.676-1.000 | 8 | 0.676-1.000 | 0 |
| e4-eb-p95_wait-us-east-1 | 8 | 8 | 0.676-1.000 | 8 | 0.676-1.000 | 0 |
| e4-eb-immediate-us-east-1 | 8 | 5 | 0.306-0.863 | 5 | 0.306-0.863 | 3 |
| e4-eb-adaptive-us-east-1 | 8 | 1 | 0.022-0.471 | 0 | 0.000-0.324 | 5 |
| e4-s3-no_defence-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 0 |
| e4-s3-static_wait-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 0 |
| e4-s3-p95_wait-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 0 |

Two S3 active-defence cells (immediate, adaptive) are not tabulated above:
their canary gate failed at teardown and the confirmatory phase was skipped
(n=1 canary each, not n=8). Both canaries recorded `defender_secured` -- the
responder re-created the bucket in ~7-12s and the attacker was locked out with
`BucketAlreadyExists` -- consistent with the passive S3 cells showing the
cross-account attacker never acquires within the horizon. The teardown failure
is a harness/responder interaction, not an experimental result: for an active
S3 policy the responder re-creates the bucket, and any subsequent owner
`DeleteBucket` emits a CloudTrail event that the still-deployed responder
catches and reclaims again (observed directly -- buckets deleted during the
end-of-campaign sweep were resurrected while the framework was live, then
deleted permanently once the stack was destroyed). A per-episode fix is to
deregister the policy/inventory records before teardown so the delete is not
re-reclaimed; this was deferred since the EB cells already establish RQ3.

Scope: one region, two accounts, sequential isolated episodes against the
deployed responder. This supports A2/RQ2/RQ3. It does not establish
all-region behavior, simulator agreement (E5), latency breakdown (E6), or
containment of already-held names beyond the stated horizon (E7).
