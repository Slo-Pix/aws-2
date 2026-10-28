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
| e4-s3-immediate-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 8 |
| e4-s3-adaptive-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 8 |

EB (RQ3). The policies separate cleanly against a t0-synchronized attacker. The
two fixed-wait policies and no-defence are taken over permanently in every
episode (8/8). The immediate policy is unreliable (5/8 permanent takeover, 3/8
secured). The adaptive (DART) policy is the only one that prevents permanent
takeover: 0/8 permanent takeovers within the 600s horizon. It is not, however,
takeover-free -- in 1/8 episodes the attacker transiently acquired the CNAME
before the dense retries reclaimed it (takeover=1, permanent=0), so the correct
statement is "zero permanent takeovers, one temporary takeover," not "zero
takeover." The single transient control interval had a lower bound of ~147s.

S3 (one-sided, now with both active-defence cells measured at n=8). No policy
yields any takeover: the three passive policies all end in no_release (8/8) --
the cross-account attacker never acquires the name within the horizon because
the bucket name stays reserved well beyond it (measured D_cross > 3600s in
calibration) -- and the two active policies (immediate, adaptive) secure the
name in every episode (defender_secured 8/8): the owner's responder re-creates
the bucket within ~7-12s and the attacker is locked out with
`BucketAlreadyExists`. So for S3 in this region the attacker cannot win
regardless of policy, and active reclaim additionally returns the name to the
owner.

Teardown note (harness, not a result). The S3 active-defence cells initially
failed their canary gate for two distinct reasons, both since fixed and
re-run clean: (1) `S3Driver.cleanup` deletes the attacker's copy first, but when
the defender holds the reclaimed bucket that delete is `AccessDenied`, which was
re-raised and aborted cleanup before the owner's delete -- now swallowed (the
`head_bucket` ownership check remains authoritative); and (2) deleting the
owner's reclaimed bucket re-fired the still-deployed responder, which reclaimed
it again -- now prevented by overwriting the episode's policy record with
max_attempts=0 before teardown, routing the teardown event to the state
machine's NoAction branch. Both accounts verified clean after the re-run.

Scope: one region, two accounts, sequential isolated episodes against the
deployed responder. This supports A2/RQ2/RQ3. It does not establish
all-region behavior, simulator agreement (E5), latency breakdown (E6), or
containment of already-held names beyond the stated horizon (E7).
