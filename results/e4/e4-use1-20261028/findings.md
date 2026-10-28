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
| e4-eb-adaptive-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 7 |
| e4-s3-no_defence-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 0 |
| e4-s3-static_wait-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 0 |
| e4-s3-p95_wait-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 0 |
| e4-s3-immediate-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 8 |
| e4-s3-adaptive-us-east-1 | 8 | 0 | 0.000-0.324 | 0 | 0.000-0.324 | 8 |

The adaptive EB cell is reported from a re-run (eb-adaptive-rerun-001..008) under
a strengthened ownership check; see "Adaptive EB re-verification" below. Its 8th
trial is a no_release (the name did not release within the horizon), so the row
is 7 secured + 1 no_release, 0 takeover, 0 permanent.

EB (RQ3). The policies separate cleanly against a t0-synchronized attacker. The
two fixed-wait policies and no-defence are taken over permanently in every
episode (8/8). The immediate policy is unreliable (5/8 permanent takeover, 3/8
secured). The adaptive (DART) policy is the only one that prevents permanent
takeover (0/8) and, under the authoritative endpoint-control check, showed no
verified attacker takeover in any re-run trial (0/8 takeover; 7/8 the defender
re-created and the CNAME resolved to the owner's instance, 1/8 no_release).

S3 (one-sided). No policy yields any takeover: the three passive policies all
end in no_release (8/8) -- the cross-account attacker never acquires the name
within the horizon because the bucket name stays reserved well beyond it
(measured D_cross > 3600s in calibration) -- and the two active policies
(immediate, adaptive) secure the name in every episode (8/8): the responder
re-creates the bucket within ~7-12s and the attacker is locked out with
`BucketAlreadyExists`.

## Adaptive EB re-verification (ownership correctness)

The first campaign's eb-adaptive-002 recorded BOTH owner_holds=true and
attacker_holds=true in its end-of-episode ownership check and was classified as
a "contained takeover" (temporary takeover followed by defender recovery). That
claim was not supported by evidence:

- The old EB ownership check (`_eb_holds_cname`) treated any environment whose
  `describe_environments` CNAME field matched, in status Launching/Updating/Ready,
  as "holding" the name. That field is not authoritative: an EB environment keeps
  reporting its old CNAME through a handover, so a losing/transitioning
  environment still looks like it holds the name, and two accounts can both
  appear to hold it. Only two booleans were recorded (no environment ids,
  statuses, or IPs), so the saved evidence cannot establish which environment
  actually controlled the CNAME or served traffic.
- The classifier then took the `owner_holds AND defender_secured` branch and
  silently ignored `attacker_holds=true`, asserting recovery on an unresolved
  conflict.

Reconstruction of eb-adaptive-002 (raw preserved): owner original env terminated
at t0; the attacker's create_environment was accepted at +82.6s (a CNAME-prefix
reservation, not verified endpoint control); the responder reported secured at
+229.1s; the dual-ownership booleans were read at +242s. Whether the attacker
ever controlled the live endpoint, and who controlled it at the horizon, cannot
be resolved from the saved data.

Fixes (with regression tests):
1. EB ownership is now resolved authoritatively: only Status==Ready environments
   count; the CNAME is resolved in DNS and matched to each account's instance
   public IP (the account the CNAME routes to is the controller); full evidence
   (env ids, statuses, instance IPs, resolved IPs, method) is recorded per trial.
   If the tie cannot be broken and both accounts have a Ready environment on the
   name, the outcome is AMBIGUOUS, never a silent recovery.
2. A new `ambiguous` outcome: an unresolved dual-ownership is never counted as
   takeover, permanent-takeover, or a defence success.

Disposition:
- eb-adaptive-002 is retained in trials.csv, re-classified `ambiguous` (its raw
  record is unchanged); its attacker-control time is an open-ended lower bound
  from acquisition (~517s), not a closed interval.
- The adaptive EB cell was re-run (1 canary + 8 confirmatory,
  eb-adaptive-rerun-*) under the strengthened check. Every re-run trial resolved
  cleanly via dns+instance-ip with full evidence; none were ambiguous.
- The original adaptive confirmatory trials (eb-adaptive-001..008, incl. the
  ambiguous 002) are retained for transparency and excluded from the reported
  cell; see summary.json `adaptive_eb_reverification`.

Scope: one region, two accounts, sequential isolated episodes against the
deployed responder. This supports A2/RQ2/RQ3. It does not establish all-region
behavior, simulator agreement (E5), action-ready latency measurement (E6, which
remains separate and is NOT addressed by this fix), or containment of
already-held names beyond the stated horizon (E7).
