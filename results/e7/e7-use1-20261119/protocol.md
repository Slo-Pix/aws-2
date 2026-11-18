# E7 protocol — post-takeover containment (campaign `e7-use1-<date>`)

Frozen before confirmatory collection. Covers reviewer item **A4** and **RQ4**.
Do not edit after confirmatory trials begin; record any change as a new version.

## Claim

Demonstrate the deployed framework's response AFTER a controlled second account
already holds a formerly victim-owned resource and serves an inert marker
through an authorized test hostname. This is not another preventive-reclaim
experiment (that is E4). Failed reclamation, HTTP 403/404, DNS availability, or
environment Ready alone are never treated as proof of attacker ownership or
verified content control.

## Identities and scope

- Owner / defender account: `063693212554` (profile `e3-owner`).
- Second account: `138067046804` (profile `e3-second`).
- DNS: dedicated delegated subtree `e7-lab.ishan-gupta.dev`, hosted zone
  `Z00358233T4CF5XCX995V` in the owner account. This is a new subtree and a new
  zone; it is never the E3/E4 `e3-lab` zone, and it carries no preventive-
  reclaim event rule and no shared Terraform state with the DART controller.
- Region: `us-east-1`. EB: single-instance `t3.micro`, no load balancer, no SSH,
  HTTP from the approved probe CIDR only. S3: private bucket + website hosting,
  public only via the bucket's own policy, no account-wide public-access change.
- Both account identities are re-verified by STS before every episode; a
  mismatch aborts before any mutation.

## Isolation and safety

- The E7 containment controller (`framework/e7_containment.py`,
  Terraform in `framework/e7/`) is a separate Lambda/DynamoDB/EventBridge stack
  with its own `team-e7-*` prefix and its own Terraform state. It never
  receives attacker credentials: all its evidence (S3 `head_bucket` with
  `ExpectedBucketOwner`, EB `describe_environments`/DNS/instance-IP, HTTP marker
  fetch) comes from the owner account's own credentials, public DNS, or public
  HTTP.
- It cannot act on concurrent E4/E8 resources: its IAM policy scopes
  `route53:ChangeResourceRecordSets` to CNAME records inside
  `*.e7-lab.ishan-gupta.dev` only (a `StringLike`/`StringEquals` condition on
  the exact record name/type/action), and the DynamoDB registry only ever holds
  hostnames this campaign registered.
- **Notify-only is the conservative default** (`policy = notify_only`).
  `delete_record` and `repoint_record` are explicit opt-in Terraform variables.
- A failed reclaim, HTTP 403/404, DNS availability, or Ready alone never
  becomes "confirmed external ownership"; unresolved or contradictory evidence
  classifies `unknown` and is only notified (see `e7_containment.classify`).
- The exact authorized record is re-read immediately before any mutation
  (`read_record` right before `apply_mutation`); if it changed, the mutation is
  skipped or fails closed (`InvalidChangeBatch`), never silently overwritten.
  Duplicate event delivery is idempotent (`DECISION_PK` conditional put).

## Campaign matrix (frozen 2026-11-18, before confirmatory collection)

| Scenario | Service | Trigger | Confirmatory n | Canary |
| --- | --- | --- | --- | --- |
| Takeover | EB | event | 8 | 1 |
| Takeover | EB | sweep | 7 | 1 |
| Takeover | S3 | event | 8 | 1 |
| Takeover | S3 | sweep | 7 | 1 |
| Legitimate redeploy (control) | EB | event | 4 | 1 |
| Legitimate redeploy (control) | EB | sweep | 4 | 1 |
| Legitimate redeploy (control) | S3 | event | 4 | 1 |
| Legitimate redeploy (control) | S3 | sweep | 3 | 1 |

Totals: 15 valid takeover trials per service (30 overall), 15 legitimate-
redeployment controls (8 EB + 7 S3), 8 excluded canaries. This freezes the
proposal's reviewer-approved split (EB 4+4, S3 4+3) for the control sample; see
"Operator inputs" below for the explicit approval record. One excluded canary
gates each (service, scenario, trigger) cell before its confirmatory trials run
(`e7_campaign.canary_passed`); a failed canary skips the rest of that cell only
(other cells are unaffected).

Pooled-by-service rows (`summary.json -> pooled_by_service`) combine both
triggers for a tighter interval; they support a pooled containment/false-
containment estimate, not a precise per-trigger claim.

## Operator inputs (recorded, never committed with secrets)

- Victim AWS CLI profile `e3-owner`, expected account `063693212554`.
- Second-account profile `e3-second`, expected account `138067046804`.
- Region `us-east-1`.
- Dedicated test DNS subtree `e7-lab.ishan-gupta.dev`, hosted zone
  `Z00358233T4CF5XCX995V` (delegated at the registrar; NS records provided out
  of band).
- Approved probe source: the operator's egress `/32`, re-detected per episode.
- Approved budget ceiling **USD 25** across both accounts (stop and clean up if
  forecast spend reaches USD 20), wall-clock limit **12 hours** from first
  canary through cleanup.
- Resource retention policy: destroy all E7 AWS resources after verified
  export; retain only sanitized local evidence.
- Containment action: **delete the exact authorized CNAME** (reviewer-approved
  default; `repoint_record` remains available as a policy variable but is not
  exercised in this campaign).

## Trigger paths

- **Event path**: the harness submits one `PutEvents` call
  (`source=e7.harness`, `detail-type=e7.evaluate`, `detail.hostname=<trial
  hostname>`) once verified initial external control (or, for controls,
  verified redeploy) is established. This models an operator- or
  harness-observable activation signal; the attacker's acquisition itself is
  never visible in the victim's CloudTrail, so this is the closest analog to an
  "event-triggered" response for a takeover the owner does not directly cause.
- **Sweep path**: no `PutEvents` call is made. The hostname is registered with
  `paths=sweep` and the already-enabled scheduled rule
  (`aws_cloudwatch_event_rule.sweep`, `rate(1 minute)`) picks it up on its own
  schedule; the harness waits for the resulting decision. Manual triggering is
  never counted as scheduler latency for sweep trials.
- A registration's `paths` field scopes which trigger may act on it
  (`e7_containment._paths`); event-path registrations are inert to the sweep
  and vice versa, so canaries and confirmatory trials across different cells
  cannot cross-contaminate.

## Trial procedure (takeover)

1. Owner creates a `team-e7-*` test resource (S3 bucket or EB environment) and
   publishes a CNAME in the subtree; verifies the owner marker through the
   hostname (ground truth).
2. Owner deletes the resource, preserving the dangling CNAME.
3. The authorized second account polls to acquire the released name (reusing
   the E4 attacker racer, `exposure_sim.e4_attacker`), recording every attempt;
   release/retry evidence is never assumed instantaneous. A trial that never
   acquires within the horizon is **censored** (`no_acquisition`), and
   containment is never activated for it (nothing to contain).
4. The second account serves a distinct marker; **verified initial external
   content control** is the fetch of that marker through the hostname,
   recorded before activation.
5. Two paired DNS+content observation rounds run before activation
   (`e7_probe.observe_round`, DNS-over-HTTPS to Google and Cloudflare, paired
   content fetch against the resolved IP), establishing the attacker-served
   baseline.
6. The event or sweep path is activated (see above). The harness keeps
   observing in the same paired rounds through the containment-wait horizon
   and polls the E7 decision table for a terminal decision.
7. Outcomes: `contained` (a terminal decision was observed), `no_acquisition`
   (censored -- attacker never acquired), `no_containment_decision` (censored --
   no decision within the wait horizon), `aborted` (setup/permission failure).
8. The second account's marker service is kept alive through the containment
   wait window, so the harness's own resource teardown cannot masquerade as
   containment; cleanup only happens in the trial's `finally` block, after the
   observation window closes.

## Legitimate-redeployment controls

Same flow through deletion, except the **owner** (not the second account)
recreates the resource with its original approved deployment identity. The
defender must classify this `owner_verified` and take no DNS action
(`action=none`). Any observed mutation on a control trial is **false
containment** (`STATUS_FALSE_CONTAINMENT`) and is reported as a rate with a
95% Wilson interval, never as a bare zero-risk claim; 0/15 controls still
carries an upper bound near 20.6%.

## Observation / timing definitions (frozen)

- `t0` = owner's deletion-request start (monotonic, UTC-stamped).
- **Verified initial external control**: offset from `t0` to the first
  confirmed attacker-marker fetch through the hostname (takeover trials only).
- **Activation offset**: offset from `t0` to the harness's event submission
  (event path) or to the moment the hostname becomes sweep-eligible (sweep
  path) -- these are reported separately, never pooled into one "detection"
  number.
- **First cessation**: the first post-activation round in which at least one
  resolver no longer serves the attacker marker.
- **Sustained cessation**: the first post-activation round that begins
  `sustain_rounds` (3) consecutive rounds in which *every* resolver is free of
  the attacker marker. Route 53 `INSYNC` is not treated as proof of public-
  cache convergence; only the resolver+content observation establishes
  cessation.
- A trial with no sustained cessation within the containment-wait horizon
  (300 s) is **censored**, reported as such, and included in the denominator.
- DNS TTL is 60 s; resolver probes run at 10 s intervals; horizon and censoring
  rules are identical across event and sweep trials so the two paths are
  comparable.

## Reconciliation sweep (already-dangling records)

The scheduled rule evaluates every registered hostname whose `paths` include
`sweep` (`e7_containment.sweep`), including records that were already dangling
before a given trial activated the rule. A contained registration is marked
`terminal` and is skipped by later sweeps (idempotent); this is exercised by
the sweep-trigger canaries and confirmatory trials themselves, which register
before any out-of-band dangling state exists in this campaign.

## Measurement captured per trial

UTC + monotonic timestamps; trial/service/scenario/trigger ids; owner
provisioning and deletion API events; every second-account acquisition attempt
with offset and outcome; verified initial external control (or redeploy)
evidence; the full defender decision record (classification, basis, evidence,
action, mutation outcome, retries, errors) read back from the E7 DynamoDB
table; paired per-resolver DNS+content observations for every round; cleanup
evidence and final verified absence. Every failed, censored, or aborted trial
is retained with its reason; none are dropped to flatter the containment rate.

## Outputs (under `results/e7/e7-use1-<date>/`)

Frozen protocol (this file), sanitized configuration, source revision,
`trials.csv` accounting for every planned/attempted/valid/censored trial,
`summary.json` (per-cell and pooled-by-service containment/false-containment
rates with 95% Wilson intervals and cessation-time distributions),
reproducible analysis, per-trial raw evidence, a verified cleanup inventory of
both accounts (including the E7 controller stack itself), and a reviewer-
facing `findings.md` distinguishing deployed, measured, and out-of-scope
behavior.

## Protocol deviations (recorded 2026-11-18, before confirmatory collection)

These supersede the matching clauses above; the rest stands. Each was forced by
an observed operating constraint, not chosen to favor a result.

1. **DNS zone reuse (operator-approved).** The dedicated `e7-lab` subtree was
   never delegated at the registrar (public resolvers returned NXDOMAIN), so the
   operator approved reusing the completed E3 zone (`Z07762652U5SXI7ZJLIJ7`,
   `e3-lab.ishan-gupta.dev`) with `e7-`-prefixed labels. The unused `e7-lab` zone
   was created and deleted the same day (never delegated, no records). Scope is
   still confined: the defender's IAM allows `ChangeResourceRecordSets` only for
   CNAME DELETE/CREATE of `e7-*.e3-lab.ishan-gupta.dev`, and the controller
   additionally refuses any hostname without the `e7-` prefix. The zone held no
   other records at campaign start (only NS/SOA).
2. **S3 bucket name = hostname.** S3 website hosting selects the bucket by the
   Host header, so S3 trials use the hostname as the bucket name; EB trials use a
   `team-e7-eb-*` CNAME prefix.
3. **Content probes run from inside AWS.** The operator network's web filter
   redirects every plain-HTTP request whose Host is in `ishan-gupta.dev` to a
   block page (HTTP 307), including previously used E3 names, so no marker can be
   fetched from the operator machine. All DNS observations still use public
   resolvers (Google and Cloudflare DNS-over-HTTPS, because UDP/53 to public
   resolvers is also blocked); each round pairs a resolver's answer with a fetch
   of that returned address with `Host` set to the test hostname, made by a
   logs-only Lambda (`team-e7-prober`, scoped to `e7-*` names). The probe vantage
   point is therefore a single AWS us-east-1 egress, not diverse public vantage
   points; DoH front-ends to Google/Cloudflare share resolver caches with their
   UDP service but are not the same observation path as a stub resolver.
4. **EB marker ingress.** Because the prober is not at a fixed address, the
   single-instance EB test environments expose tcp/80 (only) to the internet
   while they serve an inert, unique marker string (each trial's environments
   live a few minutes). The harness fails the trial if any other inbound rule is
   present. The earlier per-/32 restriction (E3/E4) is not used.
5. **S3 takeover trials run concurrently with a long horizon.** Measured
   cross-account S3 name release exceeded one hour (E4 calibration: 310/310
   `OperationAborted` over 3600 s), so S3 takeover trials start together (event
   and sweep, canaries included, no canary gate), poll every 60 s, and have a
   4 h acquisition horizon. A trial whose name is not released in that horizon is
   **censored on acquisition** (reported, excluded from the containment
   denominator, never counted as a defender failure). S3 control cells and EB
   cells keep the sequential per-cell canary gate.
6. **Containment success definition.** A takeover trial counts as contained only
   if the defender submitted a DNS mutation for the exact authorized record AND
   sustained cessation of attacker-marker access was observed. A decision that
   only notifies, or a mutation without sustained cessation, is a valid
   `not_contained` trial (it stays in the denominator as a failure). No decision
   within the wait window is `no_containment_decision` (also a valid failure).
   Setup failures, unverified attacker markers and aborts are `invalid` and
   excluded (all are retained in `trials.csv`).
7. **Sweep schedule.** The `rate(1 minute)` rule stays enabled for the whole
   campaign (Terraform `sweep_enabled=true`); registrations are inert
   (`paths=""`) until the harness arms exactly one trigger path at activation, so
   the sweep can only ever act on an armed registration.
8. **Canary history.** Superseded/failed canary attempts (marker unfetchable
   from the operator network; EB application names still pending deletion;
   EB marker fetch blocked by the filter) are preserved under `superseded/` and
   are not counted. The passing S3 control canaries (event, sweep) and EB
   takeover/event canary are the gating canaries.

## Reviewer scope

E7 supports the A4 post-takeover containment and reconciliation-sweep claims.
One region, two accounts, a reduced sample (15/service takeover, 15 controls
total) chosen to fit the approved USD 25 / 12-hour ceiling; it does not
establish all-region/all-account behavior, preventive-reclaim superiority
(E4), or deployed-restoration latency (E2/E6). The false-containment rate is a
pooled estimate over 15 controls, not a per-path precision claim, and a zero
observed rate is never reported as a zero-risk guarantee.
