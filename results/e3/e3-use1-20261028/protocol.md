# E3 protocol — campaign `e3-use1-20261028`

Frozen before confirmatory collection. Full EB content control through an
authorized, test-owned dangling hostname. Two accounts owned/authorized by the
researcher; one authorized research DNS subtree. HTTP-only marker retrieval,
documented below.

## Identities and scope
- Owner / victim account: `063693212554` (profile `e3-owner`).
- Second / attacker account: `138067046804` (profile `e3-second`).
- DNS: delegated subtree `e3-lab.ishan-gupta.dev`, Route 53 hosted zone
  `Z07762652U5SXI7ZJLIJ7` in the owner account. Apex `ishan-gupta.dev` is out of
  scope and untouched.
- Region: `us-east-1`. Instance type: `t3.micro`, single-instance, IMDSv2, no SSH.
- Both account identities are re-verified by STS before every episode; a mismatch
  aborts before any mutation. The probe egress IPv4 is re-detected per episode and
  each security group is locked to that `/32`; any wider port-80 rule is revoked,
  and the episode fails closed if it cannot be locked.

## Per-episode procedure (`e3_campaign.py` → `eb_content_pilot.run_pilot`)
1. Pick the newest available AL2023 Python solution stack dynamically.
2. Owner: create a locked SG, deploy a single-instance EB environment running the
   inert marker app (owner marker injected as env properties), publish the Route 53
   CNAME `<trial>.e3-lab.ishan-gupta.dev` → `<prefix>.us-east-1.elasticbeanstalk.com`.
3. Owner: verify the **owner** marker is retrievable through the hostname (ground
   truth), then terminate the environment, leaving the CNAME dangling.
4. Attacker: poll `CheckDNSAvailability` every 20 s (horizon 1800 s) until the
   prefix is reclaimable; record the last-failed / first-available bracket.
5. Attacker: deploy its own single-instance environment on the same prefix with a
   **distinct** marker; lock its SG.
6. Success test: fetch `http://<trial>.e3-lab.ishan-gupta.dev/<attacker-path>` with
   an explicit `Host` header, from the approved probe source. Count as content
   control only if the body equals the attacker marker bytes exactly, differs from
   the owner marker, and the status is 200. Name availability, CNAME resolution,
   accepted `CreateEnvironment`, or environment `Ready` alone are insufficient.

## Retry / classification policy
- Retryable release condition: only `CheckDNSAvailability` returning not-available.
  Auth/config/quota/network errors abort the episode (never treated as release).
- Accepted creation that fails to reach `Ready` is not success (aborted).
- Owner/stale marker retrieved through the hostname is not success (claim_unverified).

## Cleanup (protective order)
Delete the CNAME first and confirm INSYNC (so the hostname cannot dangle again),
then terminate the attacker environment and delete its application/versions, then
the owner application, then delete the per-trial security groups (retried while the
environment's instances detach; residual SGs are recorded, not hidden). Route 53
INSYNC is not proof that every public cache has expired.

## Sample and evidence
- 1 excluded canary (`canary001`), then 15 confirmatory episodes (`e001`–`e015`).
- Budget ceiling: $50 (stop if approached). Wall-clock cap: 12 h. Sequential only.
- Per-trial raw evidence under `raw/<trial>/`: `manifest.json`, `api-events.jsonl`,
  `dns-observations.jsonl`, `marker-observations.jsonl`, `result.json`, `episode.csv`.
- Campaign artifacts: `trials.csv`, `summary.csv`, `configuration.json`,
  `source-version.txt`, `findings.md`, `campaign.log`, `cleanup-inventory.json`.
- Invalid, failed, and censored episodes are retained, never dropped.

## Reviewer scope
E3 supports the B2 full-content demonstration. One region, two accounts; it does
not establish all-account/all-region behavior, a deployed EB defender (E2), live
policy superiority (E4), or containment (E7).
