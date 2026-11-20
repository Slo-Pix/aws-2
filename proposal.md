# Revision Proposal — Paper #1348

**Deallocation Timing-Aware Remediation of Dangling Resource Subdomain Takeover in AWS**

---

## 1. Summary

The reviews identified six main gaps in the submission:
- the defence was evaluated in simulation only;
- the timing model ignored the owner's ability to re-create its own deleted name;
- the Elastic Beanstalk (EB) reclaim path was not deployed;
- there was no post-takeover response;
- the positioning against recent AWS and open-source mitigations was incomplete;
- some claims went beyond the evidence (the SSRF escalation, multi-cloud support, and "404 means available").

This proposal sets out how we will close each gap. The revised paper will rest on **live, two-account experiments with the deployed framework**. Simulation will be used only to extrapolate beyond those experiments, after being checked against the live results.

### A3 implementation progress (updated 27 October 2026)

**Completed offline:** the simulator now separates owner and cross-account
eligibility, includes event/action latency and an immediate-owner-reclaim
baseline, and prevents reclaim from evicting an already successful attacker.
The corrected comparison table, CSV and policy figures are regenerated.
S3 immediate reclaim and owner-aware DART both prevent simulated takeover with
one attempt under the immediate-owner approximation; we therefore do not claim
an adaptive advantage for S3. EB is shown under two explicitly assumed owner
delays, not as a measured owner-window result.

**New live S3 evidence:** 45 confirmatory same-account delete/recreate trials,
15 each in us-east-1, ap-south-1, and eu-west-1, all succeeded on the first
recreate attempt. Per-region 95% Wilson intervals are 79.6%-100%. Recorded
completed-call spans give conservative left-censored bounds from zero to
observed completion; the largest deletion-request-to-recreation-completion
span was 1.637 s. This does not establish exact-zero eligibility. Four canaries
are excluded, and an earlier HTTP 500 setup failure is disclosed separately.
All successfully created test buckets were cleaned up and the final prefix
audit was empty. See [E1 findings](results/e1/findings.md).

**E1 completed in the approved reduced scope:** EB contributed 10 verified
same-owner reclaims in us-east-1 plus one excluded successful canary. None was
accepted on the first attempt. Request-to-acceptance median/p95/max were
132.726/198.055/198.657 s, with interval-censored eligibility bounds;
verified-reclaim 95% Wilson CI is 72.2%-100%. An independent inventory audit
found no scoped trial resources; shared regional EB storage and deployment logs
remain intentionally retained. Earlier failed canaries are excluded and
disclosed in [EB evidence](results/e1/eb-findings.md).
E1 totals 55 valid trials in four service/region cells, not 90 in six cells.
No three-region EB, exact release-time, cross-account advantage, or deployed
responder claim follows from E1. E2's deployed-restoration evidence is
summarized below; E3/E4 and manuscript PDF integration remain separate.

**E2 completed:** 15/15 sequential deployed EB restorations in us-east-1
reached verified Ready after real termination events triggered the
CloudTrail/EventBridge/Lambda/Step Functions pipeline (95% Wilson CI
79.6%-100%). Deletion-request-to-acquisition median/p95 were
189.223/207.098 s; harness-observed verified Ready median/p95 were
314.693/350.691 s. One successful canary was excluded, and two earlier failed
canary campaigns are preserved. Controller teardown and independent cleanup
audit completed at 20:27:36 UTC on 27 October (01:57:36 IST on 28 October).
Shared EB support storage/logs remain retained; actual billing was not queried.
See [E2 findings](results/e2/findings.md). This closes the deployed-restoration
portion of B2, not E3's content demonstration, E4's cross-account races, E5's
simulator validation or E7's containment.

---

## 2. Revised Research Questions

| RQ | Question | Addresses |
| --- | --- | --- |
| **RQ1** | After a resource is deleted, how long until the *original owner* can re-create its name (*D_owner*), and how long until *any other account* can (*D_cross*)? We ask this per service and per region. | A3, B2 |
| **RQ2** | Does the deployed event-driven framework prevent takeover in a live race against an attacker account? What is its end-to-end latency from deletion to remediation? | A2, B7 |
| **RQ3** | When is timing-aware retry necessary, and when does an immediate owner reclaim suffice? | A2, A3 |
| **RQ4** | Once an attacker already controls the name, how fast and how reliably can the framework contain the takeover? | A4 |
| **RQ5** | Which configurations do provider-side mitigations (S3 account regional namespaces) and existing tools (OWASP Domain Protect, AWS's reference implementation) protect, and which remain exposed? | A1, B1, B6, B9 |
| **RQ6** | How common are dangling S3 and EB records in the wild, and how long do they stay dangling? | B3 |

---

## 3. Revised Contributions

1. **Release-window measurement.** We present the first controlled measurement of owner and cross-account release windows (*D_owner*, *D_cross*) for S3 bucket names, EB CNAMEs and Elastic IPs across three regions. We also measure how S3 account regional namespaces change cross-account reuse.
2. **An event-driven responder, evaluated live.** We give an event-driven responder that uses the owner-only window. We report its deletion-to-remediation latency, broken down by stage, and evaluate it in live races against a real attacker account for S3 and EB.
3. **Post-takeover containment.** We add containment for names that another account already holds, with measured detection and DNS-propagation times and a measured false-containment rate.
4. **When timing awareness matters.** A live head-to-head comparison of five remediation policies, together with a validated simulator, characterises when timing-aware retry is required and when an immediate reclaim suffices.
5. **Positioning and prevalence.** A comparison with provider-side and open-source mitigations, plus a passive prevalence measurement.

We will drop the generic attack-walkthrough contribution and the multi-cloud contribution.

---

## 4. Threat Model Clarification (B4)

- **What the attacker gets.** The attacker controls content served under the victim's hostname. They do **not** gain the victim's IAM role, instance profile, VPC access or control-plane access.
- **What we remove.** We remove the claim that the attacker can perform SSRF or make internal AWS calls through the hijacked EB application.
- **Impacts we keep.** Each impact is stated together with the trust relationship it needs:

| Impact | Requires |
| --- | --- |
| Session or cookie theft | Cookies scoped to the parent domain |
| Leakage of authorization codes or tokens | An OAuth/OIDC redirect URI allow-listing the subdomain |
| Cross-origin data access, or script injection | CORS, CSP or postMessage allow-lists trusting `*.domain` |
| Credential capture | Machine clients (webhooks, mobile apps, services) that send secrets to the hostname |
| A certificate for the subdomain | Domain-validated certificate issuance |
| Phishing, malware distribution, SEO abuse | None beyond user trust in the domain |

---

## 5. Experimental Plan

Owner-lifecycle E1 and deployed-restoration E2 use the approved working account.
Cross-account reuse, content-takeover and policy-race experiments use a victim
account and a separate attacker account. E5 runs offline using saved live
evidence. Each measured cell reports a rate with a 95% Wilson interval;
release delays are bounded by failed-attempt starts and successful-call
completion, not treated as exact release times.

| ID | Experiment | Design | n | Metrics | RQ / reviewer |
| --- | --- | --- | --- | --- | --- |
| **E1** | Owner release window | Delete the resource, then have the owner re-create the same name immediately and retry until it succeeds | S3: 15 × 3 regions; EB: 10 in us-east-1; all 55 complete (reduced scope) | *D_owner* bounds and observed completion latency | RQ1 · A3 |
| **E2** | EB reclaim path | Deployed Lambda re-creates an isolated placeholder with the same CNAME prefix after a real `TerminateEnvironment` event; Ready/isolation verified | 15/15 complete in us-east-1; analyzed and cleanup-audited | Reclaim success, deletion-to-acquisition and verified-Ready latency | RQ1, RQ2 · B2 |
| **E3** | Full EB content takeover | Give the attacker account the EB/CloudFormation/Auto Scaling permissions it lacked; the attacker deploys an environment serving a marker | 15 | Marker served through the dangling subdomain | RQ1 · B2 |
| **E4** | Live policy race | For each of five policies, the deployed pipeline defends while the attacker polls every 15 s. Episodes run in parallel. | 15 per policy × {S3, EB} = 150 | Takeover %, permanent-takeover %, attacker control time | RQ2, RQ3 · A2 |
| **E5** | Simulator validation | Feed the measured *D_owner*, *D_cross* and *E* into the corrected simulator; compare its predictions with E4 | — | Agreement with live results (whether the prediction falls inside the live CI) | RQ3 · A2, A3 |
| **E6** | Latency breakdown | Instrument each stage: API delete → CloudTrail `eventTime` → EventBridge delivery → Lambda start → reclaim → Route 53 `INSYNC` | ≥ 30 per service | Distribution (min/p50/p95/max) of *E* and of total latency; safety margin against *D_cross* | RQ2 · B7 |
| **E7** | Post-takeover containment | With the framework disabled, the attacker takes over the name. Then enable the framework or run the reconciliation sweep. | 15 (S3), 15 (EB) | Time to detect external ownership; time to DNS change; time until public resolvers stop serving the attacker marker; false containment on 15 legitimate re-deployments | RQ4 · A4 |
| **E8** | S3 account regional namespace | (a) Create a namespaced bucket, delete it, and attempt cross-account re-creation. (b) Test whether a namespaced bucket can serve a website under a custom hostname. | 15 (a); feasibility test (b) | Cross-account reuse rate; whether website hosting works | RQ5 · A1, B9 |
| **E9** | Comparison with existing tools | Analytical comparison of exposure windows: scheduled scanner (scan interval) versus event-driven responder (measured *E* plus action time), against *D_cross*. Budget permitting, deploy OWASP Domain Protect on the same episodes. | Analytical; 15 if deployed | Time from deletion to detection and to protection; monthly cost | RQ5 · B1, B6 |
| **E10** | Passive prevalence | Extract CNAME and alias records pointing at S3 website and EB endpoints from public DNS datasets. Classify them with read-only checks only: S3 `NoSuchBucket`, EB DNS resolution or the availability API. Re-measure weekly. | Dataset-wide, 4 weeks | Count of dangling records; how long they stay dangling; share closable within *D_cross* | RQ6 · B3 |

E11 is excluded from the revision scope. B5 is addressed by limiting empirical
claims to evaluated AWS services, not by claiming cross-provider validation.

E9's initial [sourced comparison and evaluation plan](results/e9/comparison.md)
separates documented capabilities, current implementation, proposed features,
and measured performance. Analytical timing inputs remain to be verified.

### Policies compared in E4

1. **No defence.**
2. **Static wait.** A single reclaim at the mean of *D_cross*.
3. **p95 wait.** A single reclaim at the 95th percentile of *D_cross*.
4. **Immediate owner reclaim.** Reclaim as soon as the deletion event arrives.
5. **Adaptive retry (DART).** The schedule is derived from the measured *D_owner* history.

---

## 6. Framework and Model Changes

| Change | Reason |
| --- | --- |
| **Two-delay model.** With policy wait `w` measured from event delivery/action readiness `E`, the defender is eligible at `E + w ≥ D_owner`; the attacker is eligible at `t ≥ D_cross`. Reclaim also requires that the other account has not already acquired the name. | A3 |
| Immediate-owner-reclaim policy | A3 |
| EB reclaim path deployed: Lambda, IAM permissions and EventBridge rule | B2 |
| **Containment action** when the reclaim fails because another account holds the name: delete the record, or re-point it to an organization-owned placeholder. Notify-only stays as a policy option. | A4 |
| Scheduled reconciliation sweep for records that were already dangling before the framework was deployed | A4 |
| Per-stage timestamps logged by the pipeline | B7 |
| S3 identification keyed on the error code, not the HTTP status. `NoSuchBucket` means possibly reclaimable; `NoSuchKey`, `NoSuchWebsiteConfiguration` and `AccessDenied` mean the bucket exists. The matcher's test corpus is extended. | B8 |

---

## 7. Writing Changes

- **New section: provider-side and tool-based mitigations.** It covers S3 account regional namespaces, AWS's dangling-DNS reference implementation and OWASP Domain Protect, and includes a scenario matrix of protected and exposed configurations (A1, B9). It also has a comparison table with these columns: trigger model, detection delay, automatic remediation, owner-window use, handling of hijacked resources, and services covered (B1, B6).
- **Expanded related work** contrasting what prior measurement studies observed with the release timing we measure (B1).
- **Scope.** The title, abstract and contributions will be limited to the evaluated AWS services. The multi-cloud section becomes a portability discussion (B5).
- **Threat model.** Section 1.1 is rewritten as in Section 4 above (B4).
- **Overclaims.** We remove "detects every deleted resource", and we report the claimed attack-rate reduction from live results only.
- **Latency wording.** We correct the label of the 18.7 s median: it is measured from deletion, not from detection (B7).
- **Simulation tables** are labelled as simulated and shown next to the live results.

---

## 8. Timeline (8 weeks)

| Week | Work |
| --- | --- |
| 1 | Two-delay model; S3 identification fix; per-stage instrumentation; E8 (namespace) |
| 2 | Implement and test the EB reclaim path and the containment action; E1 (owner window) |
| 3 | E2, E3 (EB reclaim and full content takeover); E6 (latency) |
| 4 | E4 (live policy race, S3 and EB); E5 (simulator validation) |
| 5 | E7 (post-takeover containment); reconciliation sweep |
| 2–6 | E10 (passive prevalence), running in parallel after ethics sign-off |
| 6 | E9 (tool comparison) |
| 7–8 | Rewrite; regenerate all tables and figures from raw records; update the artifact |

---

## 9. Cost Estimate

| Item | Estimate |
| --- | --- |
| S3 experiments (create and delete; marker objects) | Negligible |
| EB experiments (≈ 150 short-lived single-instance environments) | Low tens of USD in EC2 and load-balancer time |
| Serverless framework (Lambda, Step Functions, EventBridge, DynamoDB) | Under 5 USD (largely free tier) |
| Passive prevalence measurement (public datasets, read-only HTTP/DNS) | Negligible |

These are planning estimates, and all resources are torn down after each episode.

---

## 10. Ethics

- All active experiments stay inside the authors' own accounts and DNS zone, as in the original submission.
- **E10 is passive and read-only.** We never create any resource under a third-party name. The probes are limited to DNS resolution, unauthenticated HTTP requests and read-only availability checks, and they are rate-limited.
- Results are reported in aggregate. Affected owners are notified through security contacts before publication.
- We will obtain ethics-board review for E10 where our institution requires it.

---

## 11. Risks and Contingencies

| Risk | Contingency |
| --- | --- |
| **EB also gives the owner an immediate window** (*D_owner* ≈ 0). If so, immediate reclaim prevents takeover for both services, and adaptive retry is not needed for them. | We report this as a finding. The paper's centre becomes the measured owner window plus the live event-driven responder and containment. Adaptive retry is presented as the fallback for services or regions whose owner window has not yet been observed, evaluated by sensitivity analysis. |
| The attacker account cannot obtain the permissions needed for full EB content takeover (E3) | We report name reclaimability as provider-confirmed and state the limitation explicitly. |
| The namespaced buckets in E8 support custom-hostname websites | We state that new deployments can be fully protected. The framework's role narrows to existing buckets and EB. *(E8 outcome: not realized for direct-CNAME hosting; namespaced buckets cannot be named after a hostname. See `results/e8`.)* |
| The ethics review for E10 is delayed | We fall back to prevalence figures from prior work and state that the paper does not measure prevalence. |
| Live E9 tool deployment cannot be completed in time | We present the sourced analytical comparison only, not a measured tool benchmark. |

---

## 12. Traceability

| Reviewer point | Resolved by |
| --- | --- |
| A1 Recent AWS mitigations | E8, E9, §7 mitigations section |
| A2 Simulation-only evaluation | E4, E5 |
| A3 Owner's immediate reclaim ignored | Offline model/baseline corrected; reduced E1 complete (45 S3 + 10 EB), with timing bounds and cleanup audit; live policy comparison remains pending |
| A4 No post-takeover response | E7, containment action, reconciliation sweep |
| B1 Limited novelty | Revised contributions (§3), comparison table, expanded related work |
| B2 EB path not deployed | E2, E3 |
| B3 Prevalence | E10 |
| B4 SSRF claim | Threat model rewrite (§4) |
| B5 AWS-only | Scope narrowed (§7); cross-provider experiment excluded |
| B6 OWASP Domain Protect | E9, comparison table |
| B7 Deletion-to-remediation latency | E6, wording fix |
| B8 S3 404 ambiguity | Error-code identification, test-corpus update |
| B9 S3 account regional namespace | E8, scenario matrix |
| *Artifact* | All new campaign scripts and raw records released; every table regenerates offline |
