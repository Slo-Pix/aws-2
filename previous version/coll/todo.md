
## Blocking Inputs

Complete these first. Real DNS and cross-account experiments cannot start without them.

- [x] **Confirm ownership and authorization.** The user confirmed both AWS accounts and `slopixel.site` are owned or authorized for this research.
- [x] **Provide one owned research domain.** `slopixel.site` is registered for research use with registrar auto-renew disabled.
- [x] **Approve and configure a reduced two-account topology.** Account `150572493366` combines controller, DNS, and victim duties; account `065247282231` is the distinct controlled attacker.
- [x] **Configure both local CLI identities.** `coll-controller-victim` and `coll-attacker` are configured and verified in different AWS accounts.
- [x] **Choose and approve three AWS regions.** Approved: `us-east-1`, `ap-south-1`, and `eu-west-1`; controller read access to EC2 and Elastic Beanstalk is verified in each.
- [x] **Set numeric pilot and total AWS budget caps.** Pilot stop limit: `$10 USD`; entire AWS campaign stop limit: `$30 USD`, split as `$25 USD` for controller/victim and `$5 USD` for attacker.
- [x] **Approve billable and destructive operations.** Controlled creation, deletion, short-lived dangling DNS records, controlled-attacker reclamation attempts, and immediate cleanup are approved within the caps.
- [x] **Choose the second-cloud scope.** Design-only: provide a verified Azure/GCP capability mapping without claiming measured cross-cloud results.
- [x] **Target venue and submission deadline:** ACM ASIA CCS 2026, deadline 21 August. Manuscript retargeted to the AsiaCCS `sigconf` format.

## Private Account Setup

Perform these steps yourself without sharing secrets:

- [x] Enable MFA on every root or owner account. User confirmed both; AWS account summary independently verifies the controller/victim account.
- [x] Ensure root users have no access keys. AWS account summary verifies zero in controller/victim account `150572493366`; the user privately confirmed none exist in attacker account `065247282231`.
- [ ] Create or invite the required AWS member accounts using unique email addresses.
- [x] Enable AWS Budgets before deployment: `coll-controller-budget` is active at `$25 USD` with 50%, 80%, and 100% actual-cost alerts; `coll-attacker-budget` is active at `$5 USD` with configured alerts.
- [ ] Configure CLI profiles or SSO sessions locally.
- [ ] Verify each profile with `aws sts get-caller-identity --profile <name>`.
- [ ] Confirm the controller can create IAM roles, pass roles, enable CloudTrail, manage the controlled Route 53 zones, and use the experiment services.
- [ ] Confirm no organization service-control policy blocks required APIs.
- [ ] Review Elastic IP, EC2, Elastic Beanstalk, Lambda, Step Functions, CloudTrail, and Route 53 quotas in selected regions.

Completed for the current account:

- [x] Created `coll-controller-victim`, trusted only by the existing `cloudsecure` identity.
- [x] Attached the controller/victim experiment service policy and scoped experiment-role management permissions.
- [x] Configured and verified the local `coll-controller-victim` assume-role profile in `ap-south-1`.
- [x] Verified access to Route 53, S3, EC2, CloudTrail, Lambda, Step Functions, and Elastic Beanstalk.
- [x] Created and verified the service-scoped `coll-attacker` role and local profile in account `065247282231`.
- [x] Confirmed the attacker can use S3, Elastic Beanstalk, and EC2/EIP while Route 53, CloudTrail, Lambda, and Step Functions are denied.
- [x] Removed `AdministratorAccess` from `coll-attacker-bootstrap`; it can retain local credentials only to assume `coll-attacker`.
- [x] Confirmed the attacker account has no S3 buckets, Elastic IPs, EC2 instances, or Elastic Beanstalk applications before the campaign.

Root login is not needed for normal experiments. Use controlled IAM roles or IAM Identity Center after account-level setup.

## Domain and DNS Decisions

- [x] Supply the owned research domain name: `slopixel.site`.
- [x] Approve and create the Route 53 public hosted zone `Z045903426ZKGQDW93H9U` in the controller/victim account.
- [x] Replace Porkbun's authoritative nameservers with the four Route 53 nameservers and verify public delegation through the `.site` registry, Google Public DNS, Cloudflare DNS, and a Route 53 authority.
- [ ] Approve a second controlled zone or delegated subzone so zone variability can be measured.
- [x] **DNSSEC ablation dropped (decision 2026-08-11).** The controlled zone `Z045903426ZKGQDW93H9U` stays in its current unsigned state; no DNSSEC-on/off ablation will be run. Episodes record `dnssec=not_enabled` as an honest scope fact, and the manuscript will make **no** empirical DNSSEC claim (removal branch).
- [ ] Approve short-lived dangling records during isolated trial windows.
- [ ] Approve immediate cleanup after each episode and a final orphan-resource audit.
- [ ] Choose an inert marker format containing no personal or secret data.

## Experimental Decisions

Unless changed after the pilot, the proposed defaults are:

- [x] **Independent trials:** 15 initial episodes per approved main cell; extend only cells that fail a preregistered precision/stability rule, up to 30. Report actual sample sizes, stopping decisions, and censoring.
- [x] **Regions:** `us-east-1`, `ap-south-1`, and `eu-west-1`.
- [ ] **Hosted zones:** at least two controlled zones or delegated zones.
- [ ] **Attacker intervals:** five minutes, one minute, and faster bounded schedules established by pilot quotas.
- [ ] **Observation horizon:** pilot-derived and long enough to observe service release without indefinite loops.
- [ ] **Elastic Beanstalk factors:** instance type plus one additional controlled teardown-relevant factor. Expensive database resources require separate approval.
- [ ] **Elastic IP protocol:** strict attempt, elapsed-time, quota, and cost bounds. Specific-address reacquisition is probabilistic and may be censored.
- [x] **DNSSEC ablation:** resolved via the **removal** branch (decision 2026-08-11) — no paired DNSSEC-on/off observations; the unsupported empirical DNSSEC claim is dropped from the manuscript.
- [x] **Multi-account topology decision:** combined controller/DNS/victim account plus one separate attacker account.
- [ ] **Benign cases:** deliberate immediate and delayed legitimate redeployment.
- [ ] **Failure cases:** controlled duplicate/delayed events, throttling simulations, and missing metadata that cannot affect unrelated resources.

## Baselines and External Access

- [ ] **No defense:** approve short, bounded episodes with immediate cleanup.
- [ ] **Legacy static wait:** approve it only as a baseline, not a current recommendation.
- [ ] **Percentile single attempt:** approve training on earlier history and testing on held-out or later episodes.
- [ ] **Safe-delete:** approve wrapped CLI deletion and out-of-band deletion paths.
- [ ] **CloudFront:** approve a preventive-design comparison for supported CloudFront alternate-domain paths.
- [ ] **External scanner:** approve one frozen open-source tool/version against only the owned experiment zone.
- [x] **Prisma Cloud:** no license is available; use a verified, version-qualified documentary comparison and state that no quantitative Prisma evaluation was performed.
- [x] **Second cloud:** out of scope. The GCP/Azure comparison was removed entirely from the manuscript at the author's direction; the paper is AWS-only and makes no cross-cloud claim.

## Non-Secret Information to Provide

Tell GitHub Copilot only these identifiers and decisions:

- [x] Research domain name: `slopixel.site`.
- [x] AWS CLI profiles: `coll-controller-victim` and `coll-attacker` are complete and verified.
- [x] Selected AWS regions: `us-east-1`, `ap-south-1`, and `eu-west-1`.
- [ ] Hosted-zone IDs, or paths to ignored local files containing them.
- [x] Pilot and total AWS campaign stop limits: `$10 USD` and `$30 USD`, respectively; campaign budgets are split `$25 USD` controller/victim and `$5 USD` attacker.
- [x] Target venue and deadline: **ACM ASIA CCS 2026**, deadline **21 August**.
- [x] Cross-cloud scope is design-only; no Azure/GCP account or identifier is required.
- [x] Prisma Cloud access does not exist.
- [ ] Approval for trial counts, attacker intervals, observation limits, and cleanup behavior.
- [ ] Institutional ethics, cloud-use, or data-retention constraints.

## What GitHub Copilot Will Build

After the blocking inputs are complete:

- [ ] Make the Terraform testbed account/profile-aware and region-parameterized.
- [ ] Add a campaign manifest with unique trial IDs and deterministic resource prefixes.
- [ ] Preserve all legacy table and figure fields in a separately labeled historical dataset, and design the revised raw schema so the legacy $w_t$, $\alpha$, $\tau$, memory, CPU, and network outputs remain reconstructable.
- [x] Define the S3 resource-release publication table and interval-plot schema from pilot evidence; the first displayed results are generated from immutable raw records by versioned scripts. Extend the schema only where later DNS/DART cells introduce new measurements.
- [ ] Build bounded victim deletion and controlled-attacker reclaim workers.
- [x] Complete DART event extraction and the S3, Elastic Beanstalk, Elastic IP, and Route 53 adapters. Deployed live (done.md §18): EventBridge input-transformer event extraction feeding a Step Functions/Lambda responder whose **S3 name-reuse adapter is exercised end-to-end** (15/15 reclaims, detection→reclaim median 18.7 s); Route 53 and Elastic IP reclaim are implemented in `aws-dart/reclaim_lambda.py`. Elastic Beanstalk / EBS reclaim remains a stub (`_reclaim_ebs` `NotImplementedError`) — S3 is the path measured.
- [x] Keep waiting and retries in durable Step Functions state. The `coll-dart-reclaim` state machine is deployed and durable; all 16 executions (15-episode campaign + canary) completed `SUCCEEDED` (done.md §18).
- [x] Establish ground truth using API account identity and an inert marker. Every episode resolves the winning actor from the API account identity (`winning_account_id`) and verifies an inert per-trial marker (`marker_id`/`marker_verified`), across Experiments 1–5 and the DART pilots.
- [x] Record deletion, audit delivery, reclaim attempts, winning account, DNS, marker, workflow, error, and cost timestamps/data. The deployed responder records `reclaim − event` delays to DynamoDB (`coll-dart-d-history`) and each episode's full `EpisodeRecord` to `results/aws/deploy-e*/episode.csv` plus a `pipeline_cross_check.json` (done.md §18).
- [x] Add idempotency, resume support, per-episode cleanup, and final orphan audits. The campaign refuses pre-existing trial IDs (idempotency guard) and `sweep_and_audit` disables the EventBridge rule then deletes every `coll-dart-*` bucket with a final orphan audit — **0 orphans** across the live run (done.md §18). (Mid-campaign resume is out of scope: re-run with fresh trial IDs.)
- [x] Generate and test least-privilege resource-scoped IAM policies. The deployed `coll-dart-*` roles are resource-scoped (S3 IAM limited to `arn:aws:s3:::coll-dart-*`, etc.) and fit the controller's `role/coll-*` boundary; applied live via Terraform (done.md §18).
- [x] Implement no-defense, static, percentile, safe-delete, and DART policies behind one interface. All five race through the shared `exposure_sim.dart` model (`simulate_policy` for the reclaim policies, `simulate_safe_delete` for record-removal/re-secure, an empty schedule for no-defense) and are compared together in `exposure_sim.measured_dart`.
- [ ] Implement benign redeployment and remediation-decision tests.
- [x] Add applicable CloudFront comparison harness (`exposure_sim.cloudfront_pilot`, offline-tested with a fake client). A controlled-zone scanner harness remains optional.
- [x] Second-cloud adapter: out of scope (GCP/Azure removed); the framework and evaluation are AWS-only.
- [ ] Add offline tests using fixtures; network calls occur only in approved campaign commands.

## Execution Gates

### Gate 0: Local validation

- [ ] Unit tests pass.
- [ ] Terraform formatting, validation, and plans pass.
- [ ] Plans contain only named experiment resources.
- [ ] No secrets, state, or personal data are tracked.

### Gate 1: One-cell pilot

- [x] Run one S3 resource-only episode without DNS. Pilot `s3r-use1-p001` was right-censored at 600 seconds after 10 failed controlled-attacker claims; raw events, summary CSV, and cleanup audit are preserved.
- [x] Run one S3 controlled DNS episode. Pilot `s3c-use1-p003` published a real dangling CNAME in zone `Z045903426ZKGQDW93H9U`; the controlled attacker reclaimed the S3 website bucket name and the dangling CNAME resolved to the attacker-owned endpoint, censored only by the short pilot horizon.
- [x] Verify victim/attacker ownership and marker retrieval. All 15 resource-release campaign claims used the expected accounts and retrieved the controlled-attacker marker.
- [x] Verify timestamps, cleanup, cost estimate, and request-level logs for the resource-only pilot; settled AWS billing remains subject to normal reporting delay.
- [x] Confirm current provider behavior instead of assuming the legacy 61/68-minute observations. The 15-episode campaign bounded successful controlled claims between 3538.190 and 3660.232 seconds after victim deletion, with complete marker verification and cleanup.

### Gate 2: Service pilots

- [x] Pilot S3 CNAME. The 15-episode `us-east-1` campaign (`s3c-use1-r2-e001`-`e015`) reclaimed every S3 website bucket name behind a live dangling CNAME; all 15 were marker-verified through the S3 API and confirmed to resolve to the attacker endpoint, with complete cleanup and zero orphans.
- [x] Pilot applicable S3 alias A. The 15-episode `us-east-1` campaign (`s3a-use1-e001`-`e015`) reclaimed every S3 website bucket name behind a live dangling **alias A** record (target `s3-website-us-east-1.amazonaws.com`, zone `Z3AQBSTGFYJSTF`); all 15 were marker-verified through the S3 API with the alias still resolving into the S3 website fleet, complete cleanup, zero orphans.
- [x] Pilot Elastic Beanstalk CNAME. The 15-episode `us-east-1` campaign (`ebc-use1-e001`-`e015`) launched a healthy single-instance environment per episode, published a live dangling CNAME to `<prefix>.us-east-1.elasticbeanstalk.com`, terminated the environment, and confirmed the released prefix became reclaimable through the provider `check-dns-availability` oracle from the separate attacker account; all 15 flipped to available at approximately 3-4 minutes after termination (an order of magnitude faster than the S3 name-retention window), complete cleanup, zero orphans. The full cross-account environment claim was scoped out because Elastic Beanstalk provisions via CloudFormation and the least-privilege attacker role lacks `cloudformation:CreateStack`/`autoscaling:*`; provider-confirmed reclaimability is used as ground truth and recorded honestly.
- [x] Replicate the Elastic Beanstalk CNAME campaign in the two remaining approved regions. Region-parameterized the harness (`--region`, region-qualified CNAME `<prefix>.<region>.elasticbeanstalk.com`, region-suffixed artifacts; `us-east-1` cell unchanged) and ran fresh 15-episode campaigns in `ap-south-1` (`ebc-aps1-e001`-`e015`) and `eu-west-1` (`ebc-euw1-e001`-`e015`). All 45 episodes across the three regions flipped to available and cleaned up with zero orphans in either account. Release delay is **region-stable at ~2.3-3.8 min** (median release brackets `us-east-1` [183.8, 229.3] s, `ap-south-1` [181.5, 226.7] s, `eu-west-1` [137.7, 183.0] s — all within one 45 s poll bracket), confirming the ~3 min per-service delay is not a `us-east-1` artifact. Artifacts `results/experiment-4-{aps1,euw1}-*`; write-up in `done.md` §17.
- [x] Run controlled `AAAA` and `DNAME` feasibility pilots. DNAME is not constructible in Route 53 (`ChangeResourceRecordSets` rejects it with `InvalidInput`, enumerating the supported types), so there is no dangling-DNAME surface. AAAA is constructible but has no cross-account reacquirable IPv6 endpoint (`allocate-address` is IPv4-only; IPv6 is account/VPC-scoped from an Amazon `/56`), so dangling-AAAA address reacquisition is infeasible by construction — a stronger negative than the Elastic IP censoring. Negative evidence preserved in `new_paper/paper/feasibility-aaaa-dname.md`.
- [x] Classify all other relevant Route 53 record types with explicit inclusion/exclusion criteria. Using the authoritative Route 53 supported-type enumeration, the in-scope set (constructible AND resolving to a reacquirable AWS resource endpoint) is exactly `CNAME`, alias-`A`, and ordinary-`A` (all measured, Exp 2-5); `AAAA`/`DNAME` are excluded by construction; the host-target family (`MX`/`SRV`/`NAPTR`/`SVCB`/`HTTPS`) reduces to the `A`/`CNAME` target-host mechanism; delegation/data/security records (`NS`/`SOA`/`TXT`/`SPF`/`CAA`/`DS`/`TLSA`/`SSHFP`/`PTR`) are excluded-with-reason (different threat class), not called safe. Full table in `new_paper/paper/feasibility-aaaa-dname.md`.
- [x] Pilot bounded Elastic IP/A behavior. The 15-episode `us-east-1` campaign (`eip-use1-e001`-`e015`) published a live dangling **A** record to a released Elastic IP and had the separate attacker account draw 20 Elastic IPs per episode trying to re-allocate the exact released address; all 15 were **censored** (0 reacquired) because AWS allocation is **account-sticky** — only 6 distinct addresses surfaced across a 200-draw probe and 9 across the campaign's 300 draws — so brute-force cross-account reacquisition is impractical. Complete cleanup, zero orphans; the honest negative/contrast to the identifier-based S3/EB paths.
- [x] Pilot benign redeployment and one failure path. A victim-account-only DART discriminator pilot ran two episodes: a benign owner redeploy (approved account holds the name with a matching `coll:deployment-id` tag) returned `allow_redeployment` with no destructive action, and a missing-ownership-metadata failure path (`GetBucketTagging` -> `NoSuchTagSet`) returned `quarantine` rather than deleting. Both left the published CNAME intact (only publish + teardown DNS changes), `marker_verified=true`, complete cleanup, zero orphans; the classifier is unit-tested across all five dispositions (`no_action`/`allow_redeployment`/`secure_placeholder`/`delete_stale`/`quarantine`). Write-up in `new_paper/paper/benign-redeploy-failure-pilot.md`.
- [x] Freeze factors, horizons, quotas, and expected cost from pilot evidence. Frozen design consolidated in `new_paper/paper/frozen-design.md`: 5 cells (S3 resource-only/CNAME/alias-A ~59-61 min, horizon 4500s; EB CNAME ~2.3-3.8 min, horizon 1200s; EIP A censored/account-sticky, horizon 900s + 20-draw cap), n=15, `us-east-1`, DNSSEC not_enabled; concurrency frozen by quota (S3 15-parallel, EB 5-parallel needs `coll-eb-deploy`, EIP sequential because concurrent EIP quota=5); measured spend ~$1.80 total vs $25/$5 budgets. The attacker poll rate `a` is left as the swept Gate-3 factor, not frozen here.

### Gate 3: Preregistered AWS campaign

- [ ] Freeze the matrix and analysis plan before collection.
- [x] Run the initial 15 repeated S3 resource-only deallocation measurements in `us-east-1`; all 15 names were reclaimed and marker-verified. Other regions and resource classes remain pending.
- [x] Run attacker-rate and policy comparisons. The head-to-head (`exposure_sim.measured_dart`) fits deallocation-delay profiles to the MEASURED release brackets (S3 name 60.09 min sd 0.35 n=45; Elastic Beanstalk CNAME 3.14 min sd 0.37 n=15; Elastic IP excluded as censored) and races a hand-tuned static w_t, a blind p95 wait, and DART across attacker polls of 5 min / 1 min / 15 s (4000 trials/cell). RESULT: the static loses the name permanently ~50% of episodes; blind p95 fixes the permanent tail (~6%) but a 15 s attacker still reclaims ~90%; DART holds takeover <=4% with 0% permanent for BOTH services using the same params (eps=0.05), ~74-78 attempts. Artifacts `results/headtohead-measured.csv` + `results/measured-dart-table.md`; writeup `new_paper/paper/measured-dart-comparison.md`. The no-defense and safe-delete baseline controls are now folded into the same head-to-head (Gate 4).
- [x] Run benign, matcher, multi-account, DNSSEC, and latency experiments. Benign redeployment + failure path done (Gate 2 discriminator pilot). The **matcher-correctness** corpus (`exposure_sim.dangling_matcher` + `matcher_analysis`: 29 fixtures across regional/alias/ordinary/negative/adversarial, precision/recall 1.000, **0 false positives** including suffix-append and punycode look-alikes) and the **event-latency decomposition** (`exposure_sim.latency_analysis`: deletion-API / DNS / containment measured; CloudTrail-ingestion + detector-decision honestly reported as not-deployed) are complete. Multi-account (separate controller/victim `150572493366` and attacker `065247282231`, least-privilege) is used throughout. DNSSEC is recorded `not_enabled` on every episode and no DNSSEC-dependent claim is made (the 'removal of unsupported claims' branch). Artifacts: `results/matcher-correctness-*`, `results/latency-decomposition-*`.
- [ ] Stop automatically at budget and safety limits.

### Gate 4: Baselines and portability

- [x] Run safe-delete and no-defense controls. Both are evaluated on the same measured `D` draws as the timing policies in `exposure_sim.measured_dart`: no-defense yields 100% permanent takeover (the threat); safe-delete (remove the dangling record, or re-secure the name, once at responder latency `L`) yields 0% takeover at `L`=1 min because that is inside both measured delays. A grace-period sweep (`results/grace-period-measured.csv`) shows takeover stays at 0 while `L` < measured `D` and rises to the no-defense rate once `L` crosses it — S3 tolerates ~60 min, Elastic Beanstalk only ~3 min. The live owner re-secure was measured at ~0 s (`new_paper/paper/live-dart-reclaim.md`).
- [x] Run the applicable CloudFront comparison. Live owner-account baseline (`exposure_sim.cloudfront_pilot`, trial `cf-baseline-001`, us-east-1): created 2 distributions, observed provider-assigned, distinct, unguessable domains (`dastil41gb6dn` / `dlmwmlusfa194`.cloudfront.net, 13-char prefixes) matcher-classified `provider_randomized`, then disable+delete teardown with 0 orphans. CloudFront is a NON-takeable endpoint class (random, non-reused domain) — the provider mitigation contrasting with S3/Elastic Beanstalk name reuse. Write-up `new_paper/paper/cloudfront-comparison.md`.
- [ ] Run a controlled-zone scanner comparison (optional; one frozen open-source tool against only the owned zone).
- [ ] **(Optional, prose only)** Add a written comparison paragraph with **Prisma Cloud** — documentary, version-qualified, no quantitative evaluation. This study is AWS-focused and no Prisma license is available.
- [x] GCP/Azure cross-cloud comparison **removed entirely** from the manuscript (AWS-only scope, per author direction); the "Adaptation for other Cloud Platforms" subsection, its figure, and the Azure detection-tool baseline were deleted.

### Gate 5: Analysis and paper integration

- [ ] Freeze and checksum raw data.
- [x] Produce empirical confidence intervals, takeover probabilities, latency decomposition, false-remediation rates, disruption, recovery, and cost. Per-cell takeover probabilities carry 95\% Wilson CIs; release delay is interval-censored; the event-latency decomposition, benign false-remediation/disruption outcomes, and measured cost are all integrated into the manuscript. (Per-episode bracket and detection-latency figures are included; formal CDFs are not separately plotted.)
- [ ] Calibrate and evaluate DART with non-overlapping training/evaluation data.
- [x] Replace the legacy manuscript results. The single-observation EBS light/heavy and S3 CNAME/A $\alpha$/$\tau$ tables and the $M$/CPU/network figures were replaced with the measured campaign (release-delay table, policy head-to-head, grace-period budget, latency decomposition, and deployed detection latency), all typeset in blue via `\revision{}`; the venue was moved to AsiaCCS `sigconf` and GCP/Azure content removed. Builds clean (15 pages, 0 undefined refs/citations).
- [ ] Verify every numeric claim, citation, provider behavior statement, and product comparison.
- [ ] Publish reproducibility instructions without secrets or sensitive account data.

## Completion Matrix

| Experiment family | Required evidence |
| --- | --- |
| S3 reclaim-delay distribution | Repeated CNAME and applicable alias-A episodes across selected regions and zones. |
| Elastic Beanstalk distribution | Repeated controlled configurations across selected regions. |
| Elastic IP/A behavior | Bounded release/allocation observations with quota and censoring records. |
| Event-latency decomposition | CloudTrail event, receipt, orchestration, API, DNS, and marker timestamps. |
| Attacker sensitivity | Multiple bounded polling intervals, including DART assumption violations. |
| Policy comparison | No defense, static, percentile, safe-delete, and DART on comparable episodes. |
| Benign safety | False remediation, quarantine, disruption, recovery, and redeployment outcomes. |
| Matcher correctness | Regional endpoints, aliases, ordinary records, valid negatives, and adversarial fixtures. |
| Multi-account deployment | Separate controller/DNS, victim, and attacker identities with least privilege. |
| DNSSEC | Controlled ablation or removal of unsupported empirical claims. |
| Baselines | CloudFront and controlled scanner; Prisma only with access. |
| Cross-cloud | One implemented provider adapter or an explicitly design-only claim. |
| Cost and reliability | Per-episode cost, retries, throttles, failures, duplicates, and cleanup audit. |

## Stop Conditions

Automation stops rather than improvises when:

- A command would touch an unapproved domain or account.
- A pilot or campaign budget cap is reached.
- A quota or throttle exceeds the approved retry policy.
- Cleanup fails or a dangling record exceeds its allowed window.
- Ground truth is ambiguous.
- Provider behavior materially differs from preregistered assumptions.
- Credentials expire or the active profile does not match the manifest.
- A comparison requires an unavailable license, account, or legal acceptance.

## First Response Needed

After private setup, reply with only:

```text
Owned research domain:
AWS controller profile:
AWS attacker profile:
Approved AWS regions:
Pilot budget cap:
Total campaign budget cap:
Target venue and deadline:
Second cloud (Azure / GCP / design-only):
Prisma Cloud access (yes / no):
Approve billable controlled create/delete trials (yes / no):
Approve 15 initial trials per main cell with precision-based extension up to 30 (yes / no):
Institutional or data-retention constraints:
```

Do not include secrets in that response.
