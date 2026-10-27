# Paper #1348 — Addressing the ASIA CCS '27 Reviews

**Paper:** Deallocation Timing-Aware Remediation of Dangling Resource Subdomain Takeover in AWS
**Outcome:** Review A — Weak reject (Knowledgeable) · Review B — Weak reject (Expert)

Part 1 lists every critique. Part 2 gives the fix for each, under the same ID.
Part 3 orders the work by priority.

---

## Part 1 — Critiques

### Reviewer A

| ID | Critique |
| --- | --- |
| **A1** | The paper does not discuss recent AWS mitigations that substantially overlap with the work: **S3 account regional namespaces** and **AWS's official dangling-DNS detection reference implementation**. It needs to say what our framework adds on top of them. |
| **A2** | The adaptive strategy (DART) is evaluated mainly in **simulation**, not live. |
| **A3** | The simulation does not account for the **original owner's ability to reclaim an S3 bucket immediately**, which our own live experiments show (Section 5.6). |
| **A4** | There is no experiment on how the framework **responds after an attacker has already taken over** a resource. |

### Reviewer B

| ID | Critique |
| --- | --- |
| **B1** | **Limited novelty** in both the threat model and the proposed solution compared with existing work. |
| **B2** | The **implementation is narrower than the proposed system**: the Elastic Beanstalk release delay was measured, but the EB reclaim path was never deployed or tested. |
| **B3** | **Limited assessment of real-world prevalence.** |
| **B4** | Section 1.1's escalation from hostname takeover to **SSRF / AWS infrastructure access** is unjustified. Taking over an EB hostname does not transfer the victim's IAM role. The paper must name the extra trust relationship or vulnerability that would be needed. |
| **B5** | The study is **AWS-only**. Section 3.7 (multi-cloud) only changes the DNS provider; the resources are still AWS ones. Either evaluate other clouds' resource-allocation behaviour or **explicitly limit the claims** to the evaluated AWS services. |
| **B6** | There is **no comparison with OWASP Domain Protect**, which already automates detection of dangling DNS for S3 and EB. The paper must say what we add beyond its detection and reclamation. |
| **B7** | **The latency report is incomplete.** The 18.7 s median is reported as *detection*-to-reclaim. The full **deletion-to-remediation** interval and the distribution of the event-delivery delay *E* (modelled in Section 3.3) are not reported. |
| **B8** | **The S3 identification procedure is wrong.** An HTTP 404 does not imply the bucket name is free. The bucket may exist without website hosting, or only the requested object may be missing. |
| **B9** | Discuss the implications of the **S3 account regional namespace** feature as a mitigation. Say in which scenarios bucket names stay vulnerable to cross-account reuse and in which they are protected. |

**Overlaps:** A1 and B9 (the S3 namespace); A1, B1 and B6 (novelty against existing tools); A2, A3 and B2 (how much of the defence is live versus simulated).

---

## Part 2 — Fixes (by critique ID)

### A1 — Recent AWS mitigations (S3 account regional namespaces, AWS reference implementation)

**What to do**
1. Add a subsection, *"2.x Provider-side mitigations"*, covering:
   - **S3 account regional namespaces.** Explain how the feature works and its scope (see **B9** for the full analysis and experiment).
   - **AWS's official dangling-DNS detection reference implementation.** Find the exact artifact the reviewer means (AWS samples or blog solution, Route 53 guidance) and describe it accurately:
     - what triggers it (a schedule or Config rules, or an event);
     - which record types and resource types it covers;
     - whether it only *detects* or also *remediates*.
2. Add a **comparison table** (shared with B1 and B6), with rows for this work, AWS's reference implementation, OWASP Domain Protect, the Azure script, TrendMicro, Prisma Cloud and Frieß et al. Suggested columns:
   - trigger (event-driven or scheduled scan);
   - time from deletion to detection;
   - whether it remediates automatically;
   - whether it uses the owner-only reclaim window;
   - whether it accounts for release timing;
   - whether it handles an already-hijacked resource;
   - services covered.
3. State our contribution as the delta. The likely candidates (keep only those the new results support):
   - event-driven reaction within seconds rather than a scheduled scan;
   - measured per-service cross-account release windows;
   - exploiting the owner-privileged window to reclaim before any other account can;
   - verified containment after takeover (A4).

**Effort:** low to medium (writing). **Must do.**

---

### A2 — DART evaluated mainly in simulation

**What to do**
1. **Run a live head-to-head race.** The paper says a live comparison would need one 60-minute S3 window per policy. Those windows can run **in parallel**: 15 episodes × {no defence, static, safe-delete, DART} as concurrent buckets in the two-account testbed takes about 1–2 h of wall-clock time and costs very little (S3 create and delete is free).
   - The attacker polls every 15 s, as in the simulation.
   - Use the deployed Step Functions/Lambda pipeline (`framework/`) for the defender, not the harness.
   - Report the takeover and permanent-takeover rate per policy with Wilson CIs.
2. **Run the same race on Elastic Beanstalk** (D ≈ 3 min, so it is quick). This depends on B2.
3. **Validate the simulator.** Show that the outcomes it predicts fall inside the live CIs (live vs. simulated columns side by side). The simulation then serves as a calibrated extrapolation (other attacker rates, ε, a_min) rather than the only evidence.
4. Rename Tables 9–10 clearly as "simulated", and add a "live" table.

**Effort:** medium. **Must do.** This is the most common reason the paper reads as weak.

---

### A3 — The simulation ignores the owner's immediate S3 reclaim

**Status (16 October 2026): offline correction completed; expanded live evidence
pending.** The original `simulate_policy` and `simulate_episode` made the owner
wait for the same cross-account release delay as the attacker. They now use
separate owner/cross-account eligibility and event/action latency, and cannot
evict an attacker by reclaim. The immediate-owner baseline and regenerated
outputs are in the artifact. Four existing S3 sidecars show first-attempt
success; their attempt-start offsets are not completed-call release bounds.

**Update (27 October 2026): S3 expansion complete.** The
[new E1 campaign](results/e1/findings.md) records 45 confirmatory owner trials,
15 per region in three regions, all first-attempt successes. Completed-call
spans support left-censored bounds, not exact-zero D_owner. Four canaries and
one HTTP 500 setup failure are disclosed separately; cleanup is verified.
**E1 final update (27 October 2026):** the approved reduced EB campaign also
completed, with 10/10 verified reclaims in us-east-1 and no first-attempt
acceptance. Median request-to-acceptance was 132.726 s; maximum was 198.657 s.
All EB observations are interval-censored, with one successful canary and five
earlier invalid/runner-error canaries excluded. Analysis and independent
scoped cleanup audit are complete; regional service storage/logs are retained.
See [EB findings](results/e1/eb-findings.md). E1 is complete at 55 valid trials
in four cells. This does not close live policy evaluation or all of A3/B2.

Under the immediate-owner approximation and assumed E=1 minute, immediate
reclaim and owner-aware DART both give **0% simulated takeover for S3** with
one attempt. The old static and blind-p95 waits are legacy comparators only,
and these results establish no adaptive advantage on S3.

**What to do**
1. **Model two delays.** Split `D` into `D_owner` (when the original owner can re-create the name) and `D_cross` (when another account can).
   - Completed: with `w` measured from event/action readiness, eligibility is
     `E + w >= D_owner`, provided no attacker has already acquired the name.
   - Attacker attempts keep succeeding at `t >= D_cross`.
   - Completed as an explicit approximation: S3 `D_owner=0`, informed by four
     first-attempt successes, not a measured delay distribution.
2. **Add an "immediate owner reclaim" policy** to Tables 9 and 10. For S3 it will win. Report this honestly; it is a finding, not a weakness: *the owner-privileged window makes S3 trivially defensible if you react within an hour*.
3. **Measure `D_owner` for Elastic Beanstalk.** This experiment decides where DART is needed: can the original account re-create the same CNAME prefix immediately after `TerminateEnvironment`? It needs B2.
   - If **EB has no owner privilege** (`D_owner ≈ D_cross ≈ 3 min`), evaluate
     whether adaptive retry improves live outcomes. The corrected simulator
     reports this only as an assumed scenario, not proof of EB owner behavior.
   - If **EB does have owner privilege**, DART is unnecessary for both services. Pivot the paper's main contribution to:
     - measuring the owner-privileged window across services and regions;
     - an event-driven responder that exploits that window;
     - post-takeover containment (A4).

     DART then becomes a fallback for services or regions where no owner privilege has been observed yet.
4. **Increase the S3 owner-reclaim sample** from n=4 to ≥15, ideally across 2–3 regions. Report the distribution of `D_owner`.
   - Completed for S3: 15 per region across three regions, with observed
     completion distributions and per-trial conservative eligibility bounds.
5. In the response letter, quote the reviewer's question and point to the new two-delay model and table.

**Effort:** medium (code change and re-run are small; the EB owner experiment needs B2). **Must do.**

---

### A4 — No post-takeover response experiment

The current design quarantines on `OWNED_EXTERNALLY` and **leaves the DNS record untouched**, and nothing in the paper tests this. Section 3.6 also claims the framework "can identify hijacked subdomains", which is unsupported.

**What to do**
1. **Add an explicit containment action** for `OWNED_EXTERNALLY`, configurable by policy:
   - (a) delete the dangling record; or
   - (b) re-point it with an UPSERT to an organisation-owned placeholder.

   Keep "notify-only" as the conservative default, and justify the choice with availability concerns.
2. **Experiment (n=15, S3; EB if B2 is done).**
   1. The victim deletes the bucket with the framework disabled.
   2. The attacker reclaims it after `D_cross` and serves a marker.
   3. Re-enable the framework, or trigger a sweep.
   4. Measure:
      - time to detect `OWNED_EXTERNALLY`;
      - time until the Route 53 change is `INSYNC`;
      - time until a public resolver stops returning the attacker's marker (report the effect of record TTL);
      - false-containment rate when the bucket was recreated by a *legitimate* account (re-use `benign-redeploy-*`).
3. **Add a periodic reconciliation sweep** (a scheduled EventBridge rule): Route 53 records → backing resource → owner check. This covers takeovers of records that were already dangling **before** the framework was deployed, which an event-driven trigger cannot see. Report its cost.
4. Either support the Section 3.6 "hijacked subdomain" claim with this experiment or delete it.

**Effort:** medium. **Must do** (the reviewer asked for it explicitly).

---

### B1 — Limited novelty

**What to do**
1. Rewrite the contribution list as **specific, falsifiable claims** backed by new results, for example:
   1. The first controlled measurement of **owner-versus-cross-account release windows** per AWS service and region.
   2. An **event-driven responder** that exploits the owner-privileged window, cutting exposure from a scheduled-scan interval (hours) to about 20 s, measured end to end.
   3. **Verified post-takeover containment** (A4).
   4. Live head-to-head evidence on when timing-aware retry is needed and when it isn't (A2, A3).
2. Add the comparison table from A1 and B6.
3. Place the work against Frieß et al. (NSDI '24), Zhang et al. (2023), Squarcina et al. (USENIX Sec '21), Liu et al. (CCS '16), Pauley et al. (S&P '22) and Alowaisheq et al. (CCS '20). Say what each measured and what we measure that they did not, namely the timing of the provider's release and the owner-privileged window.
4. Drop or tone down generic contributions such as "we conduct an attack from the attacker's perspective".
5. Expand the reference list. There are 14 now; aim for about 30 including recent dangling-DNS, cloud-IP-reuse and CSPM work.

**Effort:** medium (writing). **Must do.**

---

### B2 — EB reclaim path specified but not deployed

**E2 status (28 October 2026): completed.** The deployed event-driven EB
restoration path achieved 15/15 verified reclaims in us-east-1 (95% Wilson CI
79.6%-100%). Deletion-request-to-acquisition median/p95:
189.223/207.098 s; harness-observed verified Ready: 314.693/350.691 s.
One successful canary is excluded, two earlier failed canary campaigns are
preserved, and final controller teardown/independent cleanup audit passed.
See [E2 findings](results/e2/findings.md). This completes the deployed
restoration portion below; E3's marker-content demonstration, E4's attacker
race, and manuscript integration remain outstanding.

**What to do (pick one)**
- **Preferred: implement and evaluate it.**
  - Add an EB path to `framework/reclaim_lambda.py`: on `TerminateEnvironment`, call `CreateEnvironment` with the same `CNAMEPrefix`, using a minimal placeholder (single instance, smallest instance type, static "reserved" page), or `CheckDNSAvailability` followed by create.
  - Add the needed IAM permissions to `main.tf` (EB plus the CloudFormation, Auto Scaling and EC2 permissions EB uses).
  - Run n=15 in us-east-1, plus ap-south-1 and eu-west-1 if the budget allows. Report `D_owner`, deletion-to-reclaim latency, and a live race against the attacker.
  - Also give the attacker account the permissions it lacked, so EB shows **full content takeover** (marker served via the subdomain) and not just "the name is available". This closes the caveat in Section 5.3 and Table 6.
- **Fallback: narrow the claims.** Remove EB from the framework claims in the abstract, Sections 1 and 3, and Figure 2. Keep EB only as a measurement result. This weakens the paper; avoid it if at all possible.

**Effort:** medium to high (EB environments take minutes and cost EC2 time, roughly a few dollars in total). **Strongly recommended.** It also unblocks A2, A3 and A4 for EB.

---

### B3 — Limited real-world prevalence

**What to do**
1. **Run an ethical, passive prevalence study.**
   - **Source:** public DNS datasets (OpenINTEL, Rapid7 FDNS / Project Sonar archives, Certificate Transparency names, Tranco top-1M subdomains) for CNAMEs to `*.elasticbeanstalk.com` and `*.s3-website*.amazonaws.com`, and for S3 alias names.
   - **Classification with read-only probes:**
     - EB: NXDOMAIN on the EB name, or `elasticbeanstalk check-dns-availability` returning *Available* (this is read-only and creates nothing).
     - S3: an HTTP error body with `Code: NoSuchBucket` (see B8). This is the correct test.
   - **Never create** any resource under a third-party name. Report aggregate counts, how they are distributed across organisations, and how long they stay dangling (re-scan over 2–4 weeks).
   - **Responsible disclosure:** notify affected owners. Update the ethics appendix and obtain IRB / ethics-board sign-off if your institution requires it.
2. Combining dangling-record lifetime with our measured `D_cross` gives the share of the dangling records seen *in the wild* that our framework would have prevented. This directly links prevalence to the contribution.
3. **If time is short:** cite the prevalence numbers from Zhang et al., Frieß et al. and Squarcina et al., and explicitly scope the paper as a defence and measurement study rather than a prevalence study.

**Effort:** high (option 1) or low (option 3). **Recommended:** at least a small (1 to 2 week) passive scan.

---

### B4 — Unjustified SSRF / AWS-infrastructure escalation claim (Section 1.1)

**What to do**
1. **Delete** the sentence about making internal calls via the authenticated EB application and performing SSRF. The reviewer is right: reclaiming the CNAME does not give the attacker the victim's instance profile, IAM role or VPC.
2. Replace it with impacts that are actually supported, each with the extra precondition it needs:
   - **Same-site / parent-domain cookies:** cookies scoped to `.example.com` are sent to the attacker's host (cite Squarcina et al.).
   - **OAuth / OIDC redirect-URI allow-lists** containing the subdomain: authorization codes or tokens leak.
   - **CORS / CSP / postMessage allow-lists** that trust `*.example.com`.
   - **Machine clients** (webhooks, mobile apps, internal services) that send credentials or API keys to the hostname. This is the precise trust relationship under which "access to internal resources" becomes possible; state it as conditional.
   - **Email / SPF / domain-validated TLS certificate issuance** for the subdomain (cite Borgolte et al.).
3. Phrase the whole paragraph as "*if* X trusts the hostname, *then* Y", and say explicitly that the takeover does not cross into the victim's AWS control plane.

**Effort:** low. **Must do.**

---

### B5 — AWS-only; multi-cloud claim not demonstrated

**What to do**
1. **Required: scope the claims.**
   - Title, abstract and introduction: say the framework and measurements cover AWS S3, Elastic Beanstalk and Elastic IP.
   - Rewrite Section 3.7 as *"Discussion: portability"*. Say plainly that only the DNS lookup is provider-neutral, and that the timing model needs each provider's release behaviour to be measured.
   - Remove the multi-cloud contribution wording and shrink Figure 3, or move it to an appendix.
2. **Optional (stronger): a small cross-provider pilot.** n=5–15 on one or two name-based resources from another provider, for example:
   - an Azure storage account name or Azure App Service (`*.azurewebsites.net`);
   - a GCP Cloud Storage bucket name.

   Measure owner and cross-account release delay with the same two-account harness, to show the method transfers even if the numbers differ.

**Effort:** low (option 1) or medium (option 2). **Option 1 must be done; option 2 is a nice-to-have.**

---

### B6 — Missing comparison with OWASP Domain Protect

**What to do**
1. Read the current Domain Protect docs and code, and describe it accurately (check the details):
   - it scans Route 53 (and other DNS providers) across an AWS Organization on a schedule;
   - it detects dangling CNAMEs and aliases to S3, EB, CloudFront and others;
   - it has an optional automated "takeover" mode that holds vulnerable resources;
   - it sends notifications.
2. **Ideally, compare them experimentally:**
   - deploy Domain Protect in the same testbed;
   - run the same S3 (and EB) deletion episodes;
   - measure deletion-to-detection and deletion-to-reclaim for both tools, plus cost per month.

   For EB (D ≈ 3 min), a scheduled scanner with a scan interval longer than D_cross loses the race, while the event-driven responder (about 20 s) wins. That is a concrete, measured differentiator.
3. If an experiment is not feasible, give an analytical comparison: exposure window ≈ scan interval versus our measured E plus action time, evaluated against the measured `D_cross` per service.
4. Add Domain Protect to the comparison table (A1).

**Effort:** low (analytical) or medium (experimental). **Must do at least the analytical version.**

---

### B7 — Latency report is incomplete (deletion → remediation, distribution of E)

**What the artifact shows:** in `results/aws/deploy-e*/events.jsonl` the 18.7 s is measured from the harness's `DeleteBucket` call (`t0`) to `HeadBucket` returning *exists*. It is therefore already **deletion-to-reclaim**; the paper mislabels it as "detection-to-reclamation". However, `event_ingestion_latency_s` is empty, so the breakdown, including *E*, is missing.

**What to do**
1. Fix the wording in Section 5.6, the README and `dart-deploy-table.md`: 18.7 s is deletion-to-reclaim.
2. **Instrument every stage** and re-run with n ≥ 30, adding EB once B2 is done. Record:
   - `t_delete`: the `DeleteBucket` / `TerminateEnvironment` API return (harness);
   - `t0`: CloudTrail `eventTime`;
   - `t_eb`: EventBridge delivery (Step Functions execution `startDate`);
   - `t_lambda`: when the Lambda handler starts;
   - `t_reclaim`: the reclaim API returns success;
   - `t_dns`: the Route 53 change is `INSYNC` (when remediation touches DNS).
3. Report a **stacked or decomposition table and a CDF / box plot** of *E* = `t_eb − t0` and of total deletion-to-remediation latency (min, p50, p95, max).
4. Compare the p95 total against `D_cross` per service to give the **safety margin** (the logic is already in `latency-decomposition-table.md`; extend it with real *E*).

**Effort:** low to medium. **Must do.**

---

### B8 — "404 ⇒ name available" is wrong for S3

**What to do**
1. Change the identification procedure and Table 4 to key on the **S3 error code in the response body**, not the HTTP status:

   | Response | Meaning |
   | --- | --- |
   | `404` + `Code: NoSuchBucket` | The bucket does not exist. The name is possibly reclaimable (dangling). |
   | `404` + `Code: NoSuchWebsiteConfiguration` | The bucket exists but has no website hosting. **Not** takeable. |
   | `404` + `Code: NoSuchKey` | The bucket exists; only the object is missing. **Not** takeable. |
   | `403` `AccessDenied` | The bucket exists (private, or no read permission). Not takeable. |
   | `200` | Live content. |

2. Note that `NoSuchBucket` alone does not mean the name is free to *other* accounts during the ~60 min hold. Distinguish **dangling** from **reclaimable now**.
3. Add these cases to the matcher-correctness corpus (`results/matcher-correctness.csv`, currently 29 fixtures). Re-report precision and recall.
4. Update Figure 5's caption to show the `NoSuchBucket` code.

**Effort:** low. **Must do.**

---

### B9 — Implications of S3 account regional namespaces

**What to do**
1. Read the AWS announcement the reviewer cites and the S3 documentation. Describe the feature precisely: the bucket naming format or suffix, opt-in or default, and which regions and APIs support it.
2. **Run an experiment** (cheap, quick):
   - create a bucket in the account regional namespace, delete it, and attempt a cross-account re-create (n=15) → expect 0/15;
   - check whether such a bucket can serve **static website hosting under a custom hostname** (CNAME / alias to the S3 website endpoint, which traditionally requires *bucket name = hostname*).
3. Add a **scenario matrix** to the paper:

   | Scenario | Cross-account reuse? |
   | --- | --- |
   | New bucket in the account regional namespace | Protected *(confirm by experiment)* |
   | Existing / legacy global-namespace buckets | Vulnerable |
   | Global-namespace buckets created by tooling or templates that don't opt in | Vulnerable |
   | Static website named after a hostname (`sub.example.com`) | Depends on whether namespaced buckets support this. If not, the most takeover-prone configuration cannot use the mitigation. |
   | Other services (EB CNAME, etc.) | Not covered by the feature |

4. Use the result to restate the motivation: the residual risk covers existing buckets plus any configuration the namespace cannot express. Our framework also covers EB, which the S3 feature does not touch.

**Effort:** low. **Must do.** Both reviewers raised it.

---

## Part 3 — Priority plan

| Priority | IDs | Work | Type |
| --- | --- | --- | --- |
| **P0 — blocking** | A3 | Two-delay model (`D_owner`, `D_cross`), immediate-owner policy, S3 owner n≥15 | Code + experiment |
| P0 | A1, B9 | S3 regional-namespace section + scenario matrix + reclaim experiment | Writing + experiment |
| P0 | B7 | Fix the "detection" wording; instrument *E* and report its distribution | Experiment |
| P0 | B4, B8 | Remove the SSRF claim; fix the S3 404 logic and Table 4 | Writing |
| P0 | B1, B6 | Comparison table (Domain Protect, AWS reference implementation, others); sharper contributions | Writing |
| **P1 — strong** | B2 | Implement and run the EB reclaim path; measure EB `D_owner`; full EB content takeover | Code + experiment |
| P1 | A2 | Live parallel head-to-head (S3, then EB); validate the simulator | Experiment |
| P1 | A4 | Containment action + post-takeover experiment + reconciliation sweep | Code + experiment |
| P1 | B5 | Scope claims to AWS; turn Section 3.7 into a discussion | Writing |
| **P2 — nice** | B3 | Passive prevalence scan with disclosure | Measurement |
| P2 | B5 | Cross-provider pilot (Azure / GCP) | Experiment |
| P2 | B6 | Domain Protect deployed head-to-head | Experiment |

**Suggested order:** do the EB owner-reclaim measurement (needed for A3 and B2) first. Its result decides how the paper is framed: whether DART is the headline or the owner-window responder is.

---

## Part 4 — Issues not raised by reviewers but worth fixing before resubmission

1. **Double-blind leak.** Section 4.1 names the test domain `slopixel.site`. The public repo `github.com/Slo-Pix/Subdomain-Takeover-in-AWS` matches it, so the authors are easy to identify despite the anonymous.4open.science link. Replace the domain with `example-testbed.tld` in the paper and in the anonymised artifact.
2. **Overclaims.** Remove or support each of these:
   - "detects every deleted resource" (Section 3.6);
   - "can identify hijacked subdomains" (Section 3.6, see A4);
   - "significant decrease in attack success rates" from a *deployed* framework (abstract; the decrease is simulated, see A2).
3. **Footnote 28** says the real account IDs "are recorded in our artifacts". Make sure the anonymised artifact does not contain them.
4. **The `dart.py` module docstring** still says its delays are "ILLUSTRATIVE (calibrated to the static-wait baseline), not measured AWS ground truth". Update it once the measured two-delay model replaces the old one, so the artifact reviewers don't flag it.
