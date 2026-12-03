# E1-E10 results: manuscript placement map

This README explains **where each revision experiment belongs in the paper,
what to insert, which diagram or table to use, and what the evidence permits
us to say**. E1-E10 means the revision identifiers in the
[proposal](../proposal.md), not the legacy artifact's experiment numbers.
E11 is out of scope.

## 1. Which paper and which numbering?

- **Placement baseline:** the [submitted paper](../asiaccs27cycle1-paper1348.pdf).
- **Existing extension text:** [draft.tex](draft.tex) and [draft.pdf](draft.pdf).
  These are working insertion material, not an already integrated manuscript.
- **Evidence index:** [revision results](../results/README.md). Campaign findings
  and selected trial records take precedence over stale planning paragraphs.
- **Numbering convention below:** "original" identifies a submitted-paper anchor;
  "proposed" identifies the recommended final structure. Renumber once after
  integration, rather than treating draft insertion numbers as final.

Important corrections to the working draft's placement suggestions:
the submitted paper already has **4.4 Measurement Protocol**;
**5.6 is S3 Owner Reclamation Timing**, and **5.7 is Adaptive vs Static Timing**.
Extend 4.4 rather than adding a second 4.4. Replace/reorganize 5.6-5.9 as below;
do not describe original 5.6 as the live policy-race section.

## 2. Paper-level placement diagram

Solid content below has evidence now; blocks marked **PENDING** are planned
destinations, not completed findings.

```mermaid
flowchart TD
    I["1 Introduction and threat model<br/>Evidence-bounded contributions"]
    R["2 Related work and mitigations<br/>E9 sourced comparison; E8 MEASURED"]
    F["3 Framework and two-delay model<br/>E1 owner eligibility; E2 deployed EB path"]
    M["4 Experimental design<br/>Protocols for E1-E10; actual scopes and exclusions"]
    A["5.1-5.5 Metrics and historical context<br/>E3 extends EB evidence; separate old and new datasets"]
    O["5.6 Owner release windows<br/>E1"]
    D["5.7 Deployed restoration and latency<br/>E2 + E6"]
    L["5.8 Live policy races<br/>E4: primary policy evidence"]
    S["5.9 Simulator consistency and extrapolation<br/>E5: secondary evidence"]
    C["5.10 Post-takeover containment<br/>E7 complete (corrected rerun)"]
    P["5.11 Provider and tool comparison<br/>E8 MEASURED; E9 sourced + analytical (model)"]
    V["5.12 Passive prevalence<br/>E10 PENDING"]
    Q["6 Discussion and limitations<br/>Original 5.8/5.9 material moves here"]
    Z["7 Conclusion<br/>Original Section 6 moves here"]
    I --> R --> F --> M --> A --> O --> D --> L --> S --> C --> P --> V --> Q --> Z
```

The proposed 5.10-5.12 are **reserved slots**. Keep placeholders in the working
draft only. If those experiments remain unrun, omit empty result subsections
from the submission, disclose the gaps in limitations, and narrow the
abstract/contributions accordingly.

## 3. Complete E1-E10 placement matrix

| Experiment and current status | Original-paper anchor / proposed destination | What to place and how | RQ / reviewer |
| --- | --- | --- | --- |
| **E1: owner release window.** Complete at reduced scope: 45 S3 trials across three regions + 10 EB trials in us-east-1. | Expand original **5.6** into proposed **5.6 Owner release windows**. Update the Section 3 timing model, 4.4 protocol and 5.1 metric definitions. | Separate S3 completion bounds from EB eligibility intervals. Insert service/region counts, first-attempt and eventual success, Wilson intervals, and a two-panel owner-window figure. | RQ1/RQ3; A3 |
| **E2: deployed EB reclaim.** Complete: 15/15 verified restorations in us-east-1. | Explain the deployed path in original **3.2/3.4**; protocol in **4.4**; results in proposed **5.7.1 Deployed EB restoration**. | Show real termination-event routing, bounded retry, creation acceptance, then verified Ready/isolation. Add milestone table/plot. Do not mix it with E3 content control or E4 races. | RQ1/RQ2; B2 |
| **E3: full EB content takeover.** Complete: 15/15 verified content-control trials in us-east-1. | Update original **4.3.2 Identification of Dangling EB Application** and **4.4**. Extend original **5.3 Elastic Beanstalk CNAME Release** with **5.3.1 Cross-account release and verified content control**. | State the marker-byte success criterion, show cross-account release brackets and time to first verified marker, and explicitly distinguish availability, creation acceptance and served content. | RQ1; B2 |
| **E4: live policy race.** Closed within scope: 10 cells, n=8 each; 80 reported trials. | Replace original **5.7 Adaptive vs Static Timing** policy argument with proposed **5.8 Live policy races**. Keep design in **4.4**. | Main 10-row policy/service table, Wilson intervals, takeover and horizon-relative permanent takeover, secured/no-release counts, exclusions, ownership-method correction. This is the primary policy comparison. | RQ2/RQ3; A2 |
| **E5: simulator validation.** Offline comparison complete for the final 10 E4 cells. | Move original **5.7** simulation material and simulation Tables **9-10** to proposed **5.9 Simulator consistency and extrapolation**; revise rather than blindly reuse old model outputs. | Place live-versus-predicted plot directly after E4, plus input provenance and sensitivity results. Label all simulations; separate consistency checks from extrapolation. | RQ3; A2/A3 |
| **E6: latency breakdown.** Complete at reduced scope: 18 valid trials/service, below the 30/service target. | Correct original **5.6** historical 18.7 s wording; new results in proposed **5.7.2 Latency decomposition**, before the live race. | Per-stage min/p50/p95/max with n and timing origin; separate first-action proxy, acquisition and verified Ready. Include correlation/clock limits and configuration-dependent EB polling. | RQ2; B7 |
| **E7: post-takeover containment.** Complete via the corrected rerun (15/15 takeover trials per service contained; 0/15 false containment on controls; independently recomputed from raw run evidence plus the defender's exported decisions). Disclose: only 6 of 8 canaries pass strict final-policy gating, and recurrence of attacker content on single resolvers (19/30 trials) is unexplained. The historical campaign's identical-looking numbers are non-confirmatory and superseded; cite only the rerun (`e7-use1-20261119-rerun-20261119T062528Z`). | Describe the containment/reconciliation branch in Section 3; results in proposed **5.10 Post-takeover containment**, sourced from the corrected rerun. | Verified initial external control, event vs sweep detection/action timing, containment success with Wilson intervals, and the false-containment table. State the limits: only `delete_record` measured for both services; S3 automatic containment used the corrected `CreateBucket`-probe positive-ownership signal, observed live across all 15 S3 trials, the retained canaries and the preserved debugging attempts; controls are the easy same-account redeploy class; one AWS probe vantage via Google/Cloudflare DoH; reused zone with `e7-` prefix. | RQ4; A4 |
| **E8: S3 account regional namespace.** Complete (0/15 cross-account recreations of a deleted namespaced name; native website endpoint served, direct custom-hostname CNAME not served, with a measured naming incompatibility). | New **2.x Provider-side and open-source mitigations**, with E9; reserve proposed **5.11.1 Namespace evaluation**. | Source-backed background plus the measured outcomes: 0/15 acquired (95% Wilson 0%-20.4%, one structural rule, one region and account pair, 10-minute window; not a permanence claim); website split by path (native endpoint served 3/3; direct CNAME custom hostname 404 NoSuchBucket 3/3; positive control served 3/3). Keep the scenario matrix with HTTPS/CDN/proxy and the global-namespace re-measurement labelled unmeasured. State the observed error codes are not AWS-documented here and that custom-hostname fetches had to come from an in-AWS prober because the operator network's web filter intercepts the test domain. | RQ5; A1/B9 |
| **E9: existing-tool comparison.** Phases A and B complete: sourced feature comparison re-pinned and claim-checked (AWS sample a37142a, Domain Protect 115438c); analytical timing model with tests in `results/e9/phase-b` (model output, not measured); no live competing-tool measurements. | Move/extend original **3.6 Comparative Analysis** into new **2.x**. Reserve proposed **5.11.2 Quantitative tool comparison**. | Feature matrix with pinned sources now. Distinguish documented capabilities, analytical timing assumptions and future measured detection/protection/cost comparisons. | RQ5; B1/B6, supports A1 |
| **E10: passive prevalence.** Not started. | Add read-only classification/ethics methodology under Section 4 if undertaken; reserve proposed **5.12 Passive prevalence**. | After collection: dataset denominator, dangling counts by service, weekly persistence, censoring and classifier limitations. No prevalence number or population claim now. | RQ6; B3 |

### Source of truth for each insertion

| ID | Evidence to cite while writing |
| --- | --- |
| E1 | [S3 findings](../results/e1/findings.md), [EB findings](../results/e1/eb-findings.md), [S3 table](../results/e1/s3-20261027-run02/table.md), [EB table](../results/e1/eb-20261027T064926Z/table.md) |
| E2 | [Findings](../results/e2/findings.md), [milestone table](../results/e2/eb-20261027T164400Z/table.md), [trial CSV](../results/e2/eb-20261027T164400Z/trials.csv) |
| E3 | [Completed-campaign findings](../results/e3/e3-use1-20261028/findings.md), [trial CSV](../results/e3/e3-use1-20261028/trials.csv). |
| E4 | [Final findings and accounting](../results/e4/e4-use1-20261028/findings.md), [summary](../results/e4/e4-use1-20261028/summary.json), [protocol](../results/e4/e4-use1-20261028/protocol.md) |
| E5 | [Findings](../results/e5/e5-use1-20261028/findings.md), [comparison CSV](../results/e5/e5-use1-20261028/comparisons.csv), [protocol](../results/e5/e5-use1-20261028/protocol.md) |
| E6 | [Stage tables and limitations](../results/e6/e6-use1-20261028/findings.md), [summary](../results/e6/e6-use1-20261028/summary.json) |
| E7 | [Findings and limits](../results/e7/e7-use1-20261119/findings.md), [trial CSV](../results/e7/e7-use1-20261119/trials.csv), [stage latencies](../results/e7/e7-use1-20261119/stage-latencies.json), [protocol and deviations](../results/e7/e7-use1-20261119/protocol.md) |
| E8 | [Findings](../results/e8/e8-use1-20261120T032214Z/findings.md), [protocol](../results/e8/e8-use1-20261120T032214Z/protocol.md), [trials.csv](../results/e8/e8-use1-20261120T032214Z/trials.csv), [website.csv](../results/e8/e8-use1-20261120T032214Z/website.csv), [summary](../results/e8/e8-use1-20261120T032214Z/summary.json) |
| E9 | [Pinned-source comparison and evaluation plan](../results/e9/comparison.md). Section 2 is claim-checked against E2/E7 and current upstream sources (Section 2.1 lists every change). |
| E10 | [Pending scope and ethics boundary](../results/e10/README.md), [planned design](../proposal.md#5-experimental-plan) |

## 4. How the evidence fits together

Arrows mean **interpretation or calibration inputs**, not that one experiment
proves another experiment's result.

```mermaid
flowchart LR
    E1["E1: owner eligibility bounds"] --> MODEL["Two-delay model"]
    E3["E3: cross-account brackets<br/>and verified marker"] --> MODEL
    E2["E2: deployed restoration<br/>workflow-start latency"] --> SIM["E5: empirical-input simulator"]
    MODEL --> SIM
    CAL["E4 frozen schedules<br/>and separate S3 calibration"] --> SIM
    LIVE["E4: held-out live outcomes"] --> CHECK["Compare predictions<br/>with live Wilson intervals"]
    SIM --> CHECK
    E6["E6: separate latency campaign"] --> EXPLAIN["Interpret responder stages<br/>not E5 input retrofitting"]
    E7["E7: containment complete (corrected rerun)"] -.-> LIMIT["Separate from preventive reclaim"]
    E8["E8: namespace MEASURED"] -.-> POSITION["Provider/tool positioning"]
    E9["E9: sourced features"] --> POSITION
    E10["E10: prevalence PENDING"] -.-> SCOPE["External relevance<br/>not policy effectiveness"]
```

Use the following distinction consistently in prose and captions:

```mermaid
flowchart TD
    T["Deletion request: t0"] --> EVENT["Event delivery and workflow"]
    EVENT --> ACTION["First reclaim task<br/>E6 timing proxy"]
    ACTION --> ELIG{"Owner eligible and<br/>name not held by another account?"}
    ELIG -->|Not yet eligible| WAIT["Bounded policy wait / retry"]
    WAIT --> ACTION
    ELIG -->|Yes| ACCEPT["Create accepted / name acquired"]
    ACCEPT --> READY["Verified Ready / isolation<br/>E2 and E6"]
    READY --> CONTENT["Served marker bytes<br/>separate E3 success criterion"]
    ELIG -->|Externally held, if verified| PENDING["Containment is separate<br/>E7 complete; reclaim cannot evict"]
```

The final branch is a conceptual future response, not a claim that deployed
containment has been evaluated. Failure to reclaim alone does not establish
external ownership.

## 5. Figure and table placement plan

These are **working exhibit labels**, not final paper figure/table numbers.
Link existing PDFs from the README; the Mermaid diagrams above render inline
on GitHub. Insert the PDFs into the manuscript at the destinations below.

| Exhibit | Placement | Contents and caption requirements | Available material |
| --- | --- | --- | --- |
| **F1 / T1: owner windows** | Proposed 5.6, after the E1 setup paragraph | S3 n=15/region and EB n=10; seconds from deletion request; distinguish completed-call bounds from exact eligibility. Include first-attempt versus eventual reclaim. | [Owner figure](figs/e1_owner.pdf), E1 tables linked above |
| **F2 / T2: EB content control** | Original 5.3 extension, after E3's success definition | Release intervals plus release-upper-bound/marker-time CDF; n=15, one region; content latency is not containment latency. | [Takeover figure](figs/e3_takeover.pdf), E3 trial CSV |
| **F3 / T3: deployed restoration** | Proposed 5.7.1, after the pipeline description | Workflow start, acquisition, workflow success and harness-observed Ready; n=15; identify each clock/endpoint. | [Restoration figure](figs/e2_restoration.pdf), E2 milestone table |
| **F4 / T4: latency stages** | Proposed 5.7.2, before policy interpretation | Stage distributions, n=18/service; first-action timestamp is a task-start proxy. Do not add independent stage medians as if they were one observed timeline. No Route 53 INSYNC stage on this unchanged-DNS path. | [Latency figure](figs/e6_latency.pdf), E6 stage tables; review the figure against these requirements before publication |
| **F5 / T5: live policy race** | Proposed 5.8, immediately after policy/setup paragraph | Two services x five policies; n=8/cell; takeover and permanent takeover with Wilson intervals; secured/no-release counts. Preserve S3's separate rows rather than hiding them in an aggregate row. | [Race figure](figs/e4_race.pdf), final E4 summary |
| **F6 / T6: simulation consistency** | Proposed 5.9, immediately after the E4 comparison | Live intervals versus predictions, 10 cells; state that 20 rate comparisons are not 20 independent tests. Show assumptions/sensitivities beside the plot. | [Consistency figure](figs/e5_validation.pdf), E5 comparison CSV |
| **F7 / T7: containment** | Reserved 5.10 | Timeline: verified initial control -> detection -> DNS action -> resolver stops serving marker; separate false-containment results. | Corrected rerun `e7-use1-20261119-rerun-20261119T062528Z`: [trials.csv](../results/e7/e7-use1-20261119-rerun-20261119T062528Z/trials.csv), [stage-latencies.json](../results/e7/e7-use1-20261119-rerun-20261119T062528Z/stage-latencies.json); no figure PDF generated yet |
| **T8: namespace scenarios** | Background in 2.x; measured outcomes in reserved 5.11.1 | Rows: namespaced buckets, legacy global names, hostname-named websites, EB CNAMEs. Columns: applicability, reuse test, website feasibility, evidence status. Do not fill unmeasured cells (HTTPS/CDN/proxy, global-namespace re-test) with expected outcomes. | [E8 findings and scenario matrix](../results/e8/e8-use1-20261120T032214Z/findings.md) |
| **T9: feature comparison** | New 2.x | Trigger, configured schedule, discovery, services, protective action, owner-window use, already-owned handling; source pin/date and "not established" labels. | E9 sourced comparison |
| **F8 / T10: tool timing and cost** | Reserved 5.11.2 | Separate analytical waiting-time models from measured detection/protection latency and cost. No speed-up ratio without comparable evidence. | **Quantitative E9 pending** |
| **F9 / T11: prevalence** | Reserved 5.12 | Weekly persistence plot and service-level counts/denominators; dataset provenance, missing observations, censoring and classification uncertainty. | **Pending E10** |

Existing figures were generated by [make_figures.py](make_figures.py) and are
already included in [draft.tex](draft.tex). They are working assets, not an
independent source of truth: verify captions, selections and values against the
campaign findings before publication. This map does not regenerate or certify
those figures.

## 6. What each results paragraph should say

Use the same order: **question -> actual setup/sample -> success definition ->
result with uncertainty -> interpretation -> limitation**.

- **E1:** 45/45 S3 first recreations succeeded; 10/10 EB owner reclaims
  eventually succeeded but 0/10 on the first attempt. Report interval-censored
  eligibility, not `D_owner = 0`, and do not imply three-region EB measurements.
- **E2:** 15/15 event-triggered EB restorations reached verified Ready/isolation.
  Acquisition median 189.223 s and harness-observed Ready median 314.693 s
  are different endpoints, not evidence of attacker-race superiority.
- **E3:** 15/15 verified attacker-marker responses through the authorized test
  hostname. This closes the content-demonstration gap, not containment. The
  historical CSV field `containment_latency_s` is time to marker here.
- **E4:** EB takeover counts are 8/8 for no defence/static/p95, 5/8 immediate,
  and 0/8 adaptive. Adaptive has **7 secured + 1 no-release**, not 8 successful
  reclaims. S3 has 0/8 takeover in every cell: passive cells have no release;
  immediate/adaptive secure 8/8. No measured adaptive advantage on S3.
  Report 80 selected trials, 11 excluded canaries and 8 superseded trials.
  Disclose stronger DNS+instance-IP ownership checks for the adaptive EB rerun
  versus acquisition-based inference in the other EB cells.
- **E5:** 20/20 predicted rates fall inside live 95% Wilson intervals across
  10 cells. Call this **interval consistency**, not equivalence, universal
  simulator validation, or two independent endpoints per cell.
- **E6:** first-action proxy medians are S3 7.55 s and EB 21.16 s; verified
  Ready medians are 33.08 s and 389.87 s. State n=18/service, task-start proxy,
  limited handler correlation, CloudTrail time granularity and the 240 s EB
  polling configuration. Acting before a separately measured release bound
  does not prove acquisition before a live attacker.
- **E7:** the corrected rerun (`e7-use1-20261119-rerun-20261119T062528Z`)
  found 15/15 verified takeover trials per service contained (95% Wilson
  79.6%-100%) and 0/15 legitimate-redeployment controls falsely contained
  (upper bound 20.4%, not a zero-risk claim), recomputed by an independent
  audit from raw run evidence and exported defender decisions with zero
  mismatches (the activation offset behind cessation seconds is the one
  disclosed non-event dependency). Do not state that all eight canaries passed
  under the final configuration: 6 of 8 do. Report the frozen total-relapse
  flag (5/30) and the per-resolver recurrence (19/30) separately, with the
  cause unexplained. Report event and sweep latencies separately,
  S3's ~3600-3650 s release as setup (not containment) time, and the limits
  in that campaign's findings. The historical campaign's identical-looking
  numbers are non-confirmatory (a cessation-vs-transport-failure conflation
  and an invalid S3 ownership signal) and must not be cited. **E8:**
  report the measured outcome only as scoped in its findings (0/15, one rule,
  10-minute window; website result by access path; HTTPS/CDN unmeasured).
  **E10:** describe questions and planned outputs only while pending. No
  prevalence estimate exists here.
- **E9:** sourced feature comparison plus an analytical timing model; no live
  head-to-head. Domain Protect has optional automated resource acquisition and
  a 10-minute production example; do not call it notify-only or present its
  24 h default as typical. Every scanner number is a model output under stated
  assumptions, not a measured benchmark; no speed-up ratio. The AWS sample's
  identity as the reviewer's intended reference remains unconfirmed.

For E1-E4 success proportions, retain the campaign's 95% Wilson intervals.
For example, 0/8 takeover still has an upper bound of about 32.4%; it is not
a guarantee of zero takeover probability.

## 7. Integration order and final checks

1. **Fix definitions first:** distinguish `D_owner`, `D_cross`, event/action
   latency, acquisition, Ready and content control. Owner eligibility is
   necessary, not sufficient for winning a race; API duration, polling and
   competing acquisition still matter.
2. **Update Sections 2-4:** E9/E8 positioning, implemented E2 path, two-delay
   model, and existing 4.4 protocol. Replace proposal targets with actual
   reported samples in completed-result descriptions, while disclosing deviations.
3. **Insert results in reading order:** E3 in the EB subsection; E1 -> E2/E6 ->
   E4 -> E5. Do not merge historical trials with revision trials.
4. **Reserve unfinished results:** E10 (and any live E9 head-to-head) stay visibly
   pending until their evidence exists. If omitted from the final evaluation,
   explain the resulting RQ/reviewer gaps rather than implying completion.
5. **Move discussion:** consolidate original 5.8 Critical Findings and
   5.9 Framework Limitations into proposed Section 6; move the conclusion to 7.
   Treat original 3.7 multi-cloud adaptation as portability discussion, not
   cross-provider validation.
6. **Rewrite abstract/contributions last:** anchor policy claims in live E4,
   simulator claims in E5 and latency claims in E6. Remove unsupported
   post-takeover, broad regional, Elastic IP owner-window and multi-cloud claims.
   Correct the historical 18.7 s label to deletion-to-reclaim, not detection-to-reclaim.
7. **Finish exhibits and references:** renumber once; update all text/table/figure
   references and the reviewer response. Caption every plot with sample,
   region, timing origin, units, censoring and measured/simulated status.
8. **Publication gate:** reconcile every number with selected campaign records,
   retain exclusions and cleanup provenance, sanitize identifying details,
   then build the integrated manuscript and inspect cross-references/float order.

**Boundary:** this README is a placement and writing guide. It does not modify
the submitted PDF, integrate the LaTeX draft, run experiments, or turn planned
experiments into completed evidence.
