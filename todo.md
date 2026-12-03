# Paper: to do

Status as of 2026-12-03. The guidance in `paper-extension/README.md` §6–7 applies throughout, except where it frames the work as a revision (see below).

**Framing (decided 2026-12-03):** this is a first-time submission to a journal, not a revision. Write the paper as an original manuscript. Don't mention any earlier venue, reviews, "revised", "new experiments" or "in response to". Present every gap as our own scope or limitation statement. There is no response letter. The reviewer codes (A1–A4, B1–B9) and E-numbers are internal tracking labels only and never appear in the paper.



## 3. Build the integrated manuscript

- [ ] Fix the definitions first: D_owner, D_cross, event/action latency, acquisition, Ready and content control.
- [ ] **Section 2.x:** add provider-side and open-source mitigations (E8 background and the E9 feature table), replacing the old 3.6.
- [ ] **Section 3:** two-delay model in 3.3, the deployed EB path in 3.2/3.4, and the containment/reconciliation branch.
- [ ] **Section 4:** extend the existing 4.4 protocol (don't add a second 4.4) and update 4.3.2 for E3.
- [ ] **Section 5:** insert results in this order:
  - [ ] 5.3.1: E3, cross-account release and content control
  - [ ] 5.6: E1, owner release windows
  - [ ] 5.7.1: E2, deployed restoration
  - [ ] 5.7.2: E6, latency decomposition (report n=18 with its intervals as the sample size; no "target of 30" wording)
  - [ ] 5.8: E4, live policy races (the primary evidence)
  - [ ] 5.9: E5, simulator consistency (secondary evidence)
  - [ ] 5.10: E7, post-takeover containment
  - [ ] 5.11: E8 namespace and the E9 tool comparison (sourced features plus analytical model; no measured head-to-head, no speed-up ratio)
- [ ] Label the 18.7 s figure as deletion-to-reclaim, not detection-to-reclaim.
- [ ] Move the old 5.8 and 5.9 into a new **Section 6, Discussion and limitations**. Recast the old 3.7 (multi-cloud) as portability discussion.
- [ ] Limitations must state, as our own scope: no measurement of real-world prevalence; no live timing comparison against existing tools; latency decomposition at n=18 per service; describe exactly which AWS reference implementation we compared against, without claiming it is the canonical one.
- [ ] Move the conclusion to **Section 7**.
- [ ] Apply the N11 edits: threat model (B4), S3 matcher keyed on error code (B8), AWS-only scope (B5).
- [ ] When moving text from `paper-extension/draft.tex`, strip revision framing: reviewer references, "where to insert" boxes, the reviewer-coverage table, and words like "new", "additional" or "revised" applied to experiments.
- [ ] Rewrite the abstract and contributions last (N12). Remove the post-takeover escalation, broad regional, Elastic IP owner-window and multi-cloud claims, and the "significant decrease" claim that rests on simulation alone.

## 4. Figures and tables

- [ ] Check `figs/e7_containment.pdf` against the corrected E7 rerun (the README still says no E7 figure exists).
- [ ] Build T8, the namespace scenario matrix. Leave unmeasured cells (HTTPS/CDN/proxy, global-namespace re-test) marked unmeasured.
- [ ] Build T9, the tool feature comparison, with source pins and dates.
- [ ] Check every figure and caption against the campaign findings, especially F4 (E6 latency).
- [ ] Every caption should state sample size, region, timing origin, units, censoring, and whether the data is measured or simulated.
- [ ] Number figures and tables once, then fix all cross-references.

## 6. Pre-submission gate

- [ ] Check every number against the selected campaign records. For E7, cite only the rerun; the historical campaign is superseded.
- [ ] Keep the 95% Wilson intervals; for example, 0/8 still has an upper bound of about 32.4%.
- [ ] Disclose exclusions and superseded trials (e.g. E4: 11 excluded canaries, 8 superseded trials).
- [ ] Anonymise (the paper stays anonymous): replace the test domain with `example-testbed.tld`, and scrub account IDs and the operator network's name from the paper and artifacts.
- [ ] Search the final text for leftover revision framing ("reviewer", "revised", "we will", "in response", A1–B9 labels).
- [ ] Build the full PDF and check cross-references and figure placement (no length limit for now).
- [ ] Do a final read for consistency between the abstract, contributions, results and limitations.
