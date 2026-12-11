# Concerns and items for review

Running log of decisions I need from you and judgment calls I made while editing `paper-new/main.tex`. Newest entries go at the top of each section. Settled items are deleted, not ticked.

## Judgment calls to review

### Batch 4 (2026-12-10): plain-language rewrite
`paper-new/main.tex` is now the rewrite; the tracked version is `main-tracked.tex`. Every number was carried over from the tracked version. Choices worth checking:
- **New order:** Introduction → Background (incl. the two waiting times and the threat model) → Related Work → Measuring the Race → Framework → Evaluation → Discussion and Limitations → Conclusion. 14 pages instead of 20 (accepted tracked version).
- **Dropped claims:**
  - "EB can only be taken over through CNAME records, not alias A records" (old attack procedure); we never tested it.
  - "No limit on the number of vulnerable resources an attacker can compromise" (old motivation).
  - The set notation ($L$, $R$, $e \in L \cap R$) of the old framework model, which nothing else used.
- **Experiment Details appendix removed (2026-12-11, at your request):** the accounts used by each experiment, the timing and concurrency rules, and the per-experiment list of excluded test runs are no longer in the paper. Section 4.1 now says only that test runs and runs that failed before the deletion were excluded and are kept in the artifacts. To fit 14 pages, the Ethics paragraph and the Limitations bullets (Reaction time, Live races, Containment, Namespace, Existing tools) were reworded more briefly; no caveat was dropped.
- **Abstract number fixed:** the abstract sent to the professor said the attacker won "5/8 with a fixed wait"; the race table shows 8/8 for both fixed waits (5/8 was immediate retries). The rewrite's abstract matches the table.
- **Introduction (2026-12-11):** your text, followed by a new Section 1.1 "Motivation and Contributions" (the usual defense and why it falls short, our question and answer, the contributions list and the roadmap, all taken from the earlier rewrite). The three-step list and Figure 1 moved out of the Introduction; Figure 1 now sits in Section 2.2. The Introduction's "reverse DNS lookup" discovery method is no longer mentioned anywhere (Section 2.2 mentions subdomain enumeration with OWASP Amass).
- **Removed tables:** the testbed subdomain list, the measurement matrix, the per-form S3 table, the EB-by-region table and the $D_\text{cross}$ mean/sd table. Their numbers are in the text or in the summary table (Table 3) and Figure 6.
- **Spelling:** "defense" (American) throughout; the tracked version mixed "defence" and "defense".
- **Latency:** the old text said S3 acquisition "median 8.20 s" while the table said 8.19; the rewrite uses 8.19, which matches `summary.json`.
- **Images:** the framework and dangling-S3 figures use the copies `framework.png` and `dangling-s3-bucket.png` (fixes the "danglimg" typo); Figure 1 uses `takeover-revised.png`, as in your Introduction text.
- **`new-paper.zip` is now out of date;** it holds the tracked version. Rebuild it from the rewrite before sending.

### Batch 3 (2026-12-03): remaining to-dos
- **Abstract:** its last three sentences are struck and replaced with measured results: S3 owner within 1.64 s (45/45); the EB races (0/8 adaptive vs 8/8 and 5/8); no S3 benefit; containment 30/30 with 0/15 false; the namespace finding. Please check that the tone and length suit the journal.
- **Contributions:** all three original bullets are struck, and six new ones are added, one per result section.
- **Threat model (B4):** a new paragraph in 1.1. The SSRF / internal-AWS-calls sentence is struck. Impacts are now stated as conditional on what trusts the hostname, citing Squarcina et al. [b9] and Borgolte et al. [b17] (certificates).
- **AWS-only scope (B5):** one sentence added in 1.1. Old 3.7 (multi-cloud) is struck in place. Its text is rewritten as **6.2 Portability**, and its figure moved there with a new caption marked "not evaluated". The figure image itself still shows Google Cloud and Azure DNS icons, which I think is fine now that the caption says what it is.
- **S3 identification (B8):**
  - The 404 logic in 4.3.3 is struck and replaced with an error-code check.
  - The response table is replaced: 200, 403 AccessDenied, 404 NoSuchKey, 404 NoSuchWebsiteConfiguration and 404 NoSuchBucket.
  - The screenshot caption now names NoSuchBucket.
  - I did **not** extend `matcher-correctness.csv`. That corpus tests the DNS-target matcher, not HTTP responses, and the paper does not report it.
- **Old 5.12 Critical Findings and 5.13 Framework Limitations are struck in full** and rewritten in blue as **6.1 Key Findings** and **6.3 Limitations**, rather than moved as black text, because most sentences needed changes anyway. Section 6 is new; the Conclusion is now Section 7 automatically.
- **Factual corrections to the original (submitted) text,** checked against the original campaign CSVs in `previous version/coll/new_paper/results/`:
  - **EB release ranges:** "184–229 s" etc. are the *median* release bracket, not the range of all trials. The us-east-1 brackets actually span 138–231 s. The text, Table 7's header, Figure 8's caption and Table 8's EB row now say "median".
  - **Elastic IP explanation:** "AWS hands addresses back / protected by how AWS assigns them" is a causal claim we never tested. It is softened to what we observed: 9 distinct addresses in 300 draws. The same change is made in the Conclusion.
  - **Regional claim:** "a property of the EB service (not of a single region)" is softened to three regions.
- **Corrections to my own earlier Section 4.4 text:**
  - **Accounts:** it said all later experiments "use the same two accounts". They don't. E1 and E2 used one account, and E3, E4 and E6–E8 a second account pair and a second test domain. The text now says so without naming either.
  - **Concurrency:** it said operations were sequential. E4 and E6 ran up to 4 trials concurrently, and the E7 S3 takeover trials started together.
  - **SDK retries:** "SDK retries disabled" is true only for the E1 S3 runner, so it is now limited to that.
- **Exclusions are now stated** for E1 (4 S3 canaries plus 1 setup failure; EB 1 canary plus 5 failed setup runs), E3 (1 canary), E6 (4 canaries, 2 of them from a smoke test) and E8 (2 canaries plus 4 superseded runs). E2, E4 and E7 already had theirs.
- **Anonymisation in the paper:**
  - `slopixel.site` → `example-testbed.tld`, shown as red → blue.
  - The two screenshots that showed the domain (EB error page, S3 NoSuchBucket page) have their grey redaction box extended in `paper-new/Images/` only; `paper/` keeps the originals.
  - The account footnote is kept, as it already shows masked IDs only.
- **Overclaims softened:** Novelty's "in near real time" and "substantial performance improvement".
- **Captions:** the original data captions now state region, measured/simulated status, timing origin and censoring. The two simulator tables say "measured" and "simulated" respectively.
