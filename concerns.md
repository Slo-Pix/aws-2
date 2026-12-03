# Concerns and items for review

Running log of decisions I need from you, judgment calls I made while editing `paper-new/main.tex`, and known problems. Newest entries go at the top of each section. Settled items are deleted, not ticked.

## Decisions needed from you

- [ ] **Commit?** Uncommitted:
  - `paper-new/`, `todo.md` and this file;
  - the E6 correction in `results/e6/` (new `correct_acquisition.py` and `trials.pre-correction.csv`; regenerated `trials.csv`, `summary.json` and `findings.md`; one-line path fix in `analyze.py`);
  - the regenerated `results/e9/phase-b/` (table and summary);
  - `paper-extension/` (figure-script fix, regenerated `figs/`, E6 numbers in `draft.tex`, rebuilt `draft.pdf`).

## Judgment calls to review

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

### Editing convention
- Removed text is **red with a strikethrough**, not just red, so that it can't be mistaken for kept text. Changing the `\removed` macro in the preamble switches this everywhere.
- Layout-only fixes are not coloured: long URLs and error codes allowed to wrap, the slightly smaller font in Table 4, `\emergencystretch`, and `\sloppy` around struck paragraphs, which can't hyphenate.
- Struck sections, figures and tables keep their numbers (for example "3.7 ~~Comparative Analysis~~" and struck Table 14), so all numbers shift once the struck material is deleted. Cross-references are all `\ref`, so they will follow.
- Where struck and added text meet without a space (for example "~~accounts~~our"), the final text reads correctly once the struck part is deleted.

### Content I removed or relabelled (batch 2)
- **Old Table 9 (policy head-to-head) and its claims are struck.** The simulator assumed the owner must wait for D_cross, but the E1 owner measurements show the S3 owner can re-create within 1.64 s. The live races (5.8) and the corrected simulator check (5.9) replace it. Please confirm you agree with dropping it rather than re-running the simulation.
- **Old Table 10 (grace period) is kept, relabelled "safe-delete" only.** Its "re-secure" part would be wrong for EB. I re-checked its 17% and 15% cells against `grace-period-measured.csv`; the simulation was not re-run.
- **The original 4 S3 owner trials are struck** and replaced by the 45-trial E1 result.

### Wording that relies on weaker sources
- **"with 15 deletions issued concurrently" (Section 5.6) and "which may have slowed event delivery" (5.7.2).** These come from the old results README, not from raw data I checked. The raw records do confirm that 18.7 s is measured from the deletion.
- **"the network we worked from intercepted plain HTTP requests" (5.11.1).** This names no network, but check that it is acceptable for anonymity.
- **Permissions table (Table 3):** the new rows come from the current Terraform. I assumed the code at HEAD matches what was deployed. The EB row says only "Separate reviewed policy".
- **5.9 simplifies the S3 simulator inputs** as "calibration runs". E5 actually used five excluded E4 canaries plus the calibration.
- **"Each call took about 250 ms" (cost section)** is original text with no source I could find; 6.3 now says that costs are estimates.

### Presentation choices
- **Figures:** three new ones (E1, E3, E5); E2, E4, E6 and E7 are tables only. The E6 stacked-median figure was dropped.
- **The E3 release distribution is bimodal** (125–145 s and 185–206 s). The text reports the mean and median only.
- **Image filenames** `takeover-revised.png` and `revised-framework.png` contain "revised". They are invisible in the PDF but visible if the LaTeX source is submitted. They can be renamed at the accept-changes step.
- **Section 4.1 is still titled "Simulation Setup"**, although it describes the deployment. It is unchanged original wording.

## Known problems still in the paper

- A 1.5 pt vertical overflow on the last page, where the references split across columns. It isn't visible.
- 22 pages with all the struck text included; the accepted version will be shorter.
- `results/e4/e4-use1-20261028/summary.json` has a different hash from the one recorded when E9 Phase B was last generated, so it was edited at some point after that. The Phase B numbers did not change, but you may want to know why the file changed.
