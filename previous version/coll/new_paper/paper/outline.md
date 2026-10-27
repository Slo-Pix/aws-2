----------------------------
PAPER OUTLINE - REFRAMED
----------------------------

[+] Goal of this outline: restructure the rejected paper so the contribution is measurement + adaptive policy, not an AWS service orchestration. Every section notes which reviewer concern it answers.
[+] Reviewer themes and evidence are consolidated in [../../README.md](../../README.md).

----------------------------
HEADLINE (ONE SENTENCE)
----------------------------

[+] "Dangling cloud resource names are reclaimable only inside a measurable deallocation exposure window; we measure that window across resource types and providers and derive an adaptive remediation-timing policy that closes it."
[+] Contrast with rejected framing: the old paper led with "we built an event-driven framework on AWS." That triggered the tools-paper rejection (C-novelty in the catalog).

----------------------------
SECTION MAP
----------------------------

[+] 1. Introduction
    [+] Lead with the exposure-window phenomenon and the unanswered quantitative question: how long is the window, and what determines it.
    [+] Answers: novelty (the central reject reason).
[+] 2. Background and threat model
    [+] Dangling DNS -> resource reclaim; CNAME vs A-record paths; attacker reclaim primitive.
    [+] Keep the threat model already in the submitted paper; tighten the attacker capabilities to include polling rate.
    [+] Answers: T2 (threat model clarity).
[+] 3. The deallocation exposure window (the new core)
    [+] Define D (deletion -> name reclaimable) and the race among attacker polls and one defender action at w_t.
    [+] State the closed-form condition for alpha = 0 in terms of (D, w_t, attacker interval).
    [+] Answers: novelty, T3-2 (realistic aggressive attacker).
[+] 4. Measurement methodology
    [+] How D is measured on owned AWS accounts: repeated create/delete/reclaim trials, per resource type (EBS-backed names, S3 names, and the dropped Elastic IP / A-record path), per region, per workload size.
    [+] Statistical treatment: distribution, confidence intervals, sample sizes.
    [+] Answers: novelty, empirical-rigor concerns; restores the IP/A-record path the submitted paper dropped relative to the thesis.
[+] 5. Adaptive remediation-timing policy
    [+] Pick w_t from a percentile of the measured D distribution; trade off exposure vs miss rate.
    [+] Compare against the thesis's static hand-tuned w_t.
    [+] Answers: novelty, "so what / defense contribution".
[+] 6. Cross-provider generality
    [+] Map the mechanism and the policy to Azure and GCP. See [cross-cloud-mapping.md](new_paper/paper/cross-cloud-mapping.md).
    [+] Scope decision still open: design-only for both, or one ported PoC (Azure OR GCP). Flagged for the professor.
    [+] Answers: generality / "AWS-only, narrow" concern.
[+] 7. Evaluation
    [+] Simulator reproduces thesis Table 4 exactly, then extends with attacker polling rate and the adaptive policy (this repo).
    [+] If measurement done: real D distributions and policy miss rates.
[+] 8. Baselines and related work
    [+] Position against existing defenses and detectors. See [baselines-table.md](new_paper/paper/baselines-table.md).
    [+] Answers: missing-baselines and related-work-positioning concerns.
[+] 9. Limitations, ethics, disclosure
    [+] Owned-accounts-only measurement, responsible disclosure, no third-party scanning.
[+] 10. Conclusion

----------------------------
OPEN DECISIONS FOR THE PROFESSOR
----------------------------

[+] Cross-cloud scope: design-only vs one ported PoC (pick Azure OR GCP, not both).
[+] Whether to rebuild from the thesis's broader 7-subdomain base (includes Elastic IP / A-record) instead of the submitted paper's narrower 4-subdomain set.
[+] Venue retarget (TWEB is closed): applied / measurement venues such as Computers and Security, ACSAC, IEEE CLOUD, or DSN.
[+] How far up the measurement track to commit before the next submission.

----x----x----x----x----x----
