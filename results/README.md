# Measurement results

Each folder holds one measurement campaign: the raw per-trial records
(`raw/`, `events.jsonl`, `trials.csv`), the script that analyses them
(`analyze*.py`), the resulting `summary.json`, and the cleanup evidence showing that
every created resource was removed. All campaigns used two AWS accounts owned by the
authors (victim and attacker) and the test domain `example-testbed.tld`.

| Folder | What it measures | Paper |
| --- | --- | --- |
| [`../Subdomain-Takeover-in-AWS/results/`](../Subdomain-Takeover-in-AWS/results) | Cross-account wait `D_cross` for S3 (no record, CNAME, alias A), Elastic Beanstalk name availability in three regions, Elastic IP reuse, and the deployed S3 responder with 15 concurrent deletions | §4.2, §6.2; Table 3; Figures 5, 6 |
| [`e1/`](e1) | Owner wait `D_owner`: S3 owner re-creation in three regions (45 trials) and Elastic Beanstalk owner re-creation (10 trials) | §4.3; Table 4; Figure 8 |
| [`e2/`](e2) | Framework restoring a deleted Elastic Beanstalk name, no attacker (15 trials) | §6.1; Table 6 |
| [`e3/`](e3) | Full Elastic Beanstalk takeover with attacker content served through the victim's hostname (15 trials) | §4.2.2; Figure 7 |
| [`e4/`](e4) | Live races: five defense policies against an attacker retrying every 15 s (80 trials) | §6.3; Table 8 |
| [`e5/`](e5) | Race simulator predictions compared with the live races | §6.4; Figure 10 |
| [`e6/`](e6) | Framework reaction time, stage by stage (18 trials per service) | §6.2; Table 7 |
| [`e7/`](e7) | Containment of names already taken by the attacker (30 takeover and 15 control trials) | §6.5; Tables 10, 11 |
| [`e8/`](e8) | S3 account regional namespace: cross-account re-creation and custom-hostname websites | §6.6; Table 12 |
| [`e9/`](e9) | Source-pinned comparison with existing tools ([`comparison.md`](e9/comparison.md)) and the timing model of their schedules (`phase-b/`) | §3.3, §6.7; Tables 2, 13 |

## Retained but not reported

For transparency, two superseded runs are kept unchanged next to the reported ones:

- **`e4/…/raw/`, original adaptive Elastic Beanstalk trials.** Our first run of the
  adaptive policy used Elastic Beanstalk's reported environment name to decide which
  account held a name; this proved unreliable during a name handover. The 8 adaptive
  trials were repeated with a stricter check (a ready environment whose name resolves
  to its own instance); only the repeated trials are reported.
- **`e7/e7-use1-20261119/`, first containment campaign.** Its probe could count a
  transport failure as the attacker's content disappearing, and its S3 ownership
  check relied on a response AWS also gives when the owner merely lacks permission.
  The reported results come from the corrected campaign
  `e7-use1-20261119-rerun-20261119T062528Z`.

Trials that only tested the setup (canaries) or failed before the deletion are kept
in the raw folders and excluded from all results.
