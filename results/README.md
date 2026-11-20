# Revision experiment results

This directory follows the E1-E10 identifiers in [the proposal](../proposal.md).
E11 is excluded by user decision; no cross-provider experiment is planned.
These identifiers are not the legacy artifact's "experiment-1" through
"experiment-5" identifiers; do not treat those datasets as interchangeable.

For manuscript destinations, figure/table plans, and evidence boundaries for
every experiment, see the [E1-E10 placement map](../paper-extension/README.md).

| Folder | Experiment | Revision campaign status |
| --- | --- | --- |
| [e1](e1/README.md) | Owner release window | Complete at reduced scope: 45 S3 + 10 EB; analyzed and independently cleanup-audited |
| [e2](e2/README.md) | EB reclaim path | Complete: 15/15 deployed reclaims, analyzed and independently cleanup-audited; one successful canary excluded and two earlier invalid canaries preserved |
| [e3](e3/README.md) | Full EB content takeover | Complete in us-east-1: 15/15 verified content-control trials; see [findings](e3/e3-use1-20261028/findings.md) |
| [e4](e4/README.md) | Live policy race | Closed within scope: 10 cells at n=8, corrected adaptive EB rerun and explicit trial accounting; timestamped post-final-trial cleanup evidence for both accounts |
| [e5](e5/README.md) | Simulator validation | Offline comparison complete against final E4 selection: 10/10 cells, 20/20 rate predictions inside live CIs; documented model/timing assumptions and ownership-method limitations |
| [e6](e6/README.md) | Latency breakdown | Campaign complete at reduced scope: 18 valid trials/service; original 30/service target unmet, first-action timing is a task-start proxy and handler correlation is limited; cleanup recorded complete |
| [e7](e7/README.md) | Post-takeover containment | Complete in us-east-1 via the corrected rerun `e7-use1-20261119-rerun-20261119T062528Z`: 15/15 takeover trials per service contained, 0/15 false containment on legitimate-redeploy controls, recomputed by an independent audit from raw run evidence and the defender's exported decisions (6 of 8 canaries pass strict final-policy gating; see the findings for the disclosed deviations); the earlier `e7-use1-20261119` campaign is non-confirmatory (superseded), see [e7/README.md](e7/README.md) |
| [e8](e8/README.md) | S3 account regional namespace | Complete in us-east-1 via campaign `e8-use1-20261120T032214Z`: 0/15 cross-account recreations of a deleted namespaced bucket name (one rule, 10-minute window, not a permanence claim); the namespaced bucket serves a website on the native endpoint but not through a direct custom-hostname CNAME (measured naming incompatibility); HTTPS/CDN unmeasured; independently audited, cleanup verified |
| [e9](e9/README.md) | Existing-tool comparison | Sourced comparison drafted; quantitative evaluation pending |
| [e10](e10/README.md) | Passive prevalence | Not started in this results collection |

Existing evidence remains in
[the original artifact](../Subdomain-Takeover-in-AWS/results/README.md).
Preserve original raw records; distinguish historical observations, simulations,
canaries, and new confirmatory measurements.

For each completed campaign, retain the protocol and configuration, sanitized
raw API records, per-trial data, analysis invocation and tool versions, generated
tables/figures, reviewer mapping, limitations, and verified cleanup inventory.
Never store credentials, session tokens, or identity-verification documents here.
Failures, timeouts, excluded trials, and outstanding resources must be explicit.
Folders and protocols alone do not constitute experimental completion.
