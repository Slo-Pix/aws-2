# Revision experiment results

This directory follows the E1-E10 identifiers in [the proposal](../proposal.md).
E11 is excluded by user decision; no cross-provider experiment is planned.
These identifiers are not the legacy artifact's "experiment-1" through
"experiment-5" identifiers; do not treat those datasets as interchangeable.

| Folder | Experiment | Revision campaign status |
| --- | --- | --- |
| [e1](e1/README.md) | Owner release window | Complete at reduced scope: 45 S3 + 10 EB; analyzed and independently cleanup-audited |
| [e2](e2/README.md) | EB reclaim path | Complete: 15/15 deployed reclaims, analyzed and independently cleanup-audited; one successful canary excluded and two earlier invalid canaries preserved |
| [e3](e3/README.md) | Full EB content takeover | Not started in this results collection |
| [e4](e4/README.md) | Live policy race | Not started in this results collection |
| [e5](e5/README.md) | Simulator validation | Not started in this results collection |
| [e6](e6/README.md) | Latency breakdown | Not started in this results collection |
| [e7](e7/README.md) | Post-takeover containment | Not started in this results collection |
| [e8](e8/README.md) | S3 account regional namespace | Not started in this results collection |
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
