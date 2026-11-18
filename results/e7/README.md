# E7: Post-takeover containment

Status: implementation and offline tests complete; **live confirmatory
collection not yet run**. See [the proposal](../../proposal.md) and the frozen
[protocol](e7-use1-20261119/protocol.md).

Covers A4 and RQ4. The deployed containment/reconciliation controller
(`Subdomain-Takeover-in-AWS/framework/e7_containment.py` +
`framework/e7/main.tf`) is isolated from the preventive DART stack: its own
Terraform state, its own `team-e7-*` namespace, no shared event rules, and an
IAM policy that scopes DNS mutation to the dedicated `e7-lab.ishan-gupta.dev`
subtree only. Notify-only is the default; DNS mutation requires explicit
policy opt-in and a positive external-ownership finding. A failed reclaim,
HTTP 403/404, DNS availability, or Ready alone never counts as proof of
external ownership. The campaign harness
(`exposure_sim/e7_pilot.py`, `exposure_sim/e7_campaign.py`,
`exposure_sim/e7_probe.py`) and 60 offline tests
(`tests/test_e7_containment.py`, `tests/test_e7_pilot.py`,
`tests/test_e7_campaign.py`, `tests/test_e7_probe.py`) exercise ownership
ambiguity, legitimate redeployment, policy defaults, scoped DNS mutation,
changed records, duplicate delivery, and the reconciliation sweep, all without
touching AWS. Retain verified initial external control, detection/action logs,
paired DNS+content resolver observations, reconciliation evidence, and
legitimate-redeploy false-containment trials once the live campaign runs.
