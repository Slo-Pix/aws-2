# E5: Simulator validation

Status: **offline comparison complete for all 10/10 final E4 cells,
within the documented scope and model assumptions**. Covers A2/A3 and RQ3 from
[the proposal](../../proposal.md).

The [E5 campaign findings](e5-use1-20261028/findings.md) compare empirical-input
simulator predictions against held-out E4 confirmatory outcomes. All 20
rate comparisons fall inside the live 95% Wilson intervals; this
is interval consistency, not proof of equivalence or general validation.

The comparison uses E4's final accounting from commit `b9919f2`: 80 reported
confirmatory trials, 11 excluded canaries and 8 superseded original adaptive
EB trials. The historical ambiguous trial is preserved but excluded, not
counted as takeover or recovery. The reported adaptive EB rerun has 0/8 takeover,
0/8 permanent takeover, 7 secured and 1 no-release, with DNS+instance-IP evidence.

The other four EB cells retain their original acquisition-plus-prefix-uniqueness
inference rather than retrospective DNS verification. Workflow-start latency
is explicitly a proxy for action readiness; E6 remains a separate experiment,
not an unresolved E4 task.

See the [protocol and reproduction commands](e5-use1-20261028/protocol.md).
The campaign retains hashed input/source provenance, per-measurement bounds
and censoring, 1000-replicate input-bootstrap uncertainty, and separate
bracket-endpoint and assumed-timing sensitivities. All work is offline; no new
AWS measurements or resources were created.
