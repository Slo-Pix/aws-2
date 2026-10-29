# E5 findings: offline simulator validation

**Offline comparison complete; interval consistency is not general validation.**

Evaluated 10/10 planned live cells. Primary simulated rate falls inside the live 95% Wilson interval in 20/20 rate comparisons (takeover and horizon-relative permanent takeover).

Predictions are SIMULATED, not new AWS measurements. Inputs use E1 owner
brackets, E3 cross-account brackets, E2 workflow-start latency (EB), and
E4 calibration/canary inputs (S3). E4 confirmatory outcomes are held out.
Policies are the actual frozen E4 schedules, including immediate retries.
The existing corrected shared simulator enforces exclusive ownership.
E4's explicit trial accounting selects 80 reported trials; 11 canaries
and 8 superseded original adaptive EB trials remain excluded.

| Service | Policy | Live n | Predicted takeover/permanent | Input bootstrap 95% | Live takeover (95% Wilson) | Live permanent (95% Wilson) | Agreement T/P |
| --- | --- | ---: | ---: | --- | --- | --- | --- |
| eb | no_defence | 8 | 1.000 | 1.000-1.000 | 8/8 (0.676-1.000) | 8/8 (0.676-1.000) | yes / yes |
| eb | static_wait | 8 | 0.716 | 0.511-0.899 | 8/8 (0.676-1.000) | 8/8 (0.676-1.000) | yes / yes |
| eb | p95_wait | 8 | 0.933 | 0.822-1.000 | 8/8 (0.676-1.000) | 8/8 (0.676-1.000) | yes / yes |
| eb | immediate | 8 | 0.326 | 0.131-0.577 | 5/8 (0.306-0.863) | 5/8 (0.306-0.863) | yes / yes |
| eb | adaptive | 8 | 0.213 | 0.053-0.440 | 0/8 (0.000-0.324) | 0/8 (0.000-0.324) | yes / yes |
| s3 | no_defence | 8 | 0.000 | 0.000-0.000 | 0/8 (0.000-0.324) | 0/8 (0.000-0.324) | yes / yes |
| s3 | static_wait | 8 | 0.000 | 0.000-0.000 | 0/8 (0.000-0.324) | 0/8 (0.000-0.324) | yes / yes |
| s3 | p95_wait | 8 | 0.000 | 0.000-0.000 | 0/8 (0.000-0.324) | 0/8 (0.000-0.324) | yes / yes |
| s3 | immediate | 8 | 0.000 | 0.000-0.000 | 0/8 (0.000-0.324) | 0/8 (0.000-0.324) | yes / yes |
| s3 | adaptive | 8 | 0.000 | 0.000-0.000 | 0/8 (0.000-0.324) | 0/8 (0.000-0.324) | yes / yes |

## Interpretation

Agreement is an interval-inclusion diagnostic, not proof of equivalence.
The two outcomes are identical in this preventive, exclusive-ownership model;
they are not independent validation tests. Small n=8 live cells have wide CIs.
Bootstrap intervals quantify finite input sampling only; zero-width intervals
do not mean zero model uncertainty. Endpoint and assumption sensitivities
are in predictions.csv, separate from the primary comparison.

No E4 result was edited or used to tune the model. In particular, do not
make the model evict held names merely to match a contained-takeover label.
S3 agreement is only in-horizon consistency with a censored calibration,
not validation of a finite release distribution or active-policy superiority.

## Ownership evidence and exclusions

No dual-ownership anomalies occur in the reported trial set.
- Historical `eb-adaptive-002`: `ambiguous`, superseded and excluded. Raw evidence is preserved, not reinterpreted as endpoint recovery.
- The reported adaptive EB cell uses eb-adaptive-rerun-001..008: 0 takeover, 0 permanent takeover, 7 secured, 1 no-release.
- The other four EB cells retain their original acquisition-plus-prefix-uniqueness inference; they lack retrospective DNS verification.

## Limitations

- Independent marginal product; paired owner/cross release dependence unmeasured.
- Midpoints approximate interval-censored release; endpoint scenarios are not bounds.
- E is deletion-to-workflow-start, not measured action readiness; E6 remains pending.
- E2 EB latency comes from another account/campaign; transferability is unverified.
- S3 E uses five excluded canaries, not confirmatory outcomes.
- S3 cross delay is right-censored; no mean/p95 or release distribution estimated.
- S3 beyond-horizon calibration is one name, not a population-wide guarantee.
- Ideal fixed-phase polls and scheduled attempts omit API/state-machine overhead.
- Input bootstrap assumes independent episodes; no campaign/account uncertainty.
- Exclusive ownership persists; preventive reclaim cannot evict an attacker.
- Original ambiguous adaptive EB observations are retained but superseded and excluded; the reported cell uses the DNS+instance-IP rerun.
- Other EB cells retain acquisition-plus-prefix-uniqueness inference, not retrospective endpoint/DNS verification.
- Control duration is not validated: no destructive recovery/DNS-cache model.
- Excluded canaries never substitute for confirmatory outcomes.
- Post-hoc comparison; no claim of prospective preregistration or general validation.

## Completion and reproduction

All planned E4 cells have been analyzed; no comparison cells are missing.
Offline comparison coverage is distinct from general model validation.
E4's historical ambiguous trial is excluded under its final accounting.
Action-ready timing (E6) remains separate from this offline comparison.
Re-run using the command in protocol.md after new evidence arrives.
manifest.json hashes every consumed input and simulator source; input-samples.csv
retains per-measurement bounds and provenance. No AWS calls or resources.
