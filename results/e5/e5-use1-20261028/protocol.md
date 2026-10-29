# E5 offline validation protocol and reproduction

## Status and scope

This is a **post-hoc analysis specification**, written after E4 results were
available, not a preregistration. It completes the defined offline comparison
of this snapshot; it does not establish universal simulator validity.

Scope: us-east-1, two-account E4 campaign `e4-use1-20261028`, 600-second
observation horizon, 15-second ideal attacker polling, five policies per
service. All ten cells now have full reduced-sample confirmatory evidence
(n=8 each), using E4's corrected final accounting in commit `b9919f2`.
E4's excluded canaries and superseded original trials are never substituted
for reported confirmatory outcomes.

## Inputs and provenance

Every consumed input has a SHA-256 entry in [manifest.json](manifest.json).
Per-observation source, identifier, interval, censoring and units are retained
in [input-samples.csv](input-samples.csv).

| Quantity | EB | S3 |
| --- | --- | --- |
| D_owner | 10 E1 owner-release brackets | 15 E1 us-east-1 confirmatory left-censored brackets |
| D_cross | 15 E3 verified-content trial brackets | One E4 long calibration: last unsuccessful cross-account probe at 3594.605 s, no success |
| E proxy | 15 E2 deletion-to-workflow-start observations | Five E4 S3 excluded-canary workflow-start observations |
| Policies | Frozen E4 timing-inputs v2 and actual per-trial schedules | Same |
| Held-out outcomes | E4's explicit reported trial IDs, CSV outcomes checked against summary | Same; all five policy cells available |

E is an explicitly labelled workflow-start proxy, **not action-ready latency**.
The EB samples are from another campaign/account. The current five S3 canaries
all have complete cleanup and zero recorded errors; the two active-policy
canaries were rerun after teardown fixes. Only the recorded workflow-start
times are reused as simulator inputs, not their outcome labels. The completed
passive S3 cells have the responder disabled or scheduled beyond the horizon.
The calibration keeps cross-account eligibility beyond the horizon under all
five S3 policies, so the exact E values do not affect predicted takeover rates.

The S3 calibration does **not** justify an exact 3600-second release delay or
a measured mean/p95. Use the raw final failed-probe offset as a right-censoring
bound. It exceeds the horizon, so the exact eventual release time cannot
affect these conditional in-horizon predictions. A single calibration is not
a population-wide guarantee.

## Model and estimator

The E5 runner reuses the corrected exclusive-ownership race in
[`model.py`](../../../Subdomain-Takeover-in-AWS/code/exposure_sim/model.py)
through `dart.simulate_policy`; it does not change legacy illustrative
simulations or fit a Gaussian distribution.

- Owner eligible at D_owner; attacker eligible at D_cross.
- Defender attempt times are E plus the actual frozen E4 policy offsets.
- Immediate policy retries every 15 seconds; adaptive uses the frozen
  3-second spacing, rather than a newly trained schedule.
- Model polls start at deletion time, repeat every 15 seconds and stop at
  600 seconds. Real API durations/poll drift and workflow task overhead are
  omitted and explicitly limit the comparison.
- Exact ties favor the defender as a modelling convention, not an AWS fact.
- Once either actor acquires the name, ownership is exclusive and persistent.
  Reclaim cannot evict another account. Therefore simulated takeover and
  horizon-relative permanent-takeover rates are equal.
- No containment, content-serving latency or DNS-cache model is introduced.
  Attacker control-duration validation is not claimed.

Primary estimate: use release-bracket midpoints and enumerate every combination
of independently measured owner, cross-account and event-latency observations.
There are 2250 product episodes per EB policy and 75 per S3 policy. These are
**synthetic combinations, not additional measured trials**. Product weights
are uniform. Independence and cross-campaign transferability are assumptions;
the data do not identify their joint distribution.

## Uncertainty and agreement

1. Select the explicit `accounting.reported_confirmatory_trials` list in E4's
   final summary, not all non-canary rows in the CSV. Validate disjoint and
   exhaustive accounting of 99 rows: 80 reported, 11 canaries, 8 superseded
   originals. Recognize both `canary-*` and `*-canary` identifiers.
   Recompute takeover and permanent-takeover rates from the selected outcomes.
   Invalid and ambiguous outcomes are excluded from denominators; no-release
   observations remain valid observed non-takeovers within the stated horizon.
2. Report live 95% Wilson intervals using the existing analysis helper.
3. Report whether each **primary point prediction** lies inside its matching
   live Wilson interval. This is the proposal's comparison criterion, not a
   test of equivalence or proof of general validity. The two endpoints are
   correlated, not independent validation tests.
4. Quantify finite input-sample uncertainty with 1000 independent-marginal
   nonparametric bootstrap replicates, seed 20261028. Each replicate resamples
   each source marginal at its original sample size; its prediction is
   evaluated exactly using product multiplicities. Report the 2.5/97.5
   interpolated percentiles. These are **not Monte Carlo precision intervals**
   and do not capture unmeasured campaign/account variability or model error.
   A zero-width interval is not a guarantee.
5. Keep `lower_endpoints`, `upper_endpoints`, an explicitly assumed immediate
   owner, and an explicitly assumed extra 15-second event delay separate from
   the midpoint primary comparison. Endpoint scenarios are illustrative
   sensitivity cases, **not rigorous probability bounds**: race outcomes can
   be non-monotone in release and attempt phase.

No E4 confirmatory outcome is used to tune timing inputs or schedules.
Unknown outcomes, missing required measurements, non-finite timing,
inconsistent schedules, CSV/summary disagreements and insufficient censoring
bounds raise explicit errors rather than defaulting to successful validation.

## Evidence diagnostics and completion gate

Final raw ownership checks are inspected without changing the source labels.
The original `eb-adaptive-002` has been reclassified as ambiguous by E4 and
superseded with the other seven original adaptive EB trials. It remains in the
historical anomaly ledger, not the reported trial set; its raw booleans are not
reinterpreted as endpoint recovery or verified attacker-control duration.

The reported adaptive EB cell uses `eb-adaptive-rerun-001..008`, with
DNS+instance-IP evidence: 0/8 takeover, 0/8 permanent takeover, 7 secured,
1 no-release, no ambiguous outcomes. The other four EB cells retain the
documented original acquisition-plus-prefix-uniqueness inference, not
retrospective DNS verification. No E4 raw records are changed by E5.

All ten planned live cells are analyzed with no unresolved dual-ownership
observation in the reported set. E4's final post-trial inventory is separately
recorded in `cleanup-inventory-final.json` with raw responses from both accounts,
after the final trial. E4 is closed within its documented scope. E6's
action-ready timing remains separate; E5 uses the labelled workflow-start proxy.
Agreement with broad n=8 Wilson intervals is not proof of equivalence or
generalization beyond these measurements and assumptions.

## Commands

From the repository root:

```bash
cd Subdomain-Takeover-in-AWS/code
python -m exposure_sim.e5_validation \
  --results-root ../../results \
  --output-dir ../../results/e5/e5-use1-20261028 \
  --bootstrap-replicates 1000 \
  --seed 20261028
python -m pytest \
  tests/test_e5_validation.py tests/test_model.py tests/test_dart.py \
  tests/test_e4_policies_classify.py tests/test_measured_dart.py -q
python -m ruff check exposure_sim/e5_validation.py tests/test_e5_validation.py
```

Only local files are read/written. No AWS credentials, deployment, network
access or resource cleanup is required. The runner persists source hashes,
base git revision and Python version, allowing uncommitted implementation
changes to be identified independently of the base revision.

Outputs: [findings.md](findings.md), [summary.json](summary.json),
[comparisons.csv](comparisons.csv), [predictions.csv](predictions.csv),
[input-samples.csv](input-samples.csv), [manifest.json](manifest.json).
Rerun the same command after completing/reconciling E4 evidence; input and
source hashes identify the new snapshot.
