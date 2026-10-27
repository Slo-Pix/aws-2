# Deallocation-Aware Remediation of Dangling-Resource Subdomain Takeover in AWS - Artifact

Research artifact containing the measurement harness, deployed event-driven
responder, and measured results.

> **Double-blind note.** All researcher identifiers have been anonymized: the
> owned DNS zone is `owned.example`, AWS account IDs are
> `111111111111` / `222222222222`, the hosted-zone ID is `Z0EXAMPLEHOSTEDZONE0`,
> and authors are anonymized. `example.com` is used only as a generic
> non-owned/foreign domain.

## Layout

- `framework/` - the deployed responder: Terraform (`main.tf`, least-privilege,
  resource-scoped IAM), the reclaim Lambda (`reclaim_lambda.py`), and the Step
  Functions definition (`statemachine.asl.json`).
- `measurement/` - the reproducible harness: `exposure_sim/` (attacker/defender
  race model, the DART policy, the endpoint matcher, the remediation
  discriminator, and the per-experiment pilots/campaigns/analyses), and
  offline tests.
- `results/` - measured data (`*.csv`), summary tables (`*-table.md`), and
  per-episode records under `aws/<trial>/episode.csv`.

## Reproduce

Offline analysis and tests (no cloud account required):

```sh
cd measurement
python -m venv .venv && . .venv/bin/activate
pip install -e .
pytest -q                      # offline test suite
```

Live measurement (researcher-owned AWS accounts only): the pilots and campaigns
in `exposure_sim` require an explicit `--execute` flag and researcher-controlled
accounts; they never touch third-party resources. The responder is deployed with
Terraform in `framework/`.

## Claim → evidence

| Claim | Evidence |
| --- | --- |
| Release delay is resource-class-specific (S3 ~60 min, EB ~3 min) | `results/experiment-{1,2,3,4}-table.md` |
| Elastic IP is account-sticky (negative case) | `results/experiment-5-table.md` |
| Release delay is similar across regions | `results/experiment-4-{aps1,euw1}-table.md` |
| DART bounds takeover vs. static/blind baselines | `results/measured-dart-table.md`, `results/headtohead-measured.csv` |
| Deployed detection-to-reclaim latency ~18.7 s | `results/dart-deploy-table.md` |
| Endpoint matcher precision/recall 1.0 | `results/matcher-correctness-table.md` |
| Benign redeployment is not disrupted | `results/benign-redeploy-table.md` |

## Ethics

Subdomain-takeover research is dual-use. All experiments run only in
researcher-controlled DNS zones and cloud accounts; the controlled attacker
serves an inert ownership marker, stops at first success, and cleans up
immediately. This artifact is detection- and defense-oriented and contains no
mass-scanning or third-party exploitation tooling.

## License

Code under the MIT License; measured data under CC BY 4.0. See `LICENSE`.
