# Deallocation Timing-Aware Remediation of Dangling-Resource Subdomain Takeover in AWS

Code and measurement data for the paper *Deallocation Timing-Aware Remediation of
Dangling Resource Subdomain Takeover in AWS*.

Deleting a cloud resource while its DNS record still points to it lets anyone who
re-creates a resource with the same name take over the subdomain. In AWS this is a
race between two waiting times: how long the **owner** must wait before it can
re-create the deleted name (`D_owner`), and how long **everyone else** must wait
(`D_cross`). This repository contains an event-driven framework that notices a
deletion and re-creates the resource for its owner at the right moment, contains
names that are already lost, and the two-account measurement harness and raw
records behind every number in the paper.

![Framework architecture](Subdomain-Takeover-in-AWS/framework/architecture.png)

## 📁 Repository layout

| Path | What it is |
| --- | --- |
| [`Subdomain-Takeover-in-AWS/framework/`](Subdomain-Takeover-in-AWS/framework) | The deployable framework: CloudTrail → EventBridge → Step Functions → Lambda re-creation (`reclaim_lambda.py`, `statemachine.asl.json`), the containment component (`e7_containment.py`) and Terraform (`main.tf`). |
| [`Subdomain-Takeover-in-AWS/code/`](Subdomain-Takeover-in-AWS/code) | Measurement harness, analysis scripts, race simulator and their tests (Python package `exposure_sim`). |
| [`Subdomain-Takeover-in-AWS/results/`](Subdomain-Takeover-in-AWS/results) | Cross-account waits for S3, Elastic Beanstalk and Elastic IP, and the deployed S3 responder. |
| [`results/`](results) | One folder per evaluation campaign (owner waits, restoration, live races, containment, namespace, …), each with its raw records, analysis script and summary. |

The detailed framework documentation (permissions, state machine, EventBridge
rules, configuration and deployment) is in
[`Subdomain-Takeover-in-AWS/README.md`](Subdomain-Takeover-in-AWS/README.md).
The mapping from paper sections to result folders is in
[`results/README.md`](results/README.md).

## 🚀 Deploy the framework

```bash
cd Subdomain-Takeover-in-AWS/framework
terraform init
terraform apply -var="region=us-east-1" -var="hosted_zone_id=<your zone>"
```

The S3 path is enabled by default. The Elastic Beanstalk path is opt-in
(`enable_eb=true`) and needs an administrator-reviewed provisioning policy; see the
framework README.

## 🧪 Run the tests and analyses

Everything below runs offline from the committed records; no AWS account is needed.

```bash
cd Subdomain-Takeover-in-AWS/code
pip install -e . pytest
python -m pytest -q          # 471 tests
```

The measurement campaigns (`exposure_sim/*_campaign.py`, `results/*/run_*.py`)
create and delete real, billable resources and need **two AWS accounts you control**
(victim and attacker) and a Route 53 hosted zone.

## 🔒 Anonymization

Account IDs are replaced by `111111111111` (victim), `222222222222` (attacker) and
`333333333333` (a third research account), and the test domain by
`example-testbed.tld`. Hashes recorded in some manifests refer to the original,
non-anonymized files.

## ⚖️ Ethics

All experiments ran in DNS zones and AWS accounts owned by the authors. No
third-party resource was scanned or probed, no credentials or user data were
collected, and every trial removed its resources afterwards.
