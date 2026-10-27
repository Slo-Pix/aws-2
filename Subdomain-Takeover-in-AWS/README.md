# Deallocation Timing-Aware Remediation of Dangling-Resource Subdomain Takeover in AWS

Research artifact for the ASIA CCS '27 submission. It contains the deployable
prevention framework, the controlled two-account measurement harness, and every
raw record behind the tables and figures in the paper.

Anonymized for double-blind review: the two research AWS account IDs appear as
`111111111111` (victim) and `222222222222` (attacker).

**Naming.** The paper's adaptive retry policy is called **DART** (Deallocation-Aware
Reclaim Timing) throughout this artifact. Wherever the paper says "our adaptive
retry policy" or "adaptive schedule", the code, resource names and result files
say `dart` — for example `framework/` deploys the `coll-dart-*` resources,
`code/exposure_sim/dart.py` holds the policy, and `results/dart-deploy-*` are the
deployed-responder measurements. The static single-attempt policy it is compared
against is called the *static-wait baseline*.

![Prevention framework](framework/architecture.png)

## Contents

| Path | What it is |
| --- | --- |
| `framework/` | The prevention framework: CloudTrail → EventBridge → Step Functions → Lambda (Section 3). |
| `code/` | Measurement harness, analysis, and the timing model (Sections 4 and 5). |
| `results/` | Raw per-episode records plus every generated table and figure. |

## 1️⃣ Permissions Required

Set through [IAM roles](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_roles.html)
attached to each component. `framework/main.tf` provisions these; the table
below is what it grants. The Lambda runtime is Python 3.12 on x86_64.

| Component | Permissions |
| --- | --- |
| AWS Step Functions | `lambda:InvokeFunction` |
| Amazon EventBridge | `states:StartExecution` |
| AWS Lambda | `logs:CreateLogGroup` |
| | `logs:CreateLogStream` |
| | `logs:PutLogEvents` |
| | `dynamodb:PutItem`, `dynamodb:Query` (timing history *H*) |
| | `s3:CreateBucket` (scoped to the reclaim prefix) |
| | `route53:ChangeResourceRecordSets` (scoped to one hosted zone) |
| | `ec2:AllocateAddress`, `ec2:ReleaseAddress`, `ec2:AssociateAddress`, `ec2:DescribeAddresses` |

## 2️⃣ AWS Step Functions

`framework/statemachine.asl.json` holds the DART schedule of Section 3.3:
`Plan → Wait(start) → (Reclaim → check → Wait(δ))*`. The waiting lives in the
state machine, not in the Lambda, so the 15-minute Lambda limit never applies.

`Plan` reads the measured deallocation-delay history for the resource
class and region and returns the start offset, the retry spacing
δ = ε·a<sub>min</sub>, and the attempt budget. This replaces the hand-tuned
single `Wait` state of the static-wait baseline.

Each `Reclaim` returns one of three outcomes, matching Algorithm 1:

| Outcome | Meaning | Next |
| --- | --- | --- |
| `SUCCESS` | The name is ours again. | Record *D* and stop. |
| `NOT_YET` | Not released yet (e.g. S3 `OperationAborted`). | Wait δ and retry. |
| `OWNED_EXTERNALLY` | Another account holds it (e.g. S3 `BucketAlreadyExists`). | Quarantine and stop. |

Quarantine is deliberately non-destructive: it records the name for operator
review and leaves the DNS record untouched, because a failed reclaim is not
proof of attacker ownership.

Each success stores *D* as an **interval** `[last failure, success]` rather than
a point, since a failed attempt proves only that the name was still held at that
offset. This is the interval-censored observation the schedule consumes.

## 3️⃣ EventBridge rules

Match the deletion events of Section 3.1.2 and target the state machine.

* Amazon S3 bucket deletion event:

```json
{
  "source": ["aws.s3"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventSource": ["s3.amazonaws.com"],
    "eventName": ["DeleteBucket"]
  }
}
```

* AWS Elastic Beanstalk environment deletion event:

```json
{
  "source": ["aws.elasticbeanstalk"],
  "detail-type": ["AWS API Call via CloudTrail"],
  "detail": {
    "eventSource": ["elasticbeanstalk.amazonaws.com"],
    "eventName": ["TerminateEnvironment"]
  }
}
```

## 🚀 Deploy the framework

```bash
cd framework
terraform init
terraform apply -var="region=us-east-1" -var="hosted_zone_id=<your zone>"
```

`main.tf` also creates the write-only management-events trail, so no manual
CloudTrail setup is needed. Deleting a bucket that matches the rule prefix
starts an execution; each success writes the observed delay *D* to the history
table.

### Operator configuration

Terraform inputs:

| Variable | Default | Meaning |
| --- | --- | --- |
| `region` | `us-east-1` | Region for the controller and the names it reclaims. |
| `hosted_zone_id` | *(empty)* | Hosted zone the Lambda may modify. Empty disables the DNS path. |

Lambda environment, set by `main.tf` and overridable per deployment:

| Variable | Default | Meaning |
| --- | --- | --- |
| `DART_EPSILON` | `0.05` | Target upper bound ε on takeover probability per retry interval. |
| `DART_A_MIN_SECONDS` | `60` | Fastest attacker poll rate a<sub>min</sub> defended against. Retry spacing is δ = ε·a<sub>min</sub>. |
| `DART_HI_SECONDS` | `900` | Cold-start upper bound on *D*, used until the history has samples for a class and region. |
| `DART_WINDOW` | `200` | Number of recent observations read from the history table. |
| `DART_HISTORY_TABLE` | `coll-dart-d-history` | DynamoDB table holding the measured delays. |
| `DART_HOSTED_ZONE_ID` | *(from Terraform)* | Hosted zone for the Route 53 reclaim path. |

### Implemented paths

The S3 and Route 53 reclaim paths are deployed and measured. The Elastic IP
path is implemented but, as our measurements show, cannot succeed cross-account
because AWS allocation is account-sticky. The Elastic Beanstalk path is
specified but **not implemented**: our Elastic Beanstalk results measure the
provider-side release delay from the attacker side and do not exercise a
defender-side reclaim.

## 📊 Reproduce the results

Every table and figure regenerates offline from the committed records in
`results/`. No AWS account and no network access are required.

```bash
cd code
pip install -e .
python -m pytest -q
```

| Paper item | Command |
| --- | --- |
| Table 5, Figure 7 (S3) | `python -m exposure_sim.s3_release_analysis`, `.s3_cname_analysis`, `.s3_alias_analysis` |
| Table 6, Figure 8 (Elastic Beanstalk) | `python -m exposure_sim.eb_cname_analysis` |
| Table 7 (Elastic IP) | `python -m exposure_sim.eip_a_analysis` |
| Tables 8–10 (DART vs static-wait baseline) | `python -m exposure_sim.measured_dart` |
| Section 5.6 detection latency | `python -m exposure_sim.dart_deploy_analysis`, `.latency_analysis` |
| Figures | `python make_paper_figures.py` |

### A3 timing-model correction

The offline model distinguishes owner eligibility `D_owner` from cross-account
eligibility `D_cross`. A policy wait `w` starts after event/action latency `E`,
so reclaim requires `E + w >= D_owner` and no earlier attacker acquisition.
An attacker-owned resource cannot be recovered by another `CreateBucket`;
DNS containment is modeled separately. Exact ties favor the defender as an
explicit simulation convention, not a provider guarantee.

The regenerated [comparison](results/measured-dart-table.md) and
[CSV](results/headtohead-measured.csv) are **simulations**, not live policy
races. They include immediate owner reclaim. Static and blind-p95 retain their
original cross-account waits as legacy comparators; DART now schedules against
owner eligibility. For S3, `D_owner=0` approximates four existing first-attempt
owner successes: it is not a measured exact-zero delay or an expanded sample.
With assumed `E=1 min`, immediate reclaim and DART both prevent simulated S3
takeovers with one attempt; these results do not establish an adaptive-policy
advantage. The four pilot sidecars record attempt-start offsets, not completed
API-call latency, so their sub-millisecond values are not release-delay bounds.

EB owner eligibility is unmeasured. Both `D_owner=D_cross` and immediate-owner
sensitivity scenarios are reported and labeled as assumptions. The CSV includes
owner-delay assumptions, event latency and simulation trial count. The
safe-delete curve assumes effective DNS containment, including cache expiry;
it is not evidence that resource reclaim can evict an attacker.

The correction applies to the offline simulator; it does not change or
re-evaluate the deployed controller. Expanded S3 owner measurements, EB owner
measurements, and live policy races remain pending.

Regenerated files are byte-identical to the committed ones.

## 🧪 Re-run the measurement campaigns

The campaigns in `code/exposure_sim/*_campaign.py` create and delete real
billable resources in **two AWS accounts you control**, and are the only part
that needs credentials. Export `VICTIM_ACCOUNT_ID`, `ATTACKER_ACCOUNT_ID`,
`HOSTED_ZONE_ID`, and `TEST_DOMAIN` first. Each episode provisions its own
subdomain and backing resource, writes
`results/aws/<trial-id>/{events.jsonl,episode.csv}`, and cleans up afterwards.

## 🔧 Other configurations

Ensure [AWS CloudTrail](https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-user-guide.html)
is enabled and captures management events, and that the Route 53 hosted zone is
public so records resolve.

## ⚖️ Ethics

All experiments ran inside DNS zones and AWS accounts owned by the authors. The
attacker account was given the target name directly, so no Internet-scale
enumeration was performed. No third-party resource was scanned or probed, no
credentials or user data were collected, and every episode cleaned up its
resources.
