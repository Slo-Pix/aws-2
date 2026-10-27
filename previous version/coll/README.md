# Deallocation-Aware Remediation of Dangling Cloud Resources

This repository investigates subdomain takeover caused by DNS records that continue to reference deleted or released cloud resources. It revises a senior thesis and a twice-rejected AWS manuscript into a measurement-oriented security paper.

The revised paper does not claim that composing AWS services is the principal novelty. Its intended contributions are:

1. Repeated measurement of cloud-resource deallocation and reclaim-delay distributions.
2. A formal attacker-defender race model separating resource release, event delivery, attacker polling, defender attempts, and DNS observation.
3. DART, an adaptive, attacker-aware retry policy derived from measured delay distributions.
4. A defensive AWS implementation used as the measurement and policy-enforcement vehicle.

> **Status:** the design, simulator, formal model, and Terraform testbed exist. The first real multi-account AWS resource-release campaign is complete; DNS/DART and remaining service campaigns are pending. Everything still required is listed in [todo.md](todo.md).

## Research Question

After a cloud resource is deleted, how long does its externally referenced identifier remain unavailable or unclaimable, how variable is that delay across services and configurations, and how should a defender schedule reclaim attempts against an attacker polling at a bounded rate?

Let $t_0$ be the accepted deletion time, $E$ the audit-event ingestion delay, $D$ the provider deallocation delay until the identifier becomes reclaimable, $A_i$ the attacker attempts, $W_i$ the defender attempts, and $T_{DNS}$ the DNS observation delay. The submitted paper used one hand-tuned wait $w_t$; the revision measures the distribution of $D$ and evaluates a durable schedule $W_1,W_2,\ldots$.

## Publication History

- **AsiaCCS 2026 Cycle 2, submission 28:** three reviews; two weak rejects and one reject.
- **ACM TWEB, TWEB-26-0034:** final rejection; the decision prohibits resubmitting a revision to TWEB.
- **Next submission:** a new, better-matched applied-security, cloud-systems, or measurement venue.

The original decision letters are preserved verbatim in [`reasearch paper and comments/`](reasearch%20paper%20and%20comments/).

### Reviewer consensus

| Concern | Support | Required response |
| --- | ---: | --- |
| Evaluation too small, no repeated trials, weak ground truth/statistics | 5/6 | Replace legacy results with a controlled repeated campaign. |
| AWS-only design or weak portability | 4/6 | Separate provider-neutral policy from adapters and validate a second cloud if feasible. |
| Missing baselines and comparisons | 4/6 | Compare safe-delete, CloudFront, scanners, Prisma where accessible, static waiting, and DART. |
| Limited novelty/orchestration/tools-paper framing | 3 explicit + 1 mixed/partial | Lead with measurement and DART, not AWS service composition. |
| False positives, blind deletion, legitimate redeployment disruption | 3-4/6 | Add benign trials and non-destructive policy decisions. |
| Static $w_t$ is fragile and deallocation is variable | 2-3/6 | Measure $D$ and use adaptive durable retries. |
| Narrow resource and DNS-record coverage | 3/6 | Restore Elastic IP/A and precisely scope aliases, AAAA, and DNAME. |

The novelty tally is intentionally not `6/6`. AsiaCCS 28B and TWEB R2/R3 explicitly made the limited-novelty criticism. TWEB R1 was mixed: it called the work a tools paper but also called the event-driven approach novel. AsiaCCS 28A and 28C did not make this criticism.

Additional reviewer requirements are to define authoritative ground truth; test faster attacker polling, event delivery, DNS effects, regions, and configurations; compare safe-delete and CloudFront; evaluate benign redeployment; avoid blind DNS deletion; use durable orchestration; publish least-privilege IAM and complete costs; and correct citation, naming, terminology, and formatting errors.

## Original Thesis and Submitted Experiments

### Thesis scope

The thesis studied S3 website CNAME and alias-A records, Elastic Beanstalk CNAMEs, released Elastic IPs, and terminated or hibernated EC2 public addresses. It proposed an event-driven CloudTrail, EventBridge, Step Functions, Lambda, Route 53, and SES pipeline. The thesis used seven test subdomains; the submitted paper narrowed this to four and omitted the EC2/Elastic-IP path.

### Submitted setup

- One owned domain and one public Route 53 hosted zone.
- One documented region: **`us-east-1`**.
- Four records: light Elastic Beanstalk CNAME, heavy Elastic Beanstalk CNAME, S3 website CNAME, and S3 website alias A.
- Lambda runtime **Node.js 20.x**, x86-64, 128 MB, with Lambda Insights.
- Seven attacker attempts at 0, 5, 10, 15, 20, 25, and 30 minutes after deletion.
- Framework wait $w_t$ varied over the same interval.
- No documented independent repetitions or confidence intervals.

The current DART artifacts use Python 3.11/3.12. The revised manuscript must describe the implementation actually deployed and evaluated rather than retaining inconsistent Node.js claims.

### Legacy results and interpretation

| Experiment | Legacy observation | Required interpretation |
| --- | --- | --- |
| Elastic Beanstalk, `t3.micro` | Lowest reported attack-success ratio at $w_t=5$ minutes | Preliminary single-configuration observation, not a general optimum. |
| Elastic Beanstalk, `t3.large` | Lowest reported ratio at $w_t=10$ minutes | Does not prove workload causes longer deallocation. |
| S3 website CNAME | Attacker failed during 30 minutes and reportedly succeeded after 68 minutes | Primarily provider name retention, not framework effectiveness. |
| S3 website alias A | Attacker reportedly succeeded after 61 minutes | Preliminary observation, not a one-hour guarantee. |
| EC2/Elastic IP, thesis only | DNS cleanup reportedly completed within ten seconds | Not a submitted-paper result and missing a precise timing method. |

The legacy $\alpha=a/7$ counts correlated attempts within one episode. The revised evaluation reports both per-attempt outcomes and the probability that an independent deletion episode is ever taken over. Infinite control time becomes an explicit observation horizon and censoring rule.

### Weaknesses in the legacy evidence

- One domain, one region, a tiny resource set, and no confidence intervals.
- “Light” and “heavy” configurations do not establish a causal workload effect.
- Five-minute attacker polling is too coarse for an automated adversary.
- The S3 all-zero result is confounded by provider cooldown and a short observation horizon.
- HTTP and browser errors are candidate indicators, not ownership ground truth.
- Event delivery, deallocation, API execution, attacker timing, and DNS observation were collapsed into one wait.
- DNSSEC was enabled but never evaluated as an ablation.
- CPU, memory, and network metrics were not tied to a scalability claim.
- Recreating an empty resource preserves control of a name but does not restore the deleted application.

## Revised Contributions and Policy

### Deallocation measurement

Measure $D$ repeatedly by resource class, region, endpoint form, and selected configuration factors. Report raw logs, actual sample sizes, distributions, tail quantiles, confidence intervals, errors, and censored episodes.

### Formal reclaim race and DART

Model provider release, attacker attempts, and defender attempts. DART uses durable repeated attempts rather than one static wait, learns delay history per resource class and region, and states guarantees only under an explicit $a_{min}$ and estimated support of $D$. Current simulator distributions are illustrative until calibrated with real AWS data.

### Safe remediation

Resource recreation is one option, not the universal default:

- **DNS deletion** for fully retired internal names.
- **Controlled placeholder** where old external references should remain under organizational control.
- **Quarantine** when intent or ownership is ambiguous.
- **Human approval** when policy evidence is insufficient.

A failed reclaim attempt is not proof that an attacker owns the resource.

## Required Experiment Campaign

All trials use researcher-owned domains, accounts, and inert markers. The final matrix is frozen after pilots establish current provider behavior, quotas, cost, and feasible horizons.

| Resource class | DNS/endpoint form | Principal factors | Outcomes |
| --- | --- | --- | --- |
| S3 website | Regional website CNAME | Region, DNSSEC, run time | $D$, event latency, winning account, DNS/marker time |
| S3 website | Route 53 alias A where supported | Region, DNSSEC | Same outcomes plus alias matching correctness |
| Elastic Beanstalk | Environment CNAME | Region and controlled configuration factors | $D$, teardown interval, errors, cost |
| Elastic IP | Ordinary A | Region and bounded allocation protocol | Release/reallocation behavior, exposure, quotas |

The submitted paper called four deployments separate experiments: Elastic Beanstalk `t3.micro`, Elastic Beanstalk `t3.large`, S3 website CNAME, and S3 website alias A. The revised campaign has four core resource/endpoint paths in the matrix above. The two Elastic Beanstalk sizes become controlled configuration cells within one path, while Elastic IP restores the ordinary-A path omitted from the submitted paper. `AAAA` and `DNAME` remain feasibility pilots unless evidence justifies promoting them into the main matrix. Therefore, report both the four legacy experiments for direct comparison and the revised cell structure; do not imply that the entire revised campaign contains only four executions or cells.

Before freezing the matrix, run controlled feasibility pilots for `AAAA` and `DNAME`, as requested by the CCS reviewer. If either record type yields a reproducible, ethically controlled AWS dangling-pointer path, add it to the main campaign with the same measurement discipline. Otherwise, report the negative result and explain the blocking DNS or AWS resource semantics. Classify the remaining Route 53 record types using explicit inclusion criteria; do not label an untested type as safe or failed, and provide a supported reason for every exclusion.

Run 15 independent episodes in every approved main cell initially. Before collection, define a precision and stability rule using the primary outcome's confidence-interval width and the stability of the median and upper-tail delay estimates. Extend only cells that fail that rule, up to a maximum of 30 episodes. Report the actual $n$, the stopping decision, stopped cells, and censoring; do not stop early merely because a result looks favorable.

The result artifacts must preserve every field needed to reconstruct the submitted manuscript's tables and figures: resource/record form, Elastic Beanstalk configuration, framework wait $w_t$, attacker attempt schedule and outcomes, attack-success ratio $\alpha$, subdomain-control time $\tau$, Lambda memory usage $M$, CPU time $t_{cpu}$, and network bytes $b_t$. Preserve legacy values as a separately labeled historical dataset rather than mixing them with new observations. The revised per-episode schema additionally records trial and cell identifiers, account roles, region, zone and DNSSEC condition, policy, timestamps and interval-censored $D$, attacker/defender attempts, winning account, inert-marker verification, event/API/DNS latency, errors, retries, censoring, cleanup, and cost. Derive publication tables and graphs from immutable raw records with versioned scripts; finalize their displayed schemas after pilots, before the main campaign is frozen.

Policy and adversary comparisons include no defense, the legacy static wait, a measured-percentile single attempt, safe-delete, and DART; five-minute, one-minute, and faster bounded attackers; and explicit DART assumption-violation tests below $a_{min}$.

Safety and correctness trials include legitimate redeployment, duplicate/delayed events, throttled or failed APIs, missing ownership metadata, matcher variants, quarantine, placeholder creation, DNS deletion, approval, disruption, and recovery.

### Baselines

- **Safe-delete:** evaluate wrapped deletion and out-of-band paths it cannot intercept.
- **CloudFront:** evaluate as a preventive provider design for supported CloudFront paths, not a universal replacement.
- **External scanners:** run only against the controlled zone and compare detection coverage and latency.
- **Prisma Cloud:** quantify only if a suitable licensed version is available; otherwise provide a verified version-qualified comparison.
- **Second cloud:** implement one Azure or GCP adapter if accounts and billing are supplied; otherwise label the mapping design-only.

### Statistical treatment

- Preserve attempt-level rows and episode summaries.
- Report actual sample sizes, missing data, and censoring.
- Use empirical CDFs and justified 95% confidence intervals.
- Separate provider deallocation from defender effectiveness.
- Avoid causal workload claims without controlled factors.
- Fit and evaluate adaptive policies on non-overlapping or time-ordered data.
- Publish raw machine-readable results and analysis code.

## Repository Layout

| Path | Purpose |
| --- | --- |
| [LaTEx/](LaTEx/) | Submitted and revised ACM LaTeX source, bibliography, figures, and PDF. |
| [`reasearch paper and comments/`](reasearch%20paper%20and%20comments/) | Submitted text and verbatim decision letters. |
| [thesis/](thesis/) | Chapter-level thesis notes. |
| [new_paper/code/](new_paper/code/) | Python timing simulator, DART model, and tests. |
| [new_paper/paper/](new_paper/paper/) | Formal model, algorithm, baselines, cross-cloud mapping, and outline. |
| [new_paper/results/](new_paper/results/) | Simulator outputs and controlled multi-account AWS ground truth. |
| [new_paper/testbed/](new_paper/testbed/) | Controlled S3, EC2/EIP, optional Elastic Beanstalk, and Route 53 Terraform. |
| [new_paper/aws-dart/](new_paper/aws-dart/) | Defensive AWS DART controller scaffold. |
| [site/](site/) | Local progress and result pages. |
| [todo.md](todo.md) | Inputs and approvals required for all experiments. |
| [AGENTS.md](AGENTS.md) | Machine-readable repository and safety instructions. |

## Current Status

- The simulator reproduces the legacy Elastic Beanstalk table and demonstrates static-policy fragility.
- The DART simulator and formal model exist, but current delay distributions are illustrative.
- The Terraform testbed validates but has never been applied.
- The AWS account was cleaned before the new campaign.
- Account `150572493366` is the combined controller, DNS, and victim account. The `coll-controller-victim` role and local assume-role profile are configured and verified.
- Account `065247282231` is the controlled-attacker account. Its service-scoped `coll-attacker` role and local profile are configured and verified; the bootstrap user no longer has administrator access.
- The research domain is `slopixel.site`; Route 53 public hosted zone `Z045903426ZKGQDW93H9U` is publicly delegated through the `.site` registry.
- Approved AWS regions are `us-east-1`, `ap-south-1`, and `eu-west-1`. The pilot and entire AWS campaign stop limits are `$10 USD` and `$30 USD`, respectively; campaign budgets are split `$25 USD` for controller/victim and `$5 USD` for attacker.
- Budgets are active in both accounts: `coll-controller-budget` at `$25 USD` with verified 50%, 80%, and 100% actual-cost alerts, and `coll-attacker-budget` at `$5 USD` with configured alerts.
- Root MFA is confirmed for both accounts, and neither root user has access keys.
- Cross-cloud scope is design-only: retain the verified Azure/GCP capability mapping but make no measured cross-provider claims.
- The AWS DART controller still has unfinished event mapping and service adapters.
- One real multi-account S3 resource-only pilot dataset exists: `s3r-use1-p001` was right-censored at 600 seconds after 10 failed controlled-attacker claims, with complete cleanup. It is readiness evidence, not a main-cell distribution.
- The first 15-episode S3 resource-only campaign is complete: all 15 unique names became claimable by the controlled attacker in intervals bounded between 3538.190 and 3660.232 seconds after successful victim deletion. Every claim was verified with an attacker marker, all cleanup completed, and the final audit found zero buckets in both accounts. The observed reclaim proportion is 1.000 (95% Wilson CI 0.796-1.000). This isolates provider-side name release; it is not yet a DNS takeover or DART-policy result.

## Manuscript Revision Checklist

This table consolidates the former page-by-page checklist. Page numbers refer to the submitted manuscript and may shift during revision.

| Original page | Required change |
| ---: | --- |
| 1 | Retitle and rewrite the abstract around measurement, the reclaim race, DART, and measured findings only. |
| 2 | Correct reference attribution, narrow the dangling-resource scope, and justify AWS as a measurement setting. |
| 3 | Treat public incidents as impact examples, not evidence the system would have prevented them. |
| 4 | Separate measurement, formal/policy, and implementation contributions. |
| 5 | Explain A, AAAA, CNAME, DNAME, Route 53 aliases, and exact measured scope; use `EB`, not `EBS`, for Elastic Beanstalk. |
| 6 | Position internal event data precisely against external scanners and correct citations. |
| 7 | Add verified CloudFront and Prisma Cloud comparisons. |
| 8 | Present measurement and DART as novelty; compare safe-delete and explain out-of-band deletion coverage. |
| 9 | Replace universal recreation with policy-based deletion, placeholder, quarantine, or approval. |
| 10 | Specify CloudTrail events, delivery latency, regions, idempotency, and duplicate/delayed handling. |
| 11 | Separate latency variables, replace static timing, and reconcile Node.js versus Python implementation text. |
| 12 | Add canonical endpoint matching, redeployment checks, durable retries, safe failure, and Elastic IP/A coverage. |
| 13 | Fix pricing notes and report complete cost assumptions and per-episode cost. |
| 14 | Add baseline tables, provider-neutral architecture, second-cloud evidence if available, and durable orchestration. |
| 15 | Publish the actual account-role, region, hosted-zone, configuration, policy, and trial matrix with ground truth. |
| 16 | Publish least-privilege IAM and move the parameterized threat model before system design. |
| 17 | Cite attack procedures, test faster controlled attackers, and state the owned-resource ethical boundary. |
| 18 | Validate diagnostic indicators and distinguish them from ownership ground truth. |
| 19 | Replace correlated seven-attempt ratios with repeated episode statistics, confidence intervals, and censoring rules. |
| 20 | Replace the two-case EB conclusion with controlled, repeated configuration measurements. |
| 21 | Replace “five minutes is optimal” with measured adaptive policy results and durable retries. |
| 22 | Reframe S3 CNAME results as provider behavior plus measured policy effectiveness. |
| 23 | Replace isolated S3 values with distributions; separate provider protection from DART protection. |
| 24 | Add benign behavior, false-remediation, disruption, recovery, discriminator, and cost evaluation. |
| 25 | Compare no defense, static wait, safe-delete, applicable preventive/detection baselines, and DART. |
| 26 | Rewrite conclusions around measured distributions, uncertainty, policy limits, and honest scope. |
| 27 | Verify every citation, author, venue, DOI, URL, product claim, and bibliography format. |

## Definition of Done

The revision is ready for a new venue only when:

1. The prerequisites in [todo.md](todo.md) are satisfied or explicitly scoped out.
2. The real controlled campaign replaces the legacy results.
3. Every numeric claim has raw data, reproducible analysis, and uncertainty.
4. DART is evaluated against no defense, static timing, percentile timing, and safe-delete; CloudFront, scanners, and Prisma are treated according to available evidence.
5. Benign redeployment, false remediation, disruption, recovery, and cost are measured.
6. The exact deployment, IAM policy, source, and analysis are archived reproducibly without secrets.
7. Cross-cloud claims do not exceed implemented evidence.
8. Every reviewer concern and checklist row above is addressed or explicitly bounded.
9. The abstract, contributions, results, limitations, and conclusion make the same defensible claims.
10. The manuscript targets a new venue because TWEB is closed to this revision.

---

## Quick start

### 1. Run the simulator

The simulator models the attacker-vs-defender timing race and is **standard-library only** (no
NumPy, no external deps).

```bash
cd new_paper/code
python -m exposure_sim
```

Results are written to [new_paper/results/](new_paper/results/).

### 2. Run the tests

The tests lock the model to the thesis's published numbers and make no network calls. They run
with a zero-dependency runner (pytest optional):

```bash
cd new_paper/code
PYTHONPATH=. python tests/test_model.py
PYTHONPATH=. python tests/test_dart.py
# or, if pytest is installed:
python -m pytest -q
```

### 3. Build the paper (optional)

Requires a TeX distribution (e.g. TeX Live). The ACM class `acmart.cls` is generated from
`acmart.ins` by the Makefile.

```bash
cd LaTEx
make
```

The compiled `sample-manuscript.pdf` is committed so you can read the paper without a TeX install.

---

## Infrastructure (Terraform)

`new_paper/testbed/` and `new_paper/aws-dart/` contain Terraform. Before running either:

- Copy `terraform.tfvars.example` to `terraform.tfvars` and fill in **your own** values.
- `terraform.tfvars`, `*.tfstate*`, and `.terraform/` are git-ignored — **never commit them**.
- These provision or observe resources in an AWS account **you control**. They can incur cost;
  review `terraform plan` before `apply`.

```bash
cd new_paper/testbed
cp terraform.tfvars.example terraform.tfvars   # then edit
terraform init
terraform plan
```

---

## Ethics & safety

This is dual-use research. Everything here is **detection/defense-oriented**:

- **No active scanning, enumeration, or probing** of domains you do not own.
- Experiments run against **local simulation** or **AWS accounts you control** only.
- Do **not** add mass-scanning or takeover-automation tooling aimed at third-party domains.

See [AGENTS.md](AGENTS.md) for the full rules.

---

## Contributing

1. Create a branch for your change; open a pull request.
2. Keep secrets out of the repo — no access keys, account IDs, `.tfstate`, or `terraform.tfvars`.
3. Run the tests in `new_paper/code/` before pushing.
4. Use short, imperative commit summaries: `area: short summary` (e.g. `sim: add stochastic D sweep`).

The complete safety and repository rules are in [AGENTS.md](AGENTS.md). Experiment prerequisites and approval gates are in [todo.md](todo.md).
