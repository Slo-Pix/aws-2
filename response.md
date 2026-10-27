# Response to Reviewers — Paper #1348

We thank both reviewers for their careful and constructive reviews. We agree with the main concerns. The revision will make four central changes:

1. **Live evaluation of the defence.** The deployed framework will race a real attacker account; it will no longer be evaluated in simulation alone.
2. **A corrected timing model.** It will separate the delay before the *original owner* can re-create a name from the delay before *another account* can.
3. **A fully implemented and evaluated Elastic Beanstalk path**, plus a post-takeover containment experiment.
4. **A precise positioning against provider-side and open-source mitigations**, including S3 account regional namespaces, AWS's dangling-DNS reference implementation and OWASP Domain Protect. The paper's claims will be narrowed to what we evaluate.

Below, we answer each point and state the concrete revision we will make.

---

## Reviewer A

**A1. Recent AWS mitigations (S3 account regional namespaces, AWS reference implementation).**
We agree that the paper must discuss these. We will add a section on provider-side mitigations and run a short experiment.
- We will create buckets in the account regional namespace, delete them, and attempt cross-account re-creation (n=15).
- We will test whether such buckets can serve static website hosting under a custom hostname, which is the configuration most exposed to takeover.
- From these results we will give a scenario matrix: which bucket configurations are protected by the namespace and which remain exposed (existing global-namespace buckets, tooling that does not opt in, and any hostname-named website configuration the namespace cannot express).
- The namespace does not cover Elastic Beanstalk CNAMEs, which our framework does.

For AWS's reference implementation, we will describe its trigger model and coverage and add it to a comparison table (see B6). Our distinct contribution is event-driven reclamation within seconds of deletion that exploits the owner-only window, together with post-takeover containment.

**A2. The adaptive strategy is evaluated mainly in simulation.**
We agree. We will add a **live head-to-head experiment**.
- For each policy (no defence, static wait, p95 wait, immediate owner reclaim, and our adaptive policy), the deployed pipeline (EventBridge → Step Functions → Lambda) reclaims the resource while a separate attacker account polls every 15 s.
- We run 15 episodes per policy for S3 and for Elastic Beanstalk, in parallel, so S3's 60-minute window does not make the experiment impractical.
- We will report live takeover and permanent-takeover rates with Wilson intervals, side by side with the simulator's predictions.
- The simulation will remain only as a validated extrapolation to other attacker rates and parameters.

**A3. The simulation ignores the owner's immediate S3 reclaim.**
The reviewer is correct, and we thank them for this observation. Our simulator
incorrectly required the owner to wait for the cross-account release delay.
We have corrected the offline model to distinguish *D_owner* and *D_cross*.
With policy wait *w* after event/action latency *E*, the defender can reclaim
only when *E + w >= D_owner* and before another account has acquired the name.
Reclaim alone no longer unrealistically evicts an attacker; DNS containment is
a separate modeled action.

We have added the immediate-owner-reclaim baseline and regenerated the
simulation comparison. Under the S3 immediate-owner approximation and assumed
one-minute event/action latency, immediate reclaim and owner-aware DART both
achieve zero simulated takeover with one attempt. We therefore do not claim
an adaptive-policy advantage for S3. The legacy static and blind-p95 schedules
are retained for traceability, not presented as competitive owner policies.

These are corrected **simulation results**, not new live races. We have
additionally completed 45 live same-account S3 delete/recreate trials, 15 each
in us-east-1, ap-south-1, and eu-west-1. All succeeded on the first recreate
attempt (per-region 95% Wilson interval 79.6%-100%). Completed-call observations
give conservative bounds from zero to observed completion, at most 1.637 s
from deletion-request start in this sample; they do not prove exact-zero
eligibility. Four canaries are excluded and an earlier HTTP 500 setup failure
is disclosed separately. Cleanup was verified.
See [the measurements and limitations](results/e1/findings.md).

We additionally completed the reduced EB E1 scope: 10 same-owner trials in
us-east-1, all reaching verified Ready after reclaim (95% Wilson CI
72.2%-100%). None was accepted on the first attempt. Median and maximum
termination-request-to-create-acceptance spans were 132.726 s and 198.657 s.
Eligibility is interval-censored; these are not exact provider release times.
One successful canary and five earlier invalid/runner-error canaries are
excluded. Cleanup was independently audited; shared regional service storage
and deployment logs are retained. See [the EB evidence](results/e1/eb-findings.md).
E1 is complete at 55 valid trials in four cells, not the original six-cell
design. Existing EB simulation sensitivity scenarios remain assumptions until
explicitly recalibrated; live policy evaluation is still needed before claiming
where adaptive retry is empirically necessary.

**A4. No response after an attacker has already taken over.**
We will add an explicit containment action and evaluate it.
- **The action:** when the reclaim fails because another account holds the name, the framework removes the dangling record or re-points it to an organization-owned placeholder. Notify-only remains available as a policy option.
- **The experiment (n=15):** the attacker first takes over the name; we then measure the time to detect external ownership, the time until the DNS change propagates, and the time until public resolvers stop serving the attacker's content.
- **Legitimate re-deployments:** we also report false-containment rates when a legitimate account re-creates the resource.
- **Records that dangled before deployment:** we will add a periodic reconciliation sweep, since an event trigger cannot see records that were already dangling when the framework was installed.

---

## Reviewer B

**B1. Limited novelty.**
We will restate the contributions as specific, measured claims:
1. A controlled measurement of owner and cross-account release windows per AWS service and region.
2. An event-driven responder that exploits the owner window, with the deletion-to-remediation latency measured end to end.
3. Verified post-takeover containment.
4. Live evidence on when timing-aware retry is necessary and when an immediate reclaim suffices.

We will add a comparison table against prior work and tools, covering:
- prior studies: Frieß et al., Zhang et al., Squarcina et al., Liu et al. and Pauley et al.;
- tools: OWASP Domain Protect, AWS's reference implementation, Azure's script and CSPM tools.

The table compares trigger model, detection delay, automatic remediation, use of the owner window, and handling of already-hijacked resources. We will also expand the related-work section accordingly.

**B2. Elastic Beanstalk measured but not deployed.**
We implemented and evaluated the deployed EB restoration path in E2:
real termination events traversed CloudTrail, EventBridge, Lambda and
Step Functions, and 15/15 confirmatory replacements reached verified Ready
with the original CNAME and required isolation (95% Wilson CI 79.6%-100%).
Deletion-request-to-acquisition median/p95 were 189.223/207.098 s;
harness-observed verified Ready median/p95 were 314.693/350.691 s.
One successful canary is excluded; two earlier failed canary campaigns and
their corrections are disclosed. Controller teardown and independent final
cleanup were verified; shared EB support storage/logs remain retained.
See [E2 findings](results/e2/findings.md).

This is same-account deployed restoration, not a two-account race.
E1 separately reports owner-window bounds. The attacker race remains E4;
full marker content through the research subdomain remains E3, including
the attacker permissions previously missing. Those parts of B2 are not
claimed complete by E2.

**B3. Limited real-world prevalence.**
We will add a passive, ethical prevalence measurement.
- **Data:** public DNS datasets, for CNAME and alias records pointing to Elastic Beanstalk and S3 website endpoints.
- **Classification:** read-only checks only. For Elastic Beanstalk we use DNS resolution and the provider's availability API; for S3 we use the `NoSuchBucket` error code (see B8).
- **Ethics:** we never create resources under third-party names. We will re-measure over several weeks to estimate how long records stay dangling, report aggregate results, and notify affected owners.
- **Linking the results:** comparing dangling lifetimes with our measured release windows shows how much of the observed exposure the framework would close.

**B4. SSRF / AWS-infrastructure escalation claim.**
The reviewer is right. Taking over an Elastic Beanstalk hostname does not give the attacker the victim's IAM role or network access. We will remove this claim and replace it with impacts that hold, each stated with the trust relationship it requires:
- parent-domain cookies;
- OAuth redirect-URI allow-lists;
- CORS, CSP and postMessage allow-lists;
- machine clients that send credentials to the hostname;
- domain-validated certificate issuance.

We will state explicitly that the takeover does not reach the victim's AWS control plane.

**B5. AWS-only; multi-cloud not demonstrated.**
We will limit our claims to the evaluated AWS services in the title, abstract and contributions. The multi-cloud section will become a portability discussion. It will state that only the DNS lookup is provider-neutral, and that each provider's release behaviour must be measured before the timing model applies. If time permits, we will add a small pilot that measures owner and cross-account release delays for one name-based resource on another cloud, using the same two-account method.

**B6. Comparison with OWASP Domain Protect.**
We will describe Domain Protect's detection and automated takeover-prevention capabilities and include it in the comparison table. The key difference is the trigger model: a periodic scanner's exposure window is bounded by its scan interval, whereas our responder acts on the deletion event itself.
- **Analytical comparison:** we will evaluate both trigger models against the measured cross-account windows. A scan interval longer than about 3 minutes cannot protect Elastic Beanstalk names.
- **Experiment, budget permitting:** we will run Domain Protect in the same testbed on the same deletion episodes.

**B7. Deletion-to-remediation latency.**
We will correct a labelling error. The reported 18.7 s median is measured from the `DeleteBucket` API call to the completed reclaim, so it is already deletion-to-reclaim, not detection-to-reclaim. We agree that the breakdown is missing. In the revision we will instrument every stage across at least 30 episodes per service:
- the delete call;
- the CloudTrail event time;
- EventBridge delivery (the event delay *E*);
- the Lambda start;
- the reclaim;
- DNS propagation.

We will report the full distribution, not only the median, and the safety margin relative to each service's cross-account window.

**B8. HTTP 404 does not imply the name is available.**
We agree. We will key identification on the S3 error code rather than the HTTP status.
- **Possibly reclaimable:** `NoSuchBucket`.
- **Bucket exists, not takeable:** `NoSuchWebsiteConfiguration`, `NoSuchKey` and `AccessDenied`.

We will also distinguish "dangling" from "reclaimable now", since a `NoSuchBucket` name is still held for about 60 minutes. We will update Table 4 and add these cases to the matcher's test corpus.

**B9. Implications of the S3 account regional namespace.**
Please see A1. The revision will include the namespace experiment and the scenario matrix of protected and exposed configurations.

---

We will also tighten claims the evaluation did not support. These include "detects every deleted resource" and the abstract's description of the attack-rate reduction, which will be reported from live results. We will release all new campaign scripts and raw records in the anonymous artifact.
