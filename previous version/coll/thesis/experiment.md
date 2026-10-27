----------------------------
EXPERIMENTS, RESULTS & CONCLUSION
----------------------------

----------------------------
CHAPTER 4 — EXPERIMENTAL DESIGN (4.1)
----------------------------

[+] 4.1.1 Simulation Setup
    [+] Real domain `shambhavi.link` registered on AWS Route 53.
    [+] Public hosted zone created (so DNS records are queryable from anywhere on the internet, not just from a VPC). Justification: they're studying takeovers of public subdomains, so the zone has to be public.
    [+] DNSSEC key signing turned on for the hosted zone. Route 53 creates a Delegation Signer (DS) record in the parent zone to authenticate DNSSEC signatures for the subdomains. This is deliberate: it lets the thesis show that DNSSEC does NOT protect against this class of attack (the records stay authentic, the underlying resource just changes hands).
    [+] All AWS resources are deployed in `us-east-1`.
    [+] Seven test subdomains created (Table 4.1):
        [+] `ebscnamesmall.shambhavi.link` — CNAME → EBS env, Python 3.11, `t3.micro`, 1 AZ, no DB. ("light workload")
        [+] `ebscnamelarge.shambhavi.link` — CNAME → EBS env, Python 3.11, `t3.large`, 4 AZs, Amazon RDS attached. ("heavy workload")
        [+] `s3cname.shambhavi.link` — CNAME → S3 bucket.
        [+] `s3a.shambhavi.link` — A record → S3 bucket (Route 53 Alias).
        [+] `eccterminated.shambhavi.link` — A → EC2 instance (will be terminated).
        [+] `ecchibernate.shambhavi.link` — A → EC2 instance (will be hibernated).
        [+] `eccelasticip.shambhavi.link` — A → Elastic IP attached to EC2.

[+] Framework components actually deployed (matches the design from Chapter 3):
    [+] AWS CloudTrail — new trail capturing Management events (Read + Write API activity).
    [+] AWS EventBridge — two rules: one for S3 `DeleteBucket`, one for EBS `TerminateEnvironment`. Each rule is wired to its own Step Functions state machine.
    [+] AWS Step Functions — two standard state machines (one per resource type), each with exactly two states: Wait → Lambda Invoke. The Wait time is the experiment variable `w_t`.
    [+] Amazon SES — verified email identity used to send "RECREATION" and "DELETION" notifications.
    [+] AWS Lambda — three separate functions: one for S3, one for EBS, one for dangling IPs. Runtime = Node.js 20.x, arch = x86_64, memory allocation = 128 MB. CloudWatch Lambda Insights is enabled to collect per-invocation system metrics.

[+] Table 4.2 — Framework permissions (Principle of Least Privilege).
    [+] AWS Step Function: `lambda:InvokeFunction`.
    [+] AWS Lambda — S3: `route53:*`, `ses:*`, `logs:CreateLogGroup`, `logs:CreateLogStream`, `logs:PutLogEvents`, `s3:createBucket`, `s3:Get*`, `s3:List*`, `s3:Describe*`, `s3-object-lambda:Get*`, `s3-object-lambda:List*`.
    [+] AWS Lambda — EBS: `route53:*`, `ses:*`, log permissions, `AdministratorAccess-AWSElasticBeanstalk`.
    [+] AWS Lambda — IP: `route53:*`, `ses:*`, log permissions, `ec2:AmazonEC2ReadOnlyAccess`.

[+] 4.1.2 Attack Procedure — they replay the attack from Chapter 3 (subdomain enumeration → identify dangling resource → attempt re-creation in attacker account). Used only as the adversary harness for evaluation.

----------------------------
CHAPTER 4 — METRICS (4.2.1)
----------------------------

[+] Methodology: after deleting a resource, simulate the attacker performing a takeover every 5 minutes, for 7 attempts (so 0, 5, 10, 15, 20, 25, 30 min after deletion). Vary the framework's Wait time `w_t` from 0 to 30 minutes in 5-minute steps. Each cell of the resulting table is one experiment.

[+] 4.2.1.1 Attack Success Ratio (α):
    [+] α = a / a_t, where a = number of successful attacker takeovers, a_t = total takeover attempts.
    [+] Since 7 attempts are made per experiment, a_t = 7. So α is in {0, 1/7, 2/7, …, 1}.

[+] 4.2.1.2 Subdomain Control Time (τ):
    [+] τ = t_d − t_a, where t_a = time the attacker's takeover succeeded and t_d = time the framework deleted the dangling DNS record.
    [+] Conceptually similar to prior work's "abuse duration" metric ([10]) which measured how long attacker-uploaded HTML stayed live.
    [+] τ = ∞ means the framework never deleted the record (i.e., it failed to act because `w_t` was too short and the framework completed before AWS had actually deallocated the resource).

[+] 4.2.1.3 Memory Usage (M):
    [+] M = (m / m_t) × 100, where m = memory used by the Lambda invocation and m_t = memory allocated to the Lambda.
    [+] m_t = 128 MB in this study. So M is a percentage.

[+] 4.2.1.4 CPU Time Usage (t_cpu):
    [+] t_cpu = t_kc + t_uc — sum of kernel-mode and user-mode CPU time of the Lambda invocation. Reported in ms.

[+] 4.2.1.5 Network Usage (b_t):
    [+] b_t = b_tx + b_rx — total bytes sent + received by the Lambda. Always > 0 because the Lambda calls AWS APIs. Reported in KB.

----------------------------
CHAPTER 4 — EXPERIMENTS AND RESULTS (4.2.2 – 4.2.8)
----------------------------

[+] 4.2.2 Elastic Beanstalk with Light Workload (`ebscnamesmall`, t3.micro, 1 AZ, no DB)
    [+] Attack run 7 × every 5 minutes after deletion, while varying `w_t` from 0 → 30 min.
    [+] Key observation: the environment was fully deallocated within 0–5 minutes after the user pressed delete.
    [+] If `w_t` ≤ 5 min → the Lambda fires before AWS finishes the deletion, so its re-creation call fails (the env still "exists"); the framework then takes no action. Attacker can permanently take over after the 5-min mark → τ = ∞.
    [+] If `w_t` > 5 min → Lambda successfully recreates the env as a placeholder → attacker fails on every attempt → α drops.
    [+] If `w_t` > 10 min → even if the attacker had already grabbed the name, the framework falls back to deleting the dangling DNS entry (rescues a compromised subdomain).
    [+] Conclusion for light workload: ideal `w_t` ≈ 5 minutes.

[+] 4.2.3 Elastic Beanstalk with Heavy Workload (`ebscnamelarge`, t3.large, 4 AZs, RDS)
    [+] Same procedure. Deallocation now takes 5–10 minutes (more resources to tear down).
    [+] Ideal `w_t` ≈ 10 minutes.
    [+] Important takeaway: the optimal `w_t` for EBS is workload-dependent and cannot be pre-computed (instance type, AZ count, DB attachment all influence deallocation time). Therefore `w_t` must be configurable per environment.

[+] Table 4.3 — α vs `w_t` for EBS (numeric extract):

| w_t (min) | α light | α heavy |
|-----------|---------|---------|
| 0  | 0.86 | 0.71 |
| 5  | 0.00 | 0.71 |
| 10 | 0.14 | 0.00 |
| 15 | 0.29 | 0.14 |
| 20 | 0.43 | 0.29 |
| 25 | 0.57 | 0.43 |
| 30 | 0.71 | 0.57 |

    [+] Interpretation: α follows a V-shape — high at w_t = 0 (Lambda raced AWS and lost), drops to 0 at the ideal window, then climbs back up as the wait grows (because while the Lambda sleeps, the attacker has more time to seize the name first).

[+] Table 4.4 — τ vs `w_t` for EBS (numeric extract, minutes; ∞ means never recovered):

| w_t (min) | τ light | τ heavy |
|-----------|---------|---------|
| 0  | ∞ | ∞  |
| 5  | 0 | ∞  |
| 10 | 5 | 0  |
| 15 | 10 | 5 |
| 20 | 15 | 10 |
| 25 | 20 | 15 |
| 30 | 25 | 20 |

    [+] τ grows linearly with `w_t` once past the ideal window: the longer the Lambda waits, the longer the attacker holds the subdomain before the fallback "delete the DNS record" branch runs.
    [+] Figures 4.1 and 4.2 plot α and τ together for light and heavy workloads, making the V-shape explicit.

[+] 4.2.4 Amazon S3 Bucket with CNAME Record Alias (`s3cname.shambhavi.link`)
    [+] After bucket deletion, framework re-creates the bucket in the org's account.
    [+] Observation: the legitimate user (the framework) can recreate the bucket almost immediately, but an attacker trying to claim the same name+region fails for ~68 minutes with `ConflictingConditionalOperation` (Figure 4.3 shows the exact error popup).
    [+] Result: α = 0 for every `w_t` value tested (Table 4.5, left column: all zeros).

[+] 4.2.5 Amazon S3 Bucket with A Record Alias (`s3a.shambhavi.link`)
    [+] Same setup but bucket is mapped via an A-record alias to the S3 website endpoint.
    [+] Attacker can recreate the bucket only after ~61 minutes.
    [+] Result: α = 0 for every `w_t` value tested (Table 4.5, right column: all zeros).
    [+] Author's interpretation: the ~1-hour delay confirms AWS's published guidance that bucket deletion is queued at the backend; the queuing introduces ambiguity about the exact deallocation timestamp, but in practice it gives the framework a wide and forgiving window for S3 — any non-trivial `w_t` works.

[+] Table 4.5 — α vs `w_t` for S3 (CNAME and A): all entries are 0 across w_t ∈ {0, 5, 10, 15, 20, 25, 30}.

[+] 4.2.6 EC2 instance with A Record: Terminated instance (`eccterminated.shambhavi.link`)
    [+] Procedure: t2.micro Amazon Linux EC2 with an A record. Terminate the instance.
    [+] Within 10 seconds, the framework detected the change, deleted the dangling A record, and sent the SES email.
    [+] Effectiveness: the framework successfully removed the dangling A record. Performance metrics (M, t_cpu, b_t) are reported in Figure 4.5.

[+] 4.2.7 EC2 instance with A Record: Hibernated instance (`ecchibernate.shambhavi.link`)
    [+] Same as 4.2.6 but the EC2 was created with hibernation enabled and is hibernated rather than terminated. (Hibernation releases the public IP, which is the actual takeover risk.)
    [+] Framework reacted within 10 seconds again and removed the dangling A record.

[+] 4.2.8 EC2 instance with A Record associated with Elastic IP (`eccelasticip.shambhavi.link`)
    [+] Procedure: launch t2.micro, attach an EIP from the account, point an A record at the EIP, then release the EIP.
    [+] Same outcome — A record removed within 10 seconds, email notification sent.

[+] Figure 4.4 — Performance plots for the resource-takeover path (S3 CNAME, S3 A, EBS light, EBS heavy):
    [+] Memory M ≈ 0.80–0.88% of 128 MB across w_t = 0–30 min — essentially flat. Implication: Lambda memory cost is dominated by the AWS SDK runtime, not by waiting.
    [+] CPU t_cpu ≈ 180–280 ms — varies non-monotonically with `w_t`; no clean pattern.
    [+] Network b_t ≈ 73–77 KB — small and stable. The Lambda only ever makes a handful of Route 53 / S3 / EBS API calls.

[+] Figure 4.5 — Performance plots for the dangling-IP path (Terminated, Hibernated, Elastic IP):
    [+] Memory M ≈ 99.5–100% — much higher than the resource path because Lambda also has to enumerate EIPs and ENIs.
    [+] CPU t_cpu rises from ~155 ms (Terminated) to ~185 ms (Hibernated) and drops to ~155 ms (Elastic IP).
    [+] Network b_t falls from ~90 KB (Terminated) to ~72 KB (Elastic IP) — fewer cross-references needed for the EIP case.

[+] 4.2.9 Final Discussions (the synthesis paragraph):
    [+] (i) α is minimised when re-creation happens inside the ideal `w_t` window. Triggering too early → max α. Triggering too late → α grows gradually with each extra minute.
    [+] (ii) S3 buckets need re-creation within ~1 hour to prevent exploitation. EBS deallocation time is dynamic (depends on instance type, count, AZs), so pre-calculating `w_t` for EBS is impractical; same for S3 (deletion queue). Empirical tuning per resource class is unavoidable.
    [+] (iii) Other Lambda metrics (M, t_cpu, b_t) show no specific dependence on `w_t` — the framework is essentially free to run.
    [+] (iv) Key limitation acknowledged by the author: the entire framework hinges on guessing the AWS deallocation timestamp. If AWS itself surfaced that timestamp via an event, the user-defined `w_t` could be eliminated and the attack surface shrunk to near zero. Author suggests AWS could also adopt the [10] recommendation of randomised resource names to make name re-claim infeasible.

----------------------------
CHAPTER 5 — DISCUSSIONS AND CONCLUSIONS
----------------------------

[+] 5.1 Conclusion (paraphrase of pp. 54–55):
    [+] The study investigates subdomain takeover vulnerabilities caused by improper resource deallocation in AWS.
    [+] Contribution recap: a novel prevention framework that leverages AWS log data and simulated attacker behaviour to identify and mitigate the vulnerability.
    [+] Demonstrated: significant reduction in attack success rate and attacker control time over vulnerable subdomains.
    [+] Key finding: timing matters — there is an "ideal time window" for resource re-creation that minimises attack success.
    [+] Early re-creation fails because AWS hasn't fully deallocated yet. Delayed re-creation gives the attacker more control time. The ideal window for S3 is wide (recreation possible within ~1 hour), for Elastic Beanstalk it is dynamic (depends on workload).
    [+] The framework also extends to dangling A records (released Elastic IPs / public IPs); successfully mitigated subdomain-takeover attempts leveraging stale A records.
    [+] Overall: a scalable, adaptable prevention framework demonstrably effective inside AWS.

[+] 5.2 Future Work (combining pp. 54 and the upside-down continuation on p. 56-ish):
    [+] Cover dangling A records associated with IP address changes more comprehensively, including scenarios where attackers exploit stale A records pointing to outdated IPs (the framework currently treats this with a simpler heuristic).
    [+] Extend to multi-account / cross-cloud / hybrid environments. The current framework assumes a single AWS account; an organisation with multiple AWS accounts (or AWS + GCP/Azure) would need integration work.
    [+] Broaden DNS compatibility. The current framework focuses on AWS Route 53; supporting other DNS hosting services (Cloudflare, Google Cloud DNS, etc.) would widen its scope. Implementation idea: modular adapters for different DNS management APIs.
    [+] Collaborate with AWS to obtain real-time deallocation time. This would eliminate the reliance on estimated `w_t` values and further minimise the attacker's window of opportunity. (This is the same point made in 4.2.9 — surfaced again as the highest-leverage future improvement.)

----------------------------
WHAT THE EVALUATION ACTUALLY PROVES (HONEST READ)
----------------------------

[+] Strong claims, well-supported:
    [+] For S3 (both CNAME and A-record paths), the framework drives α to 0 at every `w_t` tested — the attacker's ~1-hour reclaim cooldown does the heavy lifting.
    [+] For dangling A records (terminated / hibernated EC2, released EIP), the framework removes the record within 10 seconds — fast and effective.
    [+] For EBS, the V-shape curves in Figures 4.1/4.2 cleanly demonstrate that an ideal `w_t` exists and that mistuning it in either direction degrades protection.
    [+] Lambda resource usage is negligible across the board — the framework is cheap to run.

[+] Weak / soft claims to flag in revision:
    [+] N = 1 domain, N = 7 subdomains, N = 7 attack attempts per cell. No statistical treatment — every number in Tables 4.3–4.5 is a single observation. A reviewer will ask for repeated trials and confidence intervals.
    [+] Only two EBS configurations (light / heavy). The claim that `w_t` is "dynamic" is supported only by the gap between 5 and 10 minutes. A bigger sweep (varying instance type, AZ count, DB attached vs not, independently) would actually prove dynamism.
    [+] The S3 result is essentially "AWS's own 60-min reclaim cooldown protects us" — the framework's marginal contribution there is the SES notification + DNS-record cleanup, not the prevention of α > 0. The thesis somewhat overclaims its own role in this case.
    [+] DNSSEC is dismissed as ineffective but the experiment doesn't isolate it — it's enabled throughout. A real ablation would compare DNSSEC-on vs DNSSEC-off.
    [+] The attacker model assumes the attacker doesn't watch CloudTrail-equivalent signals externally and isn't faster than `w_t`. The framework's optimal-window argument collapses if the attacker scripts re-creation attempts in a tight loop the moment the public DNS record returns NXDOMAIN. No measurement of attacker-side polling rate.
    [+] "Within 10 seconds" for the IP path is reported without methodology — wall-clock from what event? CloudTrail ingestion latency alone is typically multiple seconds, so the number is plausible but unverified in the snippets.


----x----x----x----x----x----
