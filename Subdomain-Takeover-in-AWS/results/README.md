# Result Artifacts

Generated AWS experiment records belong under `aws/<trial-id>/`:

- `events.jsonl`: append-only, request-level raw observations;
- `episode.csv`: one analysis-ready episode summary derived from the raw events.

The schema is defined in `code/exposure_sim/experiment_records.py`. Do not edit generated values manually or mix submitted-manuscript observations with new AWS measurements. Historical values must use a separately labeled legacy dataset.

One pilot episode is not a distribution. Tables and graphs must report actual sample size, units, censoring, configuration, and confidence intervals where applicable.

## Corrected simulation outputs

`headtohead-measured.csv`, `measured-dart-table.md`, and `paper-headtohead.png`
are regenerated from the corrected exclusive-ownership, two-delay simulator.
Their policy outcomes are simulated, not measured policy races. The measured
sample sizes (S3 n=45, EB n=15) refer to cross-account release brackets only.
S3 immediate owner eligibility is an approximation informed by four existing
`aws/dart-live-00*/early_attempt.json` records, all showing first-attempt
success. Those sidecars timestamp the start of a successful attempt; their
sub-millisecond offsets must not be reported as completed-call latency or
precise upper bounds on owner eligibility.

Event/action latency E=1 minute is assumed. EB owner delay is unmeasured; both
equal-to-cross-account and immediate-owner sensitivity scenarios are shown.
The CSV records these assumptions and simulation trial counts. Immediate reclaim
and owner-aware DART both use one attempt and have zero simulated S3 takeover
under these inputs; no S3 adaptive-policy advantage is established.

Attacker ownership is terminal for reclaim-only policies. "Permanent" denotes
no recovery under the modeled policy, not an observed infinite duration.
`grace-period-measured.csv` and `paper-grace-period.png` model idealized DNS
containment separately, not resource reclaim. No raw campaign records were
modified by this correction.

`headtohead.csv` and `sweep.csv` are historical illustrative exports from the
pre-correction model, with no current regeneration entry point. They are
superseded for policy claims by the corrected comparison above and must not be
used as evidence for S3 adaptive-policy superiority or post-takeover recovery.

The completed S3 resource-release campaign contains 15 independent episodes in `aws/s3r-use1-e001/` through `aws/s3r-use1-e015/`. Generated, reproducible outputs are:

- `experiment-1-episodes.csv`: all analysis-ready episode rows;
- `experiment-1-table.md`: manuscript summary with the Wilson confidence interval;
- `experiment-1-release-intervals.png`: last-failure/first-success brackets for each episode.

All 15 names were reclaimed by the controlled attacker and marker-verified. This dataset measures S3 bucket-name release without DNS; it must not be presented as a DNS takeover or DART-policy result.

The completed S3 website CNAME campaign contains 15 independent episodes in `aws/s3c-use1-r2-e001/` through `aws/s3c-use1-r2-e015/`. Each episode published a real CNAME in zone `Z045903426ZKGQDW93H9U` (`example-testbed.tld`) pointing at the victim S3 website endpoint, released the bucket while leaving the CNAME dangling, and let the controlled attacker reclaim the bucket name. Generated, reproducible outputs are:

- `experiment-2-episodes.csv`: all analysis-ready episode rows;
- `experiment-2-table.md`: manuscript summary with the Wilson confidence interval;
- `experiment-2-release-intervals.png`: last-failure/first-success brackets for each episode.

All 15 dangling CNAMEs were taken over. Ground truth is authoritative: the attacker `CreateBucket` succeeded, the attacker-specific marker was retrieved through the S3 API, and the still-published CNAME resolved to the attacker-owned website endpoint. The browser-style HTTP marker fetch is recorded only as a non-authoritative annotation; it was blocked by a local campus content filter (HTTP 307 to an on-campus block page) and must not be read as absence of takeover. This dataset measures cross-account DNS control via S3 website CNAME; it must not be presented as a DART-policy or detection/containment result.

The completed S3 website alias A campaign contains 15 independent episodes in `aws/s3a-use1-e001/` through `aws/s3a-use1-e015/`. Each episode published a real Route 53 *alias* A record for the victim S3 website endpoint (alias target `s3-website-us-east-1.amazonaws.com`, S3 website hosted zone `Z3AQBSTGFYJSTF`), released the bucket while leaving the alias dangling, and let the controlled attacker reclaim the bucket name. Generated, reproducible outputs are:

- `experiment-3-episodes.csv`: all analysis-ready episode rows;
- `experiment-3-table.md`: manuscript summary with the Wilson confidence interval;
- `experiment-3-release-intervals.png`: last-failure/first-success brackets for each episode.

All 15 dangling alias A records were taken over. Ground truth is authoritative: the attacker `CreateBucket` succeeded, the attacker-specific marker was retrieved through the S3 API, and the still-published alias A record resolved into the S3 website fleet (so S3 Host-header routing serves attacker content for that hostname). Unlike a CNAME, an alias A resolves to S3 website IP addresses for any bucket owner, so ownership is established by the S3 API marker, not by the record value. The browser-style HTTP fetch is again a non-authoritative annotation blocked by the campus filter. This dataset measures cross-account DNS control via S3 website alias A; it must not be presented as a DART-policy or detection/containment result.

The completed Elastic Beanstalk CNAME campaign contains 15 independent episodes in `aws/ebc-use1-e001/` through `aws/ebc-use1-e015/`. Each episode launched a healthy single-instance Elastic Beanstalk environment (solution stack `64bit Amazon Linux 2023 v4.13.5 running Docker`), published a real CNAME in zone `Z045903426ZKGQDW93H9U` (`example-testbed.tld`) pointing at the environment's `<prefix>.us-east-1.elasticbeanstalk.com` hostname, terminated the environment while leaving the CNAME dangling, and probed the released prefix from the separate attacker account. Generated, reproducible outputs are:

- `experiment-4-episodes.csv`: all analysis-ready episode rows;
- `experiment-4-table.md`: manuscript summary with the Wilson confidence interval;
- `experiment-4-release-intervals.png`: last-still-reserved/first-available brackets for each episode.

All 15 released prefixes became provider-reclaimable. Ground truth here is deliberately narrower than the S3 experiments and is labeled as such: the controlled attacker calls `elasticbeanstalk:CheckDNSAvailability` cross-account, and an `Available=true` response is AWS's own authoritative statement that the dangling CNAME's target is reclaimable by another account. The attacker does **not** stand up a replacement environment, so this dataset measures **provider-confirmed reclaimability**, not a live content takeover. The full cross-account environment claim was scoped out because Elastic Beanstalk provisions through CloudFormation and the least-privilege attacker role lacks `cloudformation:CreateStack`/`autoscaling:*`; the aggregate table reports `Full cross-account claim = 0` accordingly. Unlike the S3 name-retention window (~59-61 minutes), the Elastic Beanstalk CNAME was released ~3-4 minutes after environment termination. This dataset must not be presented as a DART-policy or detection/containment result.

The Elastic Beanstalk CNAME campaign was replicated in the two remaining approved regions to test regional robustness of the release delay: `ap-south-1` in `aws/ebc-aps1-e001/` through `aws/ebc-aps1-e015/` and `eu-west-1` in `aws/ebc-euw1-e001/` through `aws/ebc-euw1-e015/`. Each episode used the identical harness with a region-qualified CNAME target `<prefix>.<region>.elasticbeanstalk.com` and region-suffixed outputs (`experiment-4-aps1-*`, `experiment-4-euw1-*`); the original `us-east-1` artifacts (`experiment-4-*`, unsuffixed) are unchanged. All 30 additional episodes (45 across the three regions) released their prefix and cleaned up with zero orphans in either account. The measured release delay is **region-stable at ~2.3-3.8 minutes** — median release brackets are `us-east-1` [183.8, 229.3] s, `ap-south-1` [181.5, 226.7] s, and `eu-west-1` [137.7, 183.0] s, all within a single 45 s poll interval — confirming the ~3 min per-service delay is a property of the service rather than a `us-east-1` artifact. These datasets carry the same provider-confirmed-reclaimability caveat as the `us-east-1` campaign.

The completed Elastic IP dangling-A campaign contains 15 independent episodes in `aws/eip-use1-e001/` through `aws/eip-use1-e015/`. Each episode had the victim allocate one Elastic IP, publish a real `A` record for `eip-eNNN.example-testbed.tld` pointing at that address in zone `Z045903426ZKGQDW93H9U`, release the Elastic IP so the record dangled, and then had the separate attacker account draw 20 Elastic IPs (allocate / inspect / release, batches of five) trying to re-allocate the exact released address. Generated, reproducible outputs are:

- `experiment-5-episodes.csv`: all analysis-ready episode rows;
- `experiment-5-table.md`: manuscript summary with distinct-address sampling breadth;
- `experiment-5-draws.png`: per-episode attacker draw counts (all censored).

All 15 episodes were **censored**: none reacquired the released address. Across the campaign's 300 attacker draws only **9 distinct addresses** appeared (and a dedicated 200-draw probe surfaced only 6), because AWS Elastic IP allocation is **account-sticky** — a requester is preferentially handed its own recently-released addresses and cannot broadly sample the shared regional pool. Ground truth for a hypothetical success would be an attacker `AllocateAddress` returning the exact released address, verified by `DescribeAddresses` ownership and the still-published `A` record resolving to it; no such match occurred. This dataset is the honest **contrast/negative** case to the identifier-based S3 and Elastic Beanstalk experiments: because draws are not independent pool samples, the table reports distinct addresses rather than a per-draw probability, and the result must not be presented as evidence that Elastic IP takeover is impossible under adversary models outside the approved cost/quota bounds, nor as a DART-policy or detection/containment result.

The completed deployed-DART detection campaign contains 15 independent episodes in `aws/deploy-e001/` through `aws/deploy-e015/`. Unlike the takeover experiments above, this is an **owner-account-only defensive measurement**: the live event-driven responder in `framework/` (CloudTrail → EventBridge → Step Functions → Lambda) was deployed, then each episode created a `coll-dart-*` bucket, deleted it to fire the pipeline, and timed how long the responder took to **re-secure the owner's own name**. Generated, reproducible outputs are:

- `dart-deploy-episodes.csv`: all analysis-ready episode rows (`detection_latency_s` populated);
- `dart-deploy-table.md`: manuscript summary (n, reclaim-observed count, min/median/p95/max);
- `dart-deploy-detection.png`: per-episode deletion-to-reclaim latency, sorted.

All 15 names were re-secured (`reclaim_observed` 15/15). Deletion-to-reclaim latency (from the `DeleteBucket` CloudTrail `eventTime`; not isolated detection) is taken from the responder's **own event/reclaim timestamps** recorded in DynamoDB (`reclaim − event time`), free of poll quantization: min 16.2 s, median **18.7 s**, p95 21.3 s, max 21.4 s under 15 concurrent deletes (roughly double the ~10 s single-delete canary, because CloudTrail → EventBridge delivery batching dominates). The owner-side `HeadBucket` poll is retained only as a cross-check (`pipeline_cross_check.json`). Cleanup disabled the EventBridge rule before deleting every `coll-dart-*` bucket, leaving **0 orphans**; the single-delete validation canary lives outside the pooled set in `_canaries/deploy-p001/`. This dataset measures the **deployed responder end to end, deletion to reclaim** (event delivery dominates; per-stage timings are in experiment E6); it is a defensive latency, not an attacker takeover, and the reclaimed name is the owner's own.