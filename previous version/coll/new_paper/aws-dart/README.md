----------------------------
DART ON AWS - CONTROLLER SCAFFOLD
----------------------------

[+] This is the DEFENSIVE DART controller: it reclaims names for resources YOU deleted, on an account and hosted zone YOU control. It does NOT scan or touch third-party domains.
[+] It turns the simulated policy in [new_paper/code/exposure_sim/dart.py](new_paper/code/exposure_sim/dart.py) into a runnable AWS system, following the design in [new_paper/paper/wait-time-algorithm.md](new_paper/paper/wait-time-algorithm.md).
[+] Status: SCAFFOLD with placeholders (search for TODO(you) and PLACEHOLDER). Not production-ready; fill the gaps, then deploy into your own account.

----x----x----x----x----x----

----------------------------
ARCHITECTURE
----------------------------

[+] Detect: CloudTrail records the delete API call; an EventBridge rule matches it and starts the workflow.
[+] Orchestrate: a Step Functions state machine holds the schedule - Plan -> Wait(start) -> (Reclaim -> check -> Wait(delta)) loop. The waiting lives here, so the 15-minute Lambda limit never applies.
[+] Act: the Lambda makes ONE reclaim attempt per invocation (S3 create-bucket / EIP allocate / Route 53 upsert / EBS CNAME).
[+] Remember: a DynamoDB table stores the online deallocation-delay history per class+region; each success records the observed D.

----x----x----x----x----x----

----------------------------
FILES
----------------------------

[+] reclaim_lambda.py - Python 3.12 Lambda. action="plan" computes start/delta/max-attempts from history; action="reclaim" does one attempt and records D.
[+] statemachine.asl.json - Step Functions definition (Amazon States Language) for the wait/reclaim/re-arm loop.
[+] main.tf - Terraform wiring: DynamoDB, Lambda, least-privilege IAM, Step Functions, EventBridge rule + target.

----x----x----x----x----x----

----------------------------
PLACEHOLDERS TO FILL (TODO(you))
----------------------------

[+] region and hosted_zone_id variables in main.tf.
[+] EventBridge input_transformer: map resource_class + name from each delete event's detail (main.tf).
[+] IAM: scope s3:CreateBucket to your bucket prefix (main.tf).
[+] _reclaim_eip: decide the keep/associate policy on a matched address (specific-EIP reclaim is probabilistic).
[+] _reclaim_ebs: implement create_environment / swap_environment_cnames.
[+] _reclaim_route53: choose UPSERT-placeholder vs DELETE.
[+] DART_HI_SECONDS default per resource class (cold-start dense-region bound).

----x----x----x----x----x----

----------------------------
DEPLOY
----------------------------

[+] Prereq: an active CloudTrail trail in the region (so EventBridge receives "AWS API Call via CloudTrail" events), and a Route 53 hosted zone for the DNS path.
[+] export PATH="$HOME/.local/bin:$PATH"   (terraform is installed there)
[+] cd new_paper/aws-dart
[+] terraform init
[+] terraform plan                          (set region + hosted_zone_id first)
[+] terraform apply                          (creates billable resources; free-tier at research scale)

----x----x----x----x----x----

----------------------------
TEST IT
----------------------------

[+] Deploy your testbed resource (see [new_paper/testbed/](new_paper/testbed/README.md)), then delete one out-of-band (e.g. aws s3 rb, aws ec2 release-address).
[+] The EventBridge rule starts a Step Functions execution; watch it in the console. DART waits, retries the reclaim, and secures the name.
[+] Each success writes the measured D to the dart-d-history table - that doubles as your ground-truth D measurement (replacing the illustrative distribution).

----x----x----x----x----x----

----------------------------
CAVEATS (SEE ALSO THE SHORTCOMINGS SECTION OF THE FORMAL MODEL)
----------------------------

[+] Detection latency: the epsilon bound assumes the defender learns t0 quickly. CloudTrail delivery can lag minutes; MEASURE it and treat it as part of D.
[+] The epsilon guarantee holds only for attackers polling no faster than a_min (default 60s) and for D inside the estimated support.
[+] Specific-EIP reclaim is probabilistic (allocate-until-match); expect more attempts than the S3/Route 53 paths.
[+] DART is reactive and does not distinguish a legitimate redeploy from a squat - pair it with the discriminator (Theme 5) before acting destructively.

----x----x----x----x----x----
