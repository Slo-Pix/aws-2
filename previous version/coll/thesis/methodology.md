----------------------------
THESIS METHODOLOGY (CHAPTER 3)
----------------------------

----------------------------
BIG PICTURE
----------------------------

[+] Three blocks, each builds on the previous:
    [+] 3.1 Attack Procedure — they perform the takeover themselves, end-to-end, against AWS S3 and Elastic Beanstalk, to learn the exact steps and timings an attacker needs.
    [+] 3.2 Detection Framework — a small enterprise-side tool that uses read-only AWS permissions to find dangling subdomains before an attacker does.
    [+] 3.3 Proposed Prevention System — an event-driven framework that runs inside the org's own AWS account; triggered by a deletion event, it either re-creates a "dummy" placeholder resource (to deny the attacker a chance to claim the name) or deletes the dangling DNS record outright.
[+] The reason for doing the attack first: it surfaces concrete artefacts (response codes, time windows, exact CNAME formats) that the detection and prevention components then key on.

----------------------------
3.1 ATTACK PROCEDURE (HOW THE TAKEOVER IS CARRIED OUT)
----------------------------

[+] Threat model: attacker only knows the parent domain (e.g. `example.com`). Everything else has to be discovered. This keeps the experiment realistic.

[+] 3.1.1 Discovering Subdomains
    [+] First step is to enumerate every subdomain of the target.
    [+] Tool used: `owasp-amass` (footnote 1). The author notes amass alone may miss some, so combining multiple enumeration tools is recommended.
    [+] Output: a list of candidate subdomains to test for dangling references.

[+] 3.1.2 Identification of dangling AWS Elastic Beanstalk application
    [+] For each subdomain, do a reverse DNS lookup of its CNAME with `nslookup -type=CNAME <subdomain>`.
    [+] Two conditions together mean the subdomain points at a now-deleted EBS env:
        [+] (a) The CNAME resolves to a hostname of the form `<name>.<region>.elasticbeanstalk.com` (Figure 3.1 shows an example).
        [+] (b) The subdomain itself fails to load in a browser with `ERR_NAME_NOT_RESOLVED` / `NS_ERROR_UNKNOWN_…` ("This site can't be reached", Figure 3.2).
    [+] If both hold → the EBS application is dangling and can be taken over.

[+] 3.1.3 Identification of dangling Amazon S3 bucket
    [+] After enumeration, identify which subdomains use S3 static website hosting.
    [+] Step (i): `curl -i <subdomain>` to fetch headers.
    [+] Step (ii): in the response, if `Server: AmazonS3`, the subdomain is hosted on S3 (Figure 3.3 shows a healthy 200 response).
    [+] Step (iii): the HTTP status code tells you whether it's takeover-able. Table 3.1 (verbatim):
        [+] 200 OK — owner is in control; cannot be taken over.
        [+] 403 Forbidden — bucket exists but isn't configured to serve the site ("Access Denied" / "Website Not Configured"); not exploitable in this path.
        [+] 404 Not Found (with body `Code: NoSuchBucket`, `Message: The specified bucket does not exist`) — bucket is dangling; can be recreated by an attacker (Figure 3.4 shows the exact error body, including the bucket name leaking out in plain text).

[+] 3.1.4 Identification of dangling EC2 instance IP (the A-record case)
    [+] Categorise the IP behind an A record into three types:
        [+] Active public IP — IP is attached to a running EC2; has open ports; not takeover-able.
        [+] Inactive public IP — IP is held by an AWS account but not attached to anything currently serving traffic (e.g. unattached Elastic IPs). Not in the public reuse pool, so also not takeover-able.
        [+] Dangling public IP — IP appears in an A record but has been released back to the AWS pool, so any AWS customer can request it next.
    [+] How to separate them from the outside (the org doing the audit has only external visibility for this case):
        [+] (i)/(ii) Reverse DNS with `nslookup <ip>` (Figure 3.5).
        [+] (iii) If the PTR nameservers end with `amazonaws.com`, the IP is AWS-owned.
        [+] (iv) Run `nmap -Pn <ip>` to probe for open ports (Figure 3.6 shows `25/tcp open smtp` on an active host).
        [+] (v) If a port is open → active, not takeover-able. If no port answers → IP is either dormant or dangling; an attacker would then brute-force creating new EC2 instances within AWS limits hoping the released IP gets re-assigned to them. (This is the practical observation behind why dangling-A defence is hard.)

[+] 3.1.5 Taking over a dangling EBS application
    [+] Needs two pieces of info, both from the CNAME `<name>.<region>.elasticbeanstalk.com`: the environment domain name, and the region.
    [+] Attacker logs into their own AWS account and creates a new EBS app with the same environment name and region (Figure 3.7 shows the EBS creation form with the `.us-east-1.elasticbeanstalk.com` field).
    [+] Provisioning takes about 10–30 minutes; once it finishes, the victim's CNAME silently resolves to the attacker's environment.

[+] 3.1.6 Taking over a dangling S3 bucket
    [+] Needs two pieces of info: bucket name and bucket region.
    [+] Bucket name is trivial — it equals the subdomain (including the dots).
    [+] Region: reverse DNS with `nslookup -type=CNAME <subdomain url>`. The CNAME is of the form `bucket-name.s3-website-<region>.amazonaws.com`, so the region is read straight from the hostname (Figure 3.8 example: `s3cname.shambhavi.link.s3-website-us-east-1.amazonaws.com`).
    [+] In the A-record case (no CNAME), the region has to be brute-forced.
    [+] After re-creating the bucket in their own account, the attacker must also:
        [+] Make the bucket public.
        [+] Enable S3 static website hosting on it.
    [+] Table 3.2 (Summary of Attacks):
        [+] CNAME record — both EBS and S3 can be taken over.
        [+] A record — EBS cannot (record is anchored to the account); S3 can but only by brute-forcing the region.

[+] 3.1.7 Insights (these directly motivate the timing and design choices in 3.3):
    [+] (i) An S3 bucket with the same name+region can only be recreated about 1 hour after deletion — this is the lower-bound delay the prevention system has to wait for.
    [+] (ii) Subdomain enumeration is the single most important step for an attacker; existing detection tools all try to "out-enumerate" attackers using CA logs and Google search trends, but they miss S3 static sites (no TLS cert). That's why the detection framework in 3.2 instead reads Route 53 directly from inside the org.
    [+] (iii) Enabling DNSSEC on Route 53 does NOT prevent these takeovers — DNSSEC protects record authenticity, not whether the underlying cloud resource is still owned by you.

----------------------------
3.2 DETECTION FRAMEWORK (FIND VULNERABLE SUBDOMAINS FROM INSIDE THE ORG)
----------------------------

[+] Idea: instead of scanning the internet for vulnerable subdomains (slow, incomplete), give a small program read-only access to the org's own AWS account and let it cross-check Route 53 records against the org's S3 buckets and EBS environments.

[+] 3.2.1 Permissions Required (Principle of Least Privilege):
    [+] `AmazonRoute53ReadOnlyAccess` — list all subdomains the org manages.
    [+] `AmazonS3ReadOnlyAccess` — list all S3 buckets owned by the org.
    [+] `AWSElasticBeanstalkReadOnly` — list all EBS applications and environments.
    [+] (Footnote (iv) on the same page: S3 and EBS don't natively offer SSL for website hosting, so to get HTTPS you front them with AWS CloudFront. CloudFront also happens to mitigate takeover risk because its distribution hostnames are randomly generated and therefore can't be re-claimed by an attacker.)

[+] 3.2.2 System Architecture — two cooperating modules (Figure 3.9):
    [+] (i) Fetching Module — calls the three AWS APIs above to pull: the list of subdomains (Route 53), the list of S3 buckets, and the list of EBS environments. Optimisations: only call active regions, drop redundant API calls.
    [+] (ii) Processing Module — for every Route 53 record, parse the CNAME, figure out which AWS service it points at, and check whether a matching live S3 bucket / EBS env actually exists in the org's account. If a record points at something the org no longer owns → flagged as dangling.
    [+] Key architectural choice: the Processing Module runs locally, not in the cloud, so fetched data is processed in memory and not persisted anywhere — reduces the chance of leaking sensitive infra inventory.
    [+] Figure 3.10 shows the framework's npm dependencies — AWS SDK v3 clients for Route 53, S3, and Elastic Beanstalk, plus `dotenv`. (No exotic libraries; the whole thing is a small Node.js script.)

----------------------------
3.3 PROPOSED PREVENTION SYSTEM (THE NOVEL CONTRIBUTION)
----------------------------

[+] Idea: detection happens after the fact. Prevention should fire *at the moment a resource is deleted*, before the attacker even knows the subdomain is dangling. The framework is fully serverless and lives inside the org's AWS account.

[+] How it reacts when a dangling DNS record is detected:
    [+] If the resource can be safely recreated as a placeholder, recreate it (a "dummy" bucket / env) using the org's own account. This denies the name to attackers. Use `create-bucket` for S3 and `rebuild-environment` for EBS (EBS environments are retained for 42 days, so re-build is possible inside that window).
    [+] If recreation fails (e.g. the attacker already claimed the name), immediately delete the matching DNS record in Route 53 — this severs the attacker's link to the trusted subdomain.
    [+] In both cases, send a notification via Amazon SES so a human knows.

[+] Schematic (Figure 3.11) — five components wired in sequence:
    [+] 1. Resource Deleted (user action on S3 or EBS).
    [+] 2. AWS CloudTrail logs the deletion API call.
    [+] 3. AWS EventBridge filter rules match the deletion event and forward it as an "actionable event".
    [+] 4. AWS Step Functions workflow introduces a configurable wait (the Wait state).
    [+] 5. AWS Lambda runs the detection-and-mitigation logic (creates dummy / deletes record / notifies via SES).

[+] 3.3.1 Log Collection and Filtering
    [+] 3.3.1.1 AWS CloudTrail — records every API call in the account; serves as the initial detection signal.
    [+] 3.3.1.2 Amazon EventBridge — a serverless event bus. Subscribed to CloudTrail and configured with rules that match exactly the events that can produce a dangling DNS record. Three deletion-event rules in the framework (literal JSON from the thesis):
        [+] S3 bucket deletion → `source: aws.s3`, `eventSource: s3.amazonaws.com`, `eventName: DeleteBucket`.
        [+] EBS environment deletion → `source: aws.elasticbeanstalk`, `eventSource: elasticbeanstalk.amazonaws.com`, `eventName: TerminateEnvironment`.

[+] 3.3.2 Delay Induction
    [+] Why a wait is needed: AWS deletion is asynchronous. S3 bucket deletion is "queued" and can take up to a few hours before the same bucket name is creatable again (the 1-hour observation from 3.1.7 is the floor, the AWS docs note up to a few hours). If the Lambda fires too soon, its own `create-bucket` call will hit a `ConflictingConditionalOperation` error.
    [+] 3.3.2.1 AWS Step Functions — used as the orchestrator because it natively supports a `Wait` state that pauses the workflow for a user-defined duration `w_t`. This pause is what makes the rest of the pipeline reliable.

[+] 3.3.3 Framework Modelling (the formal sketch, Figure 3.12)
    [+] L = the full set of CloudTrail log events.
    [+] R = the set of EventBridge filter rules.
    [+] W(w_t) = the Step Functions Wait state with duration w_t.
    [+] t = timestamp of the logged event; λ(e) = the Lambda invocation for processed event e.
    [+] Four-step pipeline:
        [+] (i) Log Ingestion (L ⊆ CloudTrail) — management events stream into L.
        [+] (ii) Event Selection (e ∈ L ∩ R) — only events matching an EventBridge rule continue.
        [+] (iii) Wait State (W(w_t)) — pause for w_t so the AWS-side deallocation finishes.
        [+] (iv) Lambda Execution (λ(e)) — fires at time (t + w_t) with the processed event.
    [+] Choice of w_t is "crucial" and is tuned empirically (Section 4.2 referenced for the experiments).

[+] 3.3.4 Lambda Function Modelling
    [+] Lambda is serverless: AWS runs the code on demand, no servers to manage.
    [+] The core logic is implemented in Node.js using the AWS SDK; the function is the same one referenced by Algorithm 1.
    [+] Repository: https://github.com/savi-1311/subdomain-takeover-aws-prevention (footnote 15).
    [+] What it does, in order:
        [+] Extract identifying details (bucket name / EBS env id) from the EventBridge event object.
        [+] Iterate every Route 53 hosted zone in the org and every record in each zone.
        [+] For each A or CNAME record whose value matches the deleted resource, attempt to recreate the resource in the org's own account (`createResource(bucketName, envId)`).
        [+] On success: send a "RECREATION" email and log it.
        [+] On failure: delete the dangling record, send a "DELETION" email, log it.

[+] Algorithm 1 — Detection and Removal of Dangling DNS due to deallocated resource (verbatim shape):
    [+] Input: EventBridge event object `e`.
    [+] Output: "RECREATION" or "DELETION" decisions logged per dangling record.
    [+] Pseudocode (paraphrased):
        [+] bucketName ← e.getBucketName()
        [+] envCname ← e.getEnvironmentCNAME()
        [+] envId ← e.getEnvironmentId()
        [+] hostedZones ← listHostedZones()
        [+] for each hostedZone in hostedZones:
            [+] records ← hostedZone.listRecords()
            [+] for each record in records:
                [+] if record.type ∈ {A, CNAME} and record.value ∈ {bucketName, envCname}:
                    [+] if createResource(bucketName, envId) succeeds:
                        [+] sendCreationEmail(); log RECREATION
                    [+] else:
                        [+] deleteRecord(record); sendDeletionEmail(); log DELETION

[+] 3.3.5 Modification to handle dangling IP addresses
    [+] The above only covers CNAME-class takeovers (S3, EBS). To also cover the A-record / dangling-IP class from 3.1.4, more EventBridge rules and a separate algorithm were added.
    [+] Additional rules captured (verbatim JSON in the snippets):
        [+] EC2 instance state change — `source: aws.ec2`, `detail-type: EC2 Instance State-change Notification`, states `terminated` or `stopped`.
        [+] Elastic IP released — CloudTrail `eventName: ReleaseAddress`.
        [+] VPC subnet modification — CloudTrail `eventName: ModifyVpcEndpoint`.
        [+] Elastic IP associated to an instance — CloudTrail `eventName: AssociateAddress` (this matters because associating an EIP removes whatever auto-assigned public IP was on the instance before, which itself can create a dangling A record).
    [+] Important asymmetry noted by the author: a released Elastic IP can be re-allocated only after a 30-minute cooldown, so the framework does not actually reallocate to "hold" the IP (that would cost money and is unnecessary). Therefore `w_t` for the IP path is not strictly required; the org can leave it short (under 30 minutes) and get equivalent results.
    [+] Lambda modification: instead of recreating a resource, the Lambda now figures out which IPs the org still owns (`describeAddresses()` for Elastic IPs, `describeNetworkInterfaces()` for EC2 public IPs) and cross-references each A record against that allow-list. Any AWS-owned IP in an A record that is NOT in the org's current pool of EIPs / public IPs is treated as dangling and the record is deleted (with an email notification).

[+] Algorithm 2 — Detection and Removal of Dangling A Record due to deallocated IP address (verbatim shape):
    [+] Input: EventBridge event object `e`.
    [+] Output: List of dangling A records that were removed.
    [+] Pseudocode (paraphrased):
        [+] existingElasticIP ← describeAddresses()
        [+] existingPublicIP ← describeNetworkInterfaces()
        [+] danglingRecords ← []
        [+] hostedZones ← listHostedZones()
        [+] for each hostedZone in hostedZones:
            [+] records ← hostedZone.listRecords()
            [+] for each record in records:
                [+] if record.type == A and record.value.isAwsOwned():
                    [+] if record.value ∉ {existingElasticIP ∪ existingPublicIP}:
                        [+] deleteRecord(record); sendDeletionEmail(); danglingRecords.append(record)

----------------------------
WHY THIS DESIGN, IN ONE PARAGRAPH
----------------------------

[+] Existing literature scans the internet and parses website responses to guess at takeover-able subdomains — slow, incomplete (misses S3 sites with no TLS), and only catches problems after the attacker has had a window of opportunity. This thesis flips the model: stay inside the org's own AWS account, hook into CloudTrail so the framework hears about every deletion immediately, wait just long enough for AWS's own deallocation to finish, then either reclaim the resource as a harmless dummy or delete the dangling DNS record. The Step Functions Wait state is what makes the whole thing reliable; the read-only Route 53 access is what makes detection complete; the EventBridge rules are what keep operating cost essentially zero (nothing runs unless something is actually deleted).

----------------------------
WHAT'S STILL UNCLEAR / OPEN
----------------------------

[+] Pages 20–21 (start of Chapter 3 — likely threat-model recap or assumptions about attacker capability) were not in the snippet set.
[+] Exact value of `w_t` used in the deployed system is deferred to Section 4.2 (Evaluation).
[+] The framework relies on the org having a single AWS account that owns both Route 53 zones and the underlying resources. Multi-account org-wide deployment (AWS Organizations / cross-account roles) is not discussed in the snippets.
[+] CloudFront, API Gateway custom domains, ALB DNS names, and other CNAME-targetable AWS services are not in scope; the author mentions CloudFront only to note that its random hostnames already mitigate the problem, but doesn't discuss the others.
[+] The `createResource` step in Algorithm 1 race-condition assumption: it implicitly assumes the org wins the race against an attacker who might be watching CloudTrail-equivalent signals externally. The `w_t` design intentionally widens that window — the trade-off is not formally analysed in what I have.

----x----x----x----x----x----
