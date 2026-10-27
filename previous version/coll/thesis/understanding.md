----------------------------
THESIS UNDERSTANDING
----------------------------

----------------------------
TITLE AND SCOPE
----------------------------

[+] Topic: Subdomain takeover vulnerability in AWS caused by dangling DNS pointers.
[+] Specific AWS services in scope: Amazon S3 (static website hosting) and AWS Elastic Beanstalk (EBS), both reachable via Amazon Route 53 CNAME / Alias records.
[+] Keywords listed by the author: cloud computing, cloud security, subdomain takeover, AWS.

----------------------------
ABSTRACT (PARAPHRASE)
----------------------------

[+] Problem: misconfigured/stale DNS records let attackers hijack a subdomain and redirect users to malicious sites (phishing, malware).
[+] Focus: takeovers caused by improper deallocation of Amazon S3 buckets and AWS Elastic Beanstalk environments while their Route 53 records still exist.
[+] What the work does:
    [+] Systematically reproduces the attack and characterises the attack surface.
    [+] Proposes a novel "subdomain takeover prevention framework" that analyses AWS log data to identify dangling DNS records susceptible to takeover.
    [+] Deploys and tests the framework inside an AWS environment.
[+] Result claim: significant decrease in attack success rate and attacker control time over vulnerable subdomains.
[+] Stated conclusion: "the precise time of resource deallocation plays a vital role" in their prevention framework — i.e., the framework is event-/timing-driven around the deletion of the AWS resource.


----------------------------
CHAPTER 1 — INTRODUCTION (KEY POINTS EXTRACTED)
----------------------------

[+] Background framing (pre-1.2): well-researched class of vuln is improper deallocation of public Elastic IPs. When an EIP is freed it can be re-allocated to any other AWS user; if DNS/third-party references are not cleaned up, the new owner can impersonate the previous one, leading to data theft, service disruption, or pivoting further into the cloud environment. The thesis uses this as the "parent" vulnerability class and narrows from EIPs to S3 + EBS.

[+] Section 1.2 Problem Statement:
    [+] Defines subdomain takeover as gaining control of a subdomain inside a larger domain when its DNS record (subdomain → IP/resource) is misconfigured.
    [+] Within AWS, this maps to misconfigurations in Route 53, the AWS-hosted DNS service.
    [+] Multiple AWS resources can alias a subdomain; the thesis filters to two it considers vulnerable: Amazon S3 buckets and AWS Elastic Beanstalk environments.
    [+] Three-step attack model (Figure 1.1 in source):
        [+] (i) Dangling DNS Record — Route 53 still points at an S3 bucket / EBS env that the org has decommissioned.
        [+] (ii) Attacker Discovers Dangling Record — via automated scanning or reverse DNS lookup against Route 53.
        [+] (iii) Exploiting the Vulnerability — attacker creates a new S3 bucket / EBS env with the exact same configuration/name; the dangling CNAME now resolves to attacker-owned infra and the subdomain is taken over.
    [+] Figure 1.1 (S3 takeover diagram) walks through:
        [+] 1. Org creates `subdomain.example.com` pointing (via CNAME / Route 53) to org's S3 bucket.
        [+] 2. Org deletes the S3 bucket; Route 53 still resolves the name → "S3 Bucket Not Found".
        [+] 3. Attacker creates a new bucket using the same name `subdomain.example.com` in the attacker's AWS account; Route 53 now resolves to the attacker's bucket → takeover.
    [+] Once control is established the attacker can redirect users on the trusted subdomain to malicious content (the paper cites a HackerOne footnote).

----------------------------
CHAPTER 2 — LITERATURE REVIEW (KEY POINTS)
----------------------------

[+] Section 2.1 — Domain Name Resolution (filled in from author's summary, not from the snippets):
    [+] Background on DNS and the record types relevant to the thesis: A, AAAA, CNAME, NS, MX.
    [+] A / AAAA — name → IPv4 / IPv6 address. The basis for the "dangling A record" takeover case (a freed Elastic IP gets re-allocated to another tenant).
    [+] CNAME — name → another name (alias). The basis for the S3 / Elastic Beanstalk takeover cases central to this thesis.
    [+] NS — delegation of a zone to a set of nameservers. Basis for the "dangling NS" hijack (whoever controls the delegated NS controls every subdomain under it).
    [+] MX — mail exchanger for a domain. Basis for the "dangling MX" hijack (attacker receives mail).

[+] Section 2.2 — DNS Hosting Service (filled in from author's summary, not from the snippets):
    [+] Frames managed DNS hosting and singles out Amazon Route 53 as the AWS-native option.
    [+] Key point reused later: Route 53 integrates tightly with other AWS services (notably S3 and Elastic Beanstalk) via CNAME records and Route 53 Alias records, which is exactly the integration pattern that creates the dangling-pointer risk when the target resource is deleted but the record is left behind.

[+] Section 2.3 — Amazon EC2 IP addressing / hosting (excerpted):
    [+] Route 53 is described as a scalable, highly available DNS service that integrates with other AWS services, supporting CNAME records pointing at EC2 instances, S3 buckets, and CloudFront distributions, plus the Alias record feature (map a domain directly to an AWS resource without a CNAME).
    [+] Two CNAME-targetable AWS services are highlighted as in-scope for this study:
        [+] Amazon S3 bucket — can be configured for static website hosting (HTML/CSS/JS). Bucket can be hosted at a subdomain whose name matches the bucket name (this matching is the root cause of S3 takeovers).
        [+] AWS Elastic Beanstalk — by default assigns environments a URL of the form `environmentname.region.elasticbeanstalk.com`. Owners typically front this with a CNAME from a custom domain in a DNS service like Route 53.

[+] Section 2.4 — Subdomain Takeover:
    [+] Taxonomy (filled in from author's summary): three classes of dangling-record takeover.
        [+] Dangling A record — DNS A record still points at an IP (typically a released Elastic IP) that has been re-allocated to another AWS tenant; the new tenant inherits the trusted name.
        [+] Dangling CNAME record — DNS CNAME still points at a deallocated cloud resource (e.g. deleted S3 bucket, terminated Elastic Beanstalk env) that the attacker can re-create under the same name in their own account. This is the class the thesis focuses on.
        [+] Dangling NS and MX records — delegated nameserver or mail exchanger record points at infra the org no longer controls; impact is broader (whole subtree hijack, or full mail interception).
    [+] Discusses takeovers caused by expired domains, discontinued services, or de-provisioned cloud instances.
    [+] References Contininella et al. [17] PoC: across six major cloud providers (incl. AWS), collected IP ranges and identified whether an IP being fully deprovisioned could enable takeover; found dangling DNS records when associated S3 buckets were deleted but records not removed; noted that S3 takeover does not require domain-ownership verification before creating a bucket with that name.
    [+] Same study: 13 websites loading resources from dangling buckets observed; same buckets, if configured behind a custom CNAME, are also exploitable; their mitigation focuses on securing public and unencrypted S3 buckets.
    [+] Dangling NS and MX records can be even more severe: hijacked nameservers control all delegated subdomains; hijacked mail servers can intercept email.
    [+] Cites studies [8,9] on impact: with control of a subdomain via a related-domain attacker model, attackers can read primary-domain cookies, run XSS, abuse CORS / postMessage, or bypass CSP — intercepting credentials of unaware users.

[+] Section 2.5 — Related Work (Table 2.1 + paragraph; faithful extract of cited works):
    [+] "Cloudy with a Chance of Cyberattacks: Dangling Resources Abuse on Cloud Platforms" [10] — large-scale measurement; many takeovers due to re-registering deallocated cloud services incl. AWS S3 and AWS Elastic Beanstalk. Drawback: proposes randomized identifiers to disable recreation of the vulnerable resource — must be adopted by the CSP, so end-orgs cannot deploy it directly.
    [+] "Measuring and Mitigating the Risk of IP Reuse on Public Clouds" [7] — introduces the concept of "latent configurations" and attack classes against dangling IP; proposes IP-tagging best practices. Drawback: limited to dangling IPs only; does not extend to other dangling cloud resources.
    [+] "Detecting and Measuring Security Risks of Hosting-Based Dangling Domains" [11] — large-scale identification system for vulnerable domains. Drawback: not feasible for small enterprises — needs heavy compute and multi-day scans.
    [+] "Zombie Awakening: Stealthy Hijacking of Active Domains through DNS Hosting Referral" [6] — dormant NS record in the SLD zone exploited via DNS hosting services (Route 53, Google DNS, etc.). Drawback: mitigation requires CSPs to add a per-customer random factor at NS-record generation — won't work unless adopted widely.
    [+] "Can I Take Your Subdomain? Exploring Same-Site Attacks in the Modern Web" [8] — studies attacker capabilities post-takeover (related-domain attacker): cookie theft, XSS, CSP bypass; introduces a liveness probe to identify deprovisioned IPs. Drawback: no prevention mechanism proposed.
    [+] "All Your DNS Records Point to Us: Understanding the Security Threats of Dangling DNS Records" [5] — dangling DNS records due to lack of authenticity checks on resolved resources; third-party services do not validate resolving queries; therefore any adversary can theoretically claim an abandoned subdomain. Drawback: mitigation has to be released by/through DNS resolution layer — little help to enterprises until released.
    [+] "A Novel Framework For Detecting Subdomain State Against Takeover Attacks" [18] — enterprise-endpoint validator that enumerates subdomains and checks orphan status; comparative analysis of cloud-native solutions and multi-cloud architecture issues. Drawback: validator only works on GCP; detection-only, not a prevention mechanism.
    [+] "Subdomain Takeover: A Challenge as Web App Vulnerability or Server-Side Vulnerability" [20] — comparative analysis of takeover detection tools; ships a tool with good results/perf. Drawback: tool just checks for HTTP 404 to call a subdomain vulnerable — fails when malicious content has already taken over and serves a 200.
    [+] "There's a Hole in that Bucket! A Large-scale Analysis of Misconfigured S3 Buckets" [17] — public-misconfig analysis of S3; mentions dangling CNAME → S3 takeover paths. Drawback: identifies leaky buckets from both end-user and enterprise perspective but mis-classifies some deallocated S3 buckets.

[+] Section 2.6 — Research Gaps (the author's framing of why the thesis is needed):
    [+] Existing AWS-native security tooling (AWS GuardDuty, AWS Config, Amazon Inspector) lacks native capabilities to detect dangling DNS entries — orgs must build their own frameworks on top.
    [+] Existing subdomain-takeover detection literature is generalised across any subdomain takeover scenario, not tailored to AWS specifics. The thesis claims the AWS infrastructure case is under-served and lists limitations its framework overcomes:
        [+] High Computation — current solutions rely on complex subdomain enumeration that is expensive in time and not enterprise-friendly. The thesis's contribution: in their study they identify that website response-parsing is a major contributor to runtime, and they adopt an enterprise-centric approach to make their prevention computation cheaper.
        [+] Missing Subdomains — most existing techniques use CA (Certificate Authority) logs to enumerate subdomains; since static S3 buckets do not support SSL, those subdomains cannot be tracked easily → false negatives. The thesis's countermeasure: leverage the organisation's read-only access to Route 53 to enumerate all subdomains associated with the target domain.
        [+] Taken-Over Subdomains — most detection systems only flag subdomains that return empty/timeout/404 responses; they cannot detect a subdomain that has *already* been taken over and now serves malicious 200-OK content. Since their framework is preventative and event-driven on deallocation, it can also identify already-hijacked subdomains and remediate.

[+] Section 2.7 — Objectives: starts at p.19 (page header visible — content not captured in the snippets provided).

----------------------------
CHAPTER 3 — METHODOLOGY (PARTIAL, FROM TOC)
----------------------------

[+] 3.1 Attack Procedure (p.22): split into
    [+] 3.1.1 Discovering Subdomains
    [+] 3.1.2 Identification of dangling AWS Elastic Beanstalk Application
[+] List of Algorithms suggests later sections cover:
    [+] Algorithm 1 — Detection and Removal of Dangling DNS due to deallocated resource (p.36)
    [+] Algorithm 2 — Detection and Removal of Dangling A Record due to deallocated IP address (p.38)
[+] No methodology body pages are in the snippet set; the substantive design of the prevention framework is not yet visible to me.

----------------------------
WHAT IS NEW VS. PRIOR ART (AS CLAIMED BY THE THESIS)
----------------------------

[+] Enterprise-centric, not internet-wide — runs from inside the AWS account using read-only Route 53 access instead of external enumeration.
[+] Prevention, not just detection — triggered around the moment of resource deallocation rather than scanning afterwards.
[+] AWS-specific — narrowed to two concrete CNAME-targetable services (S3 static sites and Elastic Beanstalk envs).
[+] Detects already-hijacked subdomains, not only ones that respond with 404 / timeout.
[+] Cheaper than CA-log + response-parsing pipelines because it does not depend on TLS certificate transparency logs (which miss S3 static sites) and avoids heavy response parsing.


----------------------------
QUICK CRITIQUE (FOR REVISION TARGETING)
----------------------------

[+] Novelty story is reasonable but narrow: "enterprise-side, AWS-only, prevention via deallocation-time hooks" is a clearer angle than the abstract currently sells — the abstract leans on generic "log analysis".
[+] Several related-work drawback critiques are slightly unfair: e.g. dismissing [10] because randomized identifiers "must be adopted by the CSP" is true but symmetric — the thesis's own framework requires the customer to instrument every AWS account. This should be acknowledged.
[+] The 404-detection critique of [20] is strong and reusable as a motivating example.
[+] The "S3 static sites have no TLS so CT-log enumeration misses them" point is concrete and citable — good anchor for the missing-subdomain gap.
[+] Reproducibility: with only S3 and EBS covered, reviewers will likely ask why CloudFront, API Gateway, and ALB CNAMEs are excluded — needs a justification paragraph (cost? prevalence in their dataset? out-of-scope by design?).
[+] Claim that "precise time of resource deallocation plays a vital role" should be quantified — what window, and what happens outside it?

----x----x----x----x----x----
