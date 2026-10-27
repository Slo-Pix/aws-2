----------------------------
TESTBED - VULNERABLE AWS RESOURCES
----------------------------

[+] Terraform that provisions the deliberately dangling-prone AWS resources used to study subdomain takeover, on an account and domain YOU control.
[+] Mirrors the thesis/paper testbed: S3 website bucket (CNAME path), EC2 + Elastic IP (A-record path), and an optional Elastic Beanstalk environment (CNAME path).
[+] Default region ap-south-1. Every resource is tagged Project/Purpose/Owner for easy cleanup.

----x----x----x----x----x----

----------------------------
WHAT IT CREATES
----------------------------

[+] S3: a public static-website bucket (the CNAME victim) plus an index.html.
[+] EC2: a t3.micro host plus an Elastic IP, the target of a dangling A record.
[+] Beanstalk (opt-in, enable_beanstalk = true): a single-instance Python env, the target of a dangling CNAME.
[+] Route 53 (only if you supply a hosted zone you control): the records that point at the above. Deleting a backing resource while its record remains is what creates the dangling reference.

----x----x----x----x----x----

----------------------------
PREREQUISITES
----------------------------

[+] AWS credentials configured for an account and IAM user you control (example region: ap-south-1).
[+] Terraform >= 1.5 (installed locally at ~/.local/bin/terraform).
[+] For the dangling-DNS demo ONLY: a domain plus a Route 53 hosted zone you control. You currently have none (see GETTING A ZONE).

----x----x----x----x----x----

----------------------------
DEPLOY
----------------------------

[+] cd new_paper/testbed
[+] terraform init
[+] terraform plan                 (review what will be created)
[+] terraform apply                (type yes; THIS CREATES BILLABLE RESOURCES)
[+] The resource-only deploy (no domain) works out of the box and proves "I built the vulnerable infra".
[+] To add dangling DNS later: set domain_name + hosted_zone_id in terraform.tfvars and re-apply.

----x----x----x----x----x----

----------------------------
CREATING THE DANGLING CONDITION
----------------------------

[+] Only on a domain you OWN, and keep the window short: while a record dangles, a third party can claim the released name.
[+] After an apply with DNS enabled, delete ONE backing resource out-of-band while leaving its Route 53 record, then observe:
    [+] S3:  aws s3 rb s3://<bucket> --force                  (s3cname.<domain> now dangles)
    [+] EIP: aws ec2 release-address --allocation-id <id>     (ecc.<domain> now dangles)
[+] Re-claim / remediate or remove the record promptly afterward. Do NOT leave dangling records live.

----x----x----x----x----x----

----------------------------
TEARDOWN
----------------------------

[+] terraform destroy              (removes everything this config created)
[+] If you deleted a resource out-of-band, also remove its leftover Route 53 record (manually or via destroy).

----x----x----x----x----x----

----------------------------
GETTING A ZONE (YOU HAVE NONE)
----------------------------

[+] Cheapest: register a domain in Route 53 (Domains > Register), e.g. a .link / .click for a few dollars; a public hosted zone is created automatically.
[+] Or register anywhere and create a Route 53 public hosted zone, then point the registrar's nameservers at it.
[+] Then set domain_name + hosted_zone_id in terraform.tfvars and re-apply for the dangling demo.

----x----x----x----x----x----

----------------------------
COST AND SAFETY NOTES
----------------------------

[+] t3.micro plus an associated EIP are low / free-tier-eligible; Beanstalk is heavier, hence opt-in and off by default.
[+] The S3 bucket is intentionally PUBLIC (needed to serve the victim page). If account-level Block Public Access is on, the public policy may be rejected; that does not affect the takeover mechanics.
[+] SSH is closed unless you set admin_cidr to your own /32. A value of 0.0.0.0/0 is rejected by a validation rule.
[+] All resources are owned-account research apparatus. No scanning or probing of third-party domains. Tear down when done.

----x----x----x----x----x----
