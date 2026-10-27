----------------------------
CROSS-CLOUD MAPPING
----------------------------

[+] Purpose: show the exposure-window mechanism and the event-driven remediation are not AWS-specific. This answers the "narrow, AWS-only" reviewer concern and supports the generality claim in the outline.
[+] Two mappings below: (1) the defender control plane the framework is built from, and (2) the attacker-facing reclaimable resource surfaces.
[+] Status: DESIGN mapping. Only AWS is implemented today. Porting one stack (Azure OR GCP) is an open scope decision.

----------------------------
DEFENDER CONTROL PLANE
----------------------------

[+] Capability        : AWS                -> Azure                  -> GCP
[+] Audit / delete log: CloudTrail         -> Activity Log           -> Cloud Audit Logs
[+] Event routing     : EventBridge        -> Event Grid             -> Eventarc
[+] Orchestration     : Step Functions     -> Durable Functions      -> Cloud Workflows
[+] Compute / action  : Lambda             -> Azure Functions        -> Cloud Functions
[+] Authoritative DNS : Route 53           -> Azure DNS              -> Cloud DNS
[+] Notification       : SES               -> Communication Services -> Pub/Sub + SendGrid

----------------------------
ATTACKER-FACING RECLAIMABLE SURFACES
----------------------------

[+] Surface class     : AWS                       -> Azure                 -> GCP
[+] Object storage    : S3 bucket name            -> Blob Storage account  -> Cloud Storage bucket
[+] App hosting       : Elastic Beanstalk / EB    -> App Service           -> App Engine / Cloud Run
[+] Traffic / endpoint: ELB / CloudFront domain   -> Traffic Manager       -> Cloud Load Balancing
[+] Public IP         : Elastic IP (A-record path)-> Public IP address     -> External IP address

----------------------------
WHY THE MAPPING HOLDS
----------------------------

[+] In all three providers the same primitive exists: a resource owns a globally or regionally reclaimable name/endpoint, and on deletion that name returns to a shared pool after a deallocation delay D.
[+] The defender pattern is identical: detect the delete event from the audit log, route it, and act once at time w_t to plant a placeholder or remove the dangling DNS record.
[+] Therefore both the exposure-window measurement and the adaptive w_t policy transfer; only the service names and the exact D distribution change.

----------------------------
SCOPE NOTE
----------------------------

[+] Do NOT claim measured cross-provider D values until they are actually measured on owned accounts in that provider.
[+] Recommended minimum for the revision: implement on AWS (done in spirit), plus a design mapping for Azure and GCP, plus ONE end-to-end ported PoC to make the generality claim concrete.

----x----x----x----x----x----
