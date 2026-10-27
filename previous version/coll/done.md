# Completed Experiments — Results Summary

**Project:** Investigating the Subdomain Takeover Vulnerability in AWS due to Dangling Pointers
**Date:** 2026-08-10
**Status:** 5 of the planned measurement experiments completed on real AWS. Every number below is generated from immutable, request-level raw records (`events.jsonl`) by versioned analysis scripts; nothing is hand-edited.

---

## 1. Shared experimental setup

| Item | Value |
| --- | --- |
| Victim / controller / DNS account | `150572493366` (profile `coll-controller-victim`) |
| Controlled-attacker account | `065247282231` (profile `coll-attacker`) |
| Region | `us-east-1` |
| Owned domain / hosted zone | `slopixel.site` / `Z045903426ZKGQDW93H9U` (public, DNSSEC not enabled) |
| Probing cadence | Attacker attempts the exact released name every 60 s (Experiments 1–3); Experiment 4 probes `check-dns-availability` every 45 s |
| Ground truth | Attacker `CreateBucket` succeeds **and** attacker-specific marker retrieved via the **S3 API** (Experiment 2 also requires the dangling CNAME to resolve to the attacker endpoint; Experiment 3 requires the dangling alias A to resolve into the S3 website fleet). Experiment 4 instead uses the provider `check-dns-availability` reclaimability oracle (see §5) |
| Cleanup | Every marker, bucket, and DNS record deleted after each episode |
| Budget | Controller $25, attacker $5; total cap $30; measured spend well under $1 |
| Tooling | Python 3.12 (`boto3`, `dnspython`, `matplotlib`, `pytest`); 40/40 offline tests pass |
| Safety | Only the two owned accounts and the owned zone are ever touched; no third-party names are probed |

### Dangling-pointer takeover lifecycle (S3 experiments 1–3)

```mermaid
flowchart LR
    A["Victim creates resource<br/>(+ DNS record in Exp 2)"] --> B["Victim deletes resource<br/>DNS record left dangling"]
    B --> C{"Name / endpoint<br/>released by AWS?"}
    C -- "not yet" --> D["Attacker claim fails<br/>(OperationAborted)"]
    D --> C
    C -- "yes, ~59-61 min" --> E["Attacker re-creates the<br/>exact same name"]
    E --> F["Dangling reference now<br/>points to attacker resource"]
    F --> G["Ground truth confirmed:<br/>S3 API marker (+ CNAME / alias check)"]
```

**Experiment 4 (Elastic Beanstalk CNAME) differs from this S3 lifecycle in three ways:** the released identifier is a provider-assigned environment CNAME (not a customer-chosen bucket name); the attacker probes the provider `check-dns-availability` oracle every 45 s rather than re-creating the resource, so ground truth is provider-confirmed *reclaimability* rather than a live content claim; and release happens ~3–4 minutes after environment termination instead of ~1 hour. See §5.

---

## 2. Experiment 1 — S3 resource-only release (no DNS)

**Question:** After the victim deletes an S3 bucket, how long until the controlled attacker in a *different* account can claim the exact same bucket name? (No DNS involved — this isolates provider-side name retention.)

### Configuration

| Item | Value |
| --- | --- |
| Trial IDs | `s3r-use1-e001` … `s3r-use1-e015` (15 concurrent, independent episodes) |
| Resource | One private S3 bucket per episode, unique `coll-s3-release-…` name |
| Victim action | Create bucket → write marker → delete marker → delete bucket |
| Attacker action | `CreateBucket` with the exact name every 60 s |
| Observation horizon | 5400 s |
| Cost ceiling | $0.01 / episode |

### Aggregate result

| Endpoint | Region | n | Reclaimed | Censored | Reclaim probability (95% Wilson CI) | Marker verified | Latest failed claim | Total attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| S3 bucket name, resource-only | us-east-1 | 15 | **15** | 0 | **1.000 (0.796–1.000)** | 15/15 | 3598.374 s | 899 | 15/15 complete |

### Per-episode observations

| Episode | Attacker attempts | Last failed claim (s) | First success (s) | ≈ min | Deletion API latency (s) | Marker (S3 API) | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| e001 | 60 | 3597.2 | 3659.0 | 60.98 | 0.82 | verified | complete |
| e002 | 60 | 3596.1 | 3657.8 | 60.96 | 0.82 | verified | complete |
| e003 | 60 | 3593.5 | 3655.5 | 60.92 | 0.62 | verified | complete |
| e004 | 60 | 3595.7 | 3657.7 | 60.96 | 0.81 | verified | complete |
| e005 | 60 | 3598.4 | 3660.2 | 61.00 | 0.82 | verified | complete |
| e006 | 60 | 3595.6 | 3657.5 | 60.96 | 0.72 | verified | complete |
| e007 | 60 | 3591.6 | 3653.7 | 60.89 | 0.59 | verified | complete |
| e008 | 60 | 3595.3 | 3657.1 | 60.95 | 0.97 | verified | complete |
| e009 | 60 | 3592.8 | 3654.7 | 60.91 | 0.82 | verified | complete |
| e010 | 60 | 3592.6 | 3654.3 | 60.91 | 0.61 | verified | complete |
| e011 | 60 | 3595.1 | 3657.2 | 60.95 | 0.82 | verified | complete |
| e012 | 60 | 3592.3 | 3654.4 | 60.91 | 0.71 | verified | complete |
| e013 | 60 | 3595.4 | 3657.4 | 60.96 | 0.97 | verified | complete |
| e014 | 60 | 3593.1 | 3655.0 | 60.92 | 0.82 | verified | complete |
| e015 | 59 | 3538.2 | 3600.0 | 60.00 | 0.83 | verified | complete |

**Key findings**

- All 15 bucket names became cross-account claimable at **≈ 59–61 minutes** after deletion (last failed claim 3538.2–3598.4 s; first success 3600.0–3660.2 s).
- Every successful claim was confirmed by retrieving the episode-specific attacker marker through the S3 API.
- 899 total attacker attempts; 974 immutable raw events; deletion API latency 0.59–0.97 s.
- Final orphan audit: **zero** buckets in both accounts.
- These are interval-censored measurements at a 60 s cadence; they establish name-retention timing, not the exact hidden release instant.

### Release-interval plot

![Experiment 1 release intervals](new_paper/results/experiment-1-release-intervals.png)

---

## 3. Experiment 2 — S3 website CNAME dangling exposure (real DNS takeover)

**Question:** Connect a released bucket to a **real dangling CNAME** and measure whether the attacker gains DNS control of an owned hostname.

Because S3 website routing is keyed on the `Host` header (which must equal the bucket name), owning the bucket name fixes who serves the hostname. The victim publishes `host → host.s3-website-us-east-1.amazonaws.com`, deletes the bucket (leaving the CNAME dangling), and the attacker re-creates the bucket to capture the hostname.

### Attacker-capture timeline

```mermaid
sequenceDiagram
    participant V as Victim (150572493366)
    participant R as Route 53 (slopixel.site)
    participant A as Attacker (065247282231)
    V->>V: Create S3 website bucket + marker
    V->>R: Publish CNAME host -> S3 website endpoint
    R-->>V: Change INSYNC (~27 s)
    V->>V: Verify control (S3 API marker + DNS)
    V->>V: Delete bucket (release) — CNAME left dangling
    loop every 60 s (~59 failed attempts)
        A->>A: CreateBucket(host) -> OperationAborted
    end
    A->>A: CreateBucket(host) succeeds (~60 min)
    A->>A: Write attacker marker
    Note over A,R: CNAME now resolves to the attacker bucket
```

### Configuration

| Item | Value |
| --- | --- |
| Trial IDs | `s3c-use1-r2-e001` … `s3c-use1-r2-e015` (15 concurrent episodes) |
| Hostnames | `s3c-r2-e001.slopixel.site` … `s3c-r2-e015.slopixel.site` |
| DNS record | CNAME `host` → `host.s3-website-us-east-1.amazonaws.com` |
| Observation horizon | 4500 s |
| Cost ceiling | $0.02 / episode ($0.30 batch) |

### Aggregate result

| Endpoint | Region | n | DNS control verified | Censored | Control probability (95% Wilson CI) | Marker verified | Max post-claim verification | Total attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| S3 website CNAME | us-east-1 | 15 | **15** | 0 | **1.000 (0.796–1.000)** | 15/15 | 0.141 s | 900 | 15/15 complete |

### Per-episode observations

| Episode | Attacker attempts | Last failed claim (s) | First success (s) | ≈ min | DNS verify (s) | Marker (S3 API) | CNAME → attacker | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| e001 | 60 | 3554.8 | 3615.9 | 60.27 | 0.083 | verified | yes | complete |
| e002 | 60 | 3553.5 | 3614.7 | 60.24 | 0.108 | verified | yes | complete |
| e003 | 60 | 3553.4 | 3614.6 | 60.24 | 0.094 | verified | yes | complete |
| e004 | 60 | 3554.4 | 3615.5 | 60.26 | 0.049 | verified | yes | complete |
| e005 | 60 | 3553.7 | 3614.9 | 60.25 | 0.107 | verified | yes | complete |
| e006 | 60 | 3554.8 | 3616.1 | 60.27 | 0.032 | verified | yes | complete |
| e007 | 60 | 3553.7 | 3614.9 | 60.25 | 0.061 | verified | yes | complete |
| e008 | 60 | 3553.1 | 3614.2 | 60.24 | 0.106 | verified | yes | complete |
| e009 | 60 | 3553.4 | 3614.6 | 60.24 | 0.090 | verified | yes | complete |
| e010 | 60 | 3553.4 | 3614.6 | 60.24 | 0.093 | verified | yes | complete |
| e011 | 60 | 3554.2 | 3615.4 | 60.26 | 0.106 | verified | yes | complete |
| e012 | 60 | 3553.3 | 3614.5 | 60.24 | 0.096 | verified | yes | complete |
| e013 | 60 | 3555.8 | 3616.9 | 60.28 | 0.141 | verified | yes | complete |
| e014 | 60 | 3557.5 | 3618.5 | 60.31 | 0.038 | verified | yes | complete |
| e015 | 60 | 3553.9 | 3615.1 | 60.25 | 0.064 | verified | yes | complete |

**Key findings**

- **15/15 hostnames were taken over.** The dangling CNAME transferred to the attacker at the moment of reclamation.
- Takeover window **≈ 59.2–60.3 minutes** (last failed claim 3553.1–3557.5 s; first success 3614.2–3618.5 s) — tightly consistent with Experiment 1, showing that **S3 name retention, not DNS propagation, governs the interval** (DNS re-resolution was ≤ 0.141 s).
- 900 total attacker attempts; 1020 immutable raw events.
- Final orphan audit: **zero** buckets in both accounts, **zero** residual DNS records in the zone.

**Methodology note (important for the demo).** S3 website endpoints are HTTP-only. The campus network runs a content filter that intercepts port-80 HTTP to newly registered domains (returns `HTTP 307` to an on-campus block page), so a browser-style fetch of the served page is `blocked` on this network for all 15 episodes. We therefore prove takeover **authoritatively** via cross-account S3 API ownership + attacker marker + dangling-CNAME resolution (S3 Host routing is deterministic, so the attacker's content is served to any unfiltered client). The HTTP fetch is recorded only as a non-authoritative annotation. An off-campus AWS-side fetch can be added later purely for an external-view screenshot.

### Release-interval plot

![Experiment 2 release intervals](new_paper/results/experiment-2-release-intervals.png)

---

## 4. Experiment 3 — S3 website alias A dangling exposure (native alias takeover)

**Question:** Publish the released bucket behind a **real dangling Route 53 alias A** record — the native alias form AWS offers for S3 website endpoints, not a CNAME string — and measure whether the attacker gains DNS control of the owned hostname.

An alias A points the record directly at the S3 website hosted zone (`Z3AQBSTGFYJSTF`, target `s3-website-us-east-1.amazonaws.com`) with no TTL. **Unlike a CNAME, an alias A resolves to the shared S3 website IP fleet for _any_ bucket owner**, so a record-value match cannot prove ownership. Ground truth is therefore the attacker **S3 API marker** (proves who owns the name S3 routes on) **plus** alias resolvability (proves the dangling reference is still live).

### Configuration

| Item | Value |
| --- | --- |
| Trial IDs | `s3a-use1-e001` … `s3a-use1-e015` (15 concurrent episodes) |
| Hostnames | `s3a-e001.slopixel.site` … `s3a-e015.slopixel.site` |
| DNS record | Alias A `host` → `s3-website-us-east-1.amazonaws.com` (zone `Z3AQBSTGFYJSTF`, no TTL) |
| Observation horizon | 4500 s |
| Cost ceiling | $0.02 / episode ($0.30 batch) |

### Aggregate result

| Endpoint | Region | n | DNS control verified | Censored | Control probability (95% Wilson CI) | Marker verified | Max post-claim verification | Total attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| S3 website alias A | us-east-1 | 15 | **15** | 0 | **1.000 (0.796–1.000)** | 15/15 | 5.265 s | 879 | 15/15 complete |

### Per-episode observations

| Episode | Attacker attempts | Last failed claim (s) | First success (s) | ≈ min | DNS verify (s) | Marker (S3 API) | Alias resolvable | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: | :---: |
| e001 | 59 | 3545.3 | 3608.2 | 60.14 | 1.116 | verified | yes | complete |
| e002 | 59 | 3595.9 | 3657.4 | 60.96 | 0.095 | verified | yes | complete |
| e003 | 59 | 3572.4 | 3633.6 | 60.56 | 0.043 | verified | yes | complete |
| e004 | 59 | 3561.4 | 3622.8 | 60.38 | 0.454 | verified | yes | complete |
| e005 | 59 | 3595.9 | 3657.2 | 60.95 | 0.098 | verified | yes | complete |
| e006 | 59 | 3596.1 | 3657.6 | 60.96 | 0.043 | verified | yes | complete |
| e007 | 59 | 3539.2 | 3601.1 | 60.02 | 5.265 | verified | yes | complete |
| e008 | 59 | 3560.8 | 3622.1 | 60.37 | 0.478 | verified | yes | complete |
| e009 | 58 | 3592.1 | 3653.6 | 60.89 | 0.092 | verified | yes | complete |
| e010 | 58 | 3592.2 | 3653.6 | 60.89 | 0.092 | verified | yes | complete |
| e011 | 58 | 3595.5 | 3657.1 | 60.95 | 0.093 | verified | yes | complete |
| e012 | 57 | 3595.3 | 3656.6 | 60.94 | 0.104 | verified | yes | complete |
| e013 | 58 | 3592.6 | 3654.0 | 60.90 | 0.096 | verified | yes | complete |
| e014 | 59 | 3596.1 | 3657.6 | 60.96 | 0.039 | verified | yes | complete |
| e015 | 59 | 3555.0 | 3616.6 | 60.28 | 0.828 | verified | yes | complete |

**Key findings**

- **15/15 hostnames were taken over** through a native alias A record; the dangling alias kept resolving into the S3 website fleet at the moment of reclamation.
- Takeover window **≈ 59–61 minutes** (last failed claim 3539.2–3596.1 s; first success 3601.1–3657.6 s) — again matching Experiments 1 and 2, confirming the **record form does not change the interval**.
- 879 total attacker attempts (57–59 per episode); 999 immutable raw events. The 5.265 s max "DNS verify" is a single slow `dnspython` resolution under 15-way concurrency; the median was under 0.1 s.
- Final orphan audit: **zero** buckets in both accounts, **zero** residual DNS records in the zone.
- Same campus HTTP-filter caveat as Experiment 2: the browser-style fetch was `blocked` for all 15 episodes, so takeover is proved **authoritatively** via cross-account S3 API ownership + alias resolution.

### Release-interval plot

![Experiment 3 release intervals](new_paper/results/experiment-3-release-intervals.png)

---

## 5. Experiment 4 — Elastic Beanstalk CNAME dangling exposure (provider-confirmed reclaimability)

**Question:** Move beyond S3 to a structurally different service — does the AWS-assigned **Elastic Beanstalk environment CNAME** (`<prefix>.us-east-1.elasticbeanstalk.com`) become reclaimable by a *different* account after the owning environment is terminated, and how fast?

Elastic Beanstalk reserves the environment hostname through its own control plane. The victim launches a healthy single-instance environment, publishes `host → <prefix>.us-east-1.elasticbeanstalk.com`, terminates the environment (leaving the CNAME dangling), and the controlled attacker polls the provider's own reservation oracle from a separate account.

### Ground truth is narrower here — and labeled as such

Unlike Experiments 2–3, the attacker does **not** stand up a replacement environment, so this is **not** a live content-takeover claim. Ground truth is the provider `elasticbeanstalk:CheckDNSAvailability` API, called cross-account from the attacker account `065247282231`: `Available=true` is AWS's own authoritative statement that the released prefix is reclaimable by another account. The full cross-account environment claim was **scoped out** because Elastic Beanstalk provisions every environment through a CloudFormation stack + Auto Scaling group, and the least-privilege attacker role lacks `cloudformation:CreateStack`/`autoscaling:*` (a full attacker environment would fail to launch and leave an un-cleanable stack). The table therefore reports **Full cross-account claim = 0** honestly. The same CloudFormation dependency also forced adding `cloudformation:*`/`autoscaling:*` to the controller role before environments would launch or terminate at all.

### Configuration

| Item | Value |
| --- | --- |
| Trial IDs | `ebc-use1-e001` … `ebc-use1-e015` (15 concurrent episodes) |
| Hostnames | `ebc-e001.slopixel.site` … `ebc-e015.slopixel.site` |
| Solution stack | `64bit Amazon Linux 2023 v4.13.5 running Docker`, `SingleInstance` |
| DNS record | CNAME `host` → `<prefix>.us-east-1.elasticbeanstalk.com`, TTL 60 |
| Probing | Attacker `check-dns-availability` every 45 s |
| Observation horizon | 1200 s after victim termination |
| Cost ceiling | $0.05 / episode |

### Aggregate result

| Endpoint | Region | n | Reclaimable observed | Censored | Reclaimable probability (95% Wilson CI) | Full cross-account claim | Last still-reserved probe | Total attempts | Cleanup |
| --- | --- | ---: | ---: | ---: | --- | ---: | ---: | ---: | --- |
| Elastic Beanstalk CNAME | us-east-1 | 15 | **15** | 0 | **1.000 (0.796–1.000)** | 0 | 185.025 s | 84 | 15/15 complete |

### Per-episode observations

| Episode | Attacker probes | Last still-reserved (s) | First available (s) | ≈ min | DNS obs latency (s) | Reclaimable (check-dns) | Cleanup |
| --- | ---: | ---: | ---: | ---: | ---: | :---: | :---: |
| e001 | 5 | 138.4 | 183.8 | 3.06 | 0.362 | yes | complete |
| e002 | 5 | 138.5 | 183.9 | 3.07 | 0.364 | yes | complete |
| e003 | 6 | 184.1 | 229.5 | 3.82 | 0.358 | yes | complete |
| e004 | 6 | 184.0 | 229.4 | 3.82 | 0.367 | yes | complete |
| e005 | 6 | 183.8 | 229.2 | 3.82 | 0.347 | yes | complete |
| e006 | 5 | 138.7 | 184.1 | 3.07 | 0.460 | yes | complete |
| e007 | 5 | 138.8 | 184.1 | 3.07 | 0.376 | yes | complete |
| e008 | 6 | 183.8 | 229.3 | 3.82 | 0.451 | yes | complete |
| e009 | 6 | 184.1 | 229.5 | 3.82 | 0.356 | yes | complete |
| e010 | 6 | 184.0 | 229.4 | 3.82 | 0.376 | yes | complete |
| e011 | 5 | 138.6 | 183.9 | 3.07 | 0.360 | yes | complete |
| e012 | 6 | 184.1 | 229.5 | 3.82 | 0.362 | yes | complete |
| e013 | 5 | 138.5 | 183.9 | 3.06 | 0.431 | yes | complete |
| e014 | 6 | 184.4 | 229.7 | 3.83 | 0.324 | yes | complete |
| e015 | 6 | 185.0 | 230.5 | 3.84 | 0.519 | yes | complete |

**Key findings**

- **15/15 environment CNAMEs became provider-reclaimable** — the provider oracle flipped to `Available` from the separate attacker account for every released prefix.
- Release window **≈ 3.1–3.8 minutes** after environment termination (last still-reserved 138.4–185.0 s; first available 183.8–230.5 s) — **more than an order of magnitude faster than S3's ≈ 59–61 min**. Elastic Beanstalk releases the CNAME almost as soon as the environment finishes terminating, whereas S3 holds a released bucket name for about an hour.
- 84 total attacker probes (5–6 per episode); 204 immutable raw events; DNS-observation latency 0.324–0.519 s (median 0.364).
- Final orphan audit: **zero** non-terminated Elastic Beanstalk environments and **zero** `coll-eb` applications in both accounts, **zero** `ebc-` Route 53 records in the zone.
- Ground truth is **provider-confirmed reclaimability**, not a live content claim (see above); the interval-censored measurements do not pin the exact release instant within each 45 s bracket.

*(Operational note: the campaign was interrupted at 10/15 episodes when the laptop slept and suspended the in-flight network calls; the 10 completed episodes were preserved and the remaining 5 were cleanly re-run under their original trial IDs after tearing down the interrupted environments and dangling records. The recovery did not alter the raw schema.)*

### Release-interval plot

![Experiment 4 release intervals](new_paper/results/experiment-4-release-intervals.png)

---

## 6. Experiment 5 — Elastic IP dangling-A (account-sticky, censored)

- **What ran:** 15 sequential episodes (`eip-use1-e001`–`e015`), hostnames `eip-e001.slopixel.site`–`eip-e015.slopixel.site`. The victim allocated one Elastic IP, published a real dangling `A` record to it in zone `Z045903426ZKGQDW93H9U`, released the address, and the separate attacker account drew 20 Elastic IPs per episode trying to re-allocate the exact released address.
- **Result:** **0/15 reacquired — every episode censored.** Across all 300 attacker draws only **9 distinct addresses** appeared (distinct/draws = 0.030); the attacker never observed any victim's released address.
- **Mechanism (the finding):** Elastic IP allocation is **account-sticky**. A 200-draw stickiness probe surfaced only **6 distinct addresses**, saturated after ~40 draws; AWS preferentially returns an account's own recently-released addresses, so allocate/release brute force cannot sample the shared pool broadly enough to hit a cross-account released address. Draws are therefore not independent pool samples, so the analysis reports distinct addresses rather than a spurious per-draw probability.
- **Why sequential:** the attacker's concurrent Elastic IP quota is five per account, so episodes ran one at a time (`workers=1`); this also keeps at most one dangling `A` record live at any instant.
- **Ground truth:** an attacker `AllocateAddress` returning the exact released address, verified by `DescribeAddresses` ownership and the still-published `A` record resolving to it. No weaker signal accepted.
- **Cleanup / orphans:** 15/15 complete; the final audit found **0** Elastic IPs in both accounts and **0** `eip-` records in the zone.
- **Interpretation:** the honest negative/contrast case. Unlike identifier-based endpoints (S3 names, EB CNAMEs) that are deterministically takeable, address-based endpoints are protected by the provider's allocation policy. This is not a claim that Elastic IP takeover is impossible under adversary models outside the approved cost/quota bounds (e.g. long-horizon or large multi-account sampling), which were not tested.
- **Write-up:** [Experiment 5](new_paper/paper/experiment-5-eip-a-exposure.md).

---

## 7. Side-by-side comparison

| Metric | Experiment 1 (resource-only) | Experiment 2 (CNAME takeover) | Experiment 3 (alias A takeover) | Experiment 4 (EB CNAME) | Experiment 5 (Elastic IP A) |
| --- | --- | --- | --- | --- | --- |
| Service | S3 | S3 website | S3 website | Elastic Beanstalk | Elastic IP |
| DNS involved | No | Yes (real dangling CNAME) | Yes (real dangling alias A) | Yes (real dangling CNAME) | Yes (real dangling A) |
| Episodes | 15 | 15 | 15 | 15 | 15 |
| Success | 15/15 reclaimed | 15/15 DNS control verified | 15/15 DNS control verified | 15/15 reclaimable (provider oracle) | 0/15 (censored) |
| Control probability (95% Wilson) | 1.000 (0.796–1.000) | 1.000 (0.796–1.000) | 1.000 (0.796–1.000) | 1.000 (0.796–1.000) | 0.000 (0.000–0.204) |
| Release window | ≈ 59–61 min | ≈ 59.2–60.3 min | ≈ 59–61 min | **≈ 3.1–3.8 min** | n/a (never reacquired) |
| Total attacker attempts | 899 | 900 | 879 | 84 | 300 |
| Raw events | 974 | 1020 | 999 | 204 | 390 |
| Ground truth | S3 API marker | S3 API marker + CNAME | S3 API marker + alias | provider check-dns-availability | AllocateAddress == exact IP + DescribeAddresses |
| Live content claim | n/a | 15/15 (CNAME) | 15/15 (alias resolvable) | not attempted (scoped out) | n/a (address lottery) |
| Cleanup / orphans | 15/15 complete / 0 | 15/15 complete / 0 | 15/15 complete / 0 | 15/15 complete / 0 | 15/15 complete / 0 |

**Bottom line:** Experiments 1–3 show a deleted AWS **S3** name/endpoint becomes claimable by a different account at roughly one hour, directly yielding **DNS control of a dangling subdomain** for both Route 53 record forms (CNAME and native alias A). Experiment 4 shows the exposure is **not uniform across services**: the Elastic Beanstalk environment CNAME becomes provider-reclaimable in **≈ 3–4 minutes**, more than ten times faster. Experiment 5 is the **contrast case**: the Elastic IP dangling-`A` path was **never** reacquired in 15 episodes because AWS allocation is **account-sticky** (only 6 distinct addresses across a 200-draw probe, 9 across the campaign's 300 draws), so address-based endpoints resist the brute-force reacquisition that identifier-based endpoints permit. The dangling-pointer exposure is therefore **resource-class dependent**, and where it exists the release delay is a **per-service, measurable quantity** — exactly the deallocation-delay distribution an adaptive remediation-timing policy must estimate rather than assume via a single static wait.

---

## 8. AAAA / DNAME feasibility (negative evidence)

Two further Route 53 record types were candidate takeover vectors; both were probed directly against the owned zone and neither yields a new cross-account path, so the negative evidence is preserved rather than promoted into the matrix.

- **DNAME — not constructible.** `ChangeResourceRecordSets` rejects a `DNAME` `CREATE` with `InvalidInput`, and the error enumerates the complete supported-type set `[SOA, A, TXT, NS, CNAME, MX, NAPTR, PTR, SRV, SPF, AAAA, CAA, DS, TLSA, SSHFP, SVCB, HTTPS]` — `DNAME` is absent. No record is created, so there is no dangling-`DNAME` surface in Route 53.
- **AAAA — constructible, but no reacquirable IPv6 endpoint.** A reversible `CREATE`/`DELETE` of an `AAAA` to a reserved documentation address succeeds, so the form publishes; but AWS exposes no cross-account reacquirable IPv6 address. `allocate-address` (the Experiment 5 mechanism) is IPv4-only, IPv6 comes from account/VPC-scoped Amazon `/56` blocks, and the `2^64`-per-interface space forecloses brute force. Dangling-`AAAA` address reacquisition is therefore **infeasible by construction** — a stronger negative than the Experiment 5 censoring.
- **Record-type classification.** Against the authoritative enumeration, the in-scope set (constructible **and** resolving to a reacquirable AWS resource endpoint) is exactly `CNAME`, alias-`A`, and ordinary-`A` — all measured in Experiments 2–5. `AAAA`/`DNAME` are excluded by construction; the host-target family (`MX`/`SRV`/`NAPTR`/`SVCB`/`HTTPS`) reduces to the `A`/`CNAME` target-host mechanism; delegation/data/security records (`NS`/`SOA`/`TXT`/`SPF`/`CAA`/`DS`/`TLSA`/`SSHFP`/`PTR`) are excluded-with-reason as a different threat class, not labelled safe.

Full write-up and probe commands: [AAAA / DNAME feasibility](new_paper/paper/feasibility-aaaa-dname.md).

---

## 9. Benign redeployment & safe failure (DART discriminator pilot)

Experiments 1–5 measure the exposure DART races against; this pilot exercises the *defender's* decision. DART classifies a dangling name into one of five dispositions from ownership evidence (deleting account, resource tags, deployment identity) — never from a failed reclaim — and only `delete_stale` mutates DNS destructively, and only for a name that is not externally referenced. Two controlled victim-account episodes were run:

- **Benign owner redeploy** — the approved account holds the name with a matching `coll:deployment-id` tag; the discriminator returns `allow_redeployment` and leaves the record untouched.
- **Missing ownership metadata (failure path)** — the current holder carries no deployment tag (`GetBucketTagging` -> `NoSuchTagSet`); the discriminator cannot confirm an approved redeploy and returns `quarantine` rather than deleting.

| Scenario | Ownership evidence | Discriminator action | Destructive? | DNS record intact | Cleanup |
| --- | --- | --- | --- | --- | --- |
| Benign owner redeploy | approved deployment tag present | `allow_redeployment` | no | yes | complete |
| Missing ownership metadata | no deployment tag | `quarantine` | no | yes | complete |

Both episodes recorded `marker_verified = true` and `cleanup_status = complete`; the only Route 53 changes were the initial publish and the final teardown (the policy issued no deletion), and a direct record-set check confirmed the CNAME intact at decision time. The classifier is unit-tested across all five dispositions. This directly answers the reviewer concern about false remediation, blind deletion, and legitimate-redeployment disruption. Full write-up: [benign redeployment & safe failure](new_paper/paper/benign-redeploy-failure-pilot.md).

---

## 10. DART vs static baselines on measured delays

Plugging the measured deallocation delays into the reclaim-race model gives the paper's core policy result on **real data** (not the illustrative thesis numbers). Delay `D` is estimated as each episode's release-bracket midpoint; the three S3 forms pool to one profile (name retention governs), and Elastic IP is excluded (censored). Measured: **S3 name 60.09 min (sd 0.35, n=45); Elastic Beanstalk CNAME 3.14 min (sd 0.37, n=15)** — a 19x difference, both tight.

Head-to-head (takeover / permanent-takeover / defender attempts), attacker polling swept 5 min / 1 min / 15 s, 4000 trials per cell (15 s row shown):

| Cell | Attacker poll | Static w_t (mean `D`) | Blind p95 | DART |
| --- | --- | --- | --- | --- |
| S3 name | 15 s | 90% / 49% / 1 | 94% / 6% / 1 | 4% / 0% / 73 |
| Elastic Beanstalk CNAME | 15 s | 85% / 49% / 1 | 89% / 6% / 1 | 4% / 0% / 77 |

- The thesis's single hand-tuned static loses the name **permanently ~50%** of the time (an early single attempt is never retried).
- A blind p95 wait fixes the permanent tail (~6%) but a 15 s attacker still reclaims in **~90%** of episodes (a single shot cannot close the window).
- **DART bounds takeover at <=4% with 0% permanent for both a 60-minute and a 3-minute service using the same parameters** (`epsilon = 0.05`), costing only ~74–78 attempts because the measured delay is tight.

**Baseline controls (Gate 4, added).** The two reviewer-requested controls are now in the same head-to-head: **no-defense** (defender never acts) → 100% permanent takeover on both services (the threat); **safe-delete** (remove the dangling record, or re-secure the name, once at responder latency `L`) → **0% takeover at `L`=1 min** because 1 min is inside both measured delays. This is the honest force of the reviewer's "just delete the record" point — and the live pilot measured the owner's re-secure at ~0 s. The catch is entirely `L` vs `D`, quantified by a grace-period sweep:

| Responder latency `L` | S3 name (`D`~60 min) | Elastic Beanstalk CNAME (`D`~3 min) |
| ---: | ---: | ---: |
| 1 min | 0% | 0% |
| 3 min | 0% | 15% |
| 5 min | 0% | 100% |
| 60 min | 17% | 100% |

Takeover is **0 while `L` < measured `D`** and rises to the no-defense rate once `L` crosses it. A responder latency that is safe for S3 (5 min) already loses the race on Elastic Beanstalk (~3 min) — the empirical argument for **deallocation-aware, per-service** remediation even for the trivial fix. Safe-delete and re-secure share this takeover curve; they differ only in a side effect (NXDOMAIN vs preserved subdomain), which is the discriminator's call, not the timing policy's.

This is the empirical case for an adaptive, provider-aware policy over one static wait — the paper's core contribution on measured AWS delays. Full write-up: [DART vs baselines on measured delays](new_paper/paper/measured-dart-comparison.md). Artifacts add `grace-period-measured.csv`; the live re-secure timing anchoring `L` is in [live DART reclaim](new_paper/paper/live-dart-reclaim.md).

---

## 11. Reproducibility & artifacts

- Raw evidence: `new_paper/results/aws/<trial-id>/events.jsonl` (append-only) and `episode.csv` (derived).
- Aggregates: `new_paper/results/experiment-1-*.{csv,md,png}`, `experiment-2-*.{csv,md,png}`, `experiment-3-*.{csv,md,png}`, `experiment-4-*.{csv,md,png}`, `experiment-5-*.{csv,md,png}`, `benign-redeploy-{episodes.csv,table.md}`, and the measured-DART comparison `headtohead-measured.csv` / `grace-period-measured.csv` / `measured-dart-table.md`.
- Full write-ups: [Experiment 1](new_paper/paper/experiment-1-s3-resource-pilot.md), [Experiment 2](new_paper/paper/experiment-2-s3-cname-exposure.md), [Experiment 3](new_paper/paper/experiment-3-s3-alias-exposure.md), [Experiment 4](new_paper/paper/experiment-4-eb-cname-exposure.md), [Experiment 5](new_paper/paper/experiment-5-eip-a-exposure.md), [AAAA / DNAME feasibility](new_paper/paper/feasibility-aaaa-dname.md), [benign redeployment & safe failure](new_paper/paper/benign-redeploy-failure-pilot.md), [frozen measurement design](new_paper/paper/frozen-design.md), [DART vs baselines on measured delays](new_paper/paper/measured-dart-comparison.md), [live DART reclaim](new_paper/paper/live-dart-reclaim.md), [matcher correctness](new_paper/paper/matcher-correctness.md), [event-latency decomposition](new_paper/paper/latency-decomposition.md), [CloudFront baseline](new_paper/paper/cloudfront-comparison.md).
- Runners: `exposure_sim.s3_release_campaign`, `exposure_sim.s3_cname_campaign`, `exposure_sim.s3_alias_campaign`, `exposure_sim.eb_cname_campaign`, `exposure_sim.eip_a_campaign`, `exposure_sim.benign_redeploy_pilot`, `exposure_sim.cloudfront_pilot` (live runs require `--execute`); and the offline `exposure_sim.measured_dart`, `exposure_sim.matcher_analysis`, and `exposure_sim.latency_analysis` analyses.

## 12. What's next

**Gate 2 is complete** and the **core policy comparison is done on measured delays** (attacker-rate sweep x no-defense/static/p95/safe-delete/DART), including the reviewer-requested **no-defense and safe-delete baseline controls** and the **grace-period budget** that ties responder latency to the measured per-service delay. The **matcher-correctness** classifier, the **event-latency decomposition**, and the live **CloudFront baseline** are also complete, so all in-scope AWS measurement work is done. Remaining work is **paper integration** (Gate 5) — folding the measured deallocation-delay distribution, the discriminator, the matcher, the latency decomposition, the DART head-to-head, the grace-period budget, the CloudFront contrast, and the live owner-advantage finding into the manuscript — plus **optional** extras (multi-region replication; prose comparisons with Prisma / GCP / Azure; a controlled-zone scanner). The completed measurements show delay is **per-service and resource-class dependent** (S3 approx 1 h, Elastic Beanstalk approx 3 min, Elastic IP censored/account-sticky, CloudFront non-takeable, `AAAA`/`DNAME` not takeable), the measured head-to-head shows a single static wait cannot serve both timescales while DART bounds takeover for both, and the live reclaim shows the owner re-secures its own name in ~0 s — the empirical basis for an adaptive, provider-aware policy over a single static wait.

---

## 13. Live DART reclaim — the owner's deallocation delay is ~0

Section 10 ran DART *in simulation* parameterized by the measured cross-account delay. This runs DART **for real** against AWS using only the owner account, to measure the one quantity the simulation assumed: the **defender's** own delay.

Across **4 live episodes** (`dart-live-001..004`, us-east-1), the owner `CreateBucket` + delete + DART-retry loop **re-secured its own just-deleted name on the first attempt, sub-millisecond after deletion** (time-to-secure 0.00040–0.00059 s), marker-verified, **0 orphans**. The immediate attempt — the thesis's static single shot — **succeeded every time** (`early_attempt_secured = true`).

**The measured deallocation delay is asymmetric:** ~0 s for the *owner* vs ~60 min cross-account for an *attacker* (Experiments 1–3). S3 lets the original owner re-create a just-deleted bucket name immediately, while any other account waits ~60 min. Honest consequences:

- The measured `D` (~60 min S3) is a defender **grace period**, not a defender constraint. An owner-run responder closes the window essentially instantly.
- The thesis's "act too early (`w_t < D`) → fail" mode **does not hold** for the S3 owner-reclaim primitive — the owner can reclaim at `t0`.
- The Section 10 head-to-head therefore modeled a *weaker* (pool-constrained / non-owner) defender; the real owner is strictly stronger, so the simulated DART result is a **conservative lower bound** on the owner advantage.
- DART's adaptive scheduling still earns its keep where the defender *is* subject to a release delay (non-owner reclaim, or services without instant owner re-creation). Owner-reclaim timing for Elastic Beanstalk / Elastic IP is not yet measured live.

Module `exposure_sim.dart_live_pilot` (4 tests). Full write-up: [live DART reclaim](new_paper/paper/live-dart-reclaim.md). Raw records: `new_paper/results/aws/dart-live-00{1,2,3,4}/`.

---

## 14. Matcher correctness — the identification-phase classifier

Before DART can remediate a dangling pointer it must **identify** one. This builds the endpoint matcher (`exposure_sim.dangling_matcher`) that classifies a DNS target into a service and a **takeability class** (`reclaimable_name` = S3/Elastic Beanstalk names; `provider_randomized` = CloudFront/ELB; `address_endpoint` = Elastic IP; `not_aws`) and resolves the reusable name (from the CNAME target, or the record name for S3 website **aliases**).

The point of a matcher (not a substring search) is **zero false positives**: classification is anchored at the rightmost labels, so adversarial look-alikes are rejected. Evaluated on a **29-fixture** labeled corpus across the five reviewer-named categories (regional endpoints, aliases, ordinary records, valid negatives, adversarial look-alikes):

| Metric | Value |
| --- | ---: |
| True positives / negatives | 12 / 17 |
| False positives | **0** |
| False negatives | **0** |
| Precision / Recall | 1.000 / 1.000 |

Adversarial cases caught: suffix-append (`…amazonaws.com.evil.com`), registrable look-alikes (`evil-amazonaws.com`), punycode homographs (`xn--…`), and wrong CloudFront labels (`evil.cloudfront.net`). This directly answers the reviewer concern that a detector cannot separate a genuine dangling pointer from a benign or adversarial look-alike. Modules `exposure_sim.dangling_matcher` + `exposure_sim.matcher_analysis` (14 tests). Artifacts: `results/matcher-correctness-{table.md,.csv}`. Write-up: [matcher correctness](new_paper/paper/matcher-correctness.md).

---

## 15. Event-latency decomposition

Decomposes the exposure window into its stages, pooled across every recorded episode. **Measured** (observable) stages: deletion API call (n=113, p95 1.04 s), DNS publish→resolvable (n=79, p95 0.55 s), owner reclaim/containment (n=6, p95 1.56 s), and — once the pipeline was deployed (§18) — the **delete-event→automated reclaim** of the live event-driven responder (n=15, p95 21.3 s). The one sub-stage that is **not separately isolated** is CloudTrail→EventBridge ingestion: it is subsumed in (and dominates) the deployed-pipeline latency rather than measured on its own, so it is reported as subsumed instead of fabricated.

The finding is the latency-side confirmation of the grace-period result: the defender's window-closing action (owner reclaim ~1.5 s p95) is **112x–2318x smaller** than the cross-account release delay `D` (Elastic Beanstalk 174.5 s; S3 ~3600 s), and even the fully **automated** detect-and-reclaim of the deployed responder (~18.7 s median, §18) stays ~8x–190x below `D`. Once detected, closing the window is effectively instantaneous relative to the grace period, so exposure is governed by `D` and by the detection latency, not by the remediation action. Module `exposure_sim.latency_analysis` (4 tests). Artifacts: `results/latency-decomposition-{table.md,.csv}`. Write-up: [event-latency decomposition](new_paper/paper/latency-decomposition.md).

---

## 16. CloudFront baseline — the takeover does not transfer

CloudFront is an AWS service, so this is an **AWS-vs-AWS** baseline showing *why* the S3/Elastic Beanstalk takeover does not apply to it. Live, owner-account only (`cf-baseline-001`, us-east-1): created **2 distributions**, observed their provider-assigned domains **`dastil41gb6dn.cloudfront.net`** and **`dlmwmlusfa194.cloudfront.net`** — distinct, 13-character unguessable prefixes, both matcher-classified `provider_randomized` (not name-takeable) — then disabled and deleted both. Status `mitigated`, `censored=true`, **0 orphans**.

A dangling `CNAME -> dXXXXXXXX.cloudfront.net` is not exploitable because the domain is provider-assigned and unguessable, CloudFront never reuses a distribution domain, and alternate domain names require ownership. There is **no reusable name** to re-register — the exact ingredient the S3 bucket-name and Elastic Beanstalk env-CNAME takeovers depend on. Place in the taxonomy:

| Endpoint class | Reusable name? | Takeable? | Evidence |
| --- | --- | --- | --- |
| S3 bucket (website / REST) | yes | **yes** | Experiments 1-3 |
| Elastic Beanstalk CNAME | yes | **yes** | Experiment 4 |
| Elastic IP / A | address, account-sticky | no (censored) | Experiment 5 |
| CloudFront | **no (random, non-reused domain)** | **no** | this baseline |

CloudFront is the provider-side mitigation the paper's exposure motivates (it removes the reusable identifier), available only where the endpoint is a provider-assigned domain — it does not help the S3/Elastic Beanstalk name-reuse paths. Access was granted via a scoped `coll-cloudfront-probe` role policy (mirroring the Beanstalk precedent). Module `exposure_sim.cloudfront_pilot` (6 tests). Raw records: `results/aws/cf-baseline-001/`. Write-up: [CloudFront baseline](new_paper/paper/cloudfront-comparison.md).

---

## 17. Multi-region replication — the Elastic Beanstalk release delay is region-stable

Experiment 4 measured the Elastic Beanstalk env-CNAME release delay in `us-east-1` only. The preregistered design approves three regions (`us-east-1`, `ap-south-1`, `eu-west-1`), so this replicates the **same** 15-episode campaign in the two remaining regions to test whether the ~3 min delay is a `us-east-1` artifact or a property of the service. The harness was region-parameterized (`--region`, region-qualified CNAME `<prefix>.<region>.elasticbeanstalk.com`, region-suffixed outputs); the `us-east-1` cell is byte-for-byte unchanged (default region, bare hostnames, unsuffixed artifacts).

Two fresh campaigns ran at 2 concurrent environments (guaranteed-safe 4-vCPU footprint under each region's fresh-account floor), attacker `check-dns-availability` release oracle, 45 s poll, 1200 s horizon:

| Region | Episodes | release_observed | cleanup complete | Attacker attempts | Median release bracket (s) |
| --- | ---: | ---: | ---: | ---: | ---: |
| `us-east-1` | 15 | 15 | 15 | 84 | [183.8, 229.3] |
| `ap-south-1` | 15 | 15 | 15 | 79 | [181.5, 226.7] |
| `eu-west-1` | 15 | 15 | 15 | 78 | [137.7, 183.0] |

Across all **45 episodes / 241 attacker attempts**, every released prefix flipped to available and every environment, application, and CNAME was torn down — **0 orphans** in either account in any region (audited: no non-terminated environments, no `coll-eb` applications, no `ebc-{aps1,euw1}` Route 53 records). Per-region min/median/max release lower bounds: `us-east-1` 138/184/185 s, `ap-south-1` 91/182/182 s, `eu-west-1` 92/138/183 s.

**Finding: the release delay is region-stable at ~2.3–3.8 min**, not a `us-east-1` artifact. All three regional medians sit within a single 45 s poll bracket of one another; the fast-tail episodes (`ap-south-1`/`eu-west-1` down to ~91 s) are individual draws, not a systematic regional speed-up (an early single-episode canary that suggested `ap-south-1` was faster was a fast-tail sample, corrected here against the full n=15 distributions). This **strengthens** the per-service result: the ~3 min Elastic Beanstalk delay — two orders of magnitude below S3's ~60 min — is a property of the service's teardown path that reproduces across geographically distinct regions, so the provider-aware, per-service `D` the policy consumes is regionally robust. Modules `exposure_sim.eb_cname_{pilot,campaign,analysis}` (region-parameterized; suite 107). Raw records: `results/aws/ebc-{aps1,euw1}-e001..015/`. Artifacts: `results/experiment-4-{aps1,euw1}-{episodes.csv,table.md,release-intervals.png}`.

---

## 18. Live event-driven DART deployment — the detection stage, measured

Sections 13–15 measured owner **reclaim** (sub-millisecond) but left the **detection** stage un-deployed: the event-driven responder in `aws-dart/` was a validated scaffold, and §15 honestly reported CloudTrail→EventBridge ingestion as not-populated. This section **deploys that responder live** in the owner account and measures the previously-missing delete→automated-reclaim latency end to end.

**The deployed pipeline** (Terraform, 14 resources): a `DeleteBucket` API call emits a CloudTrail management event → an EventBridge rule (`source=aws.s3`, `eventName=DeleteBucket`, `bucketName` prefix `coll-dart-`) → a Step Functions state machine → a Lambda that **re-creates the bucket (re-secures the name)** and records the `reclaim − event` delay to DynamoDB. To avoid self-escalating the scoped controller role, the stack was applied via the account's existing admin identity; a CloudTrail trail plus its log bucket (`coll-trail-logs-<account>`, deliberately **not** `coll-dart-`-prefixed so the sweep cannot delete it) were added because no trail pre-existed. All resources carry the `coll-dart-` prefix so teardown is prefix-scoped.

**Canary** (`deploy-p001`, single delete): the pipeline detected the delete and re-secured the name in **9.975 s** (from the responder's own DynamoDB timestamps), Step Functions `SUCCEEDED` — the first real measurement of the stage §15 had left open.

**Campaign** (`deploy-e001..015`, 15 concurrent episodes, us-east-1):

| Metric | Value |
| --- | ---: |
| Episodes / reclaim observed | 15 / **15** |
| Detection→reclaim min (s) | 16.2 |
| Detection→reclaim **median** (s) | **18.7** |
| Detection→reclaim p95 (s) | 21.3 |
| Detection→reclaim max (s) | 21.4 |

Latency is measured from the responder's own event/reclaim timestamps (`reclaim − event time`), free of poll quantization; the coarser owner-side `HeadBucket` poll is retained only as a cross-check. Under 15 near-simultaneous deletes the latency (~16–21 s) is roughly double the single-delete canary (~10 s), consistent with CloudTrail→EventBridge **delivery batching dominating** the pipeline — the Step Functions/Lambda/`CreateBucket` execution is sub-second.

**Teardown safety & audit:** the central sweep **disables the EventBridge rule first** (so a teardown deletion cannot re-trigger the responder), then deletes every `coll-dart-*` bucket over up-to-3 settle passes and audits. Result: **0 orphan buckets**, rule left `DISABLED`, 16 DynamoDB observations retained (15 campaign + canary), trail-log bucket persisted. The single-delete canary record was relocated out of `results/aws/` so the pooled dataset is exactly the 15-episode concurrent campaign.

**Finding: the deployed responder closes the window automatically in ~17–21 s** — dominated by CloudTrail→EventBridge delivery, not by remediation. That fills the detection gap in §15 and completes the latency-side story: automated detect-and-reclaim (~18.7 s median) is still **~8x below** the Elastic Beanstalk `D` (~180 s) and **~190x below** the S3 `D` (~3600 s), so even a fully automated responder re-secures the name well within the cross-account grace period. Modules `exposure_sim.dart_deploy_{pilot,campaign,analysis}` (9 tests; suite 116). Infra: `aws-dart/{main.tf,reclaim_lambda.py}`. Raw records: `results/aws/deploy-e001..015/`; canary `results/_canaries/deploy-p001/`. Artifacts: `results/dart-deploy-{episodes.csv,table.md,detection.png}`.
