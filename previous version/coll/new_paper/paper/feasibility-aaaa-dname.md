# Feasibility Pilots: AAAA and DNAME Dangling-Pointer Paths

## Purpose and status

Experiments 1–5 measured dangling-pointer exposure for the `A`/alias-`A` and `CNAME` record forms across S3, Elastic Beanstalk, and Elastic IP. Two further Route 53 record types were named in the plan as candidate takeover vectors: `AAAA` (IPv6 address) and `DNAME` (subtree redirection). This note records the **feasibility determination** for both. Neither yields a new reproducible cross-account takeover path in AWS, and — per the plan — the negative evidence and the exact blocking semantics are preserved here rather than promoted into the measurement matrix. Every claim below is backed by a direct, reversible probe against the owned hosted zone `Z045903426ZKGQDW93H9U` (`slopixel.site`) and the two controlled accounts; no resource outside that scope was touched.

## DNAME: not constructible in Route 53 (authoritative)

A `DNAME` record redirects an entire DNS subtree, so a dangling `DNAME` would be a broad takeover primitive if it could be published. It cannot. A `CREATE` for a `DNAME` record in the owned public hosted zone was rejected by the Route 53 API:

```
An error occurred (InvalidInput) when calling the ChangeResourceRecordSets operation:
Invalid XML ; ... cvc-enumeration-valid: Value 'DNAME' is not facet-valid with respect to
enumeration '[SOA, A, TXT, NS, CNAME, MX, NAPTR, PTR, SRV, SPF, AAAA, CAA, DS, TLSA, SSHFP,
SVCB, HTTPS]'. It must be a value from the enumeration.
```

The response is authoritative on two points. First, `DNAME` is **not a supported record type** in a Route 53 public hosted zone, so the record cannot be created and no dangling-`DNAME` surface exists in AWS-hosted DNS. The request was rejected outright, so nothing was created and no cleanup was required. Second, the error enumerates the **complete set of supported record types**, which is reused for the classification table below.

## AAAA: constructible, but no reacquirable IPv6 endpoint exists

Unlike `DNAME`, `AAAA` is a supported type. A reversible `CREATE`/`DELETE` of `aaaa-feasibility.slopixel.site AAAA 2001:db8::1` (a reserved RFC 3849 documentation address that no AWS resource can ever hold) was accepted (`ChangeInfo.Status = PENDING`) and then removed; a follow-up listing confirmed no `aaaa-` (or `dname-`) record remained. So the record form is publishable and can dangle.

The takeover question for `AAAA` is therefore not constructibility but whether any AWS resource exposes a **cross-account reacquirable IPv6 address** — the IPv6 analogue of the Elastic IP lottery in Experiment 5. It does not:

- **There is no allocatable IPv6 address in EC2.** The `allocate-address` API — the exact mechanism the Experiment 5 attack relied on — returns only IPv4 fields (`PublicIp`, `PublicIpv4Pool`, `CustomerOwnedIpv4Pool`, `CarrierIp`, `AllocationId`, `Domain`, `NetworkBorderGroup`). There is no IPv6 field and no "Elastic IPv6" concept. All 300 attacker draws in Experiment 5 returned IPv4 addresses for the same reason.
- **IPv6 is assigned from account/VPC-scoped blocks, not a shared reclaimable pool.** AWS hands an account an Amazon-provided `/56` per VPC; instance addresses come from that block and return to Amazon on release. A different account receives a different block, so a specific released `/128` is never offered to another account.
- **The address space forecloses brute force.** Even setting aside account scoping, reacquiring one specific address out of a `/64` interface range is a `2^64` search — astronomically beyond the account-sticky IPv4 pool, which Experiment 5 already showed surfaces only a handful of distinct addresses per account.

The determination is therefore stronger than the Experiment 5 censoring result: a dangling-`AAAA` **address-reacquisition** takeover is infeasible by construction in AWS, not merely improbable under a bounded budget. An `AAAA` record can still participate in a **name-based** takeover when it points into a shared dual-stack service fleet (for example an S3 dual-stack or CloudFront endpoint), but there the exploited quantity is the reclaimable *name*, whose retention mechanism is already characterised by the `A`/`CNAME` experiments; CloudFront specifically is deferred to the baselines/portability gate. No IPv6-specific measurement is warranted.

## Route 53 record-type classification

Using the authoritative supported-type enumeration above, every type is classified against a single **inclusion criterion**: a type is takeover-in-scope for this study only if it is (a) constructible in a Route 53 public hosted zone **and** (b) points, directly or through a target hostname, at an AWS resource endpoint whose identifier or address a *different* account can reacquire. Untested types are labelled as excluded-with-reason, never as "safe".

| Record type | Constructible | In scope? | Basis |
| --- | --- | --- | --- |
| `CNAME` | Yes | **Yes — measured** | Points at a reclaimable hostname; deterministic takeover (Exp 2 S3 ≈ 60 min, Exp 4 EB ≈ 3–4 min) |
| `A` (alias) | Yes | **Yes — measured** | Alias into shared S3 website fleet; name reclaimed deterministically (Exp 3) |
| `A` (ordinary) | Yes | **Yes — measured** | Points at a released Elastic IP; reacquisition account-sticky/censored (Exp 5) |
| `AAAA` | Yes | No (address path) | No reacquirable IPv6 endpoint exists; infeasible by construction (this note) |
| `DNAME` | **No** | No | Not a supported Route 53 type; no surface (this note) |
| `MX`, `SRV`, `NAPTR`, `SVCB`, `HTTPS` | Yes | Reduces to `A`/`CNAME` | Point at a target hostname; exposure equals that of the target host, already characterised — untested directly |
| `NS` | Yes | Excluded (different class) | Delegation records; a dangling delegation is nameserver/zone takeover, a separate threat model from resource pointers |
| `SOA` | Zone-managed | Excluded | Zone apex infrastructure, not a per-subdomain resource pointer |
| `TXT`, `SPF` | Yes | Excluded (different class) | Data records; stale verification tokens are a token-reuse risk, not a resource-endpoint pointer |
| `CAA` | Yes | Excluded (different class) | Certificate-issuance authorization, not an endpoint pointer |
| `DS` | Yes | Excluded | DNSSEC delegation-signer infrastructure (zone is unsigned) |
| `TLSA`, `SSHFP` | Yes | Excluded (different class) | DANE/SSH fingerprint pinning; security-binding data, not endpoint pointers |
| `PTR` | Yes | Excluded (N/A) | Reverse DNS lives in `in-addr.arpa`/`ip6.arpa` zones not delegated to this account |

The measured surface (`CNAME`, alias-`A`, ordinary-`A`) is exactly the set of types that both publish in Route 53 and resolve to a reacquirable AWS resource endpoint. `AAAA` and `DNAME` are the two candidate types that do not, for the distinct reasons documented above. The host-target family (`MX`/`SRV`/`NAPTR`/`SVCB`/`HTTPS`) inherits the exposure of whatever hostname it names and therefore adds no mechanism beyond the `A`/`CNAME` results.

## Reproducing the probes

- DNAME rejection: `aws route53 change-resource-record-sets --hosted-zone-id Z045903426ZKGQDW93H9U --change-batch <DNAME CREATE>` returns `InvalidInput` with the supported-type enumeration; nothing is created.
- AAAA constructibility: a `CREATE` then `DELETE` of `aaaa-feasibility.slopixel.site AAAA 2001:db8::1` both return `ChangeInfo.Status = PENDING`; a subsequent `list-resource-record-sets` filtered to `aaaa-`/`dname-` prefixes returns `[]`.
- IPv6 allocation absence: `aws ec2 allocate-address --generate-cli-skeleton output` lists only IPv4 address fields.

These are the complete feasibility artifacts; there is no `results/aws` campaign dataset because neither path yields a measurable cross-account takeover.
