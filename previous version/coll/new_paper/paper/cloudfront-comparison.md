# CloudFront baseline: why the dangling-pointer takeover does not transfer

## Purpose

CloudFront is an AWS service, so this is an **AWS-vs-AWS** baseline, not a
second-cloud comparison. It answers the reviewer request to compare against
CloudFront by showing *why* the dangling-pointer takeover measured for S3 and
Elastic Beanstalk does not apply to it: a CloudFront distribution's endpoint is a
provider-assigned `dXXXXXXXX.cloudfront.net` domain that the customer cannot choose
and that AWS never reuses. A CNAME left pointing at a deleted distribution has **no
reusable name** for an attacker to re-register.

Module: `new_paper/code/exposure_sim/cloudfront_pilot.py`
Tests: `new_paper/code/tests/test_cloudfront_pilot.py` (6 passing)

## Procedure (live, owner account only)

Pinned to us-east-1, controller/victim account `150572493366`, no cross-account
action, no third-party domain. CloudFront access was granted to the controller role
via a scoped inline policy (`coll-cloudfront-probe`), mirroring the additive
Beanstalk policy used in Experiment 4.

1. Create `n = 2` distributions with a dummy custom origin.
2. Record each assigned `DomainName`; confirm all are distinct, match
   `d[a-z0-9]+\.cloudfront\.net`, and are classified `provider_randomized` (not
   name-takeable) by the [matcher](matcher-correctness.md).
3. Disable each distribution, wait for `Deployed`, and delete it. Orphan audit
   afterwards.

## Result

| Distribution | Assigned domain | Prefix length | Matcher class |
| --- | --- | ---: | --- |
| 1 | `dastil41gb6dn.cloudfront.net` | 13 | `provider_randomized` |
| 2 | `dlmwmlusfa194.cloudfront.net` | 13 | `provider_randomized` |

Both domains are **provider-assigned** (the customer cannot request a specific one),
**distinct**, and carry a **13-character unguessable prefix**. The matcher confirms
neither is name-takeable. Status `mitigated`; the episode is recorded `censored`
(no takeover is possible), consistent with the Elastic IP negative but stronger.

## Why this closes the takeover

A dangling `sub.victim.com CNAME -> dXXXXXXXX.cloudfront.net` is only exploitable if
an attacker can make **their** content served at that exact `dXXXXXXXX.cloudfront.net`.
They cannot:

1. **The domain is provider-assigned and unguessable** -- a 13-character random
   prefix the attacker cannot request (measured above).
2. **CloudFront never reuses a distribution domain** -- a deleted `dXXXXXXXX` is
   retired, so the dangling CNAME points at a dead endpoint, never at an attacker
   (AWS-documented; the live probe confirms auto-assignment and collision-freedom,
   which is the necessary condition).
3. **Alternate domain names require ownership** -- adding `sub.victim.com` to an
   attacker distribution collides (`CNAMEAlreadyExists`) or fails AWS's alternate-
   domain verification, and in any case the attacker distribution has a *different*
   `dYYYYYYYY` domain, so the dangling CNAME still does not resolve to it.

Contrast this with the measured takeable classes: an **S3 bucket name** or an
**Elastic Beanstalk environment CNAME** is a human-chosen string that any account can
re-register once released (Experiments 1-4). CloudFront's random, non-reused,
ownership-checked domain removes the reusable name, which is exactly the ingredient
the takeover needs.

## Where CloudFront sits in the taxonomy

| Endpoint class | Reusable name? | Takeable? | Evidence |
| --- | --- | --- | --- |
| S3 bucket (website / REST) | yes (bucket name) | **yes** | Experiments 1-3 |
| Elastic Beanstalk CNAME | yes (env prefix) | **yes** | Experiment 4 |
| Elastic IP / A | address, account-sticky | no (censored) | Experiment 5 |
| **CloudFront** | **no (random, non-reused domain)** | **no** | this baseline |

CloudFront is the provider-side mitigation the paper's exposure motivates: it
removes the reusable identifier. This is *design-level* protection, available only
where the endpoint is a provider-assigned domain -- it does not help the S3 or
Elastic Beanstalk name-reuse paths, which is why the measured exposure and the DART
remediation remain necessary for those services.

## Scope and honest limitations

- This is a **mechanism / contrast** measurement (`n = 2` distributions), not a
  15-episode campaign: the takeover-resistance is structural (name non-reuse), so a
  small live confirmation of auto-assignment plus the documented non-reuse guarantee
  is sufficient. It is framed like the AAAA/DNAME feasibility negative.
- The non-reuse-*over-time* guarantee is AWS-documented, not something a short
  experiment can prove exhaustively; what is measured live is provider-controlled,
  unguessable, collision-free assignment.
- No cross-account claim is attempted; the alternate-domain ownership check is
  described from AWS behavior, not exercised against a third party.

## Reproducing

`python -m exposure_sim.cloudfront_pilot --trial-id <id> --n-distributions 2 --execute`
(requires the `coll-cloudfront-probe` role policy). Raw records in
`results/aws/cf-baseline-001/` (`events.jsonl`, `episode.csv`, `domains.json`).
