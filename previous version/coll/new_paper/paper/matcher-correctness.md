# Matcher correctness: the dangling-pointer endpoint classifier

## Purpose

Before DART can remediate a dangling pointer it must *identify* one: given the
target of a DNS record, decide which AWS service it belongs to and whether that
endpoint class is **name-takeable** (the human-chosen name can be re-registered by
another account once the resource is deleted). This is the identification phase,
and its correctness is what stands between the responder and a blind, disruptive
remediation. This experiment builds that matcher and measures it against a labeled
corpus that deliberately includes the cases a naive detector gets wrong.

Module: `new_paper/code/exposure_sim/dangling_matcher.py`
Corpus + evaluation: `new_paper/code/exposure_sim/matcher_analysis.py`
Tests: `new_paper/code/tests/test_dangling_matcher.py` (14 passing)

## What the matcher decides

Each DNS target is classified into a service and a **takeability class**:

| Takeability class | Meaning | Endpoints |
| --- | --- | --- |
| `reclaimable_name` | the name is reusable cross-account -> takeover risk | S3 website / REST bucket endpoints, Elastic Beanstalk environment CNAMEs |
| `provider_randomized` | endpoint carries a provider-assigned token never reused | CloudFront distribution domains, ELB endpoints (random hash) |
| `address_endpoint` | a literal IP (Elastic IP class), account-sticky / censored | ordinary A records |
| `not_aws` | not an AWS endpoint (or an adversarial look-alike) | everything else |

Only `reclaimable_name` is flagged takeable. This lines up exactly with the
measured results: S3 and Elastic Beanstalk (takeable, Experiments 1-4), Elastic IP
(address, censored, Experiment 5), and CloudFront (provider-randomized, the
[CloudFront baseline](cloudfront-comparison.md)).

For a CNAME the reusable name is read from the **target** (the bucket or
environment label). For an S3 website **alias** record the target is the bare
service endpoint, so the reusable name is the **record name** itself, because S3
website routing keys on the Host header. `classify_record` resolves this.

## Why a matcher and not a substring search

The load-bearing requirement is **zero false positives**: a false positive is what
drives a blind remediation against a name that is not actually takeable. The naive
implementation -- "does the target contain `amazonaws.com`?" -- fails on the
adversarial cases, so classification is anchored at the **rightmost labels** and
never uses `in`/substring tests. The corpus encodes the attacks:

- **Suffix append:** `shop.s3-website-us-east-1.amazonaws.com.evil.com` -- a real
  AWS host as a sub-label of an attacker-registrable domain. Registrable suffix is
  `evil.com`, so: `not_aws`.
- **Registrable look-alikes:** `evil-amazonaws.com`, `notamazonaws.com`.
- **Punycode homographs:** `xn--mazonaws-4me.com` -- a non-ASCII look-alike; a
  homograph label never equals the literal `amazonaws`, so it falls through.
- **Wrong distribution label:** `evil.cloudfront.net` (not a `dXXXXXXXX` domain).

## Result

The corpus has **29 fixtures** across the five categories the reviewers named
(regional endpoints, alias records, ordinary records, valid negatives, adversarial
look-alikes). On the binary "is this name-takeable?" decision:

| Metric | Value |
| --- | ---: |
| True positives | 12 |
| False positives | **0** |
| True negatives | 17 |
| False negatives | **0** |
| Precision | 1.000 |
| Recall | 1.000 |

| Category | Correct / total |
| --- | ---: |
| regional | 10 / 10 |
| alias | 2 / 2 |
| ordinary | 3 / 3 |
| negative | 6 / 6 |
| adversarial | 8 / 8 |

Every adversarial look-alike is classified `not_aws`; every real takeable endpoint
(S3 website dash/dot/case forms, S3 REST global/regional/dual-stack, Elastic
Beanstalk regional/legacy, and the two alias forms) is caught. This directly
answers the reviewer concern that a detector cannot distinguish a genuine dangling
pointer from a benign or adversarial look-alike.

## Scope and honest limitations

- The matcher classifies the endpoint *class*; whether the backing resource is
  actually gone (dangling vs. live) is an orthogonal signal supplied by the
  resource-existence check and the [benign-redeploy discriminator](benign-redeploy-failure-pilot.md).
- Coverage is the AWS endpoint families in scope for this study (S3, Elastic
  Beanstalk, CloudFront, ELB, Elastic IP). Other AWS services with reusable names
  would each need a pattern; the corpus is extensible and the anchoring discipline
  carries over.
- The corpus is hand-labeled and adversarially seeded, not sampled from production
  DNS; it demonstrates correctness on the known-hard cases, not a base rate.

## Reproducing

`python -m exposure_sim.matcher_analysis` writes `results/matcher-correctness-table.md`
and `results/matcher-correctness.csv`. Covered by `tests/test_dangling_matcher.py`.
