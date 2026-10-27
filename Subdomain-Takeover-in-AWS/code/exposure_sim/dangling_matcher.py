"""Dangling-pointer endpoint matcher (DART identification phase).

Given the *target* of a DNS record (the hostname a CNAME/alias points at, or the
literal address of an A record), decide which AWS service the endpoint belongs to
and whether that endpoint class is **takeable** -- i.e. whether the backing name
can be re-registered by a different account once the resource is deleted.

Takeability classes:

  * ``reclaimable_name``   -- the human-chosen name is reusable cross-account, so a
                              dangling pointer is a takeover risk (S3 bucket names,
                              Elastic Beanstalk environment CNAMEs). These are the
                              paper's positive measured results (Experiments 1-4).
  * ``provider_randomized`` -- the endpoint embeds a provider-assigned random token
                              that is never reused (CloudFront distribution domains,
                              ELB names carry a random hash), so the pointer is not
                              takeable by name.
  * ``address_endpoint``    -- a literal IP (Elastic IP class); cross-account
                              re-acquisition of a specific address is account-sticky
                              and censored (Experiment 5), so not practically takeable.
  * ``not_aws``             -- not an AWS endpoint (or an adversarial look-alike);
                              MUST NOT be flagged takeable.

The whole point of a *matcher* (rather than a substring search) is to get the
adversarial cases right: a host like ``bucket.s3-website-us-east-1.amazonaws.com.evil.com``
is **not** AWS, because the registrable suffix is ``evil.com``. Classification is
therefore anchored at the rightmost labels, never by ``in`` / substring tests.

Pure, offline, deterministic; no AWS or network calls.
"""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

# Takeability classes.
RECLAIMABLE_NAME = "reclaimable_name"
PROVIDER_RANDOMIZED = "provider_randomized"
ADDRESS_ENDPOINT = "address_endpoint"
NOT_AWS = "not_aws"

# A single DNS label: ASCII letters, digits, hyphen. Note that an internationalised
# (homograph) label arrives as punycode ``xn--...`` which will never equal a literal
# AWS label such as ``amazonaws``, so homograph hosts fall through to ``not_aws``.
_LABEL = re.compile(r"[a-z0-9-]+")
# An AWS Region token, e.g. ``us-east-1`` or ``ap-south-1``.
_REGION = re.compile(r"[a-z]{2}-[a-z]+-\d")
# A CloudFront distribution domain label, e.g. ``d111111abcdef8``.
_CLOUDFRONT = re.compile(r"d[a-z0-9]{5,}")


@dataclass(frozen=True)
class MatchResult:
    """Classification of one DNS target."""

    service: str  # s3_website | s3_rest | elastic_beanstalk | cloudfront | elb | elastic_ip | none
    takeability: str
    region: str | None
    resource_name: str | None  # the reusable label (bucket / env), when applicable
    reason: str

    @property
    def takeable(self) -> bool:
        """Whether a dangling pointer to this endpoint is a name-reuse takeover risk."""
        return self.takeability == RECLAIMABLE_NAME


def _none(reason: str) -> MatchResult:
    return MatchResult("none", NOT_AWS, None, None, reason)


def _normalize(host: str) -> list[str] | None:
    """Lower-case, strip one trailing dot, and split into validated ASCII labels.

    Returns ``None`` if any label is empty or contains a non-``[a-z0-9-]`` byte
    (which rejects whitespace, embedded ports, and non-ASCII/homograph hosts).
    """
    cleaned = host.strip().rstrip(".").lower()
    if not cleaned or ".." in cleaned:
        return None
    labels = cleaned.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        return None
    return labels


def _match_amazonaws(inner: list[str]) -> MatchResult:
    """Classify the labels to the left of a trailing ``.amazonaws.com``."""
    if not inner:
        return _none("bare amazonaws.com")

    last = inner[-1]

    # S3 website, dash form: [<bucket>.]s3-website-<region>.amazonaws.com
    # A bare endpoint (no bucket label) is the alias-target case: the reusable name
    # is carried by the RECORD name (S3 website routes on the Host header), so we
    # return resource_name=None and let classify_record supply it.
    if last.startswith("s3-website-"):
        region = last[len("s3-website-"):]
        if _REGION.fullmatch(region):
            bucket = ".".join(inner[:-1]) or None
            return MatchResult("s3_website", RECLAIMABLE_NAME, region, bucket,
                               "S3 website endpoint (bucket name reusable)")
        return _none("malformed s3-website endpoint")

    # S3 website, dot form: [<bucket>.]s3-website.<region>.amazonaws.com
    if len(inner) >= 2 and inner[-2] == "s3-website" and _REGION.fullmatch(last):
        bucket = ".".join(inner[:-2]) or None
        return MatchResult("s3_website", RECLAIMABLE_NAME, last, bucket,
                           "S3 website endpoint (bucket name reusable)")

    # ELB: <name>-<hash>.<region>.elb.amazonaws.com  (random hash -> not name-takeable)
    if last == "elb" and len(inner) >= 3 and _REGION.fullmatch(inner[-2]):
        name = ".".join(inner[:-2])
        if name:
            return MatchResult("elb", PROVIDER_RANDOMIZED, inner[-2], None,
                               "Elastic Load Balancing endpoint (random hash in name)")
        return _none("malformed elb endpoint")

    # S3 REST, dash form: [<bucket>.]s3-<region>.amazonaws.com
    if last.startswith("s3-") and _REGION.fullmatch(last[len("s3-"):]):
        bucket = ".".join(inner[:-1]) or None
        return MatchResult("s3_rest", RECLAIMABLE_NAME, last[len("s3-"):], bucket,
                           "S3 REST endpoint (bucket name reusable)")

    # S3 REST, global: [<bucket>.]s3.amazonaws.com
    if last == "s3":
        bucket = ".".join(inner[:-1]) or None
        return MatchResult("s3_rest", RECLAIMABLE_NAME, "us-east-1", bucket,
                           "S3 REST endpoint (bucket name reusable)")

    # S3 REST, regional dot form: [<bucket>.]s3.<region>.amazonaws.com
    #   and dual-stack: [<bucket>.]s3.dualstack.<region>.amazonaws.com
    if _REGION.fullmatch(last):
        if len(inner) >= 2 and inner[-2] == "s3":
            bucket = ".".join(inner[:-2]) or None
            return MatchResult("s3_rest", RECLAIMABLE_NAME, last, bucket,
                               "S3 REST endpoint (bucket name reusable)")
        if len(inner) >= 3 and inner[-3] == "s3" and inner[-2] == "dualstack":
            bucket = ".".join(inner[:-3]) or None
            return MatchResult("s3_rest", RECLAIMABLE_NAME, last, bucket,
                               "S3 dual-stack REST endpoint (bucket name reusable)")

    return _none("amazonaws.com host not a recognised takeable endpoint")


def match_target(target: str) -> MatchResult:
    """Classify a DNS target hostname or literal address."""
    if target is None:
        return _none("empty target")

    stripped = target.strip()
    if not stripped:
        return _none("empty target")

    # Literal address -> Elastic IP class (address endpoint).
    try:
        ip = ipaddress.ip_address(stripped.rstrip("."))
    except ValueError:
        ip = None
    if ip is not None:
        if ip.is_global:
            return MatchResult("elastic_ip", ADDRESS_ENDPOINT, None, str(ip),
                               "literal public address (Elastic IP class, account-sticky)")
        return _none("private / non-global address")

    labels = _normalize(stripped)
    if labels is None or len(labels) < 2:
        return _none("invalid or non-ASCII host")

    suffix = labels[-2:]

    # CloudFront: <dXXXXXXXX>.cloudfront.net (provider-assigned, never reused).
    if suffix == ["cloudfront", "net"]:
        prefix = labels[:-2]
        if len(prefix) == 1 and _CLOUDFRONT.fullmatch(prefix[0]):
            return MatchResult("cloudfront", PROVIDER_RANDOMIZED, None, None,
                               "CloudFront distribution domain (random, never reused)")
        return _none("cloudfront.net host without a valid distribution label")

    # Elastic Beanstalk: <env>.<region>.elasticbeanstalk.com (or legacy <env>.elasticbeanstalk.com).
    if suffix == ["elasticbeanstalk", "com"]:
        inner = labels[:-2]
        if len(inner) >= 2 and _REGION.fullmatch(inner[-1]):
            env = ".".join(inner[:-1])
            if env:
                return MatchResult("elastic_beanstalk", RECLAIMABLE_NAME, inner[-1], env,
                                   "Elastic Beanstalk environment CNAME (name reusable)")
        if len(inner) == 1 and inner[0]:
            return MatchResult("elastic_beanstalk", RECLAIMABLE_NAME, None, inner[0],
                               "Elastic Beanstalk environment CNAME (legacy, name reusable)")
        return _none("malformed elasticbeanstalk.com host")

    # amazonaws.com family (S3, ELB, ...).
    if suffix == ["amazonaws", "com"]:
        return _match_amazonaws(labels[:-2])

    return _none("not an AWS endpoint suffix")


@dataclass(frozen=True)
class RecordVerdict:
    """Classification of a whole DNS record (name + type + target)."""

    record_name: str
    record_type: str
    target: str
    match: MatchResult
    reusable_name: str | None  # the name an attacker would re-register, if takeable
    takeable: bool


def classify_record(record_name: str, record_type: str, target: str) -> RecordVerdict:
    """Classify a DNS record and resolve which name a takeover would re-register.

    For a CNAME to an S3/EB endpoint the reusable name is in the *target* (the
    bucket or environment label). For an S3 website **alias** record the target is
    the bare service endpoint and the reusable name is the **record name** itself,
    because S3 website routing keys on the Host header. Provider-randomized and
    address endpoints are not name-takeable, so they carry no reusable name.
    """
    match = match_target(target)
    if not match.takeable:
        return RecordVerdict(record_name, record_type, target, match, None, False)

    reusable = match.resource_name
    if reusable is None:
        # Bare service endpoint (alias-target case): the Host header is the record.
        reusable = record_name.strip().rstrip(".").lower() or None
    return RecordVerdict(record_name, record_type, target, match, reusable, reusable is not None)
