
from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass

                      
RECLAIMABLE_NAME = "reclaimable_name"
PROVIDER_RANDOMIZED = "provider_randomized"
ADDRESS_ENDPOINT = "address_endpoint"
NOT_AWS = "not_aws"

                                                                                   
                                                                                    
                                                                                  
_LABEL = re.compile(r"[a-z0-9-]+")
                                                            
_REGION = re.compile(r"[a-z]{2}-[a-z]+-\d")
                                                                  
_CLOUDFRONT = re.compile(r"d[a-z0-9]{5,}")


@dataclass(frozen=True)
class MatchResult:

    service: str                                                                                   
    takeability: str
    region: str | None
    resource_name: str | None                                                      
    reason: str

    @property
    def takeable(self) -> bool:
        return self.takeability == RECLAIMABLE_NAME


def _none(reason: str) -> MatchResult:
    return MatchResult("none", NOT_AWS, None, None, reason)


def _normalize(host: str) -> list[str] | None:
    cleaned = host.strip().rstrip(".").lower()
    if not cleaned or ".." in cleaned:
        return None
    labels = cleaned.split(".")
    if any(not _LABEL.fullmatch(label) for label in labels):
        return None
    return labels


def _match_amazonaws(inner: list[str]) -> MatchResult:
    if not inner:
        return _none("bare amazonaws.com")

    last = inner[-1]

                                                                         
                                                                                   
                                                                                 
                                                                  
    if last.startswith("s3-website-"):
        region = last[len("s3-website-"):]
        if _REGION.fullmatch(region):
            bucket = ".".join(inner[:-1]) or None
            return MatchResult("s3_website", RECLAIMABLE_NAME, region, bucket,
                               "S3 website endpoint (bucket name reusable)")
        return _none("malformed s3-website endpoint")

                                                                        
    if len(inner) >= 2 and inner[-2] == "s3-website" and _REGION.fullmatch(last):
        bucket = ".".join(inner[:-2]) or None
        return MatchResult("s3_website", RECLAIMABLE_NAME, last, bucket,
                           "S3 website endpoint (bucket name reusable)")

                                                                                       
    if last == "elb" and len(inner) >= 3 and _REGION.fullmatch(inner[-2]):
        name = ".".join(inner[:-2])
        if name:
            return MatchResult("elb", PROVIDER_RANDOMIZED, inner[-2], None,
                               "Elastic Load Balancing endpoint (random hash in name)")
        return _none("malformed elb endpoint")

                                                              
    if last.startswith("s3-") and _REGION.fullmatch(last[len("s3-"):]):
        bucket = ".".join(inner[:-1]) or None
        return MatchResult("s3_rest", RECLAIMABLE_NAME, last[len("s3-"):], bucket,
                           "S3 REST endpoint (bucket name reusable)")

                                                  
    if last == "s3":
        bucket = ".".join(inner[:-1]) or None
        return MatchResult("s3_rest", RECLAIMABLE_NAME, "us-east-1", bucket,
                           "S3 REST endpoint (bucket name reusable)")

                                                                      
                                                                      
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
    if target is None:
        return _none("empty target")

    stripped = target.strip()
    if not stripped:
        return _none("empty target")

                                                             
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

                                                                               
    if suffix == ["cloudfront", "net"]:
        prefix = labels[:-2]
        if len(prefix) == 1 and _CLOUDFRONT.fullmatch(prefix[0]):
            return MatchResult("cloudfront", PROVIDER_RANDOMIZED, None, None,
                               "CloudFront distribution domain (random, never reused)")
        return _none("cloudfront.net host without a valid distribution label")

                                                                                                    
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

                                          
    if suffix == ["amazonaws", "com"]:
        return _match_amazonaws(labels[:-2])

    return _none("not an AWS endpoint suffix")


@dataclass(frozen=True)
class RecordVerdict:

    record_name: str
    record_type: str
    target: str
    match: MatchResult
    reusable_name: str | None                                                       
    takeable: bool


def classify_record(record_name: str, record_type: str, target: str) -> RecordVerdict:
    match = match_target(target)
    if not match.takeable:
        return RecordVerdict(record_name, record_type, target, match, None, False)

    reusable = match.resource_name
    if reusable is None:
                                                                                   
        reusable = record_name.strip().rstrip(".").lower() or None
    return RecordVerdict(record_name, record_type, target, match, reusable, reusable is not None)
