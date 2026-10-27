"""CloudFront dangling-pointer baseline (live, owner account only).

CloudFront is an AWS service, so this is an AWS-vs-AWS baseline: it shows *why*
the dangling-pointer takeover measured for S3 and Elastic Beanstalk does not
transfer to CloudFront. A distribution's endpoint is a provider-assigned
``dXXXXXXXX.cloudfront.net`` domain that the customer cannot choose and that AWS
never reuses, so a CNAME left pointing at a deleted distribution cannot be
redirected to an attacker: there is no reusable name to re-register.

The probe creates a small number of distributions in the owner account, records
the assigned domains (confirming they are distinct, high-entropy, and classified
``provider_randomized`` / not-takeable by the matcher), then disables and deletes
them. It makes no cross-account claim and touches no third-party domain. The
non-reuse-over-time guarantee is AWS-documented; what is measured here is the
assignment being provider-controlled, unguessable, and collision-free.
"""

from __future__ import annotations

import argparse
import json
import re
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

import boto3

from .dangling_matcher import PROVIDER_RANDOMIZED, match_target
from .experiment_records import EpisodeRecord, EventRecord, append_event, write_episode_csv
from .s3_resource_pilot import (
    DEFAULT_RESULTS_DIR,
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    account_id,
    utc_now,
)

_CLOUDFRONT_DOMAIN = re.compile(r"d[a-z0-9]+\.cloudfront\.net")


@dataclass(frozen=True)
class CloudFrontConfig:
    trial_id: str
    region: str = "us-east-1"
    n_distributions: int = 2
    origin_domain: str = "example.com"
    victim_profile: str = "coll-controller-victim"

    def validate(self) -> None:
        if not re.fullmatch(r"[a-z0-9-]{1,40}", self.trial_id):
            raise ValueError("trial_id must be 1-40 chars of [a-z0-9-]")
        if not 1 <= self.n_distributions <= 5:
            raise ValueError("n_distributions must be between 1 and 5")
        if self.region != "us-east-1":
            raise ValueError("the CloudFront pilot is pinned to us-east-1")


def distribution_config(caller_reference: str, origin_domain: str, comment: str) -> dict[str, Any]:
    """A minimal, valid CloudFront distribution config with a custom origin."""
    return {
        "CallerReference": caller_reference,
        "Comment": comment,
        "Enabled": True,
        "PriceClass": "PriceClass_100",
        "Origins": {
            "Quantity": 1,
            "Items": [
                {
                    "Id": "origin1",
                    "DomainName": origin_domain,
                    "CustomOriginConfig": {
                        "HTTPPort": 80,
                        "HTTPSPort": 443,
                        "OriginProtocolPolicy": "https-only",
                        "OriginSslProtocols": {"Quantity": 1, "Items": ["TLSv1.2"]},
                        "OriginReadTimeout": 30,
                        "OriginKeepaliveTimeout": 5,
                    },
                }
            ],
        },
        "DefaultCacheBehavior": {
            "TargetOriginId": "origin1",
            "ViewerProtocolPolicy": "allow-all",
            "ForwardedValues": {
                "QueryString": False,
                "Cookies": {"Forward": "none"},
                "Headers": {"Quantity": 0},
                "QueryStringCacheKeys": {"Quantity": 0},
            },
            "MinTTL": 0,
            "DefaultTTL": 0,
            "MaxTTL": 0,
            "TrustedSigners": {"Enabled": False, "Quantity": 0},
        },
    }


def disable_and_delete(cloudfront: Any, distribution_id: str,
                       waiter_delay: int = 30, waiter_max_attempts: int = 80) -> None:
    """Disable a distribution, wait until deployed, then delete it."""
    current = cloudfront.get_distribution_config(Id=distribution_id)
    config = current["DistributionConfig"]
    etag = current["ETag"]
    if config["Enabled"]:
        config["Enabled"] = False
        updated = cloudfront.update_distribution(
            Id=distribution_id, IfMatch=etag, DistributionConfig=config
        )
        etag = updated["ETag"]
    cloudfront.get_waiter("distribution_deployed").wait(
        Id=distribution_id,
        WaiterConfig={"Delay": waiter_delay, "MaxAttempts": waiter_max_attempts},
    )
    # Re-read the ETag after deployment before deleting.
    etag = cloudfront.get_distribution_config(Id=distribution_id)["ETag"]
    cloudfront.delete_distribution(Id=distribution_id, IfMatch=etag)


def run_probe(
    config: CloudFrontConfig,
    cloudfront: Any,
    results_dir: Path,
    monotonic: Callable[[], float] = time.monotonic,
) -> EpisodeRecord:
    """Create distributions, observe their assigned domains, and tear them down."""
    config.validate()
    episode_dir = results_dir / config.trial_id
    event_path = episode_dir / "events.jsonl"
    if event_path.exists():
        raise FileExistsError(f"trial already exists: {config.trial_id}")

    started_at_utc = utc_now()
    started_at = monotonic()
    sequence = 0
    created: list[dict[str, str]] = []
    cleanup_errors = 0
    status = "running"

    def record(event_type: str, operation: str, outcome: str,
               details: dict[str, Any] | None = None) -> None:
        nonlocal sequence
        sequence += 1
        append_event(
            event_path,
            EventRecord(
                trial_id=config.trial_id, sequence=sequence, timestamp_utc=utc_now(),
                event_type=event_type, actor="defender", account_id=EXPECTED_VICTIM_ACCOUNT,
                service="cloudfront", operation=operation, outcome=outcome,
                elapsed_s=max(0.0, monotonic() - started_at), details=details or {},
            ),
        )

    try:
        for index in range(config.n_distributions):
            caller_reference = f"{config.trial_id}-{index}-{uuid.uuid4().hex}"
            response = cloudfront.create_distribution(
                DistributionConfig=distribution_config(
                    caller_reference, config.origin_domain,
                    comment=f"coll cloudfront baseline {config.trial_id}",
                )
            )
            distribution = response["Distribution"]
            domain = distribution["DomainName"]
            created.append({"id": distribution["Id"], "domain": domain})
            record("setup", "CreateDistribution", "success",
                   {"id": distribution["Id"], "domain": domain})

        domains = [item["domain"] for item in created]
        # Every domain must be a cloudfront.net distribution domain the matcher
        # classifies as provider-randomized (not name-takeable), and all distinct.
        all_pattern = all(_CLOUDFRONT_DOMAIN.fullmatch(domain) for domain in domains)
        all_mitigated = all(
            match_target(domain).takeability == PROVIDER_RANDOMIZED for domain in domains
        )
        all_distinct = len(set(domains)) == len(domains)
        prefix_lengths = [len(domain.split(".")[0]) for domain in domains]
        record("ground_truth", "observe_domains",
               "mitigated" if (all_pattern and all_mitigated and all_distinct) else "unexpected",
               {"domains": domains, "all_pattern": all_pattern,
                "all_provider_randomized": all_mitigated, "all_distinct": all_distinct,
                "min_prefix_len": min(prefix_lengths) if prefix_lengths else 0})
        status = "mitigated" if (all_pattern and all_mitigated and all_distinct) else "unexpected"
    except Exception as error:  # noqa: BLE001 - recorded then re-summarized
        status = "aborted"
        record("fatal", type(error).__name__, "failure", {"message": str(error)})
    finally:
        for item in created:
            try:
                disable_and_delete(cloudfront, item["id"])
                record("cleanup", "DeleteDistribution", "success", {"id": item["id"]})
            except Exception as error:  # noqa: BLE001 - best-effort teardown
                cleanup_errors += 1
                record("cleanup", "DeleteDistribution", "failure",
                       {"id": item["id"], "message": str(error)})

    summary = EpisodeRecord(
        trial_id=config.trial_id,
        cell_id=f"cloudfront-{config.region}",
        started_at_utc=started_at_utc,
        ended_at_utc=utc_now(),
        status=status,
        resource_class="cloudfront",
        endpoint_form="cname",
        region=config.region,
        dns_zone="",
        dnssec="not_applicable",
        policy="cloudfront_domain_assignment",
        victim_account_id=EXPECTED_VICTIM_ACCOUNT,
        attacker_account_id=EXPECTED_ATTACKER_ACCOUNT,
        resource_name=created[0]["domain"] if created else "",
        marker_id=config.trial_id,
        attempt_interval_s=0.0,
        observation_horizon_s=0.0,
        attacker_attempts=0,
        defender_attempts=len(created),
        winning_actor="none",
        winning_account_id="",
        marker_verified=False,
        release_lower_bound_s=None,
        release_upper_bound_s=None,
        deletion_api_latency_s=None,
        event_ingestion_latency_s=None,
        dns_observation_latency_s=None,
        attacker_control_duration_s=None,
        detection_latency_s=None,
        containment_latency_s=None,
        censored=True,  # no takeover is possible: the domain is not name-reusable
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        estimated_cost_usd=0.02,
        error_count=cleanup_errors,
        retry_count=0,
    )
    write_episode_csv(episode_dir / "episode.csv", [summary])
    (episode_dir / "domains.json").write_text(
        json.dumps({"domains": [item["domain"] for item in created]}, sort_keys=True),
        encoding="utf-8",
    )
    return summary


def parser() -> argparse.ArgumentParser:
    argument_parser = argparse.ArgumentParser(description=__doc__)
    argument_parser.add_argument("--trial-id", default=f"cf-{uuid.uuid4().hex[:8]}")
    argument_parser.add_argument("--n-distributions", type=int, default=2)
    argument_parser.add_argument("--origin-domain", default="example.com")
    argument_parser.add_argument("--results-dir", type=Path, default=DEFAULT_RESULTS_DIR)
    argument_parser.add_argument("--execute", action="store_true")
    return argument_parser


def main() -> int:
    arguments = parser().parse_args()
    config = CloudFrontConfig(
        trial_id=arguments.trial_id,
        n_distributions=arguments.n_distributions,
        origin_domain=arguments.origin_domain,
    )
    config.validate()
    plan = {
        "experiment": "CloudFront dangling-pointer baseline (owner account)",
        "trial_id": config.trial_id,
        "n_distributions": config.n_distributions,
        "origin_domain": config.origin_domain,
        "estimated_upper_cost_usd": 0.05,
    }
    print(json.dumps(plan, indent=2, sort_keys=True))
    if not arguments.execute:
        print("Dry run only. Re-run with --execute after reviewing this plan.")
        return 0

    if account_id(config.victim_profile) != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError("unexpected victim account")
    cloudfront = boto3.Session(profile_name=config.victim_profile).client(
        "cloudfront", region_name=config.region
    )
    summary = run_probe(config=config, cloudfront=cloudfront, results_dir=arguments.results_dir)
    print(json.dumps({"trial_id": summary.trial_id, "status": summary.status,
                      "distributions": summary.defender_attempts,
                      "cleanup_status": summary.cleanup_status,
                      "resource_name": summary.resource_name}, sort_keys=True))
    return 0 if summary.status == "mitigated" and summary.cleanup_status == "complete" else 2


if __name__ == "__main__":
    raise SystemExit(main())
