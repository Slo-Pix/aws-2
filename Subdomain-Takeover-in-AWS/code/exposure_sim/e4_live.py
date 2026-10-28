"""Live wiring for the E4 campaign (kept out of the testable modules' imports).

Builds real boto3 sessions for the two authorized accounts, constructs the right
resource driver for an episode, and runs it against the DEPLOYED responder. The
deployment identifiers (state machine ARN, history table, EB application/template
names, security group) are read from ``deployment-config.json`` in the campaign
directory, which the team-e4 Terraform deploy and account setup write. Nothing
here is unit-tested; it only binds tested pieces to a specific deployment.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
import time
from pathlib import Path

from .e4_campaign import CampaignConfig, EpisodeSpec
from .e4_drivers import EbDriver, S3Driver
from .e4_race_pilot import EpisodeConfig, episode_record, run_episode
from .experiment_records import EpisodeRecord

# Honest per-episode cost estimates (not measured billing): a single t3.micro EB
# environment for a few minutes, or an empty S3 bucket. Used only for the budget
# cap; the final report states measured/estimated spend separately.
EB_EPISODE_COST_USD = 0.03
S3_EPISODE_COST_USD = 0.002


def load_deployment_config(campaign_dir: Path) -> dict:
    return json.loads(
        (campaign_dir / "deployment-config.json").read_text(encoding="utf-8")
    )


def _eb_env_name(cname_prefix: str, suffix: str = "own") -> str:
    """Deterministic, valid EB environment name (<=40 chars) for a CNAME prefix."""
    digest = hashlib.sha256(f"{cname_prefix}:{suffix}".encode()).hexdigest()[:16]
    return f"team-e4-env-{suffix}-{digest}"[:40]


def verify_identities(config: CampaignConfig) -> None:
    import boto3

    dep = load_deployment_config(config.campaign_dir)
    for role, profile, expected in (
        ("owner", config.victim_profile, dep["owner_account"]),
        ("attacker", config.attacker_profile, dep["attacker_account"]),
    ):
        actual = (
            boto3.Session(profile_name=profile)
            .client("sts")
            .get_caller_identity()["Account"]
        )
        if actual != expected:
            raise RuntimeError(
                f"{role} profile {profile!r} is account {actual}, expected {expected}"
            )


def build_and_run_episode(
    config: CampaignConfig, spec: EpisodeSpec, raw_dir: Path
) -> EpisodeRecord:
    import boto3

    dep = load_deployment_config(config.campaign_dir)
    region = config.region
    owner = boto3.Session(profile_name=config.victim_profile)
    attacker = boto3.Session(profile_name=config.attacker_profile)

    episode = EpisodeConfig(
        trial_id=spec.trial_id,
        service=spec.service,
        policy=spec.policy,
        resource_name=spec.resource_name,
        region=region,
        victim_account_id=dep["owner_account"],
        attacker_account_id=dep["attacker_account"],
        state_machine_arn=dep["state_machine_arn"],
        history_table=dep["history_table"],
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
    )
    episode.validate()

    table = owner.resource("dynamodb", region_name=region).Table(dep["history_table"])

    def dynamodb_put(item: dict) -> None:
        table.put_item(Item=item)

    sfn = owner.client("stepfunctions", region_name=region)

    if spec.service == "s3":
        driver = S3Driver(
            name=spec.resource_name,
            region=region,
            owner_s3=owner.client("s3", region_name=region),
            attacker_s3=attacker.client("s3", region_name=region),
            victim_account=dep["owner_account"],
            attacker_account=dep["attacker_account"],
            monotonic=time.monotonic,
        )
        cost = S3_EPISODE_COST_USD
    else:
        driver = EbDriver(
            cname_prefix=spec.resource_name,
            region=region,
            owner_env_name=_eb_env_name(spec.resource_name, "own"),
            application=dep["owner"]["eb_application"],
            template=dep["owner"]["eb_template"],
            owner_eb=owner.client("elasticbeanstalk", region_name=region),
            attacker_eb=attacker.client("elasticbeanstalk", region_name=region),
            attacker_application=dep["attacker"]["eb_application"],
            attacker_template=dep["attacker"]["eb_template"],
            attacker_env_name=_eb_env_name(spec.resource_name, "atk"),
            dynamodb_put=dynamodb_put,
            history_table_class_region=f"inventory#ebs#{region}",
            victim_account=dep["owner_account"],
            monotonic=time.monotonic,
            sleeper=time.sleep,
            # ec2 clients let the end-state ownership check resolve EB CNAME
            # control authoritatively (DNS -> instance public IP) per account.
            owner_ec2=owner.client("ec2", region_name=region),
            attacker_ec2=attacker.client("ec2", region_name=region),
        )
        cost = EB_EPISODE_COST_USD

    summary = run_episode(
        episode,
        driver,
        spec.schedule,
        dynamodb_put=dynamodb_put,
        stepfunctions=sfn,
        monotonic=time.monotonic,
        sleeper=time.sleep,
        results_dir=raw_dir,
        utc_epoch=time.time,
    )
    record = episode_record(episode, spec.schedule, summary)
    return dataclasses.replace(record, estimated_cost_usd=cost)
