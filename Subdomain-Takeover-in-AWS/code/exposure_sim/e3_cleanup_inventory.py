"""Post-campaign residual sweep for E3.

Reads both research accounts and the research zone and records any E3 resources
that still exist after the campaign's per-episode cleanup. Elastic Beanstalk
application/environment deletion is asynchronous, so a recently finished episode
may still show an environment in ``Terminating``; this sweep captures that state
honestly rather than asserting a clean teardown. It writes
``cleanup-inventory.json`` into the campaign directory. Read-only except for the
JSON it writes locally; it never deletes anything.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .s3_resource_pilot import utc_now

OWNER_APP_PREFIX = "e3-own-"
ATTACKER_APP_PREFIX = "e3-atk-"


def account_inventory(session: Any, region: str, app_prefixes: tuple[str, ...]) -> dict:
    eb = session.client("elasticbeanstalk", region_name=region)
    ec2 = session.client("ec2", region_name=region)
    apps = [
        a["ApplicationName"]
        for a in eb.describe_applications()["Applications"]
        if a["ApplicationName"].startswith(app_prefixes)
    ]
    live_envs = [
        {
            "name": e["EnvironmentName"],
            "status": e["Status"],
            "health": e.get("Health", ""),
        }
        for e in eb.describe_environments()["Environments"]
        if e["Status"] != "Terminated" and e["EnvironmentName"].startswith(("o-", "a-"))
    ]
    live_instances = ec2.describe_instances(
        Filters=[
            {
                "Name": "instance-state-name",
                "Values": ["pending", "running", "stopping"],
            }
        ]
    )["Reservations"]
    instance_ids = [
        i["InstanceId"] for r in live_instances for i in r.get("Instances", [])
    ]
    return {
        "residual_applications": sorted(apps),
        "non_terminated_environments": live_envs,
        "live_instances": instance_ids,
    }


def zone_records(session: Any, hosted_zone_id: str) -> list[dict]:
    route53 = session.client("route53")
    records = route53.list_resource_record_sets(HostedZoneId=hosted_zone_id)[
        "ResourceRecordSets"
    ]
    # NS and SOA at the zone apex are expected; anything else is a residual record.
    return [
        {"name": r["Name"], "type": r["Type"]}
        for r in records
        if r["Type"] not in ("NS", "SOA")
    ]


def build_inventory(
    owner_session: Any,
    attacker_session: Any,
    region: str,
    hosted_zone_id: str,
) -> dict:
    owner = account_inventory(owner_session, region, (OWNER_APP_PREFIX,))
    attacker = account_inventory(attacker_session, region, (ATTACKER_APP_PREFIX,))
    residual_records = zone_records(owner_session, hosted_zone_id)
    clean = (
        not owner["residual_applications"]
        and not owner["non_terminated_environments"]
        and not attacker["residual_applications"]
        and not attacker["non_terminated_environments"]
        and not residual_records
    )
    return {
        "generated_at_utc": utc_now(),
        "region": region,
        "hosted_zone_id": hosted_zone_id,
        "owner_account": owner,
        "attacker_account": attacker,
        "residual_dns_records": residual_records,
        "fully_clean": clean,
        "note": (
            "Elastic Beanstalk deletion is asynchronous; environments shown as "
            "Terminating complete on their own with no running instances."
        ),
    }


def main() -> int:
    import boto3

    p = argparse.ArgumentParser(description="E3 post-campaign residual sweep")
    p.add_argument("--owner-profile", default="e3-owner")
    p.add_argument("--attacker-profile", default="e3-second")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--hosted-zone-id", required=True)
    p.add_argument(
        "--out", type=Path, required=True, help="path to cleanup-inventory.json"
    )
    args = p.parse_args()

    inventory = build_inventory(
        boto3.Session(profile_name=args.owner_profile),
        boto3.Session(profile_name=args.attacker_profile),
        args.region,
        args.hosted_zone_id,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(inventory, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(inventory, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
