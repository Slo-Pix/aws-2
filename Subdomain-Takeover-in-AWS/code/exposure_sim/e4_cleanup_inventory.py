"""Post-campaign residual sweep for E4 (episode resources, both accounts).

Read-only. Reports any leftover E4 EPISODE resources after per-episode cleanup:
EB environments still serving a team-e4-eb-* CNAME, EB applications named
team-e4-*, live EC2 instances in those environments, S3 buckets named team-e4-*,
and leftover policy/inventory records in the history table. It does NOT report
the standing responder framework (Lambda/Step Functions/DynamoDB/CloudTrail/EB
app/template) which `terraform destroy` removes separately. Writes
``cleanup-inventory.json``. Never deletes anything.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from .s3_resource_pilot import utc_now

EB_CNAME_PREFIX = "team-e4-eb-"
RESOURCE_PREFIX = "team-e4-"
_LIVE_EB = {"Launching", "Updating", "Ready"}


def account_inventory(session: Any, region: str) -> dict:
    eb = session.client("elasticbeanstalk", region_name=region)
    ec2 = session.client("ec2", region_name=region)
    s3 = session.client("s3")

    envs = eb.describe_environments(IncludeDeleted=False)["Environments"]
    live_envs = [
        {
            "name": e["EnvironmentName"],
            "cname": e.get("CNAME", ""),
            "status": e["Status"],
        }
        for e in envs
        if e.get("Status") in _LIVE_EB
        and str(e.get("CNAME", "")).startswith(EB_CNAME_PREFIX)
    ]
    apps = [
        a["ApplicationName"]
        for a in eb.describe_applications()["Applications"]
        if a["ApplicationName"].startswith(RESOURCE_PREFIX)
        and a["ApplicationName"] not in ("team-e4-app", "team-e4-atk-app")
    ]
    reservations = ec2.describe_instances(
        Filters=[
            {
                "Name": "instance-state-name",
                "Values": ["pending", "running", "stopping"],
            }
        ]
    )["Reservations"]
    instances = [
        i["InstanceId"]
        for r in reservations
        for i in r.get("Instances", [])
        for t in i.get("Tags", [])
        if t.get("Key") == "CnamePrefix"
        and str(t.get("Value", "")).startswith(EB_CNAME_PREFIX)
    ]
    buckets = [
        b["Name"]
        for b in s3.list_buckets()["Buckets"]
        if b["Name"].startswith(RESOURCE_PREFIX)
    ]
    return {
        "residual_environments": live_envs,
        "residual_applications": sorted(apps),
        "residual_instances": instances,
        "residual_buckets": sorted(buckets),
    }


def history_residuals(session: Any, region: str, history_table: str) -> dict:
    table = session.resource("dynamodb", region_name=region).Table(history_table)
    policy_items = 0
    inventory_items = 0
    for prefix, key in (("policy#", "policy"), ("inventory#", "inventory")):
        for cls in ("ebs", "s3"):
            resp = table.query(
                KeyConditionExpression="class_region = :k",
                ExpressionAttributeValues={":k": f"{prefix}{cls}#{region}"},
            )
            count = len(resp.get("Items", []))
            if key == "policy":
                policy_items += count
            else:
                inventory_items += count
    return {"policy_records": policy_items, "inventory_records": inventory_items}


def build_inventory(
    owner_session: Any,
    attacker_session: Any,
    region: str,
    history_table: str,
) -> dict:
    owner = account_inventory(owner_session, region)
    attacker = account_inventory(attacker_session, region)
    history = history_residuals(owner_session, region, history_table)
    clean = (
        all(not owner[k] for k in owner)
        and all(not attacker[k] for k in attacker)
        and history["policy_records"] == 0
        and history["inventory_records"] == 0
    )
    return {
        "generated_at_utc": utc_now(),
        "region": region,
        "owner_account": owner,
        "attacker_account": attacker,
        "history_table_residuals": history,
        "fully_clean": clean,
        "note": (
            "Episode-resource sweep only; the standing responder framework is "
            "removed by terraform destroy, not by this tool. EB deletion is "
            "asynchronous; environments shown here may still be Terminating."
        ),
    }


def main() -> int:
    import boto3

    p = argparse.ArgumentParser(description="E4 post-campaign residual sweep")
    p.add_argument("--owner-profile", default="e3-owner")
    p.add_argument("--attacker-profile", default="e3-second")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--history-table", default="team-e4-d-history")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()

    inventory = build_inventory(
        boto3.Session(profile_name=args.owner_profile),
        boto3.Session(profile_name=args.attacker_profile),
        args.region,
        args.history_table,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(inventory, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(inventory, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
