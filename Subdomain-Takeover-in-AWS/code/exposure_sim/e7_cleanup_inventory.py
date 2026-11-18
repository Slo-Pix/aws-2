"""Read-only residual inventory for E7 (both accounts, plus the E7 controller stack).

Never deletes anything. Verifies that every campaign-created resource class is
gone: EB environments/applications, EC2 instances, volumes, Elastic IPs,
instance security groups, S3 ``e7-*`` buckets, ``e7-*`` Route 53 CNAMEs in the
reused zone and registered rows. With ``--after-destroy`` it also verifies the
E7 controller stack (Lambdas, table, rules, roles, log groups, topic) is absent;
without it, those are reported as the intentionally standing stack.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from .s3_resource_pilot import utc_now

_ENV_RE = re.compile(r"^(o\d-|a-)(canary-)?(eb|s3)-(takeover|benign)")
_APP_RE = re.compile(r"^e7-(own|atk)-")
_LIVE_EB = {"Launching", "Updating", "Ready", "Terminating"}
STACK = "team-e7"


def _tag(resource: dict[str, Any], key: str) -> str:
    for tag in resource.get("Tags", []):
        if tag.get("Key") == key:
            return str(tag.get("Value", ""))
    return ""


def account_inventory(session: Any, region: str) -> dict[str, list]:
    eb = session.client("elasticbeanstalk", region_name=region)
    ec2 = session.client("ec2", region_name=region)
    s3 = session.client("s3")
    envs = [
        {"name": e["EnvironmentName"], "status": e["Status"], "cname": e.get("CNAME")}
        for e in eb.describe_environments(IncludeDeleted=False)["Environments"]
        if e.get("Status") in _LIVE_EB
        and (
            _ENV_RE.match(e["EnvironmentName"]) or "team-e7-eb-" in str(e.get("CNAME"))
        )
    ]
    apps = [
        a["ApplicationName"]
        for a in eb.describe_applications()["Applications"]
        if _APP_RE.match(a["ApplicationName"])
    ]
    instances = [
        i["InstanceId"]
        for r in ec2.describe_instances(
            Filters=[
                {
                    "Name": "instance-state-name",
                    "Values": ["pending", "running", "stopping", "shutting-down"],
                }
            ]
        )["Reservations"]
        for i in r.get("Instances", [])
        if _ENV_RE.match(_tag(i, "elasticbeanstalk:environment-name"))
    ]
    volumes = [
        v["VolumeId"]
        for v in ec2.describe_volumes(
            Filters=[{"Name": "status", "Values": ["available", "in-use"]}]
        )["Volumes"]
        if _ENV_RE.match(_tag(v, "elasticbeanstalk:environment-name"))
    ]
    addresses = [
        a.get("PublicIp")
        for a in ec2.describe_addresses()["Addresses"]
        if _ENV_RE.match(_tag(a, "elasticbeanstalk:environment-name"))
    ]
    groups = [
        g["GroupId"]
        for g in ec2.describe_security_groups()["SecurityGroups"]
        if _ENV_RE.match(_tag(g, "elasticbeanstalk:environment-name"))
    ]
    buckets = [
        b["Name"] for b in s3.list_buckets()["Buckets"] if b["Name"].startswith("e7-")
    ]
    return {
        "environments": envs,
        "applications": sorted(apps),
        "instances": instances,
        "volumes": volumes,
        "public_addresses": addresses,
        "security_groups": groups,
        "buckets": sorted(buckets),
    }


def zone_records(session: Any, zone_id: str, prefix: str = "e7-") -> list[str]:
    route53 = session.client("route53")
    names: list[str] = []
    kwargs: dict[str, Any] = {"HostedZoneId": zone_id}
    while True:
        page = route53.list_resource_record_sets(**kwargs)
        names += [
            r["Name"]
            for r in page["ResourceRecordSets"]
            if r["Name"].startswith(prefix) and r["Type"] == "CNAME"
        ]
        if not page.get("IsTruncated"):
            return sorted(names)
        kwargs["StartRecordName"] = page["NextRecordName"]
        kwargs["StartRecordType"] = page["NextRecordType"]


def stack_state(session: Any, region: str) -> dict[str, bool]:
    """True for each E7 controller component that still exists."""
    lam = session.client("lambda", region_name=region)
    ddb = session.client("dynamodb", region_name=region)
    events = session.client("events", region_name=region)
    iam = session.client("iam")
    logs = session.client("logs", region_name=region)
    sns = session.client("sns", region_name=region)

    def exists(call: Any, **kw: Any) -> bool:
        try:
            call(**kw)
            return True
        except ClientError as error:
            code = error.response.get("Error", {}).get("Code", "")
            if code in {
                "ResourceNotFoundException",
                "NoSuchEntity",
                "NotFound",
                "NotFoundException",
            }:
                return False
            raise

    topic = [
        t["TopicArn"]
        for t in sns.list_topics()["Topics"]
        if t["TopicArn"].endswith(f":{STACK}-alerts")
    ]
    return {
        "lambda_containment": exists(
            lam.get_function, FunctionName=f"{STACK}-containment"
        ),
        "lambda_prober": exists(lam.get_function, FunctionName=f"{STACK}-prober"),
        "dynamodb_table": exists(ddb.describe_table, TableName=f"{STACK}-state"),
        "rule_evaluate": exists(events.describe_rule, Name=f"{STACK}-evaluate"),
        "rule_sweep": exists(events.describe_rule, Name=f"{STACK}-sweep"),
        "role_containment": exists(iam.get_role, RoleName=f"{STACK}-containment"),
        "role_prober": exists(iam.get_role, RoleName=f"{STACK}-prober"),
        "log_group_containment": bool(
            logs.describe_log_groups(
                logGroupNamePrefix=f"/aws/lambda/{STACK}-containment"
            )["logGroups"]
        ),
        "log_group_prober": bool(
            logs.describe_log_groups(logGroupNamePrefix=f"/aws/lambda/{STACK}-prober")[
                "logGroups"
            ]
        ),
        "sns_topic": bool(topic),
    }


def build_inventory(
    owner: Any, attacker: Any, region: str, zone_id: str, *, after_destroy: bool
) -> dict[str, Any]:
    started = utc_now()
    owner_inv = account_inventory(owner, region)
    attacker_inv = account_inventory(attacker, region)
    records = zone_records(owner, zone_id)
    stack = stack_state(owner, region)
    campaign_clean = (
        all(not v for v in owner_inv.values())
        and all(not v for v in attacker_inv.values())
        and not records
    )
    stack_clean = not any(stack.values())
    return {
        "started_at_utc": started,
        "finished_at_utc": utc_now(),
        "region": region,
        "owner_account": owner_inv,
        "attacker_account": attacker_inv,
        "zone_cname_residuals": records,
        "controller_stack_present": stack,
        "campaign_resources_clean": campaign_clean,
        "controller_stack_removed": stack_clean,
        "after_destroy": after_destroy,
        "fully_clean": campaign_clean and (stack_clean if after_destroy else True),
        "note": (
            "Read-only. EB termination is asynchronous (Terminating is reported as "
            "residual). Without --after-destroy the controller stack is the "
            "intentionally standing infrastructure."
        ),
    }


def main() -> int:
    import boto3

    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--owner-profile", default="e3-owner")
    p.add_argument("--attacker-profile", default="e3-second")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--zone-id", required=True)
    p.add_argument("--after-destroy", action="store_true")
    p.add_argument("--out", type=Path, required=True)
    args = p.parse_args()
    inventory = build_inventory(
        boto3.Session(profile_name=args.owner_profile),
        boto3.Session(profile_name=args.attacker_profile),
        args.region,
        args.zone_id,
        after_destroy=args.after_destroy,
    )
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(
        json.dumps(inventory, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps(inventory, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
