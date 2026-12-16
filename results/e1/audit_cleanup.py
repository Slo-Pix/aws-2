"""Read-only, paginated residual inventory for the recorded E1 campaigns."""

import argparse
import json
from pathlib import Path

import boto3

from run_s3 import CONFIG, utc


ROOT = Path(__file__).resolve().parent
EXPECTED = "333333333333"


def audit(output: Path) -> None:
    session = boto3.Session(profile_name="coll-attacker", region_name="us-east-1")
    identity = session.client("sts", config=CONFIG).get_caller_identity()
    if identity["Account"] != EXPECTED:
        raise RuntimeError("Account mismatch; no inventory collected")
    names = set()
    ids = set()
    groups = set()
    applications = set()
    for path in ROOT.glob("eb-*/status.json"):
        status = json.loads(path.read_text())
        names.update(status.get("environment_names", []))
        groups.add(status["security_group"])
        applications.add(status["application"])
        observations = path.parent / "environment-observations.jsonl"
        if observations.exists():
            for line in observations.read_text().splitlines():
                ids.update(
                    env["EnvironmentId"]
                    for env in json.loads(line)["environments"]
                )

    def tagged(item: dict) -> bool:
        tags = {tag["Key"]: tag["Value"] for tag in item.get("Tags", [])}
        return (
            tags.get("Project") == "E1-owner-lifecycle"
            or tags.get("elasticbeanstalk:environment-name") in names
            or tags.get("elasticbeanstalk:environment-id") in ids
        )

    eb = session.client("elasticbeanstalk", config=CONFIG)
    ec2 = session.client("ec2", config=CONFIG)
    cf = session.client("cloudformation", config=CONFIG)
    asg = session.client("autoscaling", config=CONFIG)
    s3 = session.client("s3", config=CONFIG)
    residuals: dict[str, list] = {}
    residuals["applications"] = [
        app for app in eb.describe_applications(ApplicationNames=sorted(applications))["Applications"]
    ]
    residuals["environments"] = [
        env for page in eb.get_paginator("describe_environments").paginate(IncludeDeleted=False)
        for env in page["Environments"]
        if env["EnvironmentName"] in names or env["ApplicationName"] in applications
    ]
    residuals["security_groups"] = [
        group for page in ec2.get_paginator("describe_security_groups").paginate()
        for group in page["SecurityGroups"]
        if group["GroupId"] in groups or group["GroupName"].startswith("coll-e1-")
    ]
    residuals["instances"] = [
        instance for page in ec2.get_paginator("describe_instances").paginate()
        for reservation in page["Reservations"] for instance in reservation["Instances"]
        if tagged(instance) and instance["State"]["Name"] != "terminated"
    ]
    residuals["volumes"] = [
        item for page in ec2.get_paginator("describe_volumes").paginate()
        for item in page["Volumes"] if tagged(item)
    ]
    residuals["addresses"] = [
        item for item in ec2.describe_addresses()["Addresses"] if tagged(item)
    ]
    residuals["autoscaling_groups"] = [
        item for page in asg.get_paginator("describe_auto_scaling_groups").paginate()
        for item in page["AutoScalingGroups"] if tagged(item)
    ]
    residuals["stacks"] = [
        item for page in cf.get_paginator("list_stacks").paginate()
        for item in page["StackSummaries"]
        if item["StackStatus"] != "DELETE_COMPLETE"
        and any(item["StackName"] == f"awseb-{env_id}-stack" for env_id in ids)
    ]
    residuals["s3_buckets"] = [
        bucket["Name"] for page in s3.get_paginator("list_buckets").paginate()
        for bucket in page["Buckets"]
        if bucket["Name"].startswith("coll-s3-release-e1-")
    ]
    support = f"elasticbeanstalk-us-east-1-{EXPECTED}"
    support_objects = [
        {"key": item["Key"], "size": item["Size"]}
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=support)
        for item in page.get("Contents", [])
    ]
    result = {
        "audited_utc": utc(), "account": EXPECTED, "region": "us-east-1",
        "identity_arn": identity["Arn"],
        "status": "verified_no_scoped_residuals" if not any(residuals.values()) else "residuals_found",
        "scope": "Recorded E1 names/IDs and E1 propagated tags; not an account-wide emptiness claim",
        "residuals": residuals,
        "retained_service_storage": {"bucket": support, "objects": support_objects},
        "billing": "not queried; no exact expenditure claim",
    }
    output.write_text(json.dumps(result, indent=2, default=str) + "\n")
    print(result["status"], output)
    if any(residuals.values()):
        raise RuntimeError("E1 residual resources found; inspect saved inventory")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, required=True)
    audit(parser.parse_args().output)
