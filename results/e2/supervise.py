"""Supervise the isolated E2 campaign, heartbeat, evidence and final teardown."""

import argparse
import importlib.util
import json
import os
import subprocess
import threading
import time
from pathlib import Path

import boto3
from botocore.exceptions import ClientError


ROOT = Path(__file__).resolve().parent


def load(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load {filename}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def monitor(path: Path, stop: threading.Event) -> None:
    while not stop.is_set():
        state = json.loads((path / "status.json").read_text())
        record = {
            "checked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "status": state["status"], "heartbeat_utc": state["heartbeat_utc"],
            "verified_confirmatory": sum(
                item["index"] > 0 and item["status"] == "verified_ready"
                for item in state["trials"]
            ),
            "last_operation": state.get("last_operation"),
            "error": state.get("error"), "cleanup": state["cleanup"],
        }
        with (path / "monitor.jsonl").open("a") as handle:
            handle.write(json.dumps(record) + "\n")
        print(json.dumps(record), flush=True)
        stop.wait(300)


def audit(path: Path, config: dict, runner) -> dict:
    session = boto3.Session(profile_name="coll-attacker", region_name="us-east-1")
    if session.client("sts").get_caller_identity()["Account"] != config["account"]:
        raise RuntimeError("Account mismatch in final audit")
    eb = session.client("elasticbeanstalk")
    ec2 = session.client("ec2")
    names = {
        name for trial in runner.status["trials"]
        for name in (trial["original"], trial["placeholder"])
    }

    def ours(item: dict) -> bool:
        tags = {tag["Key"]: tag["Value"] for tag in item.get("Tags", [])}
        return (
            tags.get("Project") == "E2-deployed-reclaim"
            or tags.get("elasticbeanstalk:environment-name") in names
            or (tags.get("ManagedBy") == "dart-eb" and tags.get("CnamePrefix", "").startswith("coll-e2-"))
        )

    residuals = {
        "applications": eb.describe_applications(ApplicationNames=[config["application"]])["Applications"],
        "environments": eb.describe_environments(ApplicationName=config["application"], IncludeDeleted=False)["Environments"],
        "security_groups": [
            item for page in ec2.get_paginator("describe_security_groups").paginate()
            for item in page["SecurityGroups"] if item["GroupId"] == config["security_group"]
        ],
        "instances": [
            item for page in ec2.get_paginator("describe_instances").paginate()
            for reservation in page["Reservations"] for item in reservation["Instances"]
            if ours(item) and item["State"]["Name"] != "terminated"
        ],
        "volumes": [
            item for page in ec2.get_paginator("describe_volumes").paginate()
            for item in page["Volumes"] if ours(item)
        ],
        "addresses": [item for item in ec2.describe_addresses()["Addresses"] if ours(item)],
        "autoscaling_groups": [
            item for page in session.client("autoscaling").get_paginator("describe_auto_scaling_groups").paginate()
            for item in page["AutoScalingGroups"] if ours(item)
        ],
    }
    credentials = json.loads(subprocess.run(
        ["aws", "configure", "export-credentials", "--profile", "e2-admin",
         "--region", "us-east-1", "--format", "process"],
        check=True, capture_output=True, text=True,
    ).stdout)
    admin = boto3.Session(
        aws_access_key_id=credentials["AccessKeyId"],
        aws_secret_access_key=credentials["SecretAccessKey"],
        aws_session_token=credentials["SessionToken"], region_name="us-east-1",
    )
    if admin.client("sts").get_caller_identity()["Arn"] != f"arn:aws:iam::{config['account']}:user/e2-deployment-admin":
        raise RuntimeError("Unexpected deployment audit identity")
    environment_ids = {
        env_id for trial in runner.status["trials"]
        for env_id in (trial.get("original_id"), trial.get("reclaimed_environment_id")) if env_id
    }
    residuals["stacks"] = [
        item for page in admin.client("cloudformation").get_paginator("describe_stacks").paginate()
        for item in page["Stacks"]
        if item["StackStatus"] != "DELETE_COMPLETE"
        and (ours(item) or any(item["StackName"] == f"awseb-{env_id}-stack" for env_id in environment_ids))
    ]
    checks = [
        ("lambda", "get_function_configuration", {"FunctionName": config["function_name"]}, "ResourceNotFoundException"),
        ("stepfunctions", "describe_state_machine", {"stateMachineArn": config["state_machine_arn"]}, "StateMachineDoesNotExist"),
        ("events", "describe_rule", {"Name": config["rule_name"]}, "ResourceNotFoundException"),
        ("events", "describe_rule", {"Name": "coll-e2-on-delete"}, "ResourceNotFoundException"),
        ("dynamodb", "describe_table", {"TableName": config["history_table"]}, "ResourceNotFoundException"),
        ("cloudtrail", "get_trail_status", {"Name": config["trail_name"]}, "TrailNotFoundException"),
        ("iam", "get_policy", {"PolicyArn": "arn:aws:iam::065247282231:policy/coll-e2-eb-runtime"}, "NoSuchEntity"),
        ("s3", "head_bucket", {"Bucket": "coll-trail-logs-065247282231-coll-e2"}, "404"),
    ]
    checks.extend(("iam", "get_role", {"RoleName": name}, "NoSuchEntity")
                  for name in ("coll-e2-events", "coll-e2-sfn", "coll-e2-reclaim-lambda"))
    controller_checks = []
    for service, operation, parameters, absent_code in checks:
        try:
            getattr(admin.client(service), operation)(**parameters)
        except ClientError as error:
            if error.response["Error"]["Code"] != absent_code:
                raise
            controller_checks.append({"service": service, "operation": operation,
                                      "parameters": parameters, "status": "verified_absent"})
        else:
            raise RuntimeError(f"E2 controller residual: {service}.{operation} {parameters}")
    residuals["log_groups"] = [
        item for page in admin.client("logs").get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix="/aws/lambda/coll-e2-reclaim")
        for item in page["logGroups"] if item["logGroupName"] == "/aws/lambda/coll-e2-reclaim"
    ]
    support_objects = [
        {"key": item["Key"], "size": item["Size"]}
        for page in session.client("s3").get_paginator("list_objects_v2").paginate(
            Bucket="elasticbeanstalk-us-east-1-065247282231")
        for item in page.get("Contents", [])
    ]
    state = subprocess.run(
        ["terraform", f"-chdir={ROOT / 'deployment'}", "state", "list"],
        check=True, capture_output=True, text=True,
    ).stdout.strip()
    result = {
        "checked_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "scoped_residuals": residuals, "terraform_state_resources": state.splitlines(),
        "controller_absence_checks": controller_checks,
        "retained_shared_eb_storage_objects": support_objects,
        "status": "verified_no_scoped_residuals" if not any(residuals.values()) and not state else "residuals_found",
        "billing": "not queried; no exact expenditure claim",
    }
    (path / "cleanup-audit.json").write_text(json.dumps(result, indent=2, default=str) + "\n")
    if result["status"] != "verified_no_scoped_residuals":
        raise RuntimeError("Final E2 audit found residual resources")
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--deadline-utc")
    args = parser.parse_args()
    config = json.loads((ROOT / "deployment-config.json").read_text())
    module = load("e2_campaign", "run_eb.py")
    campaign = module.Campaign(config, args.output, "coll-attacker", args.deadline_utc)
    (args.output / "deployment-config.json").write_text(json.dumps(config, indent=2) + "\n")
    campaign.status["pid"] = os.getpid()
    campaign.save()
    stopped = threading.Event()
    watcher = threading.Thread(target=monitor, args=(args.output, stopped), daemon=True)
    watcher.start()
    final = {"status": "running", "pid": os.getpid()}
    failure = None
    try:
        campaign.run()
        # Allow CloudWatch delivery before re-exporting the complete evidence.
        time.sleep(30)
        campaign.export_evidence()
        final["analysis"] = load("e2_analysis", "analyze.py").analyze(args.output)
    except Exception as error:
        final["error"] = str(error)
        failure = error
    finally:
        if campaign.status.get("cleanup_failures"):
            final["teardown"] = "blocked_by_trial_cleanup_failure"
        else:
            with (args.output / "terraform-teardown.log").open("w") as handle:
                result = subprocess.run(
                    [str(Path(os.sys.executable)), "-B", str(ROOT / "terraform_cli.py"),
                     "destroy", "-input=false", "-auto-approve", "-no-color"],
                    stdout=handle, stderr=subprocess.STDOUT,
                )
            final["teardown"] = "completed" if result.returncode == 0 else "failed"
            if result.returncode == 0:
                try:
                    final["audit"] = audit(args.output, config, campaign)["status"]
                except Exception as error:
                    final["audit_error"] = str(error)
            else:
                final["teardown_error"] = "See terraform-teardown.log"
        final["status"] = (
            "complete" if failure is None and final.get("audit") == "verified_no_scoped_residuals"
            else "stopped"
        )
        (args.output / "supervisor-status.json").write_text(json.dumps(final, indent=2) + "\n")
        stopped.set()
        watcher.join(timeout=5)
        print(json.dumps(final, indent=2), flush=True)
    if final["status"] != "complete":
        raise RuntimeError("E2 incomplete; inspect supervisor-status.json")


if __name__ == "__main__":
    main()
