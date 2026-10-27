"""Measure the deployed E2 event pipeline; never invoke its defender directly."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import time
import urllib.request
import uuid
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

import boto3

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "e1"))
from run_s3 import CONFIG, Recorder, utc


EXPECTED = "065247282231"


def validate_config(config: dict) -> None:
    required = {
        "account": EXPECTED, "region": "us-east-1",
        "application": "coll-e2-eb-20261027", "template": "e2-no-ingress",
        "state_machine_arn": f"arn:aws:states:us-east-1:{EXPECTED}:stateMachine:coll-e2-reclaim",
        "history_table": "coll-e2-d-history", "function_name": "coll-e2-reclaim",
        "rule_name": "coll-e2-on-eb-delete", "trail_name": "coll-e2-trail",
    }
    if any(config.get(key) != value for key, value in required.items()):
        raise ValueError("Deployment is not the authorized isolated E2 namespace")
    if not isinstance(config.get("security_group"), str) or not config["security_group"].startswith("sg-"):
        raise ValueError("Missing approved E2 security group")


class Campaign:
    def __init__(self, config: dict, output: Path, profile: str, deadline_utc: str | None = None) -> None:
        validate_config(config)
        self.config = config
        self.path = output
        self.path.mkdir()
        clock = time.monotonic()
        now = datetime.now(timezone.utc)
        end = now + timedelta(hours=6)
        if deadline_utc is not None:
            requested_end = datetime.fromisoformat(deadline_utc)
            if requested_end.tzinfo is None:
                raise ValueError("Collection deadline must include a timezone")
            end = min(end, requested_end)
            if end <= now:
                raise TimeoutError("Original approved collection deadline already passed")
        self.deadline = clock + (end - now).total_seconds()
        self.session = boto3.Session(profile_name=profile, region_name=config["region"])
        self.clients = {
            service: self.session.client(service, config=CONFIG)
            for service in ("sts", "elasticbeanstalk", "ec2", "stepfunctions", "events", "cloudtrail", "lambda", "logs")
        }
        self.table = self.session.resource("dynamodb", config=CONFIG).Table(config["history_table"])
        self.log = Recorder(output / "preflight-calls.jsonl")
        self.status = {"status": "preflight", "started_utc": utc(), "trials": [],
                       "cleanup": "not_started", "budget_usd": 10, "runtime_hours": 6,
                       "config": config}
        self.status["collection_deadline_utc"] = end.isoformat()
        self.save()

    def save(self) -> None:
        self.status["heartbeat_utc"] = utc()
        temporary = self.path / "status.json.tmp"
        temporary.write_text(json.dumps(self.status, indent=2, default=str) + "\n")
        temporary.replace(self.path / "status.json")

    def call(self, operation: str, function, **parameters):
        self.status["last_operation"] = operation
        self.save()
        return self.log.call(operation, function, **parameters)

    def remaining(self) -> None:
        if time.monotonic() >= self.deadline:
            raise TimeoutError("Six-hour E2 collection deadline reached")

    def preflight(self) -> None:
        identity, _ = self.call("GetCallerIdentity", self.clients["sts"].get_caller_identity)
        if identity["Account"] != EXPECTED:
            raise RuntimeError("Account mismatch")
        rule, _ = self.call("DescribeRule", self.clients["events"].describe_rule, Name=self.config["rule_name"])
        if rule["State"] != "DISABLED":
            raise RuntimeError("E2 rule must be disabled before starting a new campaign")
        running, _ = self.call(
            "ListRunningExecutions", self.clients["stepfunctions"].list_executions,
            stateMachineArn=self.config["state_machine_arn"], statusFilter="RUNNING",
        )
        if running["executions"]:
            raise RuntimeError("Existing E2 execution; reconcile before another campaign")
        trail, _ = self.call("GetTrailStatus", self.clients["cloudtrail"].get_trail_status, Name=self.config["trail_name"])
        if not trail["IsLogging"]:
            raise RuntimeError("CloudTrail is not logging")
        function, _ = self.call("GetFunction", self.clients["lambda"].get_function, FunctionName=self.config["function_name"])
        settings = function["Configuration"]
        if settings["State"] != "Active" or settings["LastUpdateStatus"] != "Successful":
            raise RuntimeError("Defender Lambda is not active and updated")
        variables = settings["Environment"]["Variables"]
        for key, value in {
            "DART_EB_APPLICATION": self.config["application"], "DART_EB_TEMPLATE": self.config["template"],
            "DART_EB_SECURITY_GROUP_ID": self.config["security_group"], "DART_ACCOUNT_ID": EXPECTED,
            "DART_EB_CNAME_PREFIX": "coll-e2-", "DART_EB_REGION": "us-east-1",
        }.items():
            if variables.get(key) != value:
                raise RuntimeError(f"Defender configuration mismatch: {key}")
        # Do not persist the signed download URL from GetFunction.
        with urllib.request.urlopen(function["Code"]["Location"], timeout=30) as response:
            archive = zipfile.ZipFile(io.BytesIO(response.read()))
        deployed = archive.read("reclaim_lambda.py")
        local = (ROOT.parents[1] / "Subdomain-Takeover-in-AWS/framework/reclaim_lambda.py").read_bytes()
        if deployed != local:
            raise RuntimeError("Deployed defender differs from the checked-out source")
        self.status["defender_source_sha256"] = hashlib.sha256(deployed).hexdigest()
        self.status["lambda_code_sha256"] = settings["CodeSha256"]
        self.status["lambda_timeout_seconds"] = settings["Timeout"]
        (self.path / "defender-source.py").write_bytes(deployed)
        self.save()

    def environments(self, name: str) -> list[dict]:
        response, _ = self.call(
            "DescribeEnvironments", self.clients["elasticbeanstalk"].describe_environments,
            ApplicationName=self.config["application"], EnvironmentNames=[name], IncludeDeleted=False,
        )
        with (self.path / "environment-observations.jsonl").open("a") as handle:
            handle.write(json.dumps({"utc": utc(), "name": name, "environments": response["Environments"]}, default=str) + "\n")
        return response["Environments"]

    def wait(self, name: str, terminated: bool = False) -> dict:
        deadline = time.monotonic() + 1200
        while time.monotonic() < deadline:
            if not terminated:
                self.remaining()
                self.check_provider_errors()
            environments = self.environments(name)
            if not environments:
                if terminated:
                    return {}
                raise RuntimeError("Environment disappeared")
            environment = environments[0]
            if environment["Status"] == "Ready" and not terminated:
                self.verify_isolation(environment)
                return environment
            if environment["Status"] == "Terminated" and terminated:
                return {}
            time.sleep(15)
        raise TimeoutError(f"Environment wait timed out: {name}")

    def verify_isolation(self, environment: dict) -> None:
        resources, _ = self.call(
            "DescribeEnvironmentResources", self.clients["elasticbeanstalk"].describe_environment_resources,
            EnvironmentId=environment["EnvironmentId"],
        )
        resources = resources["EnvironmentResources"]
        instances = [item["Id"] for item in resources["Instances"]]
        if resources.get("LoadBalancers") or len(instances) != 1:
            raise RuntimeError("Expected one instance and no load balancer")
        response, _ = self.call("DescribeInstances", self.clients["ec2"].describe_instances, InstanceIds=instances)
        actual = [instance for reservation in response["Reservations"] for instance in reservation["Instances"]]
        if len(actual) != 1 or actual[0]["State"]["Name"] != "running":
            raise RuntimeError("Placeholder instance is not running")
        if {item["GroupId"] for item in actual[0]["SecurityGroups"]} != {self.config["security_group"]}:
            raise RuntimeError("Instance security-group mismatch")
        groups, _ = self.call("DescribeSecurityGroups", self.clients["ec2"].describe_security_groups,
                              GroupIds=[self.config["security_group"]])
        if groups["SecurityGroups"][0]["IpPermissions"]:
            raise RuntimeError("Unexpected inbound access")

    def terminate(self, name: str, prefix: str) -> None:
        environments = self.environments(name)
        if environments:
            response, _ = self.call(
                "ListEnvironmentTags", self.clients["elasticbeanstalk"].list_tags_for_resource,
                ResourceArn=environments[0]["EnvironmentArn"],
            )
            tags = {item["Key"]: item["Value"] for item in response["ResourceTags"]}
            if (
                tags.get("CnamePrefix") != prefix
                or not (tags.get("Project") == "E2-deployed-reclaim" or tags.get("ManagedBy") == "dart-eb")
            ):
                raise RuntimeError("Refusing cleanup of environment with mismatched ownership tags")
            if environments[0]["Status"] not in ("Terminated", "Terminating"):
                self.call("TerminateEnvironmentCleanup", self.clients["elasticbeanstalk"].terminate_environment,
                          EnvironmentName=name, TerminateResources=True)
            self.wait(name, terminated=True)

    def execution(self, original_id: str) -> tuple[str, dict]:
        name = "eb-" + hashlib.sha256(original_id.encode()).hexdigest()[:40]
        deadline = min(self.deadline, time.monotonic() + 2100)
        arn = ""
        while time.monotonic() < deadline:
            self.check_provider_errors()
            executions = [
                item for page in self.clients["stepfunctions"].get_paginator("list_executions").paginate(
                    stateMachineArn=self.config["state_machine_arn"])
                for item in page["executions"] if item["name"] == name
            ]
            if executions:
                arn = executions[0]["executionArn"]
                break
            self.save()
            time.sleep(15)
        if not arn:
            raise TimeoutError("No workflow received from the real EB deletion event")
        while time.monotonic() < deadline:
            self.check_provider_errors()
            response, _ = self.call("DescribeExecution", self.clients["stepfunctions"].describe_execution, executionArn=arn)
            if response["status"] != "RUNNING":
                return arn, response
            time.sleep(15)
        raise TimeoutError(f"Workflow did not finish: {arn}")

    def check_provider_errors(self) -> None:
        trial = self.status["trials"][-1]
        response, _ = self.call(
            "DescribeCurrentProviderErrors", self.clients["elasticbeanstalk"].describe_events,
            ApplicationName=self.config["application"], Severity="ERROR",
            StartTime=datetime.fromisoformat(self.status["started_utc"]), MaxRecords=100,
        )
        errors = [
            item for item in response["Events"]
            if item.get("EnvironmentName") in (trial["original"], trial["placeholder"])
        ]
        if errors:
            (self.path / "provider-errors.json").write_text(json.dumps(errors, indent=2, default=str) + "\n")
            self.status["provider_error"] = errors[0]["Message"]
            self.save()
            raise RuntimeError(f"Current EB trial provisioning error: {errors[0]['Message']}")

    def trial(self, index: int) -> None:
        self.remaining()
        token = uuid.uuid4().hex[:16]
        prefix = "coll-e2-" + token
        original = "e2-original-" + token
        placeholder = "coll-e2-eb-" + hashlib.sha256(prefix.encode()).hexdigest()[:16]
        folder = self.path / f"trial-{index:02}"
        folder.mkdir()
        self.log = Recorder(folder / "calls.jsonl")
        trial = {"index": index, "label": "canary" if index == 0 else "confirmatory",
                 "original": original, "placeholder": placeholder, "cname_prefix": prefix,
                 "status": "setup", "cleanup": "pending", "inventory_keys": []}
        self.status["trials"].append(trial)
        self.save()
        self.call(
            "CreateOriginal", self.clients["elasticbeanstalk"].create_environment,
            ApplicationName=self.config["application"], TemplateName=self.config["template"],
            EnvironmentName=original, CNAMEPrefix=prefix,
            Tags=[{"Key": "Project", "Value": "E2-deployed-reclaim"},
                  {"Key": "CnamePrefix", "Value": prefix}, {"Key": "CleanupRequired", "Value": "true"}],
        )
        environment = self.wait(original)
        if environment.get("CNAME") != prefix + ".us-east-1.elasticbeanstalk.com":
            raise RuntimeError("Original CNAME mismatch")
        trial["original_id"] = environment["EnvironmentId"]
        for identifier in (original, environment["EnvironmentId"]):
            key = {"class_region": "inventory#ebs#us-east-1", "ts": identifier}
            trial["inventory_keys"].append(key)
            self.save()
            self.call("RegisterOriginal", self.table.put_item, Item={
                **key, "original_name": original, "original_id": environment["EnvironmentId"],
                "application": self.config["application"], "cname_prefix": prefix,
                "expires_at": str(time.time() + 7 * 3600),
            }, ConditionExpression="attribute_not_exists(class_region)")
        self.call("EnableEBRule", self.clients["events"].enable_rule, Name=self.config["rule_name"])
        time.sleep(15)
        _, deletion = self.call(
            "TerminateOriginalMeasured", self.clients["elasticbeanstalk"].terminate_environment,
            EnvironmentName=original, TerminateResources=True,
        )
        trial["deletion"] = deletion
        trial["status"] = "waiting_for_deployed_defender"
        self.save()
        arn, response = self.execution(environment["EnvironmentId"])
        trial["execution_arn"] = arn
        (folder / "execution.json").write_text(json.dumps(response, indent=2, default=str) + "\n")
        history = [
            item for page in self.clients["stepfunctions"].get_paginator("get_execution_history").paginate(
                executionArn=arn, includeExecutionData=True)
            for item in page["events"]
        ]
        (folder / "execution-history.json").write_text(json.dumps(history, indent=2, default=str) + "\n")
        if response["status"] != "SUCCEEDED":
            raise RuntimeError(f"Deployed workflow failed: {response['status']}; see execution.json")
        output = json.loads(response["output"])
        if (
            output["original_id"] != environment["EnvironmentId"]
            or output["name"] != prefix or not output["cloudtrail_event_id"]
            or output["recl"]["outcome"] != "SUCCESS" or not output["recl"]["secured"]
        ):
            raise RuntimeError("Workflow is not a verified reclaim of this deletion")
        trial["workflow_output"] = output
        reclaimed = self.wait(placeholder)
        if reclaimed.get("CNAME") != environment["CNAME"]:
            raise RuntimeError("Reclaimed CNAME differs")
        trial["reclaimed_environment_id"] = reclaimed["EnvironmentId"]
        trial["verified_ready_utc"] = utc()
        trial["deletion_to_verified_ready_s"] = time.monotonic() - self.log.origin - deletion["start_s"]
        trial["status"] = "verified_ready"
        self.save()
        self.cleanup_trial(trial)
        print(f"E2 trial {index}: verified deployed reclaim; cleaned up", flush=True)

    def cleanup_trial(self, trial: dict) -> None:
        self.call("DisableEBRule", self.clients["events"].disable_rule, Name=self.config["rule_name"])
        for key in trial["inventory_keys"]:
            self.call(
                "UnregisterOriginal", self.table.delete_item, Key=key,
                ConditionExpression="attribute_not_exists(class_region) OR (original_id = :id AND cname_prefix = :prefix)",
                ExpressionAttributeValues={":id": trial["original_id"], ":prefix": trial["cname_prefix"]},
            )
        # Drain admitted router invocations before enumerating executions.
        time.sleep(self.status.get("lambda_timeout_seconds", 90) + 5)
        # No workflow may launch/relaunch compute while the harness terminates it.
        for page in self.clients["stepfunctions"].get_paginator("list_executions").paginate(
            stateMachineArn=self.config["state_machine_arn"], statusFilter="RUNNING",
        ):
            for execution in page["executions"]:
                self.call("StopExecutionCleanup", self.clients["stepfunctions"].stop_execution,
                          executionArn=execution["executionArn"], cause="E2 cleanup")
        # Lambda calls already in flight must quiesce before final environment deletion.
        time.sleep(self.status.get("lambda_timeout_seconds", 90) + 5)
        for name in (trial["original"], trial["placeholder"]):
            self.terminate(name, trial["cname_prefix"])
        trial["cleanup"] = "environments_terminated_inventory_removed_rule_disabled"
        self.save()

    def export_evidence(self) -> None:
        start = int(datetime.fromisoformat(self.status["started_utc"]).timestamp() * 1000)
        logs = [
            item for page in self.clients["logs"].get_paginator("filter_log_events").paginate(
                logGroupName="/aws/lambda/coll-e2-reclaim", startTime=start,
            ) for item in page["events"]
        ]
        (self.path / "lambda-logs.json").write_text(json.dumps(logs, indent=2) + "\n")
        query = {
            "KeyConditionExpression": "class_region = :key",
            "ExpressionAttributeValues": {":key": "ebs#us-east-1"},
            "ConsistentRead": True,
        }
        history = []
        while True:
            response, _ = self.call("ExportHistory", self.table.query, **query)
            history.extend(response["Items"])
            if "LastEvaluatedKey" not in response:
                break
            query["ExclusiveStartKey"] = response["LastEvaluatedKey"]
        (self.path / "history-observations.json").write_text(json.dumps(history, indent=2, default=str) + "\n")

    def run(self) -> None:
        try:
            self.preflight()
            self.status["status"] = "running"
            for index in range(16):
                self.trial(index)
            self.status["status"] = "collection_complete"
        except Exception as error:
            self.status["status"] = "stopped"
            self.status["error"] = str(error)
            try:
                evidence = self.clients["elasticbeanstalk"].describe_events(
                    ApplicationName=self.config["application"], MaxRecords=100,
                )
                (self.path / "provider-events.json").write_text(
                    json.dumps(evidence, indent=2, default=str) + "\n"
                )
            except Exception as capture_error:
                self.status["provider_evidence_error"] = str(capture_error)
            self.save()
            raise
        finally:
            failures = []
            for trial in self.status["trials"]:
                if trial["cleanup"] != "environments_terminated_inventory_removed_rule_disabled":
                    try:
                        self.cleanup_trial(trial)
                    except Exception as error:
                        failures.append({"trial": trial["index"], "error": str(error)})
            self.status["cleanup"] = "failed" if failures else "trial_resources_cleaned"
            self.status["cleanup_failures"] = failures
            self.status["retained"] = "Terraform controller resources, logs, shared EB storage; administrator teardown/audit required"
            if self.status["trials"]:
                try:
                    self.export_evidence()
                except Exception as error:
                    self.status["evidence_export_error"] = str(error)
                    self.save()
                    raise
            self.save()
            if failures:
                raise RuntimeError("E2 cleanup failed; inspect status.json")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--deployment", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--profile", default="coll-attacker")
    parser.add_argument("--confirmatory", action="store_true", required=True)
    args = parser.parse_args()
    Campaign(json.loads(args.deployment.read_text()), args.output, args.profile).run()


if __name__ == "__main__":
    main()
