"""Reduced, isolated same-account EB owner-reclaim campaign."""

from __future__ import annotations

import json
import os
import time
import uuid
from pathlib import Path

import boto3
from botocore.exceptions import ClientError

from run_s3 import CONFIG, Recorder, utc


ROOT = Path(__file__).resolve().parent
APP = "coll-e1-eb-20261027"
GROUP = "sg-030db65f2f0678e3d"
TEMPLATE = "e1-no-ingress"
EXPECTED = "333333333333"


def is_name_unavailable(code: str, message: str, prefix: str) -> bool:
    expected = f"DNS name ({prefix}.us-east-1.elasticbeanstalk.com) is not available."
    return code == "InvalidParameterValue" and message == expected


class Campaign:
    def __init__(self) -> None:
        self.path = ROOT / ("eb-" + time.strftime("%Y%m%dT%H%M%SZ", time.gmtime()))
        self.path.mkdir()
        self.log = Recorder(self.path / "events.jsonl")
        session = boto3.Session(profile_name="coll-attacker", region_name="us-east-1")
        self.eb = session.client("elasticbeanstalk", config=CONFIG)
        self.ec2 = session.client("ec2", config=CONFIG)
        if session.client("sts", config=CONFIG).get_caller_identity()["Account"] != EXPECTED:
            raise RuntimeError("Account mismatch")
        self.deadline = time.monotonic() + 6 * 3600
        self.names: list[str] = []
        self.results: list[dict] = []
        self.status = {
            "started_utc": utc(), "application": APP, "security_group": GROUP,
            "target_confirmatory": 10, "canaries": 1, "runtime_limit_hours": 6,
            "region": "us-east-1", "status": "running", "cleanup": "pending",
            "pid": os.getpid(),
        }
        self.save()

    def save(self) -> None:
        self.status["heartbeat_utc"] = utc()
        self.status["environment_names"] = self.names
        self.status["trials"] = self.results
        temporary = self.path / "status.json.tmp"
        temporary.write_text(json.dumps(self.status, indent=2) + "\n")
        temporary.replace(self.path / "status.json")

    def call(self, operation: str, function, **parameters):
        self.status["last_operation"] = operation
        self.save()
        return self.log.call(operation, function, **parameters)

    def remaining(self) -> None:
        if time.monotonic() >= self.deadline:
            raise TimeoutError("Six-hour collection limit reached")

    def environments(self, name: str) -> list[dict]:
        response, _ = self.call(
            "DescribeEnvironments", self.eb.describe_environments,
            ApplicationName=APP, EnvironmentNames=[name], IncludeDeleted=False,
        )
        with (self.path / "environment-observations.jsonl").open("a") as handle:
            handle.write(json.dumps({
                "utc": utc(), "name": name,
                "environments": [
                    {key: item.get(key) for key in
                     ("EnvironmentId", "EnvironmentName", "Status", "Health", "CNAME")}
                    for item in response["Environments"]
                ],
            }) + "\n")
        return response["Environments"]

    def wait(self, name: str, terminated: bool = False) -> dict:
        deadline = time.monotonic() + 1200
        while time.monotonic() < deadline:
            if not terminated:
                self.remaining()
            environments = self.environments(name)
            self.status["waiting_for"] = "termination" if terminated else "readiness"
            self.status["observed_environment"] = name
            self.status["observed_environment_status"] = (
                environments[0]["Status"] if environments else "absent"
            )
            self.save()
            if not environments or environments[0]["Status"] == "Terminated":
                if terminated:
                    return {}
                raise RuntimeError("Environment failed or disappeared before Ready")
            environment = environments[0]
            if not terminated and environment["Status"] == "Ready":
                self.verify_isolation(environment)
                return environment
            time.sleep(15)
        raise TimeoutError(f"Environment {'termination' if terminated else 'readiness'} timed out")

    def verify_isolation(self, environment: dict) -> None:
        response, _ = self.call(
            "DescribeEnvironmentResources", self.eb.describe_environment_resources,
            EnvironmentId=environment["EnvironmentId"],
        )
        resources = response["EnvironmentResources"]
        if resources.get("LoadBalancers"):
            raise RuntimeError("Unexpected load balancer")
        instance_ids = [item["Id"] for item in resources["Instances"]]
        if len(instance_ids) != 1:
            raise RuntimeError("Expected exactly one instance")
        response, _ = self.call(
            "DescribeInstancesIsolation", self.ec2.describe_instances,
            InstanceIds=instance_ids,
        )
        groups = {
            group["GroupId"]
            for reservation in response["Reservations"]
            for instance in reservation["Instances"]
            for group in instance["SecurityGroups"]
        }
        if groups != {GROUP}:
            raise RuntimeError("Unexpected instance security groups")
        response, _ = self.call(
            "DescribeSecurityGroupsIsolation", self.ec2.describe_security_groups,
            GroupIds=[GROUP],
        )
        if response["SecurityGroups"][0]["IpPermissions"]:
            raise RuntimeError("Inbound access unexpectedly enabled")

    def create(self, name: str, prefix: str):
        self.remaining()
        return self.call(
            "CreateEnvironment", self.eb.create_environment,
            ApplicationName=APP, EnvironmentName=name, CNAMEPrefix=prefix,
            TemplateName=TEMPLATE,
            Tags=[{"Key": "Project", "Value": "E1-owner-lifecycle"},
                  {"Key": "CleanupRequired", "Value": "true"}],
        )

    def terminate(self, name: str) -> None:
        environments = self.environments(name)
        if environments and environments[0]["Status"] != "Terminated":
            if environments[0]["Status"] != "Terminating":
                self.call(
                    "TerminateEnvironmentCleanup", self.eb.terminate_environment,
                    EnvironmentId=environments[0]["EnvironmentId"],
                    TerminateResources=True,
                )
            self.wait(name, terminated=True)

    def trial(self, index: int) -> None:
        token = uuid.uuid4().hex[:12]
        prefix = f"coll-e1-{token}"
        old, new = f"e1-{token}-original", f"e1-{token}-reclaim"
        result = {
            "index": index, "label": "canary" if index == 0 else "confirmatory",
            "cname_prefix": prefix, "status": "setup", "attempts": 0,
            "original": old, "recreated": new,
        }
        self.results.append(result)
        self.names.append(old)
        self.save()
        self.create(old, prefix)
        environment = self.wait(old)
        expected_cname = f"{prefix}.us-east-1.elasticbeanstalk.com"
        if environment.get("CNAME") != expected_cname:
            raise RuntimeError("Original CNAME mismatch")
        _, deletion = self.call(
            "TerminateEnvironmentMeasured", self.eb.terminate_environment,
            EnvironmentId=environment["EnvironmentId"], TerminateResources=True,
        )
        self.names.append(new)
        result["status"] = "measuring"
        self.save()
        last_failure = None
        observation_deadline = min(self.deadline, time.monotonic() + 1200)
        while time.monotonic() < observation_deadline:
            result["attempts"] += 1
            try:
                response, accepted = self.create(new, prefix)
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code", "")
                message = error.response.get("Error", {}).get("Message", "")
                result.setdefault("failures", []).append({
                    "code": code, "message": message,
                    "start_s": self.log.events[-1]["start_s"],
                    "end_s": self.log.events[-1]["end_s"],
                })
                self.save()
                unavailable = is_name_unavailable(code, message, prefix)
                if not unavailable:
                    raise
                last_failure = self.log.events[-1]["start_s"]
                time.sleep(15)
                continue
            result.update({
                "status": "accepted",
                "reclaim_environment_id": response["EnvironmentId"],
                "first_attempt_accepted": result["attempts"] == 1,
                "termination_request_to_acceptance_s": accepted["end_s"] - deletion["start_s"],
                "termination_response_to_acceptance_s": accepted["end_s"] - deletion["end_s"],
                "eligibility_lower_s": (
                    0.0 if last_failure is None else last_failure - deletion["start_s"]
                ),
                "eligibility_upper_s": accepted["end_s"] - deletion["start_s"],
                "censoring": "left" if last_failure is None else "interval",
            })
            self.save()
            environment = self.wait(new)
            if environment.get("CNAME") != expected_cname:
                raise RuntimeError("Reclaimed CNAME mismatch")
            result["ready_observed_s"] = time.monotonic() - self.log.origin - deletion["start_s"]
            result["status"] = "verified_ready"
            break
        else:
            result["status"] = "right_censored"
            self.save()
            raise TimeoutError("No verified EB reclaim within observation horizon")
        self.terminate(old)
        self.terminate(new)
        result["cleanup"] = "environments_terminated"
        self.save()
        print(f"Trial {index}: {result['status']}; {result['attempts']} attempts; cleaned up", flush=True)

    def cleanup(self) -> None:
        failures = []
        for name in self.names:
            try:
                self.terminate(name)
            except (ClientError, TimeoutError, RuntimeError) as error:
                failures.append({"resource": name, "error": str(error)})
        if not failures:
            try:
                self.call(
                    "DeleteApplicationCleanup", self.eb.delete_application,
                    ApplicationName=APP, TerminateEnvByForce=False,
                )
                self.call(
                    "DeleteSecurityGroupCleanup", self.ec2.delete_security_group,
                    GroupId=GROUP,
                )
            except ClientError as error:
                failures.append({"resource": "application_or_security_group", "error": str(error)})
        self.status["cleanup"] = "failed" if failures else "completed"
        self.status["cleanup_failures"] = failures
        self.save()
        if failures:
            raise RuntimeError("Cleanup incomplete; see status.json")

    def capture_failure_evidence(self) -> None:
        try:
            evidence = self.eb.describe_events(ApplicationName=APP, MaxRecords=100)
            (self.path / "provider-events.json").write_text(
                json.dumps(evidence, indent=2, default=str) + "\n"
            )
        except ClientError as error:
            self.status["evidence_capture_error"] = str(error)
            self.save()

    def run(self) -> None:
        try:
            for index in range(11):
                self.remaining()
                self.trial(index)
            self.status["status"] = "collection_complete"
        except Exception as error:
            self.status["status"] = "stopped"
            self.status["error"] = str(error)
            if self.results and self.results[-1]["status"] not in ("verified_ready", "right_censored"):
                self.results[-1]["status"] = "invalid_setup" if self.results[-1]["status"] == "setup" else "error"
                self.results[-1]["error"] = str(error)
            self.save()
            self.capture_failure_evidence()
            raise
        finally:
            self.cleanup()
            self.save()


if __name__ == "__main__":
    Campaign().run()
