"""Persist read-only E2 deployment/access probes, without credentials or URLs."""

import json
from datetime import datetime, timezone
from pathlib import Path

import boto3
from botocore.exceptions import ClientError


def main() -> None:
    session = boto3.Session(profile_name="coll-attacker", region_name="us-east-1")
    identity = session.client("sts").get_caller_identity()
    if identity["Account"] != "333333333333":
        raise RuntimeError("Account mismatch")
    results = []
    probes = [
        ("lambda", "get_function_configuration", {"FunctionName": "coll-e2-reclaim"}),
        ("stepfunctions", "list_executions", {
            "stateMachineArn": "arn:aws:states:us-east-1:333333333333:stateMachine:coll-e2-reclaim",
            "maxResults": 1,
        }),
        ("events", "describe_rule", {"Name": "coll-e2-on-eb-delete"}),
        ("cloudtrail", "get_trail_status", {"Name": "coll-e2-trail"}),
    ]
    for service, operation, parameters in probes:
        try:
            response = getattr(session.client(service), operation)(**parameters)
        except ClientError as error:
            results.append({"service": service, "operation": operation,
                            "outcome": "error", "error": error.response["Error"],
                            "request_id": error.response.get("ResponseMetadata", {}).get("RequestId")})
        else:
            results.append({"service": service, "operation": operation,
                            "outcome": "success", "request_id": response["ResponseMetadata"]["RequestId"]})
    status = {
        "checked_utc": datetime.now(timezone.utc).isoformat(),
        "account": identity["Account"], "identity_arn": identity["Arn"],
        "status": "blocked" if any(item["outcome"] == "error" for item in results) else "read_access_verified",
        "probes": results,
        "mutation_performed": False,
        "scope": "Read access only; no claim that deployment, downstream IAM or write operations are validated",
    }
    path = Path(__file__).with_name("access-check.json")
    path.write_text(json.dumps(status, indent=2) + "\n")
    print(json.dumps(status, indent=2))
    if status["status"] == "blocked":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
