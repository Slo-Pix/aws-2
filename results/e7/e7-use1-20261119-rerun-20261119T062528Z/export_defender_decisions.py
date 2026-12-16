"""One-off export of the E7 controller's own DynamoDB state (registrations and
decisions) before the controller stack is destroyed. This is the defender's
own operational record -- not the harness's privileged ground truth -- kept as
evidence of every decision actually made, including for canaries and
superseded/preserved attempts.

    python export_defender_decisions.py
"""

import json
import subprocess
from pathlib import Path

HERE = Path(__file__).parent
TABLE = "team-e7-state"
PROFILE = "e3-owner"
REGION = "us-east-1"


def _query(pk: str) -> list[dict]:
    items: list[dict] = []
    kwargs = {
        "TableName": TABLE,
        "KeyConditionExpression": "pk = :k",
        "ExpressionAttributeValues": json.dumps({":k": {"S": pk}}),
        "Profile": PROFILE,
    }
    last_key = None
    while True:
        cmd = [
            "aws",
            "dynamodb",
            "query",
            "--profile",
            PROFILE,
            "--region",
            REGION,
            "--table-name",
            TABLE,
            "--key-condition-expression",
            "pk = :k",
            "--expression-attribute-values",
            json.dumps({":k": {"S": pk}}),
            "--output",
            "json",
        ]
        if last_key:
            cmd += ["--exclusive-start-key", json.dumps(last_key)]
        out = json.loads(subprocess.check_output(cmd))
        items.extend(out.get("Items", []))
        last_key = out.get("LastEvaluatedKey")
        if not last_key:
            break
    return items


def _unwrap(value: dict) -> object:
    if "S" in value:
        return value["S"]
    if "N" in value:
        return value["N"]
    if "M" in value:
        return {k: _unwrap(v) for k, v in value["M"].items()}
    return value


def main() -> None:
    registrations = [
        {k: _unwrap(v) for k, v in item.items()} for item in _query("registry#e7")
    ]
    decisions_raw = _query("decision#e7")
    decisions = []
    for item in decisions_raw:
        row = {k: _unwrap(v) for k, v in item.items()}
        if "decision" in row and isinstance(row["decision"], str):
            try:
                row["decision"] = json.loads(row["decision"])
            except json.JSONDecodeError:
                pass
        decisions.append(row)
    out = {
        "registrations": registrations,
        "registration_count": len(registrations),
        "decisions": decisions,
        "decision_count": len(decisions),
    }
    (HERE / "defender-decisions.json").write_text(
        json.dumps(out, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(json.dumps({"registrations": len(registrations), "decisions": len(decisions)}))


if __name__ == "__main__":
    main()
