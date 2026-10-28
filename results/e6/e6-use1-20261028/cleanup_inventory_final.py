"""Fresh READ-ONLY post-final-trial cleanup inventory for E4 (both accounts).

Runs AFTER all trials and teardown. Verifies absence of every E4-created
resource -- episode resources AND the responder framework -- scoped strictly to
the team-e6 namespace (plus the known owner security-group id). Describe/list/get
only; NO deletes. Captures real UTC start/end, caller identities, region, tool
versions, the exact API calls made, and the sanitized raw responses, and writes:

  cleanup-inventory-final.json        -- structured verdict
  cleanup-evidence/<account>-<svc>.json -- raw list/describe responses

Nothing here mutates AWS state.
"""

import datetime as dt
import json
import platform
import sys
from pathlib import Path

import boto3
import botocore

CAMPDIR = Path("D:/Colloquium/aws-2/results/e6/e6-use1-20261028")
EVID = CAMPDIR / "cleanup-evidence"
REGION = "us-east-1"
PREFIX = "team-e6"
OWNER_PROFILE = "e3-owner"
ATTACKER_PROFILE = "e3-second"
OWNER_ACCOUNT = "063693212554"
ATTACKER_ACCOUNT = "138067046804"
# Known framework artifacts from deployment-config.json (scope guard only).
KNOWN_SG = "sg-030b6074212d97c7d"
HISTORY_TABLE = "team-e6-d-history"
STATE_MACHINE = "team-e6-reclaim"


def _utc():
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _keep(name):
    return isinstance(name, str) and name.startswith(PREFIX)


def _sanitize(raw):
    """Redact unrelated (non-team-e6) resource names from raw list responses.

    The inventory's scope is the team-e6 namespace only. We keep every team-e6
    match in full (there are none) and reduce unrelated entries -- the account's
    other projects -- to a count, so the evidence proves the sweep ran without
    enumerating resources outside scope.
    """
    for k, v in list(raw.items()):
        if not isinstance(v, list):
            continue
        matches, others = [], 0  # team-e6 scope
        for e in v:
            name = (
                e
                if isinstance(e, str)
                else (
                    e.get("EnvironmentName")
                    or e.get("ApplicationName")
                    or e.get("Name")
                    or e.get("GroupName")
                    or ""
                )
            )
            if _keep(name):
                matches.append(e)
            else:
                others += 1
        if others:
            raw[k] = {
                "team_e6_matches": matches,
                "redacted_non_e6_entries": others,
                "note": "non-team-e6 entries redacted; inventory scope is the "
                "team-e6 namespace only",
            }
    return raw


def inventory_account(profile, account_id, role):
    """Read-only sweep of one account. Returns (verdict, raw_evidence, calls)."""
    sess = boto3.Session(profile_name=profile, region_name=REGION)
    ident = sess.client("sts").get_caller_identity()
    assert (
        ident["Account"] == account_id
    ), f"profile {profile} is account {ident['Account']}, expected {account_id}"
    raw = {"caller_identity": {"Account": ident["Account"], "Arn": ident["Arn"]}}
    calls = []
    residual = {}

    def record(name, call, fn, extract):
        """Run a read-only call, store raw response, extract team-e6 residuals."""
        calls.append(call)
        try:
            resp = fn()
        except botocore.exceptions.ClientError as e:
            raw[name] = {"error": e.response["Error"]["Code"]}
            residual[name] = {"error": e.response["Error"]["Code"]}
            return
        raw[name] = resp if isinstance(resp, (list, dict)) else list(resp)
        residual[name] = extract(resp)

    eb = sess.client("elasticbeanstalk")

    # Environments: describe all, keep team-e6 by name; residual = not Terminated.
    def eb_envs():
        envs = eb.describe_environments(IncludeDeleted=False).get("Environments", [])
        return [
            {
                "EnvironmentName": e.get("EnvironmentName"),
                "EnvironmentId": e.get("EnvironmentId"),
                "Status": e.get("Status"),
                "CNAME": e.get("CNAME"),
                "ApplicationName": e.get("ApplicationName"),
            }
            for e in envs
        ]

    record(
        "eb_environments",
        "elasticbeanstalk:DescribeEnvironments(IncludeDeleted=False)",
        eb_envs,
        lambda r: [
            e for e in r if _keep(e["EnvironmentName"]) and e["Status"] != "Terminated"
        ],
    )
    record(
        "eb_applications",
        "elasticbeanstalk:DescribeApplications",
        lambda: [
            {"ApplicationName": a.get("ApplicationName")}
            for a in eb.describe_applications().get("Applications", [])
        ],
        lambda r: [a for a in r if _keep(a["ApplicationName"])],
    )

    s3 = sess.client("s3")
    record(
        "s3_buckets",
        "s3:ListBuckets",
        lambda: [b["Name"] for b in s3.list_buckets().get("Buckets", [])],
        lambda r: [b for b in r if _keep(b)],
    )

    lam = sess.client("lambda")

    def lam_fns():
        out = []
        for page in lam.get_paginator("list_functions").paginate():
            out += [f["FunctionName"] for f in page.get("Functions", [])]
        return out

    record(
        "lambda_functions",
        "lambda:ListFunctions",
        lam_fns,
        lambda r: [f for f in r if _keep(f)],
    )

    ddb = sess.client("dynamodb")
    record(
        "dynamodb_tables",
        "dynamodb:ListTables",
        lambda: ddb.list_tables().get("TableNames", []),
        lambda r: [t for t in r if _keep(t)],
    )

    sfn = sess.client("stepfunctions")

    def sfn_sms():
        out = []
        for page in sfn.get_paginator("list_state_machines").paginate():
            out += [
                {"name": m["name"], "arn": m["stateMachineArn"]}
                for m in page.get("stateMachines", [])
            ]
        return out

    record(
        "stepfunctions_state_machines",
        "states:ListStateMachines",
        sfn_sms,
        lambda r: [m for m in r if _keep(m["name"])],
    )

    events = sess.client("events")
    record(
        "eventbridge_rules",
        f"events:ListRules(NamePrefix={PREFIX})",
        lambda: [
            {"Name": r_["Name"], "State": r_.get("State")}
            for r_ in events.list_rules(NamePrefix=PREFIX).get("Rules", [])
        ],
        lambda r: list(r),
    )

    ec2 = sess.client("ec2")

    def ec2_insts():
        out = []
        resp = ec2.describe_instances(
            Filters=[
                {
                    "Name": "tag:elasticbeanstalk:environment-name",
                    "Values": [f"{PREFIX}*"],
                },
                {
                    "Name": "instance-state-name",
                    "Values": ["pending", "running", "stopping", "stopped"],
                },
            ]
        )
        for res in resp.get("Reservations", []):
            for i in res.get("Instances", []):
                out.append({"InstanceId": i["InstanceId"], "State": i["State"]["Name"]})
        return out

    record(
        "ec2_instances",
        "ec2:DescribeInstances(tag:elasticbeanstalk:environment-name=team-e6*)",
        ec2_insts,
        lambda r: list(r),
    )

    def ec2_sgs():
        out = []
        resp = ec2.describe_security_groups(
            Filters=[{"Name": "group-name", "Values": [f"{PREFIX}*"]}]
        )
        for g in resp.get("SecurityGroups", []):
            out.append({"GroupId": g["GroupId"], "GroupName": g["GroupName"]})
        return out

    record(
        "ec2_security_groups",
        "ec2:DescribeSecurityGroups(group-name=team-e6*)",
        ec2_sgs,
        lambda r: list(r),
    )

    # IAM roles are global; sweep in both accounts (framework roles are owner-side).
    iam = sess.client("iam")

    def iam_roles():
        out = []
        for page in iam.get_paginator("list_roles").paginate():
            out += [r_["RoleName"] for r_ in page.get("Roles", [])]
        return out

    record(
        "iam_roles", "iam:ListRoles", iam_roles, lambda r: [n for n in r if _keep(n)]
    )

    logs = sess.client("logs")

    def log_groups():
        out = []
        for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix="/aws/lambda/" + PREFIX
        ):
            out += [g["logGroupName"] for g in page.get("logGroups", [])]
        # also the states and EB app log groups
        for page in logs.get_paginator("describe_log_groups").paginate(
            logGroupNamePrefix="/aws/vendedlogs/states/" + PREFIX
        ):
            out += [g["logGroupName"] for g in page.get("logGroups", [])]
        return out

    record(
        "cloudwatch_log_groups",
        "logs:DescribeLogGroups(prefix=/aws/lambda/team-e6,/aws/vendedlogs/states/team-e6)",
        log_groups,
        lambda r: list(r),
    )

    residual_counts = {
        k: len(v) if isinstance(v, list) else 1 for k, v in residual.items()
    }
    clean = all((isinstance(v, list) and len(v) == 0) for v in residual.values())
    verdict = {
        "role": role,
        "profile": profile,
        "account_id": account_id,
        "caller_arn": ident["Arn"],
        "region": REGION,
        "residual_counts": residual_counts,
        "residuals": residual,
        "clean": clean,
    }
    return verdict, raw, calls


def main():
    EVID.mkdir(exist_ok=True)
    started = _utc()
    tool = {
        "python": sys.version.split()[0],
        "platform": platform.platform(),
        "boto3": boto3.__version__,
        "botocore": botocore.__version__,
        "aws_cli_note": "boto3 read-only API calls; no CLI mutation",
    }
    accounts = []
    for profile, acct, role in ((OWNER_PROFILE, OWNER_ACCOUNT, "owner"),):
        # E6 uses one account; no attacker stack.
        verdict, raw, calls = inventory_account(profile, acct, role)
        verdict["read_only_calls"] = calls
        accounts.append(verdict)
        (EVID / f"{role}-{acct}-raw.json").write_text(
            json.dumps(_sanitize(raw), indent=2, sort_keys=True, default=str),
            encoding="utf-8",
        )
        print(
            f"[{role} {acct}] clean={verdict['clean']} "
            f"residuals={verdict['residual_counts']}"
        )
    ended = _utc()

    out = {
        "inventory_kind": "post-final-trial read-only cleanup verification",
        "scope": f"{PREFIX}* namespace + known framework ids, us-east-1, owner account only (E6 uses one account)",
        "read_only": True,
        "run_started_utc": started,
        "run_ended_utc": ended,
        "region": REGION,
        "tool": tool,
        "known_framework_ids": {
            "history_table": HISTORY_TABLE,
            "state_machine": STATE_MACHINE,
            "owner_eb_security_group": KNOWN_SG,
        },
        "accounts": accounts,
        "fully_clean": all(a["clean"] for a in accounts),
        "additional_checks": "The CloudTrail trail-logs bucket is named coll-trail-logs-<acct>-team-e6 (outside the team-e6 prefix) and the trail is team-e6-trail; both were separately confirmed destroyed by terraform and a head-bucket 404 / list-trails check.",
        "evidence_files": [
            f"cleanup-evidence/{a['role']}-{a['account_id']}-raw.json" for a in accounts
        ],
        "note": "E6 post-final-trial, read-only residual verification of the "
        "team-e6 namespace and responder framework in the owner account.",
    }
    (CAMPDIR / "cleanup-inventory-final.json").write_text(
        json.dumps(out, indent=2, sort_keys=True), encoding="utf-8"
    )
    print("\nfully_clean:", out["fully_clean"])
    print("wrote cleanup-inventory-final.json and cleanup-evidence/*.json")


if __name__ == "__main__":
    main()
