"""Idempotently create the Elastic Beanstalk roles E3 needs in one account.

Elastic Beanstalk environments require an EC2 instance profile and a service
role. Fresh accounts have neither, and the AWS CLI/SDK (unlike the console) does
not create them automatically. This module creates exactly:

* ``aws-elasticbeanstalk-ec2-role`` instance profile (EC2 trust) with the
  ``AWSElasticBeanstalkWebTier`` managed policy; and
* ``aws-elasticbeanstalk-service-role`` (Elastic Beanstalk trust) with the
  enhanced-health and managed-updates service policies.

It is safe to re-run: every create tolerates ``EntityAlreadyExists``. It never
attaches broad administrator policies. Run it once per account before the first
environment is provisioned.
"""

from __future__ import annotations

import argparse
import json
from typing import Any

from botocore.exceptions import ClientError

EC2_ROLE = "aws-elasticbeanstalk-ec2-role"
SERVICE_ROLE = "aws-elasticbeanstalk-service-role"

_EC2_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "ec2.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_EB_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "elasticbeanstalk.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}

_EC2_POLICIES = ["arn:aws:iam::aws:policy/AWSElasticBeanstalkWebTier"]
_SERVICE_POLICIES = [
    "arn:aws:iam::aws:policy/service-role/AWSElasticBeanstalkEnhancedHealth",
    "arn:aws:iam::aws:policy/AWSElasticBeanstalkManagedUpdatesCustomerRolePolicy",
]


def _exists(error: ClientError) -> bool:
    return str(error.response.get("Error", {}).get("Code")) == "EntityAlreadyExists"


def ensure_role(iam: Any, name: str, trust: dict, policy_arns: list[str]) -> list[str]:
    actions: list[str] = []
    try:
        iam.create_role(
            RoleName=name,
            AssumeRolePolicyDocument=json.dumps(trust),
            Description="E3 subdomain-takeover research (least-privilege EB role)",
        )
        actions.append(f"created role {name}")
    except ClientError as error:
        if not _exists(error):
            raise
        actions.append(f"role {name} already present")
    for arn in policy_arns:
        iam.attach_role_policy(RoleName=name, PolicyArn=arn)
        actions.append(f"attached {arn.split('/')[-1]} to {name}")
    return actions


def ensure_instance_profile(iam: Any, profile: str, role: str) -> list[str]:
    actions: list[str] = []
    try:
        iam.create_instance_profile(InstanceProfileName=profile)
        actions.append(f"created instance profile {profile}")
    except ClientError as error:
        if not _exists(error):
            raise
        actions.append(f"instance profile {profile} already present")
    try:
        iam.add_role_to_instance_profile(InstanceProfileName=profile, RoleName=role)
        actions.append(f"added role {role} to instance profile {profile}")
    except ClientError as error:
        code = str(error.response.get("Error", {}).get("Code"))
        if code not in ("LimitExceeded", "EntityAlreadyExists"):
            raise
        actions.append(f"role already in instance profile {profile}")
    return actions


def ensure_service_linked_role(iam: Any) -> list[str]:
    try:
        iam.create_service_linked_role(AWSServiceName="elasticbeanstalk.amazonaws.com")
        return ["created service-linked role for elasticbeanstalk.amazonaws.com"]
    except ClientError as error:
        code = str(error.response.get("Error", {}).get("Code"))
        if code in ("InvalidInput", "EntityAlreadyExists"):
            return ["service-linked role already present"]
        # Not fatal: an explicit service role is also configured on the environment.
        return [f"service-linked role not created ({code})"]


def ensure_all(iam: Any) -> list[str]:
    actions = ensure_role(iam, EC2_ROLE, _EC2_TRUST, _EC2_POLICIES)
    actions += ensure_instance_profile(iam, EC2_ROLE, EC2_ROLE)
    actions += ensure_role(iam, SERVICE_ROLE, _EB_TRUST, _SERVICE_POLICIES)
    actions += ensure_service_linked_role(iam)
    return actions


def main() -> int:
    import boto3

    p = argparse.ArgumentParser(
        description="Create E3 Elastic Beanstalk roles in one account"
    )
    p.add_argument("--profile", required=True)
    p.add_argument(
        "--expected-account",
        required=True,
        help="abort if the profile is not this account",
    )
    p.add_argument("--execute", action="store_true")
    args = p.parse_args()

    session = boto3.Session(profile_name=args.profile)
    account = str(session.client("sts").get_caller_identity()["Account"])
    if account != args.expected_account:
        raise SystemExit(
            f"profile {args.profile} is {account}, expected {args.expected_account}"
        )
    print(f"profile {args.profile} -> account {account}")
    if not args.execute:
        print(
            "Dry run. Would ensure EB instance profile and service role. "
            "Re-run with --execute."
        )
        return 0
    for line in ensure_all(session.client("iam")):
        print(f"  {line}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
