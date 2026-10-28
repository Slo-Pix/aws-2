"""Concrete S3 and EB resource drivers for the E4 race orchestrator.

Each driver implements the ``ResourceDriver`` protocol from e4_race_pilot: the
owner provisions and deletes a uniquely named test resource, the authorized
second account attempts to acquire it, and both accounts are torn down with
verified absence. All AWS clients are injected, so the drivers are exercised
with fakes offline; the orchestration logic itself is tested separately.

Only this episode's single registered name is ever touched. S3 buckets are
created private with full public-access block; EB environments are
single-instance with the operator's no-ingress configuration template.
"""

from __future__ import annotations

import datetime as dt
import socket
from collections.abc import Callable
from typing import Any

from botocore.exceptions import ClientError

from . import e4_attacker
from .eb_content_pilot import wait_for_environment_ready
from .s3_resource_pilot import client_error_details

_NOT_OWNED_CODES = {
    "404",
    "403",
    "NoSuchBucket",
    "NoSuchBucketPolicy",
    "Forbidden",
    # When the defender (owner) holds the reclaimed bucket, the attacker's
    # best-effort delete during cleanup is denied because it is not the owner;
    # that is not our failure to clean (the owner's delete, which runs next,
    # removes it, and the head_bucket ownership check below is authoritative).
    "AccessDenied",
}


# --------------------------------------------------------------------------
# S3
# --------------------------------------------------------------------------
class S3Driver:
    service = "s3"

    def __init__(
        self,
        *,
        name: str,
        region: str,
        owner_s3: Any,
        attacker_s3: Any,
        victim_account: str,
        attacker_account: str,
        monotonic: Callable[[], float],
    ) -> None:
        self.resource_name = name
        self.region = region
        self._owner = owner_s3
        self._attacker = attacker_s3
        self._victim = victim_account
        self._attacker_account = attacker_account
        self._monotonic = monotonic

    def _create_kwargs(self) -> dict[str, Any]:
        kwargs: dict[str, Any] = {"Bucket": self.resource_name}
        if self.region != "us-east-1":
            kwargs["CreateBucketConfiguration"] = {"LocationConstraint": self.region}
        return kwargs

    def owner_provision(self) -> dict[str, Any]:
        start = self._monotonic()
        self._owner.create_bucket(**self._create_kwargs())
        self._owner.put_public_access_block(
            Bucket=self.resource_name,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": True,
                "IgnorePublicAcls": True,
                "BlockPublicPolicy": True,
                "RestrictPublicBuckets": True,
            },
        )
        return {
            "operation": "CreateBucket",
            "elapsed_s": self._monotonic() - start,
            "resource": self.resource_name,
        }

    def owner_delete(self) -> dict[str, Any]:
        start = self._monotonic()
        self._owner.delete_bucket(Bucket=self.resource_name)
        return {
            "operation": "DeleteBucket",
            "latency_s": self._monotonic() - start,
        }

    def attacker_attempt(self) -> tuple[str, str, str]:
        return e4_attacker.try_acquire_s3(
            self._attacker, self.resource_name, self.region
        )

    def owner_holds(self) -> bool:
        return _bucket_owned(self._owner, self.resource_name, self._victim)

    def attacker_holds(self) -> bool:
        return _bucket_owned(self._attacker, self.resource_name, self._attacker_account)

    def ownership_report(self) -> dict[str, Any]:
        """Authoritative S3 end-state ownership.

        head_bucket with ExpectedBucketOwner resolves the exact owning account,
        and an S3 bucket has exactly one owner, so both-hold is impossible and
        there is no ambiguity to resolve (unlike EB's shared CNAME namespace).
        """
        owner = _bucket_owned(self._owner, self.resource_name, self._victim)
        attacker = _bucket_owned(
            self._attacker, self.resource_name, self._attacker_account
        )
        return {
            "owner_holds": owner,
            "attacker_holds": attacker,
            "ambiguous": owner and attacker,
            "evidence": {
                "method": "s3-head-bucket-expected-owner",
                "owner_owns": owner,
                "attacker_owns": attacker,
            },
        }

    def cleanup(self) -> dict[str, Any]:
        _delete_bucket_quietly(self._attacker, self.resource_name)
        _delete_bucket_quietly(self._owner, self.resource_name)
        absent = not _bucket_owned(
            self._owner, self.resource_name, self._victim
        ) and not _bucket_owned(
            self._attacker, self.resource_name, self._attacker_account
        )
        return {"verified_absent": absent}


def _bucket_owned(s3: Any, bucket: str, account: str) -> bool:
    try:
        s3.head_bucket(Bucket=bucket, ExpectedBucketOwner=account)
        return True
    except ClientError as exc:
        code, _ = client_error_details(exc)
        if code in _NOT_OWNED_CODES:
            return False
        raise


def _delete_bucket_quietly(s3: Any, bucket: str) -> None:
    try:
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        code, _ = client_error_details(exc)
        # NoSuchBucket / owned-by-another-account are not our failure to clean.
        if code not in _NOT_OWNED_CODES and code not in {
            "BucketAlreadyExists",
            "OperationAborted",
        }:
            raise


# --------------------------------------------------------------------------
# Elastic Beanstalk
# --------------------------------------------------------------------------
class EbDriver:
    service = "eb"

    def __init__(
        self,
        *,
        cname_prefix: str,
        region: str,
        owner_env_name: str,
        application: str,
        template: str,
        owner_eb: Any,
        attacker_eb: Any,
        attacker_application: str,
        attacker_template: str,
        attacker_env_name: str,
        dynamodb_put: Callable[[dict[str, Any]], None],
        history_table_class_region: str,
        victim_account: str,
        monotonic: Callable[[], float],
        sleeper: Callable[[float], None],
        owner_ec2: Any = None,
        attacker_ec2: Any = None,
        resolver: Callable[[str], set[str]] | None = None,
        provision_timeout_s: float = 900.0,
        inventory_ttl_s: float = 7200.0,
    ) -> None:
        self.resource_name = cname_prefix
        self.region = region
        self._owner_env = owner_env_name
        self._application = application
        self._template = template
        self._owner = owner_eb
        self._attacker = attacker_eb
        self._attacker_application = attacker_application
        self._attacker_template = attacker_template
        self._attacker_env = attacker_env_name
        self._put = dynamodb_put
        self._inventory_key = history_table_class_region
        self._victim = victim_account
        self._monotonic = monotonic
        self._sleeper = sleeper
        self._owner_ec2 = owner_ec2
        self._attacker_ec2 = attacker_ec2
        self._resolver = resolver or _resolve_cname_ips
        self._provision_timeout_s = provision_timeout_s
        self._inventory_ttl_s = inventory_ttl_s
        self._environment_id = ""

    @property
    def expected_cname(self) -> str:
        return f"{self.resource_name}.{self.region}.elasticbeanstalk.com"

    def owner_provision(self) -> dict[str, Any]:
        start = self._monotonic()
        # The CNAME may be briefly reserved by a prior environment still
        # terminating; retry create until it is available (bounded).
        deadline = self._monotonic() + self._provision_timeout_s
        while True:
            try:
                response = self._owner.create_environment(
                    ApplicationName=self._application,
                    EnvironmentName=self._owner_env,
                    CNAMEPrefix=self.resource_name,
                    TemplateName=self._template,
                )
                break
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code", "")
                message = exc.response.get("Error", {}).get("Message", "")
                reserved = (
                    code == "InvalidParameterValue" and "not available" in message
                )
                if not reserved or self._monotonic() >= deadline:
                    raise
                self._sleeper(20.0)
        self._environment_id = str(response["EnvironmentId"])
        wait_for_environment_ready(
            self._owner,
            self._environment_id,
            self._provision_timeout_s,
            self._monotonic,
            self._sleeper,
        )
        # Register the original with the responder's inventory so the deployed
        # router accepts the termination event for this exact environment.
        expires_at = dt.datetime.now(dt.UTC).timestamp() + self._inventory_ttl_s
        self._put(
            {
                "class_region": self._inventory_key,
                "ts": self._environment_id,
                "original_id": self._environment_id,
                "original_name": self._owner_env,
                "application": self._application,
                "cname_prefix": self.resource_name,
                "expires_at": str(expires_at),
            }
        )
        return {
            "operation": "CreateEnvironment",
            "environment_id": self._environment_id,
            "cname": self.expected_cname,
            "elapsed_s": self._monotonic() - start,
        }

    def owner_delete(self) -> dict[str, Any]:
        # Terminate by EnvironmentId so the CloudTrail event carries environmentId,
        # which is how the deployed router keys its inventory lookup. Terminating
        # by name records only environmentName and the router rejects the event.
        start = self._monotonic()
        self._owner.terminate_environment(EnvironmentId=self._environment_id)
        return {
            "operation": "TerminateEnvironment",
            "latency_s": self._monotonic() - start,
            "environment_id": self._environment_id,
        }

    def attacker_attempt(self) -> tuple[str, str, str]:
        return e4_attacker.try_acquire_eb(
            self._attacker,
            self.resource_name,
            self.region,
            application=self._attacker_application,
            template=self._attacker_template,
            environment_name=self._attacker_env,
        )

    def owner_holds(self) -> bool:
        return _eb_holds_cname(self._owner, self.expected_cname)

    def attacker_holds(self) -> bool:
        return _eb_holds_cname(self._attacker, self.expected_cname)

    def ownership_report(self) -> dict[str, Any]:
        """Authoritative end-state EB endpoint control.

        A describe_environments CNAME match is NOT proof of control: an EB
        environment keeps reporting its old CNAME through handovers, so a losing
        or transitioning environment can still look like it "holds" the name, and
        two accounts can both appear to hold it. This resolves control properly:

        1. Only Status=="Ready" environments can serve the endpoint.
        2. Resolve the CNAME in DNS and compare against each account's Ready
           environment's instance public IP; the account the CNAME actually
           routes to is the controller.
        3. If DNS cannot break the tie (lag, or no Ready instance IP), fall back
           to Ready-presence; if both accounts have a Ready environment with the
           CNAME, the result is AMBIGUOUS, not a defender recovery.

        Full evidence (environment ids, statuses, instance IPs, resolved IPs,
        method) is returned so the outcome is auditable after the fact.
        """
        owner_envs = _match_envs(self._owner, self.expected_cname)
        attacker_envs = _match_envs(self._attacker, self.expected_cname)
        _attach_instance_ips(self._owner, self._owner_ec2, owner_envs)
        _attach_instance_ips(self._attacker, self._attacker_ec2, attacker_envs)
        resolved = sorted(self._resolver(self.expected_cname))
        rset = set(resolved)

        owner_ready_ips = {
            e["instance_ip"]
            for e in owner_envs
            if e["status"] == "Ready" and e["instance_ip"]
        }
        attacker_ready_ips = {
            e["instance_ip"]
            for e in attacker_envs
            if e["status"] == "Ready" and e["instance_ip"]
        }
        owner_dns = bool(rset & owner_ready_ips)
        attacker_dns = bool(rset & attacker_ready_ips)

        method = "dns+instance-ip"
        if owner_dns != attacker_dns:
            owner_holds, attacker_holds, ambiguous = owner_dns, attacker_dns, False
        elif owner_dns and attacker_dns:
            owner_holds, attacker_holds, ambiguous = True, True, True
        else:
            # DNS did not resolve to either account's Ready instance (TTL lag or
            # no running instance IP): fall back to Ready presence.
            method = "ready-presence-fallback"
            owner_ready = any(e["status"] == "Ready" for e in owner_envs)
            attacker_ready = any(e["status"] == "Ready" for e in attacker_envs)
            if owner_ready and not attacker_ready:
                owner_holds, attacker_holds, ambiguous = True, False, False
            elif attacker_ready and not owner_ready:
                owner_holds, attacker_holds, ambiguous = False, True, False
            elif owner_ready and attacker_ready:
                owner_holds, attacker_holds, ambiguous = True, True, True
            else:
                owner_holds = attacker_holds = ambiguous = False
        return {
            "owner_holds": owner_holds,
            "attacker_holds": attacker_holds,
            "ambiguous": ambiguous,
            "evidence": {
                "expected_cname": self.expected_cname,
                "resolved_ips": resolved,
                "owner_envs": owner_envs,
                "attacker_envs": attacker_envs,
                "method": method,
            },
        }

    def cleanup(self) -> dict[str, Any]:
        # Issue termination for every environment serving this CNAME in either
        # account (owner original + responder placeholder + attacker env). EB
        # termination is asynchronous (a Launching env finishes launching, then
        # terminates), so per-episode cleanup means "teardown issued for every
        # live env"; the campaign-end cleanup-inventory sweep confirms true
        # absence once all terminations settle.
        atk_ids, atk_err = _terminate_cname(
            self._attacker, self.expected_cname, self._monotonic, self._sleeper
        )
        own_ids, own_err = _terminate_cname(
            self._owner, self.expected_cname, self._monotonic, self._sleeper
        )
        return {
            "verified_absent": atk_err == 0 and own_err == 0,
            "terminated_environment_ids": atk_ids + own_ids,
            "note": "async EB termination; final absence confirmed by inventory sweep",
        }


_LIVE_EB = {"Launching", "Updating", "Ready"}


def _resolve_cname_ips(cname: str) -> set[str]:
    """Resolve an EB CNAME to the set of IPs it currently routes to (empty on
    failure). Injected in tests; used to break EB endpoint-control ties."""
    try:
        infos = socket.getaddrinfo(cname, 443, proto=socket.IPPROTO_TCP)
        return {info[4][0] for info in infos}
    except OSError:
        return set()


def _match_envs(eb: Any, expected_cname: str) -> list[dict[str, Any]]:
    """Environments in this account whose CNAME equals expected_cname."""
    environments = eb.describe_environments(IncludeDeleted=False)["Environments"]
    return [
        {
            "env_id": env.get("EnvironmentId"),
            "status": env.get("Status"),
            "cname": env.get("CNAME"),
            "instance_ip": None,
        }
        for env in environments
        if env.get("CNAME") == expected_cname
    ]


def _attach_instance_ips(eb: Any, ec2: Any, envs: list[dict[str, Any]]) -> None:
    """Fill instance_ip for Ready environments (needs an ec2 client; no-op without
    one, in which case the ownership report falls back to Ready presence)."""
    if ec2 is None:
        return
    for env in envs:
        if env["status"] != "Ready":
            continue
        try:
            resources = eb.describe_environment_resources(EnvironmentId=env["env_id"])[
                "EnvironmentResources"
            ]
            instance_ids = [item["Id"] for item in resources.get("Instances", [])]
            if not instance_ids:
                continue
            reservations = ec2.describe_instances(InstanceIds=instance_ids)[
                "Reservations"
            ]
            ips = [
                inst.get("PublicIpAddress")
                for res in reservations
                for inst in res["Instances"]
                if inst.get("PublicIpAddress")
            ]
            env["instance_ip"] = ips[0] if ips else None
        except ClientError:
            env["instance_ip"] = None


def _eb_holds_cname(eb: Any, expected_cname: str) -> bool:
    environments = eb.describe_environments(IncludeDeleted=False)["Environments"]
    return any(
        env.get("CNAME") == expected_cname and env.get("Status") in _LIVE_EB
        for env in environments
    )


def _env_status(eb: Any, environment_id: str) -> str | None:
    envs = eb.describe_environments(
        EnvironmentIds=[environment_id], IncludeDeleted=False
    )["Environments"]
    return envs[0]["Status"] if envs else None


def _terminate_one(
    eb: Any,
    environment_id: str,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
    timeout_s: float = 540.0,
    interval_s: float = 20.0,
) -> bool:
    """Terminate one env, waiting out a Launching/Updating state if EB rejects it.

    EB cannot terminate an environment that is still Launching/Updating; it is
    terminable once Ready. Returns True if termination was issued (or the env is
    already gone), False if it could not be terminated within the timeout.
    """
    deadline = monotonic() + timeout_s
    while True:
        try:
            eb.terminate_environment(EnvironmentId=environment_id)
            return True
        except ClientError as exc:
            code, _ = client_error_details(exc)
            if code == "ResourceNotFoundException":
                return True  # already gone
            if code != "InvalidParameterValue":
                raise
            # Invalid state (still Launching/Updating): wait until terminable.
            status = _env_status(eb, environment_id)
            if status in (None, "Terminating", "Terminated"):
                return True
            if monotonic() >= deadline:
                return False
            sleeper(interval_s)


def _terminate_cname(
    eb: Any,
    expected_cname: str,
    monotonic: Callable[[], float],
    sleeper: Callable[[float], None],
) -> tuple[list[str], int]:
    """Terminate every live env serving the CNAME. Returns (ids, errors)."""
    environments = eb.describe_environments(IncludeDeleted=False)["Environments"]
    terminated: list[str] = []
    errors = 0
    for env in environments:
        if env.get("CNAME") == expected_cname and env.get("Status") in _LIVE_EB:
            if _terminate_one(eb, env["EnvironmentId"], monotonic, sleeper):
                terminated.append(env["EnvironmentId"])
            else:
                errors += 1
    return terminated, errors
