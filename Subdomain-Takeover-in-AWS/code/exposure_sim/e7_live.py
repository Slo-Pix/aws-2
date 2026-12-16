"""E7 live wiring: real AWS clients, marker-serving drivers, and the CLI.

Everything here only builds the injected dependencies that ``e7_pilot.run_trial``
expects, so the control flow itself stays offline-tested. Nothing runs against
AWS unless ``--execute`` is passed; the default is a dry-run plan.
"""

from __future__ import annotations

import argparse
import base64
import json
import secrets
import time
import urllib.request
from pathlib import Path
from typing import Any

from botocore.exceptions import ClientError

from . import e4_attacker, e7_campaign, e7_probe
from .e3_bundle import build_bundle
from .e4_drivers import S3Driver, _terminate_cname
from .e7_pilot import TrialConfig, run_trial
from .eb_content_pilot import (
    EbContentPilotConfig,
    MarkerSpec,
    ensure_application,
    instance_security_groups,
    pick_python_stack,
    upload_bundle_and_version,
    wait_for_environment_ready,
)
from .eb_content_pilot import create_environment as eb_create_environment
from .s3_cname_pilot import AWS_RETRY_CONFIG, configure_website

MARKER_KEY = "e7-marker"
DOMAIN = "example-testbed.tld"


class E7S3Driver(S3Driver):
    """S3 driver that empties marker objects so buckets can actually be deleted."""

    def _empty(self, s3: Any) -> None:
        for key in ("index.html", MARKER_KEY):
            try:
                s3.delete_object(Bucket=self.resource_name, Key=key)
            except ClientError:
                pass  # absent, or held by the other account

    def owner_provision(self) -> dict[str, Any]:
        """Retry ``CreateBucket`` on a transient same-name conflict.

        S3 keeps a name-state lock after a bucket is deleted and immediately
        re-created/deleted again (as repeated canary attempts reusing the
        campaign's fixed canary names do); AWS reports this as
        ``OperationAborted: A conflicting conditional operation is currently
        in progress``. E6/E7 calibration already found cross-account S3 name
        release can take on the order of an hour, so this polls at the same
        60 s cadence used for the attacker's own acquisition attempts, up to
        a matching ~65-minute bound -- not a short backoff. This is not a
        name-ownership conflict (that is
        ``BucketAlreadyExists``/``BucketAlreadyOwnedByYou``), so retrying only
        this specific error code is safe and does not weaken the ownership
        probe.
        """
        deadline = self._monotonic() + 3900.0
        while True:
            try:
                return super().owner_provision()
            except ClientError as error:
                code = error.response.get("Error", {}).get("Code", "")
                if code != "OperationAborted" or self._monotonic() >= deadline:
                    raise
                time.sleep(60.0)

    def owner_delete(self) -> dict[str, Any]:
        self._empty(self._owner)
        return super().owner_delete()

    def cleanup(self) -> dict[str, Any]:
        self._empty(self._attacker)
        self._empty(self._owner)
        return super().cleanup()


class E7EbDriver:
    """Marker-serving single-instance EB environments for owner and second account."""

    service = "eb"

    def __init__(
        self,
        *,
        config: TrialConfig,
        owner_eb: Any,
        attacker_eb: Any,
        owner_ec2: Any,
        attacker_ec2: Any,
        owner_s3: Any,
        attacker_s3: Any,
        owner_body: bytes,
        attacker_body: bytes,
        probe_cidr: str,
        monotonic: Any,
        sleeper: Any,
    ) -> None:
        self.config = config
        self.resource_name = config.resource_name
        self._owner_eb, self._attacker_eb = owner_eb, attacker_eb
        self._owner_ec2, self._attacker_ec2 = owner_ec2, attacker_ec2
        self._owner_s3, self._attacker_s3 = owner_s3, attacker_s3
        self._owner_marker = MarkerSpec(MARKER_KEY, owner_body.decode())
        self._attacker_marker = MarkerSpec(MARKER_KEY, attacker_body.decode())
        self._probe_cidr = probe_cidr
        self._monotonic, self._sleeper = monotonic, sleeper
        self._bundle = build_bundle()
        self._generation = 0
        self._attacker_env_id = ""
        self._owner_env_name = ""
        self._pilot_cfg = EbContentPilotConfig(
            trial_id=config.trial_id,
            hostname=config.hostname,
            cname_prefix=config.resource_name,
            hosted_zone_id=config.zone_id,
            domain=DOMAIN,
            probe_cidr=probe_cidr,
            region=config.region,
        )
        nonce = secrets.token_hex(2)  # app names stay reserved while pending deletion
        self._owner_app = f"e7-own-{config.trial_id}-{nonce}"[:100]
        self._attacker_app = f"e7-atk-{config.trial_id}-{nonce}"[:100]

    @property
    def expected_cname(self) -> str:
        return f"{self.resource_name}.{self.config.region}.elasticbeanstalk.com"

    def _release_timeout(self) -> float:
        return 1200.0

    def owner_provision(self) -> dict[str, Any]:
        """(Re)create the owner environment; waits out the name release if needed."""
        self._generation += 1
        start = self._monotonic()
        ensure_application(self._owner_eb, self._owner_app)
        version, _, _ = upload_bundle_and_version(
            self._owner_eb,
            self._owner_s3,
            self._owner_app,
            f"{self.config.trial_id}-g{self._generation}",
            self._bundle,
        )
        stack = pick_python_stack(self._owner_eb)
        self._owner_env_name = f"o{self._generation}-{self.config.trial_id}"[:40]
        deadline = start + self._release_timeout()
        while True:
            try:
                env_id, _ = eb_create_environment(
                    self._owner_eb,
                    self._owner_app,
                    self._owner_env_name,
                    version,
                    stack,
                    self._pilot_cfg,
                    self._owner_marker,
                )
                break
            except ClientError as error:
                message = error.response.get("Error", {}).get("Message", "")
                if "not available" in message and self._monotonic() < deadline:
                    self._sleeper(20.0)
                    continue
                raise
        wait_for_environment_ready(
            self._owner_eb, env_id, 1200.0, self._monotonic, self._sleeper
        )
        groups = instance_security_groups(self._owner_ec2, env_id, self._owner_eb)
        _assert_http_only(self._owner_ec2, groups)
        return {
            "operation": "CreateEnvironment",
            "environment_id": env_id,
            "cname": self.expected_cname,
            "elapsed_s": self._monotonic() - start,
        }

    def owner_delete(self) -> dict[str, Any]:
        start = self._monotonic()
        self._owner_eb.terminate_environment(EnvironmentName=self._owner_env_name)
        return {
            "operation": "TerminateEnvironment",
            "latency_s": self._monotonic() - start,
        }

    def attacker_attempt(self) -> tuple[str, str, str]:
        eb = self._attacker_eb
        if not eb.check_dns_availability(CNAMEPrefix=self.resource_name)["Available"]:
            return e4_attacker.NOT_YET, "CNAMENotAvailable", ""
        ensure_application(eb, self._attacker_app)
        version, _, _ = upload_bundle_and_version(
            eb,
            self._attacker_s3,
            self._attacker_app,
            self.config.trial_id,
            self._bundle,
        )
        try:
            env_id, _ = eb_create_environment(
                eb,
                self._attacker_app,
                f"a-{self.config.trial_id}"[:40],
                version,
                pick_python_stack(eb),
                self._pilot_cfg,
                self._attacker_marker,
            )
        except ClientError as error:
            if "not available" in error.response.get("Error", {}).get("Message", ""):
                return e4_attacker.NOT_YET, "CNAMENotAvailable", ""
            raise
        self._attacker_env_id = env_id
        return e4_attacker.ACQUIRED, "", env_id

    def finish_attacker(self) -> None:
        """Make the second account's environment Ready and probe-reachable."""
        wait_for_environment_ready(
            self._attacker_eb,
            self._attacker_env_id,
            1200.0,
            self._monotonic,
            self._sleeper,
        )
        groups = instance_security_groups(
            self._attacker_ec2, self._attacker_env_id, self._attacker_eb
        )
        _assert_http_only(self._attacker_ec2, groups)

    def cleanup(self) -> dict[str, Any]:
        errors = 0
        terminated: list[str] = []
        for eb in (self._attacker_eb, self._owner_eb):
            ids, failed = _terminate_cname(
                eb, self.expected_cname, self._monotonic, self._sleeper
            )
            terminated += ids
            errors += failed
        for eb, app in (
            (self._attacker_eb, self._attacker_app),
            (self._owner_eb, self._owner_app),
        ):
            try:
                eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
            except ClientError as error:
                if error.response.get("Error", {}).get("Code") not in {
                    "ResourceNotFoundException",
                    "InvalidParameterValue",
                }:
                    errors += 1
        return {"verified_absent": errors == 0, "terminated": terminated}


def _assert_http_only(ec2: Any, groups: list[str]) -> None:
    """Fail closed unless the instance groups expose tcp/80 and nothing else.

    The inert marker must be fetchable from the in-AWS prober (the operator
    network filter blocks all plain HTTP for the test domain), so port 80 is
    open to the internet for the few minutes each environment lives; any other
    inbound exposure aborts the trial.
    """
    if not groups:
        raise RuntimeError("no instance security groups found")
    for group in ec2.describe_security_groups(GroupIds=groups)["SecurityGroups"]:
        for perm in group.get("IpPermissions", []):
            if (
                perm.get("IpProtocol") != "tcp"
                or perm.get("FromPort") != 80
                or perm.get("ToPort") != 80
            ):
                raise RuntimeError(
                    f"unexpected inbound rule on {group['GroupId']}: {perm}"
                )


def make_fetchers(lambda_client: Any, prober_name: str) -> tuple[Any, Any]:
    """HTTP GET helpers: every request goes through the in-AWS prober.

    The operator network's web filter redirects all plain HTTP whose Host header
    is in the test domain to a block page, so marker content is fetched from
    inside AWS, against the address the harness resolved over DoH.
    """

    def get(ip: str, host: str, path: str) -> tuple[int, bytes]:
        response = lambda_client.invoke(
            FunctionName=prober_name,
            Payload=json.dumps({"ip": ip, "host": host, "path": path}).encode(),
        )
        out = json.loads(response["Payload"].read())
        if "error" in out:
            raise OSError(out["error"])
        return int(out["status"]), base64.b64decode(out["body_b64"])

    def fetch(hostname: str, path: str) -> bytes:
        answer = e7_probe.doh_query(hostname, e7_probe.DOH_RESOLVERS["google"])
        if not answer.get("ips"):
            raise OSError(f"no public DNS answer for {hostname}")
        status, body = get(answer["ips"][0], hostname, path)
        if status != 200:
            raise OSError(f"HTTP {status}")
        return body

    return get, fetch


def build_deps(
    boto: Any,
    *,
    victim_profile: str,
    attacker_profile: str,
    region: str,
    table_name: str,
    probe_cidr: str,
    monotonic: Any,
    sleeper: Any,
    prober_name: str = "team-e7-prober",
) -> dict[str, Any]:
    victim = boto.Session(profile_name=victim_profile)
    attacker = boto.Session(profile_name=attacker_profile)

    def client(session: Any, name: str, **kw: Any) -> Any:
        return session.client(name, config=AWS_RETRY_CONFIG, **kw)

    deps: dict[str, Any] = {
        "owner_s3": client(victim, "s3", region_name=region),
        "attacker_s3": client(attacker, "s3", region_name=region),
        "route53": client(victim, "route53"),
        "events": client(victim, "events", region_name=region),
        "e7_table": victim.resource("dynamodb", region_name=region).Table(table_name),
        "monotonic": monotonic,
        "sleeper": sleeper,
        "now_epoch": time.time,
        "dns_query": e7_probe.doh_query,
    }
    deps["dns_fetch"], deps["http_fetch"] = make_fetchers(
        client(victim, "lambda", region_name=region), prober_name
    )
    owner_eb = client(victim, "elasticbeanstalk", region_name=region)
    attacker_eb = client(attacker, "elasticbeanstalk", region_name=region)
    owner_ec2 = client(victim, "ec2", region_name=region)
    attacker_ec2 = client(attacker, "ec2", region_name=region)

    def make_driver(config: TrialConfig, **kw: Any) -> Any:
        if config.service == "s3":
            return E7S3Driver(
                name=config.resource_name,
                region=config.region,
                owner_s3=deps["owner_s3"],
                attacker_s3=deps["attacker_s3"],
                victim_account=config.victim_account_id,
                attacker_account=config.attacker_account_id,
                monotonic=monotonic,
            )
        return E7EbDriver(
            config=config,
            owner_eb=owner_eb,
            attacker_eb=attacker_eb,
            owner_ec2=owner_ec2,
            attacker_ec2=attacker_ec2,
            owner_s3=deps["owner_s3"],
            attacker_s3=deps["attacker_s3"],
            owner_body=kw["owner_body"],
            attacker_body=kw["attacker_body"],
            probe_cidr=probe_cidr,
            monotonic=monotonic,
            sleeper=sleeper,
        )

    def put_marker(s3: Any, bucket: str, body: bytes) -> None:
        configure_website(s3, bucket, body)
        s3.put_object(
            Bucket=bucket, Key=MARKER_KEY, Body=body, ContentType="text/plain"
        )

    def configure_owner(driver: Any, cfg: TrialConfig, body: bytes, _path: str) -> None:
        if cfg.service == "s3":
            put_marker(deps["owner_s3"], cfg.hostname, body)

    def configure_attacker(
        driver: Any, cfg: TrialConfig, body: bytes, _path: str
    ) -> None:
        if cfg.service == "s3":
            put_marker(deps["attacker_s3"], cfg.hostname, body)
        else:
            driver.finish_attacker()

    deps.update(
        make_driver=make_driver,
        configure_owner_marker=configure_owner,
        configure_attacker_marker=configure_attacker,
    )
    return deps


def detect_probe_cidr() -> str:
    with urllib.request.urlopen("https://checkip.amazonaws.com", timeout=15) as resp:
        return resp.read().decode().strip() + "/32"


def verify_identities(boto: Any, args: argparse.Namespace) -> None:
    for profile, expected in (
        (args.victim_profile, args.victim_account),
        (args.attacker_profile, args.attacker_account),
    ):
        actual = (
            boto.Session(profile_name=profile)
            .client("sts")
            .get_caller_identity()["Account"]
        )
        if actual != expected:
            raise RuntimeError(f"{profile} is {actual}, expected {expected}")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--campaign", required=True)
    p.add_argument("--results-root", type=Path, required=True)
    p.add_argument("--subtree", required=True)
    p.add_argument("--zone-id", required=True)
    p.add_argument("--victim-profile", default="e3-owner")
    p.add_argument("--attacker-profile", default="e3-second")
    p.add_argument("--victim-account", required=True)
    p.add_argument("--attacker-account", required=True)
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--table", default="team-e7-state")
    p.add_argument("--sweep-rule", default="team-e7-sweep")
    p.add_argument(
        "--stage", choices=["plan", "canary", "all", "report"], default="plan"
    )
    p.add_argument("--service", choices=["s3", "eb"], default=None)
    p.add_argument(
        "--cell",
        action="append",
        default=None,
        help="restrict to a cell tag, e.g. s3-benign-control-event (repeatable)",
    )
    p.add_argument("--budget-usd", type=float, default=25.0)
    p.add_argument("--runtime-cap-hours", type=float, default=12.0)
    p.add_argument("--execute", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    import boto3

    args = parser().parse_args(argv)
    config = e7_campaign.CampaignConfig(
        campaign=args.campaign,
        results_root=args.results_root,
        subtree=args.subtree,
        zone_id=args.zone_id,
        region=args.region,
        victim_account_id=args.victim_account,
        attacker_account_id=args.attacker_account,
        victim_profile=args.victim_profile,
        attacker_profile=args.attacker_profile,
        budget_ceiling_usd=args.budget_usd,
        runtime_cap_s=args.runtime_cap_hours * 3600,
    )
    plan = e7_campaign.build_plan(config)
    if args.stage == "report":
        results = e7_campaign.load_summaries(config.raw_dir, config.sustain_rounds)
        summary = e7_campaign.write_campaign_artifacts(config, results)
        print(json.dumps({"trials": len(results), "cells": list(summary["cells"])}))
        return 0
    print(json.dumps({"planned_trials": len(plan), "stage": args.stage}, indent=2))
    if args.stage == "plan" or not args.execute:
        print("Dry run only. Re-run with --stage canary|all --execute.")
        return 0

    verify_identities(boto3, args)
    probe_cidr = detect_probe_cidr()
    deps = build_deps(
        boto3,
        victim_profile=args.victim_profile,
        attacker_profile=args.attacker_profile,
        region=args.region,
        table_name=args.table,
        probe_cidr=probe_cidr,
        monotonic=time.monotonic,
        sleeper=time.sleep,
    )
    # The sweep schedule is held enabled by Terraform for the whole campaign (several
    # concurrent processes share it; only armed registrations are ever evaluated).
    results = e7_campaign.run_campaign(
        config,
        runner=lambda spec, raw: run_trial(spec, deps, raw),
        identity_check=lambda _c: verify_identities(boto3, args),
        canary_only=args.stage == "canary",
        only_service=args.service,
        only_cells=set(args.cell) if args.cell else None,
        s3_takeover_parallelism=20,
    )
    # Rebuild from per-trial summaries so concurrent invocations never overwrite
    # each other's rows.
    e7_campaign.write_campaign_artifacts(
        config, e7_campaign.load_summaries(config.raw_dir, config.sustain_rounds)
    )
    print(json.dumps({"completed": len(results)}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
