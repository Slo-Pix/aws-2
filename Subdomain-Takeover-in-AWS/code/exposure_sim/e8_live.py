# ruff: noqa: E501
"""E8 campaign driver: plan, canary gate, trials, reports, inventory, CLI.

Frozen matrix (see the campaign's protocol.md): 15 confirmatory namespace
deletion / cross-account recreation trials and 3 website feasibility checks,
each family gated by one canary run under the FINAL configuration. A canary only
gates if its own config/code fingerprints equal the current run's, it passed
every acceptance condition, and nothing else (a stale, failed or differently
configured canary is never silently reused; move it aside as superseded).
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import io
import json
import subprocess
import threading
import time
import zipfile
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from . import e7_probe
from .e8_namespace import (
    ACQUIRED,
    NS_ACCOUNT_REGIONAL,
    REGION,
    REJECTED_CONTROL_VALIDATED,
    REJECTED_DOCUMENTED,
    VALID_NS_STATUSES,
    NsTrialConfig,
    Registry,
    WebConfig,
    code_fingerprint,
    config_fingerprint,
    run_namespace_trial,
    run_website_check,
    verify_identities,
)
from .s3_resource_pilot import utc_now

NS_TRIALS = 15
WEB_TRIALS = 3
NS_CANARY = "canary-ns"
WEB_CANARY = "canary-web"
HERE = Path(__file__).parent
CODE_FILES = [HERE / "e8_namespace.py", HERE / "e8_live.py"]


@dataclass(frozen=True)
class E8Config:
    campaign: str
    results_root: Path
    subtree: str
    zone_id: str
    owner_account: str
    second_account: str
    region: str = REGION
    owner_profile: str = "e3-owner"
    second_profile: str = "e3-second"
    namespace_mode: str = NS_ACCOUNT_REGIONAL
    horizon_s: float = 600.0
    interval_s: float = 60.0
    web_poll_interval_s: float = 10.0
    web_poll_horizon_s: float = 900.0
    parallelism: int = 5
    budget_ceiling_usd: float = 5.0
    per_trial_cost_usd: float = 0.01
    runtime_cap_s: float = 4 * 3600.0
    canary_attempt: int = 1

    @property
    def campaign_dir(self) -> Path:
        return self.results_root / self.campaign

    @property
    def raw_dir(self) -> Path:
        return self.campaign_dir / "raw"

    @property
    def nonce(self) -> str:
        return hashlib.sha256(self.campaign.encode()).hexdigest()[:6]

    def frozen(self) -> dict[str, Any]:
        """Everything a canary and its cell must agree on."""
        d = asdict(self)
        for transient in ("results_root", "canary_attempt", "parallelism"):
            d.pop(transient)
        return d


def fingerprints(config: E8Config) -> tuple[str, str]:
    return config_fingerprint(config.frozen()), code_fingerprint(CODE_FILES)


def build_plan(config: E8Config) -> list[tuple[str, str]]:
    """(family, trial_id): canaries first, then confirmatory."""
    plan = [("ns", NS_CANARY), ("web", WEB_CANARY)]
    plan += [("ns", f"ns-{i:03d}") for i in range(1, NS_TRIALS + 1)]
    plan += [("web", f"web-{i:03d}") for i in range(1, WEB_TRIALS + 1)]
    return plan


def _prefix(config: E8Config, family: str, trial_id: str) -> str:
    if trial_id == NS_CANARY:
        tag = f"cn{config.canary_attempt}"
    elif trial_id == WEB_CANARY:
        tag = f"cw{config.canary_attempt}"
    else:
        tag = f"{'n' if family == 'ns' else 'w'}{trial_id.split('-')[-1]}"
    stem = "e8" if family == "ns" else "e8-w"
    return f"{stem}-{tag}-{config.nonce}"


def ns_trial_config(config: E8Config, trial_id: str) -> NsTrialConfig:
    cfg_fp, code_fp = fingerprints(config)
    return NsTrialConfig(
        trial_id=trial_id,
        prefix=_prefix(config, "ns", trial_id),
        owner_account=config.owner_account,
        second_account=config.second_account,
        region=config.region,
        horizon_s=config.horizon_s,
        interval_s=config.interval_s,
        namespace_mode=config.namespace_mode,
        config_fingerprint=cfg_fp,
        code_fingerprint=code_fp,
    )


def web_trial_config(config: E8Config, trial_id: str) -> WebConfig:
    cfg_fp, code_fp = fingerprints(config)
    return WebConfig(
        trial_id=trial_id,
        prefix=_prefix(config, "web", trial_id),
        owner_account=config.owner_account,
        zone_id=config.zone_id,
        subtree=config.subtree,
        region=config.region,
        poll_interval_s=config.web_poll_interval_s,
        poll_horizon_s=config.web_poll_horizon_s,
        config_fingerprint=cfg_fp,
        code_fingerprint=code_fp,
    )


# ---- canary gating -------------------------------------------------------


def canary_failures(
    family: str, summary: dict[str, Any], cfg_fp: str, code_fp: str
) -> list[str]:
    """Reasons a canary cannot gate its family (empty = passes)."""
    failures: list[str] = []
    if summary.get("config_fingerprint") != cfg_fp:
        failures.append("config fingerprint differs from the current run")
    if summary.get("code_fingerprint") != code_fp:
        failures.append("code fingerprint differs from the current run")
    if summary.get("cleanup_status") != "complete":
        failures.append(f"cleanup_status={summary.get('cleanup_status')}")
    if summary.get("error_count"):
        failures.append(f"error_count={summary.get('error_count')}")
    if family == "ns":
        if summary.get("namespace_mode") != NS_ACCOUNT_REGIONAL:
            failures.append("not the account-regional namespace mode")
        if summary.get("status") not in (
            REJECTED_DOCUMENTED,
            REJECTED_CONTROL_VALIDATED,
        ):
            failures.append(f"status={summary.get('status')}")
        for key in (
            "owner_create_ok",
            "owner_verified",
            "deleted_verified",
            "control_start_ok",
            "control_end_ok",
            "owner_recreate_ok",
        ):
            if summary.get(key) is not True:
                failures.append(f"{key}={summary.get(key)}")
        if (summary.get("rounds") or 0) < 2:
            failures.append("fewer than 2 observation rounds")
    else:
        if summary.get("status") != "valid":
            failures.append(f"status={summary.get('status')}")
        for key in ("config_accepted", "control_config_accepted"):
            if summary.get(key) is not True:
                failures.append(f"{key}={summary.get(key)}")
        if summary.get("control_custom_outcome") != "served":
            failures.append("positive hostname-routing control was not served")
    return failures


def _log(config: E8Config, message: str) -> None:
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    with (config.campaign_dir / "campaign.log").open("a", encoding="utf-8") as stream:
        stream.write(f"{utc_now()} {message}\n")


def run_campaign(
    config: E8Config,
    *,
    runners: dict[str, Callable[[str], dict[str, Any]]],
    identity_check: Callable[[], None] = lambda: None,
    monotonic: Callable[[], float] = time.monotonic,
    canary_only: bool = False,
) -> dict[str, dict[str, Any]]:
    """Run (or safely reuse) canaries, then the confirmatory trials.

    ``runners[family](trial_id)`` runs one trial and returns its summary dict.
    A completed trial is reused only if it carries the current fingerprints; a
    reused or fresh canary that fails its gate stops that family's confirmatory
    trials (logged with reasons). Nothing is ever overwritten."""
    cfg_fp, code_fp = fingerprints(config)
    config.raw_dir.mkdir(parents=True, exist_ok=True)
    results: dict[str, dict[str, Any]] = {}
    lock = threading.Lock()
    spent = {"usd": 0.0}
    started = monotonic()

    def run_one(family: str, trial_id: str) -> dict[str, Any] | None:
        done = config.raw_dir / trial_id / "summary.json"
        if done.exists():
            existing = json.loads(done.read_text(encoding="utf-8"))
            if existing.get("config_fingerprint") != cfg_fp:
                _log(
                    config,
                    f"{trial_id}: existing summary has a different "
                    "config fingerprint; refusing to reuse or overwrite",
                )
                return None
            _log(config, f"{trial_id}: already completed, reusing")
            with lock:
                results[trial_id] = existing
            return existing
        with lock:
            if monotonic() - started > config.runtime_cap_s:
                _log(config, f"runtime cap reached before {trial_id}; skipping")
                return None
            if spent["usd"] >= config.budget_ceiling_usd:
                _log(config, f"budget ceiling reached before {trial_id}; skipping")
                return None
            spent["usd"] += config.per_trial_cost_usd
        identity_check()
        _log(config, f"starting {trial_id}")
        summary = runners[family](trial_id)
        with lock:
            results[trial_id] = summary
        _log(
            config,
            f"{trial_id}: status={summary['status']} cleanup={summary['cleanup_status']}",
        )
        return summary

    gates: dict[str, bool] = {}
    for family, canary in (("ns", NS_CANARY), ("web", WEB_CANARY)):
        summary = run_one(family, canary)
        failures = (
            canary_failures(family, summary, cfg_fp, code_fp)
            if summary is not None
            else ["canary did not run"]
        )
        gates[family] = not failures
        if failures:
            _log(
                config,
                f"canary FAILED for {family} ({'; '.join(failures)}); "
                "skipping its confirmatory trials",
            )
    if not canary_only:
        for family, ids in (
            (
                "web",
                [t for f, t in build_plan(config) if f == "web" and t != WEB_CANARY],
            ),
            ("ns", [t for f, t in build_plan(config) if f == "ns" and t != NS_CANARY]),
        ):
            if not gates.get(family):
                continue
            if family == "ns":
                with ThreadPoolExecutor(max_workers=max(1, config.parallelism)) as pool:
                    list(pool.map(lambda t: run_one("ns", t), ids))
            else:
                for trial_id in ids:
                    run_one("web", trial_id)
    return results


# ---- deterministic reports -----------------------------------------------

NS_COLUMNS = [
    "trial_id",
    "kind",
    "status",
    "bucket_name",
    "owner_create_ok",
    "owner_verified",
    "deleted_verified",
    "control_start_ok",
    "control_end_ok",
    "rounds",
    "primary_codes",
    "other_mode_codes",
    "acquired_mode",
    "acquired_ownership_verified",
    "owner_recreate_ok",
    "window_s",
    "cleanup_status",
    "error_count",
    "failure_reason",
]
WEB_COLUMNS = [
    "trial_id",
    "kind",
    "status",
    "ns_bucket",
    "ns_hostname",
    "control_hostname",
    "config_accepted",
    "ns_native_outcome",
    "ns_custom_outcome",
    "ns_custom_consistent_negative",
    "control_custom_outcome",
    "control_config_accepted",
    "naming_probes",
    "blocked_by_public_access",
    "cleanup_status",
    "error_count",
    "failure_reason",
]

SCENARIO_MATRIX = [
    {
        "scenario": "Account-regional namespace bucket, delete then cross-account exact-name recreation",
        "namespace": "account-regional",
        "access_path": "S3 API (CreateBucket)",
        "status": "measured (E8a)",
    },
    {
        "scenario": "Shared-global-namespace bucket, delete then cross-account recreation",
        "namespace": "global",
        "access_path": "S3 API (CreateBucket)",
        "status": "not re-measured in E8; AWS documents re-creation by anyone, E4/E7 measured ~3600 s release",
    },
    {
        "scenario": "Namespaced bucket, native S3 website endpoint",
        "namespace": "account-regional",
        "access_path": "native website endpoint",
        "status": "measured (E8b-B)",
    },
    {
        "scenario": "Namespaced bucket, direct CNAME custom hostname under the authorized domain",
        "namespace": "account-regional",
        "access_path": "custom hostname CNAME -> website endpoint",
        "status": "measured (E8b-C); naming constraint, see findings",
    },
    {
        "scenario": "Ordinary bucket named exactly like the hostname, direct CNAME (positive control)",
        "namespace": "global",
        "access_path": "custom hostname CNAME -> website endpoint",
        "status": "measured (E8b control)",
    },
    {
        "scenario": "HTTPS / CloudFront / proxy in front of a namespaced bucket",
        "namespace": "account-regional",
        "access_path": "proxy or CDN",
        "status": "unmeasured (documentation only; no CDN or proxy was authorized or deployed)",
    },
]


def _csv_value(value: Any) -> Any:
    if isinstance(value, dict):
        return json.dumps(value, sort_keys=True)
    return value


def write_reports(config: E8Config) -> dict[str, Any]:
    from .e7_probe import wilson_interval

    ns, web = [], []
    superseded: dict[str, str] = {}
    for path in sorted(config.raw_dir.glob("*/summary.json")):
        data = json.loads(path.read_text(encoding="utf-8"))
        if "superseded" in path.parent.name:
            # Preserved evidence of replaced canary attempts: listed, never mixed
            # into the retained-trial rows (they reuse the canary trial ids).
            superseded[path.parent.name] = data["status"]
            continue
        if "bucket_name" in data:
            ns.append(data)
        else:
            web.append(data)
    ns_conf = [r for r in ns if r["kind"] == "confirmatory"]
    web_conf = [r for r in web if r["kind"] == "confirmatory"]
    with (config.campaign_dir / "trials.csv").open(
        "w", encoding="utf-8", newline=""
    ) as f:
        w = csv.DictWriter(f, fieldnames=NS_COLUMNS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in ns:
            w.writerow({k: _csv_value(r.get(k)) for k in NS_COLUMNS})
    with (config.campaign_dir / "website.csv").open(
        "w", encoding="utf-8", newline=""
    ) as f:
        w = csv.DictWriter(f, fieldnames=WEB_COLUMNS, extrasaction="ignore", lineterminator="\n")
        w.writeheader()
        for r in web:
            w.writerow({k: _csv_value(r.get(k)) for k in WEB_COLUMNS})
    valid = [r for r in ns_conf if r["status"] in VALID_NS_STATUSES]
    acquired = sum(1 for r in valid if r["status"] == ACQUIRED)
    lo, hi = wilson_interval(acquired, len(valid))
    counts: dict[str, int] = {}
    for r in ns_conf:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    codes: dict[str, int] = {}
    for r in ns_conf:
        for code, n in r["primary_codes"].items():
            codes[code] = codes.get(code, 0) + n
    other: dict[str, dict[str, int]] = {}
    for r in ns_conf:
        for mode, hist in r["other_mode_codes"].items():
            for code, n in hist.items():
                m = other.setdefault(mode, {})
                m[code] = m.get(code, 0) + n
    plan_canaries = {NS_CANARY, WEB_CANARY}
    summary = {
        "campaign": config.campaign,
        "region": config.region,
        "namespace_mode": config.namespace_mode,
        "namespace_trials": {
            "attempted": len(ns_conf),
            "valid": len(valid),
            "status_counts": dict(sorted(counts.items())),
            "acquired": acquired,
            "acquisition_rate": (acquired / len(valid)) if valid else None,
            "acquisition_wilson95": [lo, hi],
            "primary_mode_code_histogram": dict(sorted(codes.items())),
            "other_mode_code_histograms": {
                k: dict(sorted(v.items())) for k, v in sorted(other.items())
            },
            "owner_recreate_ok": sum(1 for r in ns_conf if r["owner_recreate_ok"]),
            "control_start_ok": sum(1 for r in ns_conf if r["control_start_ok"]),
            "control_end_ok": sum(1 for r in ns_conf if r["control_end_ok"]),
        },
        "website_checks": {
            "attempted": len(web_conf),
            "valid": sum(1 for r in web_conf if r["status"] == "valid"),
            "config_accepted": sum(1 for r in web_conf if r["config_accepted"]),
            "ns_native_outcomes": _tally(web_conf, "ns_native_outcome"),
            "ns_custom_hostname_outcomes": _tally(web_conf, "ns_custom_outcome"),
            "ns_custom_consistent_negative": sum(
                1 for r in web_conf if r["ns_custom_consistent_negative"]
            ),
            "control_custom_hostname_outcomes": _tally(
                web_conf, "control_custom_outcome"
            ),
            "naming_probe_outcomes": _probe_tally(web_conf),
        },
        "canaries": {
            r["trial_id"]: {"status": r["status"], "cleanup": r["cleanup_status"]}
            for r in ns + web
            if r["kind"] == "canary" and r["trial_id"] in plan_canaries
        },
        "superseded_attempts": dict(sorted(superseded.items())),
        "record_accounting": {
            "confirmatory_namespace": len(ns_conf),
            "confirmatory_website": len(web_conf),
            "total_summaries": len(ns) + len(web),
        },
        "scenario_matrix": SCENARIO_MATRIX,
        # Derived only from the per-trial records, so regenerating the report
        # with later code reproduces it byte-for-byte. The fingerprints of the
        # code doing the regeneration go to run-log.jsonl, not here.
        "trial_fingerprints": {
            kind: {
                "code": sorted({r["code_fingerprint"] for r in recs}),
                "config": sorted({r["config_fingerprint"] for r in recs}),
            }
            for kind, recs in (
                ("confirmatory", ns_conf + web_conf),
                ("canary", [r for r in ns + web if r["kind"] == "canary"]),
            )
        },
    }
    (config.campaign_dir / "summary.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True), encoding="utf-8"
    )
    return summary


def _tally(rows: list[dict], key: str) -> dict[str, int]:
    out: dict[str, int] = {}
    for r in rows:
        out[r[key]] = out.get(r[key], 0) + 1
    return dict(sorted(out.items()))


def _probe_tally(rows: list[dict]) -> dict[str, dict[str, int]]:
    out: dict[str, dict[str, int]] = {}
    for r in rows:
        for label, outcome in r["naming_probes"].items():
            m = out.setdefault(label, {})
            m[outcome] = m.get(outcome, 0) + 1
    return {k: dict(sorted(v.items())) for k, v in sorted(out.items())}


# ---- in-AWS prober (operator-approved; created and deleted by this campaign) --

PROBER_NAME = "e8-prober"
PROBER_SOURCE = HERE.parent.parent / "framework" / "e8_prober.py"
PROBER_VANTAGE = f"aws-lambda:{PROBER_NAME}"


def _prober_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.write(PROBER_SOURCE, "e8_prober.py")
    return buf.getvalue()


def deploy_prober(session: Any, region: str, subtree: str) -> dict[str, str]:
    """Create the minimal prober: logs-only role, 1-day log group, one Lambda
    (python3.12, 128 MB, 15 s, no VPC). Refuses to touch an existing function."""
    iam, lam, logs = (
        session.client(n, region_name=region) for n in ("iam", "lambda", "logs")
    )
    group = f"/aws/lambda/{PROBER_NAME}"
    try:
        lam.get_function(FunctionName=PROBER_NAME)
        raise RuntimeError(f"{PROBER_NAME} already exists; refusing to modify it")
    except lam.exceptions.ResourceNotFoundException:
        pass
    logs.create_log_group(logGroupName=group)
    logs.put_retention_policy(logGroupName=group, retentionInDays=1)
    role = iam.create_role(
        RoleName=PROBER_NAME,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": {"Service": "lambda.amazonaws.com"},
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
        Description="E8 prober: logs only; deleted at E8 cleanup",
    )["Role"]["Arn"]
    account = role.split(":")[4]
    iam.put_role_policy(
        RoleName=PROBER_NAME,
        PolicyName="e8-prober-logs",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": f"arn:aws:logs:{region}:{account}:log-group:{group}:*",
                    }
                ],
            }
        ),
    )
    arn = ""
    for _ in range(12):  # IAM propagation
        try:
            arn = lam.create_function(
                FunctionName=PROBER_NAME,
                Runtime="python3.12",
                Role=role,
                Handler="e8_prober.handler",
                Code={"ZipFile": _prober_zip()},
                Timeout=15,
                MemorySize=128,
                Environment={"Variables": {"E8_PROBE_SUFFIX": subtree}},
            )["FunctionArn"]
            break
        except lam.exceptions.InvalidParameterValueException:
            time.sleep(5)
    if not arn:
        raise RuntimeError("could not create the prober function")
    lam.get_waiter("function_active_v2").wait(FunctionName=PROBER_NAME)
    return {"function": arn, "role": role, "log_group": group}


def delete_prober(session: Any, region: str) -> dict[str, str]:
    """Delete exactly the e8-prober function, its role/policy and log group."""
    iam, lam, logs = (
        session.client(n, region_name=region) for n in ("iam", "lambda", "logs")
    )
    result = {}
    for label, call in (
        ("function", lambda: lam.delete_function(FunctionName=PROBER_NAME)),
        (
            "role_policy",
            lambda: iam.delete_role_policy(
                RoleName=PROBER_NAME, PolicyName="e8-prober-logs"
            ),
        ),
        ("role", lambda: iam.delete_role(RoleName=PROBER_NAME)),
        (
            "log_group",
            lambda: logs.delete_log_group(logGroupName=f"/aws/lambda/{PROBER_NAME}"),
        ),
    ):
        try:
            call()
            result[label] = "deleted"
        except (
            Exception
        ) as error:  # noqa: BLE001 - reported, then verified by inventory
            result[label] = type(error).__name__
    return result


def make_prober_fetch(lambda_client: Any) -> Callable[[str, str], dict[str, Any]]:
    """http_get(host, path) executed inside AWS by the prober; same result shape
    as ``http_fetch`` plus headers and the in-AWS resolver's answer."""

    def failed(error: str, resolved: list[str] | None = None) -> dict[str, Any]:
        return {
            "status": None,
            "body": b"",
            "remote_ip": "",
            "error": error,
            "headers": {},
            "resolved": resolved or [],
        }

    def get(host: str, path: str) -> dict[str, Any]:
        try:
            response = lambda_client.invoke(
                FunctionName=PROBER_NAME,
                Payload=json.dumps({"host": host, "path": path}).encode(),
            )
            out = json.loads(response["Payload"].read())
        except Exception as error:  # noqa: BLE001 - invocation failure
            return failed(f"Invoke:{type(error).__name__}")
        if "error" in out:
            return failed(str(out["error"]), out.get("resolved", []))
        return {
            "status": int(out["status"]),
            "body": base64.b64decode(out["body_b64"]),
            "remote_ip": out.get("remote_ip", ""),
            "error": "",
            "headers": out.get("headers", {}),
            "resolved": out.get("resolved", []),
        }

    return get


# ---- inventory (read-only) -------------------------------------------------


def _prober_residue(session: Any, region: str = REGION) -> list[str]:
    """Any e8-* Lambda function, IAM role or Lambda log group (read-only)."""
    found: list[str] = []
    lam = session.client("lambda", region_name=region)
    for page in lam.get_paginator("list_functions").paginate():
        found += [
            f"lambda:{f['FunctionName']}"
            for f in page["Functions"]
            if f["FunctionName"].startswith("e8-")
        ]
    iam = session.client("iam")
    for page in iam.get_paginator("list_roles").paginate():
        found += [
            f"role:{r['RoleName']}"
            for r in page["Roles"]
            if r["RoleName"].startswith("e8-")
        ]
    logs = session.client("logs", region_name=region)
    for page in logs.get_paginator("describe_log_groups").paginate(
        logGroupNamePrefix="/aws/lambda/e8-"
    ):
        found += [f"log-group:{g['logGroupName']}" for g in page["logGroups"]]
    return sorted(found)


def inventory(
    session_owner: Any, session_second: Any, zone_id: str, subtree: str
) -> dict:
    """Residual E8 resources in both accounts (never deletes)."""
    out: dict[str, Any] = {}
    for label, session in (("owner", session_owner), ("second", session_second)):
        s3 = session.client("s3")
        buckets = []
        token = None
        while True:
            kwargs = {"Prefix": "e8-"}
            if token:
                kwargs["ContinuationToken"] = token
            page = s3.list_buckets(**kwargs)
            buckets += [
                b["Name"]
                for b in page.get("Buckets", [])
                if b["Name"].startswith("e8-")
            ]
            token = page.get("ContinuationToken")
            if not token:
                break
        out[f"{label}_buckets"] = sorted(buckets)
    for label, session in (("owner", session_owner), ("second", session_second)):
        out[f"{label}_prober_resources"] = _prober_residue(session)
    r53 = session_owner.client("route53")
    records: list[str] = []
    kwargs = {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_sets(**kwargs)
        records += [
            f"{r['Name']} {r['Type']}"
            for r in page["ResourceRecordSets"]
            if r["Name"].startswith("e8-")
        ]
        if not page.get("IsTruncated"):
            break
        kwargs.update(
            StartRecordName=page["NextRecordName"],
            StartRecordType=page["NextRecordType"],
        )
    out["zone_e8_records"] = sorted(records)
    out["fully_clean"] = not (
        out["owner_buckets"]
        or out["second_buckets"]
        or out["zone_e8_records"]
        or out["owner_prober_resources"]
        or out["second_prober_resources"]
    )
    out["generated_note"] = (
        "read-only; zone NS/SOA and unrelated resources intentionally excluded"
    )
    return out


# ---- CLI ------------------------------------------------------------------


def _doh(host: str) -> dict[str, Any]:
    answer = e7_probe.doh_query(host, e7_probe.DOH_RESOLVERS["google"])
    valid, _ = e7_probe.dns_response_is_valid(answer)
    return {
        "status": answer.get("status"),
        "cnames": answer.get("cnames", []),
        "ips": answer.get("ips", []),
        "valid": valid,
    }


def _git(*args: str) -> str:
    try:
        return subprocess.check_output(
            ["git", *args], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except (subprocess.CalledProcessError, FileNotFoundError):
        return "unknown"


def record_run(config: E8Config, stage: str) -> None:
    """Append-only provenance; source-version.txt and configuration.json are
    write-once so report regeneration can never rewrite them."""
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    cfg_fp, code_fp = fingerprints(config)
    entry = {
        "utc": utc_now(),
        "stage": stage,
        "git_head": _git("rev-parse", "HEAD"),
        "git_dirty": bool(_git("status", "--porcelain", "--", str(HERE))),
        "config_fingerprint": cfg_fp,
        "code_fingerprint": code_fp,
        "boto3": __import__("boto3").__version__,
        "botocore": __import__("botocore").__version__,
    }
    with (config.campaign_dir / "run-log.jsonl").open("a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")
    for name, text in (
        ("configuration.json", json.dumps(config.frozen(), indent=2, sort_keys=True)),
        ("source-version.txt", f"{entry['git_head']}\ncode_fingerprint={code_fp}\n"),
    ):
        path = config.campaign_dir / name
        if not path.exists():
            path.write_text(text, encoding="utf-8")


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--campaign", required=True)
    p.add_argument("--results-root", type=Path, required=True)
    p.add_argument("--subtree", required=True)
    p.add_argument("--zone-id", required=True)
    p.add_argument("--owner-account", required=True)
    p.add_argument("--second-account", required=True)
    p.add_argument("--owner-profile", default="e3-owner")
    p.add_argument("--second-profile", default="e3-second")
    p.add_argument("--region", default=REGION)
    p.add_argument("--canary-attempt", type=int, default=1)
    p.add_argument("--parallelism", type=int, default=5)
    p.add_argument(
        "--stage",
        choices=[
            "plan",
            "canary",
            "all",
            "report",
            "inventory",
            "prober-deploy",
            "prober-delete",
        ],
        default="plan",
    )
    p.add_argument("--inventory-label", default="final")
    p.add_argument("--execute", action="store_true")
    return p


def main(argv: list[str] | None = None) -> int:
    import boto3

    args = parser().parse_args(argv)
    config = E8Config(
        campaign=args.campaign,
        results_root=args.results_root,
        subtree=args.subtree,
        zone_id=args.zone_id,
        owner_account=args.owner_account,
        second_account=args.second_account,
        region=args.region,
        owner_profile=args.owner_profile,
        second_profile=args.second_profile,
        canary_attempt=args.canary_attempt,
        parallelism=args.parallelism,
    )
    if args.stage == "report":
        summary = write_reports(config)
        print(
            json.dumps({"namespace_trials": summary["namespace_trials"]["attempted"]})
        )
        return 0
    if args.stage == "plan" or (args.stage in ("canary", "all") and not args.execute):
        print(json.dumps({"planned": build_plan(config)}, indent=1))
        return 0
    owner = boto3.Session(profile_name=config.owner_profile)
    second = boto3.Session(profile_name=config.second_profile)
    if args.stage == "prober-deploy":
        verify_identities(
            {"owner": owner.client("sts"), "second": second.client("sts")},
            {"owner": config.owner_account, "second": config.second_account},
        )
        print(json.dumps(deploy_prober(owner, config.region, config.subtree), indent=1))
        return 0
    if args.stage == "prober-delete":
        print(json.dumps(delete_prober(owner, config.region), indent=1))
        return 0
    if args.stage == "inventory":
        result = inventory(owner, second, config.zone_id, config.subtree)
        out = config.campaign_dir / f"cleanup-inventory-{args.inventory_label}.json"
        out.write_text(json.dumps(result, indent=2, sort_keys=True), encoding="utf-8")
        print(json.dumps(result, indent=1))
        return 0 if result["fully_clean"] else 1

    def identities() -> None:
        verify_identities(
            {"owner": owner.client("sts"), "second": second.client("sts")},
            {"owner": config.owner_account, "second": config.second_account},
        )

    identities()  # abort on mismatch before any live work
    record_run(config, args.stage)
    endpoint = f"https://s3.{config.region}.amazonaws.com"
    deps_base = {
        "owner_s3": owner.client(
            "s3", region_name=config.region, endpoint_url=endpoint
        ),
        "second_s3": second.client(
            "s3", region_name=config.region, endpoint_url=endpoint
        ),
        "route53": owner.client("route53"),
        "monotonic": time.monotonic,
        "sleeper": time.sleep,
        "http_get": make_prober_fetch(
            owner.client("lambda", region_name=config.region)
        ),
        "vantage": PROBER_VANTAGE,
        "dns_lookup": _doh,
    }
    registry = Registry()

    def run_ns(trial_id: str) -> dict[str, Any]:
        kind = "canary" if trial_id == NS_CANARY else "confirmatory"
        s = run_namespace_trial(
            ns_trial_config(config, trial_id),
            deps_base,
            config.raw_dir,
            registry,
            kind=kind,
        )
        return asdict(s)

    def run_web(trial_id: str) -> dict[str, Any]:
        kind = "canary" if trial_id == WEB_CANARY else "confirmatory"
        s = run_website_check(
            web_trial_config(config, trial_id),
            deps_base,
            config.raw_dir,
            registry,
            kind=kind,
        )
        return asdict(s)

    run_campaign(
        config,
        runners={"ns": run_ns, "web": run_web},
        identity_check=identities,
        canary_only=args.stage == "canary",
    )
    write_reports(config)
    print(json.dumps({"stage": args.stage, "done": True}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
