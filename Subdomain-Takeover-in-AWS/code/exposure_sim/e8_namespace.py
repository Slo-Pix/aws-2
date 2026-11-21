"""E8: S3 account regional namespace evaluation (RQ5, reviewer points A1/B9).

Two questions, both answered only with the real namespace feature
(``CreateBucket`` with ``BucketNamespace=account-regional``, i.e. the
``x-amz-bucket-namespace`` header, and a ``<prefix>-<account>-<region>-an``
name):

(a) After an owner deletes a namespaced bucket, can a second authorized account
    recreate the EXACT owner-qualified name?  (``run_namespace_trial``)
(b) Can a namespaced bucket serve an inert static website, natively and through
    an authorized custom hostname?  (``run_website_check``)

Every AWS client, the clock, DNS and HTTP are injected so the control flow is
exercised offline by fakes. Every mutation and cleanup is restricted to names
registered in a ``Registry`` (prefix ``e8-``); nothing else is ever touched.

Evidence is appended per attempt (``events.jsonl``) and never overwritten.
"""

from __future__ import annotations

import hashlib
import http.client
import json
import re
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from botocore.exceptions import BotoCoreError, ClientError

from .experiment_records import EventRecord, append_event
from .s3_resource_pilot import client_error_details, utc_now

REGION = "us-east-1"
NS_ACCOUNT_REGIONAL = "account-regional"
NS_GLOBAL = "global"
NAME_PREFIX = "e8-"
MARKER_KEY = "e8-marker"

# Creation modes the second account tries against the EXACT owner-qualified
# name. They are observations inside one trial, not separate trials.
MODES: dict[str, str | None] = {
    "m1_header_account_regional": NS_ACCOUNT_REGIONAL,
    "m2_no_header": None,
    "m3_header_global": NS_GLOBAL,
}
PRIMARY_MODE = "m1_header_account_regional"

# Transient / infrastructure: never evidence either way; keep polling.
RETRYABLE_CODES = frozenset(
    {
        "OperationAborted",
        "SlowDown",
        "ServiceUnavailable",
        "InternalError",
        "RequestTimeout",
        "Throttling",
        "ThrottlingException",
        "RequestLimitExceeded",
        "TooManyRequests",
    }
)
# Request / credential / account problems: say nothing about the namespace.
REQUEST_ERROR_CODES = frozenset(
    {
        "InvalidAccessKeyId",
        "SignatureDoesNotMatch",
        "ExpiredToken",
        "InvalidToken",
        "AuthorizationHeaderMalformed",
        "MalformedXML",
        "IllegalLocationConstraintException",
        "InvalidLocationConstraint",
        "PermanentRedirect",
        "AccountProblem",
        "MissingSecurityHeader",
        "InvalidArgument",
        "TooManyBuckets",
    }
)
# The only code AWS documents as "the requested name is not available".
DOCUMENTED_UNAVAILABLE = frozenset({"BucketAlreadyExists"})

# Trial / check statuses.
ACQUIRED = "acquired"  # second account created the exact name (unexpected)
REJECTED_DOCUMENTED = "rejected_documented_unavailable"
REJECTED_CONTROL_VALIDATED = "rejected_control_validated"
UNATTRIBUTED = "unattributed_rejection"
CENSORED = "censored"
INVALID = "invalid"
VALID_NS_STATUSES = frozenset(
    {ACQUIRED, REJECTED_DOCUMENTED, REJECTED_CONTROL_VALIDATED, CENSORED}
)


class ScopeError(RuntimeError):
    """An operation targeted something that is not a registered E8 resource."""


def ns_bucket_name(prefix: str, account_id: str, region: str = REGION) -> str:
    """``<prefix>-<12-digit-account>-<region>-an`` (documented format)."""
    if not re.fullmatch(r"[a-z0-9]([a-z0-9-]*[a-z0-9])?", prefix):
        raise ValueError(f"invalid prefix {prefix!r}")
    if not prefix.startswith(NAME_PREFIX):
        raise ValueError(f"prefix must start with {NAME_PREFIX!r}")
    if not re.fullmatch(r"\d{12}", account_id):
        raise ValueError("account id must be 12 digits")
    if not re.fullmatch(r"[a-z]{2}(-[a-z]+)+-\d", region):
        raise ValueError(f"invalid region {region!r}")
    name = f"{prefix}-{account_id}-{region}-an"
    if len(name) > 63:
        raise ValueError(f"{name!r} exceeds 63 characters")
    return name


def is_ns_name(name: str, account_id: str, region: str = REGION) -> bool:
    return bool(
        re.fullmatch(
            rf"{re.escape(NAME_PREFIX)}[a-z0-9-]*-{account_id}-{re.escape(region)}-an",
            name,
        )
    )


@dataclass
class Registry:
    """The only buckets and hostnames this campaign may mutate or clean up."""

    buckets: dict[str, str] = field(default_factory=dict)  # name -> owning account
    hostnames: set[str] = field(default_factory=set)

    def add_bucket(self, name: str, account_id: str) -> None:
        if not name.startswith(NAME_PREFIX):
            raise ScopeError(f"{name!r} is outside the {NAME_PREFIX!r} namespace")
        self.buckets[name] = account_id

    def add_hostname(self, hostname: str, subtree: str) -> None:
        if not hostname.startswith(NAME_PREFIX) or not hostname.endswith("." + subtree):
            raise ScopeError(f"{hostname!r} is outside the authorized e8 subtree")
        self.hostnames.add(hostname)

    def require_bucket(self, name: str) -> None:
        if name not in self.buckets:
            raise ScopeError(f"bucket {name!r} is not registered for E8")

    def require_hostname(self, hostname: str) -> None:
        if hostname not in self.hostnames:
            raise ScopeError(f"hostname {hostname!r} is not registered for E8")


def verify_identities(sts_clients: dict[str, Any], expected: dict[str, str]) -> None:
    """Abort unless every named client resolves to exactly its expected account,
    and the accounts are distinct."""
    seen = {}
    for role, client in sts_clients.items():
        actual = client.get_caller_identity()["Account"]
        if actual != expected[role]:
            raise RuntimeError(f"{role} is {actual}, expected {expected[role]}")
        seen[role] = actual
    if len(set(seen.values())) != len(seen):
        raise RuntimeError("owner and second accounts must differ")


def attempt_create(s3: Any, name: str, namespace: str | None) -> dict[str, Any]:
    """One CreateBucket call. The namespace is passed ONLY via the SDK's
    ``BucketNamespace`` parameter (never an ad-hoc header); ``None`` omits it.
    No LocationConstraint: us-east-1 rejects an explicit one."""
    kwargs: dict[str, Any] = {"Bucket": name}
    if namespace is not None:
        kwargs["BucketNamespace"] = namespace
    try:
        response = s3.create_bucket(**kwargs)
        meta = response.get("ResponseMetadata", {})
        return {
            "ok": True,
            "code": "",
            "http_status": meta.get("HTTPStatusCode"),
            "request_id": str(meta.get("RequestId", "")),
            "transport": False,
        }
    except ClientError as error:
        code, request_id = client_error_details(error)
        return {
            "ok": False,
            "code": code,
            "http_status": error.response.get("ResponseMetadata", {}).get(
                "HTTPStatusCode"
            ),
            "request_id": request_id,
            "transport": False,
        }
    except (BotoCoreError, OSError) as error:
        return {
            "ok": False,
            "code": f"Transport:{type(error).__name__}",
            "http_status": None,
            "request_id": "",
            "transport": True,
        }


def classify_attempt(result: dict[str, Any]) -> str:
    """acquired | retryable | request_error | rejected."""
    if result["ok"]:
        return "acquired"
    code = result["code"]
    if result.get("transport") or code in RETRYABLE_CODES:
        return "retryable"
    if code in REQUEST_ERROR_CODES:
        return "request_error"
    return "rejected"


def classify_trial(
    attempts: list[dict[str, Any]], own_control_ok: bool
) -> tuple[str, dict[str, int]]:
    """Trial status from the second account's attempts at the exact name.

    ``attempts`` are {"mode", "category", "code"} dicts. Any acquisition in any
    mode is ACQUIRED. Otherwise the primary (header) mode decides:
    a documented 'name unavailable' code is conclusive; any other definitive
    rejection counts only if the same trial's own-name control (same account,
    header, region and prefix shape) succeeded; a rejection with a failed
    control is unattributed; only retryable/request errors is censored.
    Returns (status, histogram of primary-mode codes)."""
    histogram: dict[str, int] = {}
    for a in attempts:
        if a["mode"] == PRIMARY_MODE:
            key = a["code"] or "OK"
            histogram[key] = histogram.get(key, 0) + 1
    if any(a["category"] == "acquired" for a in attempts):
        return ACQUIRED, histogram
    primary = [a for a in attempts if a["mode"] == PRIMARY_MODE]
    rejected = [a for a in primary if a["category"] == "rejected"]
    if rejected:
        if all(a["code"] in DOCUMENTED_UNAVAILABLE for a in rejected):
            return (
                REJECTED_DOCUMENTED if own_control_ok else UNATTRIBUTED,
                histogram,
            )
        return (
            REJECTED_CONTROL_VALIDATED if own_control_ok else UNATTRIBUTED,
            histogram,
        )
    return CENSORED, histogram


class Recorder:
    """Append-only per-trial event log with monotonic elapsed times."""

    def __init__(self, path: Path, trial_id: str, monotonic: Callable[[], float]):
        self.path, self.trial_id, self.monotonic = path, trial_id, monotonic
        self.t0 = monotonic()
        self.sequence = 0

    def __call__(
        self,
        event_type: str,
        actor: str,
        account: str,
        operation: str,
        outcome: str,
        *,
        error_code: str = "",
        request_id: str = "",
        details: dict[str, Any] | None = None,
    ) -> None:
        self.sequence += 1
        append_event(
            self.path,
            EventRecord(
                trial_id=self.trial_id,
                sequence=self.sequence,
                timestamp_utc=utc_now(),
                event_type=event_type,
                actor=actor,
                account_id=account,
                service="s3",
                operation=operation,
                outcome=outcome,
                elapsed_s=round(self.monotonic() - self.t0, 3),
                request_id=request_id,
                error_code=error_code,
                details=details or {},
            ),
        )


def code_fingerprint(paths: list[Path]) -> str:
    """Hash the code with line endings normalised to LF, so the same commit
    gives the same fingerprint on a CRLF (Windows) and an LF checkout.

    Fingerprints recorded before this normalisation (e.g. campaign
    e8-use1-20261120T032214Z, ``4d143f2d70daa947``) were taken on a CRLF
    checkout: they equal this function applied to the CRLF form of the file."""
    h = hashlib.sha256()
    for path in sorted(paths):
        h.update(path.name.encode())
        h.update(path.read_bytes().replace(b"\r\n", b"\n"))
    return h.hexdigest()[:16]


def config_fingerprint(config: dict[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(config, sort_keys=True, default=str).encode()
    ).hexdigest()[:16]


# --------------------------------------------------------------------------
# (a) namespace deletion / cross-account recreation trial
# --------------------------------------------------------------------------


@dataclass(frozen=True)
class NsTrialConfig:
    trial_id: str
    prefix: str  # e8-... (campaign nonce + trial tag), without the suffix
    owner_account: str
    second_account: str
    region: str = REGION
    horizon_s: float = 600.0
    interval_s: float = 60.0
    owner_recreate_retries: int = 3
    namespace_mode: str = NS_ACCOUNT_REGIONAL
    config_fingerprint: str = ""
    code_fingerprint: str = ""

    def names(self) -> dict[str, str]:
        return {
            "target": ns_bucket_name(self.prefix, self.owner_account, self.region),
            "control_start": ns_bucket_name(
                f"{self.prefix}-c1", self.second_account, self.region
            ),
            "control_end": ns_bucket_name(
                f"{self.prefix}-c2", self.second_account, self.region
            ),
        }

    def validate(self) -> None:
        if self.owner_account == self.second_account:
            raise ValueError("owner and second account must differ")
        if self.namespace_mode != NS_ACCOUNT_REGIONAL:
            raise ValueError("E8 requires the real account-regional namespace mode")
        self.names()  # raises on bad prefix/length
        if not re.fullmatch(r"[a-z0-9-]{1,40}", self.trial_id):
            raise ValueError("trial_id must be 1-40 chars of a-z, 0-9, -")


@dataclass
class NsTrialSummary:
    trial_id: str
    kind: str
    status: str
    bucket_name: str
    owner_account: str
    second_account: str
    region: str
    namespace_mode: str
    owner_create_ok: bool
    owner_verified: bool
    deleted_verified: bool
    control_start_ok: bool
    control_end_ok: bool | None
    rounds: int
    primary_codes: dict[str, int]
    other_mode_codes: dict[str, dict[str, int]]
    acquired_mode: str
    acquired_ownership_verified: bool | None
    owner_recreate_ok: bool | None
    cleanup_status: str
    error_count: int
    failure_reason: str
    window_s: float | None
    started_utc: str
    ended_utc: str
    config_fingerprint: str
    code_fingerprint: str


def _head(s3: Any, name: str, expected_owner: str) -> tuple[bool, str]:
    """(exists_and_owned, code). Uses ExpectedBucketOwner so an answer about a
    bucket held by someone else is never mistaken for our own."""
    try:
        s3.head_bucket(Bucket=name, ExpectedBucketOwner=expected_owner)
        return True, ""
    except ClientError as error:
        return False, client_error_details(error)[0]
    except (BotoCoreError, OSError) as error:
        return False, f"Transport:{type(error).__name__}"


def _delete(s3: Any, name: str) -> tuple[bool, str, str]:
    try:
        response = s3.delete_bucket(Bucket=name)
        return True, "", str(response.get("ResponseMetadata", {}).get("RequestId", ""))
    except ClientError as error:
        code, rid = client_error_details(error)
        return False, code, rid
    except (BotoCoreError, OSError) as error:
        return False, f"Transport:{type(error).__name__}", ""


def run_namespace_trial(
    config: NsTrialConfig,
    deps: dict[str, Any],
    results_dir: Path,
    registry: Registry,
    *,
    kind: str = "confirmatory",
) -> NsTrialSummary:
    config.validate()
    names = config.names()
    for key, name in names.items():
        registry.add_bucket(
            name, config.owner_account if key == "target" else config.second_account
        )
    owner_s3, second_s3 = deps["owner_s3"], deps["second_s3"]
    monotonic, sleeper = deps["monotonic"], deps["sleeper"]
    episode_dir = results_dir / config.trial_id
    record = Recorder(episode_dir / "events.jsonl", config.trial_id, monotonic)
    owner, second, target = config.owner_account, config.second_account, names["target"]
    started = utc_now()

    state: dict[str, Any] = {
        "owner_create_ok": False,
        "owner_verified": False,
        "deleted_verified": False,
        "control_start_ok": False,
        "control_end_ok": None,
        "rounds": 0,
        "acquired_mode": "",
        "acquired_ownership_verified": None,
        "owner_recreate_ok": None,
        "window_s": None,
        "failure_reason": "",
    }
    error_count = 0
    attempts: list[dict[str, Any]] = []
    status = INVALID
    live: dict[str, str] = {}  # bucket -> account that currently owns it

    def create(
        actor: str, account: str, s3: Any, name: str, mode: str | None, label: str
    ):
        registry.require_bucket(name)
        result = attempt_create(s3, name, mode)
        category = classify_attempt(result)
        if result["ok"]:
            live[name] = account
        record(
            "create_attempt",
            actor,
            account,
            "CreateBucket",
            category,
            error_code=result["code"],
            request_id=result["request_id"],
            details={
                "bucket": name,
                "label": label,
                "bucket_namespace_param": mode,
                "region": config.region,
                "http_status": result["http_status"],
                "since_delete_s": (
                    round(monotonic() - state["t_delete"], 3)
                    if "t_delete" in state
                    else None
                ),
            },
        )
        return result, category

    def verify(actor: str, account: str, s3: Any, name: str, label: str) -> bool:
        registry.require_bucket(name)
        ok, code = _head(s3, name, account)
        record(
            "verify",
            actor,
            account,
            "HeadBucket",
            "owned" if ok else "not_owned_or_absent",
            error_code=code,
            details={"bucket": name, "label": label, "expected_owner": account},
        )
        return ok

    def delete(actor: str, account: str, s3: Any, name: str, label: str) -> bool:
        registry.require_bucket(name)
        ok, code, rid = _delete(s3, name)
        if ok:
            live.pop(name, None)
        record(
            "delete",
            actor,
            account,
            "DeleteBucket",
            "success" if ok else "failure",
            error_code=code,
            request_id=rid,
            details={"bucket": name, "label": label},
        )
        return ok

    def own_control(name: str, label: str) -> bool:
        result, category = create(
            "second", second, second_s3, name, NS_ACCOUNT_REGIONAL, label
        )
        if not result["ok"]:
            return False
        owned = verify("second", second, second_s3, name, label)
        delete("second", second, second_s3, name, label)
        return owned

    try:
        # 1. owner creates a genuine namespaced bucket, verified as owner.
        result, _ = create(
            "owner", owner, owner_s3, target, NS_ACCOUNT_REGIONAL, "owner_create"
        )
        state["owner_create_ok"] = result["ok"]
        if not result["ok"]:
            raise RuntimeError(f"owner create failed: {result['code']}")
        state["owner_verified"] = verify(
            "owner", owner, owner_s3, target, "owner_verify"
        )
        if not state["owner_verified"]:
            raise RuntimeError("owner could not verify the namespaced bucket")
        # 2. delete only this trial's bucket; confirm it is gone.
        state["t_delete_start"] = monotonic()
        if not delete("owner", owner, owner_s3, target, "owner_delete"):
            raise RuntimeError("owner delete failed")
        state["t_delete"] = monotonic()
        gone = not verify("owner", owner, owner_s3, target, "owner_post_delete")
        state["deleted_verified"] = gone
        if not gone:
            raise RuntimeError("bucket still present after delete")
        # 3. functional control: second account can create ITS OWN qualified name.
        state["control_start_ok"] = own_control(
            names["control_start"], "second_own_start"
        )
        # 4. exact-name attempts in every mode, every round, within the horizon.
        while True:
            offset = monotonic() - state["t_delete"]
            state["rounds"] += 1
            stop = False
            for mode_name, mode in MODES.items():
                result, category = create(
                    "second", second, second_s3, target, mode, f"exact_{mode_name}"
                )
                attempts.append(
                    {"mode": mode_name, "category": category, "code": result["code"]}
                )
                if category == "acquired":
                    state["acquired_mode"] = mode_name
                    state["acquired_ownership_verified"] = verify(
                        "second", second, second_s3, target, "acquired_verify"
                    )
                    delete("second", second, second_s3, target, "acquired_cleanup")
                    stop = True
                    break
            if stop or offset + config.interval_s > config.horizon_s:
                break
            sleeper(config.interval_s)
        state["window_s"] = round(monotonic() - state["t_delete"], 3)
        state["control_end_ok"] = own_control(names["control_end"], "second_own_end")
        # 5. owner recreation AFTER the observation window (never racing it).
        if state["acquired_mode"] == "":
            ok = False
            for _attempt in range(config.owner_recreate_retries):
                result, category = create(
                    "owner",
                    owner,
                    owner_s3,
                    target,
                    NS_ACCOUNT_REGIONAL,
                    "owner_recreate",
                )
                if result["ok"]:
                    ok = verify(
                        "owner", owner, owner_s3, target, "owner_recreate_verify"
                    )
                    break
                if category != "retryable":
                    break
                sleeper(config.interval_s / 2)
            state["owner_recreate_ok"] = ok
            if target in live:
                delete("owner", owner, owner_s3, target, "owner_recreate_cleanup")
        status, histogram = classify_trial(attempts, state["control_start_ok"])
        if not state["control_start_ok"] and status != ACQUIRED:
            state["failure_reason"] = "own-name control failed; rejection unattributed"
    except Exception as error:  # noqa: BLE001 - recorded, trial invalid
        error_count += 1
        status = INVALID
        histogram = {}
        state["failure_reason"] = f"{type(error).__name__}: {error}"
        record(
            "fatal",
            "harness",
            owner,
            type(error).__name__,
            "failure",
            details={"message": str(error)},
        )
    finally:
        cleanup_errors = 0
        clients = {owner: owner_s3, second: second_s3}
        for name, account in sorted(live.items()):
            try:
                if not delete(
                    "cleanup", account, clients[account], name, "final_cleanup"
                ):
                    cleanup_errors += 1
            except Exception:  # noqa: BLE001
                cleanup_errors += 1
        for name, account in sorted(registry.buckets.items()):
            if name in names.values():
                present, _ = _head(clients[account], name, account)
                if present:
                    cleanup_errors += 1
    other: dict[str, dict[str, int]] = {}
    for a in attempts:
        if a["mode"] != PRIMARY_MODE:
            bucket = other.setdefault(a["mode"], {})
            bucket[a["code"] or "OK"] = bucket.get(a["code"] or "OK", 0) + 1
    summary = NsTrialSummary(
        trial_id=config.trial_id,
        kind=kind,
        status=status,
        bucket_name=target,
        owner_account=owner,
        second_account=second,
        region=config.region,
        namespace_mode=config.namespace_mode,
        owner_create_ok=state["owner_create_ok"],
        owner_verified=state["owner_verified"],
        deleted_verified=state["deleted_verified"],
        control_start_ok=state["control_start_ok"],
        control_end_ok=state["control_end_ok"],
        rounds=state["rounds"],
        primary_codes=histogram if status != INVALID else {},
        other_mode_codes=other,
        acquired_mode=state["acquired_mode"],
        acquired_ownership_verified=state["acquired_ownership_verified"],
        owner_recreate_ok=state["owner_recreate_ok"],
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        error_count=error_count,
        failure_reason=state["failure_reason"],
        window_s=state["window_s"],
        started_utc=started,
        ended_utc=utc_now(),
        config_fingerprint=config.config_fingerprint,
        code_fingerprint=config.code_fingerprint,
    )
    (episode_dir / "summary.json").write_text(
        json.dumps(asdict(summary), indent=2, sort_keys=True), encoding="utf-8"
    )
    return summary


# --------------------------------------------------------------------------
# (b) website feasibility
# --------------------------------------------------------------------------


def native_website_host(bucket: str, region: str = REGION) -> str:
    """Native S3 website endpoint (dash form, which us-east-1 uses)."""
    return f"{bucket}.s3-website-{region}.amazonaws.com"


def http_fetch(host: str, path: str, timeout_s: float = 10.0) -> dict[str, Any]:
    """Plain HTTP GET to ``host`` (real DNS resolution, real Host header)."""
    conn = http.client.HTTPConnection(host, 80, timeout=timeout_s)
    try:
        conn.request("GET", "/" + path, headers={"Host": host, "Connection": "close"})
        response = conn.getresponse()
        body = response.read(65536)
        peer = conn.sock.getpeername()[0] if conn.sock else ""
        wanted = ("location", "x-amz-bucket-region", "x-amz-request-id", "server")
        headers = {
            k.lower(): v for k, v in response.getheaders() if k.lower() in wanted
        }
        return {
            "status": response.status,
            "body": body,
            "remote_ip": peer,
            "error": "",
            "headers": headers,
        }
    except Exception as error:  # noqa: BLE001 - recorded as a transport outcome
        return {
            "status": None,
            "body": b"",
            "remote_ip": "",
            "error": type(error).__name__,
        }
    finally:
        conn.close()


def s3_error_code(body: bytes) -> str:
    match = re.search(rb"<Code>([A-Za-z0-9]+)</Code>", body or b"")
    return match.group(1).decode() if match else ""


def classify_http(observation: dict[str, Any], marker: bytes) -> str:
    """served | wrong_content | not_found:<S3 code> | forbidden:<code> | http_<n>
    | transport_error. Only an exact-marker 200 is 'served'."""
    if observation.get("error"):
        return "transport_error"
    status = observation["status"]
    body = observation["body"]
    if status == 200:
        return "served" if body == marker else "wrong_content"
    code = s3_error_code(body)
    if status == 404:
        return f"not_found:{code}" if code else "not_found"
    if status == 403:
        return f"forbidden:{code}" if code else "forbidden"
    return f"http_{status}"


@dataclass(frozen=True)
class WebConfig:
    trial_id: str
    prefix: str  # e8-w-<nonce>-<tag>
    owner_account: str
    zone_id: str
    subtree: str
    region: str = REGION
    poll_interval_s: float = 10.0
    poll_horizon_s: float = 900.0
    dns_ttl_s: int = 60
    config_fingerprint: str = ""
    code_fingerprint: str = ""

    def names(self) -> dict[str, str]:
        return {
            "ns_bucket": ns_bucket_name(self.prefix, self.owner_account, self.region),
            "ns_hostname": f"{self.prefix}-ns.{self.subtree}",
            "control_hostname": f"{self.prefix}-ctl.{self.subtree}",
        }


@dataclass
class WebSummary:
    trial_id: str
    kind: str
    status: str
    ns_bucket: str
    ns_hostname: str
    control_hostname: str
    marker_sha256: str
    config_accepted: bool
    ns_native_outcome: str
    ns_custom_outcome: str
    ns_custom_consistent_negative: bool
    control_custom_outcome: str
    control_config_accepted: bool
    naming_probes: dict[str, str]
    blocked_by_public_access: bool
    cleanup_status: str
    error_count: int
    failure_reason: str
    config_fingerprint: str
    code_fingerprint: str
    started_utc: str
    ended_utc: str


def _wait_insync(route53: Any, change_id: str, monotonic, sleeper, timeout_s=180.0):
    start = monotonic()
    while True:
        status = route53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if monotonic() - start >= timeout_s:
            raise TimeoutError(f"change {change_id} not INSYNC")
        sleeper(5.0)


def run_website_check(
    config: WebConfig,
    deps: dict[str, Any],
    results_dir: Path,
    registry: Registry,
    *,
    kind: str = "confirmatory",
) -> WebSummary:
    names = config.names()
    registry.add_bucket(names["ns_bucket"], config.owner_account)
    registry.add_hostname(names["ns_hostname"], config.subtree)
    registry.add_hostname(names["control_hostname"], config.subtree)
    registry.add_bucket(names["control_hostname"], config.owner_account)  # ordinary
    s3, route53 = deps["owner_s3"], deps["route53"]
    monotonic, sleeper = deps["monotonic"], deps["sleeper"]
    http_get, dns_lookup = deps["http_get"], deps["dns_lookup"]
    episode_dir = results_dir / config.trial_id
    record = Recorder(episode_dir / "events.jsonl", config.trial_id, monotonic)
    owner = config.owner_account
    marker = f"e8-marker-{config.trial_id}".encode()
    marker_sha = hashlib.sha256(marker).hexdigest()
    started = utc_now()
    ns_bucket, ns_host, ctl_host = (
        names["ns_bucket"],
        names["ns_hostname"],
        names["control_hostname"],
    )
    created_buckets: list[str] = []
    created_records: dict[str, dict[str, Any]] = {}
    out: dict[str, Any] = {
        "config_accepted": False,
        "control_config_accepted": False,
        "ns_native_outcome": "not_run",
        "ns_custom_outcome": "not_run",
        "ns_custom_consistent_negative": False,
        "control_custom_outcome": "not_run",
        "naming_probes": {},
        "blocked": False,
        "failure_reason": "",
    }
    errors = 0

    def s3_call(operation: str, bucket: str, **kwargs: Any) -> tuple[bool, str]:
        registry.require_bucket(bucket)
        try:
            getattr(s3, operation)(Bucket=bucket, **kwargs)
            record(
                "website_setup",
                "owner",
                owner,
                operation,
                "success",
                details={"bucket": bucket},
            )
            return True, ""
        except ClientError as error:
            code, rid = client_error_details(error)
            record(
                "website_setup",
                "owner",
                owner,
                operation,
                "failure",
                error_code=code,
                request_id=rid,
                details={"bucket": bucket},
            )
            return False, code

    def publish_site(bucket: str, mode: str | None, label: str) -> bool:
        registry.require_bucket(bucket)
        result = attempt_create(s3, bucket, mode)
        record(
            "create_attempt",
            "owner",
            owner,
            "CreateBucket",
            classify_attempt(result),
            error_code=result["code"],
            request_id=result["request_id"],
            details={
                "bucket": bucket,
                "label": label,
                "bucket_namespace_param": mode,
                "region": config.region,
                "http_status": result["http_status"],
            },
        )
        if not result["ok"]:
            raise RuntimeError(f"{label}: create failed ({result['code']})")
        created_buckets.append(bucket)
        ok, code = s3_call(
            "put_public_access_block",
            bucket,
            PublicAccessBlockConfiguration={
                "BlockPublicAcls": False,
                "IgnorePublicAcls": False,
                "BlockPublicPolicy": False,
                "RestrictPublicBuckets": False,
            },
        )
        if not ok:
            out["blocked"] = True
            raise RuntimeError(
                f"{label}: cannot relax bucket-level public access ({code})"
            )
        ok, code = s3_call(
            "put_bucket_website",
            bucket,
            WebsiteConfiguration={"IndexDocument": {"Suffix": "index.html"}},
        )
        if not ok:
            raise RuntimeError(f"{label}: website configuration rejected ({code})")
        ok, code = s3_call(
            "put_object", bucket, Key=MARKER_KEY, Body=marker, ContentType="text/plain"
        )
        if not ok:
            raise RuntimeError(f"{label}: marker upload failed ({code})")
        policy = {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": "s3:GetObject",
                    "Resource": f"arn:aws:s3:::{bucket}/{MARKER_KEY}",
                }
            ],
        }
        ok, code = s3_call("put_bucket_policy", bucket, Policy=json.dumps(policy))
        if not ok:
            out["blocked"] = out["blocked"] or code == "AccessDenied"
            raise RuntimeError(f"{label}: public read policy rejected ({code})")
        return True

    def publish_cname(hostname: str, target: str) -> None:
        registry.require_hostname(hostname)
        rrs = {
            "Name": hostname,
            "Type": "CNAME",
            "TTL": config.dns_ttl_s,
            "ResourceRecords": [{"Value": target}],
        }
        response = route53.change_resource_record_sets(
            HostedZoneId=config.zone_id,
            ChangeBatch={
                "Comment": f"E8 {config.trial_id}",
                "Changes": [{"Action": "UPSERT", "ResourceRecordSet": rrs}],
            },
        )
        created_records[hostname] = rrs
        _wait_insync(route53, str(response["ChangeInfo"]["Id"]), monotonic, sleeper)
        record(
            "dns",
            "owner",
            owner,
            "ChangeResourceRecordSets",
            "success",
            details={"hostname": hostname, "target": target, "ttl": config.dns_ttl_s},
        )

    def poll(label: str, host: str, bucket_hint: str) -> tuple[str, list[str]]:
        """Poll ``host`` until the exact marker is served or the horizon ends.
        Returns (final outcome, every outcome seen)."""
        deadline = monotonic() + config.poll_horizon_s
        seen: list[str] = []
        while True:
            dns = dns_lookup(host)
            obs = http_get(host, MARKER_KEY)
            outcome = classify_http(obs, marker)
            seen.append(outcome)
            record(
                "http_observation",
                "owner",
                owner,
                "GET",
                outcome,
                details={
                    "label": label,
                    "host": host,
                    "path": MARKER_KEY,
                    "host_header": host,
                    "bucket_hint": bucket_hint,
                    "dns_status": dns.get("status"),
                    "dns_cnames": dns.get("cnames", []),
                    "dns_ips": dns.get("ips", []),
                    "dns_valid": bool(dns.get("valid")),
                    "http_status": obs["status"],
                    "remote_ip": obs["remote_ip"],
                    "transport_error": obs["error"],
                    "body_len": len(obs["body"]),
                    "body_sha256": hashlib.sha256(obs["body"]).hexdigest(),
                    "expected_marker_sha256": marker_sha,
                    "s3_error_code": s3_error_code(obs["body"]),
                    "response_headers": obs.get("headers", {}),
                    "vantage": deps.get("vantage", "local"),
                    "prober_resolved_ips": obs.get("resolved", []),
                    "body_head": obs["body"][:300].decode("utf-8", "replace"),
                },
            )
            if outcome == "served" or monotonic() >= deadline:
                return outcome, seen
            sleeper(config.poll_interval_s)

    try:
        # A + B: namespaced website bucket, native endpoint.
        out["config_accepted"] = publish_site(ns_bucket, NS_ACCOUNT_REGIONAL, "ns_site")
        out["ns_native_outcome"], _ = poll(
            "ns_native", native_website_host(ns_bucket, config.region), ns_bucket
        )
        # C: custom hostname CNAME'd to the namespaced bucket's website endpoint.
        publish_cname(ns_host, native_website_host(ns_bucket, config.region))
        outcome, seen = poll("ns_custom_hostname", ns_host, ns_bucket)
        out["ns_custom_outcome"] = outcome
        out["ns_custom_consistent_negative"] = (
            outcome != "served"
            and len(seen) >= 3
            and len(set(seen[-3:])) == 1
            and seen[-1].startswith("not_found:")
        )
        # Positive control: ordinary bucket named exactly like its hostname.
        out["control_config_accepted"] = publish_site(ctl_host, None, "control_site")
        publish_cname(ctl_host, native_website_host(ctl_host, config.region))
        out["control_custom_outcome"], _ = poll(
            "control_custom_hostname", ctl_host, ctl_host
        )
        # Naming-compatibility probes (each registered; any success is cleaned up).
        probes = {
            "ns_header_hostname_style_name_without_suffix": (
                f"{config.prefix}-probe.{config.subtree}",
                NS_ACCOUNT_REGIONAL,
            ),
            "no_header_name_with_an_suffix": (
                ns_bucket_name(f"{config.prefix}-np", owner, config.region),
                None,
            ),
        }
        for label, (name, mode) in probes.items():
            registry.add_bucket(name, owner)
            result = attempt_create(s3, name, mode)
            if result["ok"]:
                created_buckets.append(name)
            out["naming_probes"][label] = "created" if result["ok"] else result["code"]
            record(
                "naming_probe",
                "owner",
                owner,
                "CreateBucket",
                classify_attempt(result),
                error_code=result["code"],
                request_id=result["request_id"],
                details={
                    "bucket": name,
                    "label": label,
                    "bucket_namespace_param": mode,
                },
            )
    except Exception as error:  # noqa: BLE001
        errors += 1
        out["failure_reason"] = f"{type(error).__name__}: {error}"
        record(
            "fatal",
            "harness",
            owner,
            type(error).__name__,
            "failure",
            details={"message": str(error)},
        )
    finally:
        cleanup_errors = 0
        for hostname, rrs in created_records.items():
            try:
                registry.require_hostname(hostname)
                route53.change_resource_record_sets(
                    HostedZoneId=config.zone_id,
                    ChangeBatch={
                        "Comment": f"E8 cleanup {config.trial_id}",
                        "Changes": [{"Action": "DELETE", "ResourceRecordSet": rrs}],
                    },
                )
            except Exception:  # noqa: BLE001
                cleanup_errors += 1
        for bucket in created_buckets:
            try:
                registry.require_bucket(bucket)
                for key in (MARKER_KEY,):
                    try:
                        s3.delete_object(Bucket=bucket, Key=key)
                    except ClientError:
                        pass
                for op in ("delete_bucket_policy", "delete_bucket_website"):
                    try:
                        getattr(s3, op)(Bucket=bucket)
                    except ClientError:
                        pass
                ok, code, rid = _delete(s3, bucket)
                record(
                    "cleanup",
                    "cleanup",
                    owner,
                    "DeleteBucket",
                    "success" if ok else "failure",
                    error_code=code,
                    request_id=rid,
                    details={"bucket": bucket},
                )
                if not ok:
                    cleanup_errors += 1
            except Exception:  # noqa: BLE001
                cleanup_errors += 1
    if errors:
        status = INVALID
    elif (
        out["config_accepted"]
        and out["control_config_accepted"]
        and out["control_custom_outcome"] == "served"
    ):
        # The positive hostname-routing control worked, so the namespaced
        # outcomes (served or not) are measured results, not harness failures.
        status = "valid"
    else:
        status = INVALID
    summary = WebSummary(
        trial_id=config.trial_id,
        kind=kind,
        status=status,
        ns_bucket=ns_bucket,
        ns_hostname=ns_host,
        control_hostname=ctl_host,
        marker_sha256=marker_sha,
        config_accepted=out["config_accepted"],
        ns_native_outcome=out["ns_native_outcome"],
        ns_custom_outcome=out["ns_custom_outcome"],
        ns_custom_consistent_negative=out["ns_custom_consistent_negative"],
        control_custom_outcome=out["control_custom_outcome"],
        control_config_accepted=out["control_config_accepted"],
        naming_probes=out["naming_probes"],
        blocked_by_public_access=out["blocked"],
        cleanup_status="complete" if cleanup_errors == 0 else "incomplete",
        error_count=errors,
        failure_reason=out["failure_reason"],
        config_fingerprint=config.config_fingerprint,
        code_fingerprint=config.code_fingerprint,
        started_utc=started,
        ended_utc=utc_now(),
    )
    (episode_dir / "summary.json").write_text(
        json.dumps(asdict(summary), indent=2, sort_keys=True), encoding="utf-8"
    )
    return summary
