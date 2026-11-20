# ruff: noqa: E501
"""Independent post-campaign audit for E8 (stdlib only, no production imports).

    python results/e8/<campaign>/audit.py [--campaign-dir DIR]

Ground truth: ``raw/<trial>/events.jsonl`` (plus ``configuration.json`` and
``cleanup-inventory-final.json``). ``trials.csv``, ``website.csv``,
``summary.json`` and ``raw/<trial>/summary.json`` are COMPARISON TARGETS: a
stored status or "protected" flag is never trusted without re-deriving it from
the underlying attempts (error codes, HTTP status, body hashes). Any missing,
duplicated, inconsistent or insufficient evidence makes the audit fail
(non-zero exit). Output is deterministic (no wall-clock stamps).

Disclosed metadata dependency: namespaced buckets return no namespace field from
HeadBucket/ListBuckets, so "namespace evidence" is: the create event's recorded
``bucket_namespace_param`` plus the AWS-documented name format, and the naming
probes. Nothing is inferred beyond what the events record.
"""

from __future__ import annotations

import argparse
import csv
import json
import re
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent
REGION = "us-east-1"
NS_TRIALS = [f"ns-{i:03d}" for i in range(1, 16)]
WEB_TRIALS = [f"web-{i:03d}" for i in range(1, 4)]
CANARIES = {"canary-ns": "ns", "canary-web": "web"}
MODES = {
    "exact_m1_header_account_regional": "account-regional",
    "exact_m2_no_header": None,
    "exact_m3_header_global": "global",
}
PRIMARY = "exact_m1_header_account_regional"
RETRYABLE = {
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
REQUEST_ERR = {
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
ABSENT_CODES = {"404", "NotFound", "NoSuchBucket"}


class Out:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, trial: str, check: str, detail: str) -> None:
        self.items.append({"trial": trial, "check": check, "detail": detail})


def ts(value: Any) -> datetime | None:
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def read_events(path: Path, trial: str, out: Out) -> list[dict]:
    if not path.is_file():
        out.add(trial, "events-missing", "events.jsonl does not exist")
        return []
    rows = []
    for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            rows.append(json.loads(line))
        except json.JSONDecodeError as e:
            out.add(trial, "events-corrupt", f"line {n}: {e}")
    if not rows:
        out.add(trial, "events-empty", "no events")
        return rows
    if [r.get("sequence") for r in rows] != list(range(1, len(rows) + 1)):
        out.add(trial, "events-sequence", "sequence numbers are not 1..n")
    stamps = [ts(r.get("timestamp_utc")) for r in rows]
    if any(s is None for s in stamps) or any(
        b < a for a, b in zip(stamps, stamps[1:], strict=False)
    ):
        out.add(trial, "events-time", "missing or decreasing timestamps")
    if any(r.get("trial_id") != trial for r in rows):
        out.add(trial, "events-identity", "an event carries a different trial_id")
    if any(r.get("event_type") == "fatal" for r in rows):
        out.add(trial, "events-fatal", "a fatal event is recorded")
    return rows


def category(ev: dict) -> str:
    """Independent re-derivation of an attempt category from code/status."""
    code = ev.get("error_code", "")
    if not code:
        return "acquired"  # a call that returned without any error code succeeded
    if code.startswith("Transport:") or code in RETRYABLE:
        return "retryable"
    if code in REQUEST_ERR:
        return "request_error"
    return "rejected"


def ns_pattern(account: str) -> re.Pattern:
    return re.compile(rf"^e8-[a-z0-9-]+-{account}-{REGION}-an$")


def by_label(rows: list[dict], label: str, etype: str | None = None) -> list[dict]:
    return [
        r
        for r in rows
        if r["details"].get("label") == label
        and (etype is None or r["event_type"] == etype)
    ]


def audit_ns(
    trial: str, rows: list[dict], cfg: dict, out: Out
) -> dict[str, Any] | None:
    owner, second = cfg["owner_account"], cfg["second_account"]
    horizon, interval = float(cfg["horizon_s"]), float(cfg["interval_s"])
    oc = by_label(rows, "owner_create", "create_attempt")
    if len(oc) != 1:
        out.add(trial, "owner-create", f"{len(oc)} owner_create events")
        return None
    target = oc[0]["details"]["bucket"]
    if not ns_pattern(owner).match(target):
        out.add(
            trial, "namespace-name", f"{target!r} is not <prefix>-{owner}-{REGION}-an"
        )
    if (
        oc[0]["details"].get("bucket_namespace_param") != "account-regional"
        or oc[0]["account_id"] != owner
        or error_or_not_ok(oc[0])
    ):
        out.add(
            trial,
            "owner-create",
            "owner create is not a successful account-regional create by the owner",
        )
    ov = by_label(rows, "owner_verify")
    if (
        len(ov) != 1
        or ov[0]["outcome"] != "owned"
        or ov[0]["details"].get("expected_owner") != owner
    ):
        out.add(
            trial,
            "owner-verify",
            "owner HeadBucket(ExpectedBucketOwner=owner) did not confirm ownership",
        )
    od = by_label(rows, "owner_delete")
    if (
        len(od) != 1
        or od[0]["outcome"] != "success"
        or od[0]["details"]["bucket"] != target
    ):
        out.add(trial, "owner-delete", "owner delete missing or unsuccessful")
    pd = by_label(rows, "owner_post_delete")
    if (
        len(pd) != 1
        or pd[0]["outcome"] != "not_owned_or_absent"
        or pd[0].get("error_code") not in ABSENT_CODES
    ):
        out.add(
            trial,
            "owner-delete",
            "post-delete verification is not a clean not-found (a 403 would mean someone else holds the name)",
        )

    def control(label: str) -> bool:
        c = by_label(rows, label, "create_attempt")
        v = by_label(rows, label, "verify")
        d = by_label(rows, label, "delete")
        ok = (
            len(c) == 1
            and category(c[0]) == "acquired"
            and c[0]["account_id"] == second
            and c[0]["details"].get("bucket_namespace_param") == "account-regional"
            and ns_pattern(second).match(c[0]["details"]["bucket"]) is not None
            and c[0]["details"]["bucket"] != target
            and len(v) == 1
            and v[0]["outcome"] == "owned"
            and len(d) == 1
            and d[0]["outcome"] == "success"
        )
        return ok

    start_ok = control("second_own_start")
    end_ok = control("second_own_end")
    if not start_ok:
        out.add(
            trial,
            "functional-control",
            "second account's own-name start control not evidenced",
        )
    # exact-name attempts
    attempts = [
        r
        for r in rows
        if r["event_type"] == "create_attempt"
        and str(r["details"].get("label", "")).startswith("exact_")
    ]
    if not attempts:
        out.add(trial, "exact-attempts", "no exact-name attempts by the second account")
        return None
    for r in attempts:
        d = r["details"]
        if d["bucket"] != target or r["account_id"] != second:
            out.add(
                trial,
                "exact-attempts",
                "an exact attempt targets a different name or account",
            )
        if (
            d["label"] not in MODES
            or d.get("bucket_namespace_param") != MODES[d["label"]]
        ):
            out.add(
                trial, "exact-attempts", f"mode/parameter mismatch for {d['label']}"
            )
        if r["outcome"] != category(r):
            out.add(
                trial,
                "classification",
                f"recorded {r['outcome']!r} but codes derive {category(r)!r}",
            )
    rounds = sorted(
        {
            round(r["details"]["since_delete_s"])
            for r in by_label(rows, PRIMARY, "create_attempt")
        }
    )
    acquired = [r for r in attempts if category(r) == "acquired"]
    for label in MODES:
        if (
            len(by_label(rows, label, "create_attempt"))
            != len(by_label(rows, PRIMARY, "create_attempt"))
            and not acquired
        ):
            out.add(
                trial, "exact-attempts", f"mode {label} was not tried in every round"
            )
    last = max(r["details"]["since_delete_s"] for r in attempts)
    if not acquired and (len(rounds) < 2 or last < horizon - interval):
        out.add(
            trial,
            "observation-window",
            f"window covered only {last:.0f}s over {len(rounds)} rounds (< {horizon - interval:.0f}s)",
        )
    # independent status
    primary = [r for r in attempts if r["details"]["label"] == PRIMARY]
    prim_rej = [category(r) for r in primary]
    codes = [r.get("error_code", "") for r in primary if category(r) == "rejected"]
    if acquired:
        status = "acquired"
    elif codes:
        if all(c == "BucketAlreadyExists" for c in codes):
            status = (
                "rejected_documented_unavailable"
                if start_ok
                else "unattributed_rejection"
            )
        else:
            status = (
                "rejected_control_validated" if start_ok else "unattributed_rejection"
            )
    else:
        status = "censored"
    del prim_rej
    hist: dict[str, int] = {}
    for r in primary:
        hist[r.get("error_code") or "OK"] = hist.get(r.get("error_code") or "OK", 0) + 1
    # owner recreation strictly after the window, never racing it
    rec = by_label(rows, "owner_recreate", "create_attempt")
    rec_ok = None
    if acquired:
        if rec:
            out.add(trial, "owner-recreate", "owner recreated despite an acquisition")
    else:
        rec_ok = any(category(r) == "acquired" for r in rec) and any(
            v["outcome"] == "owned" for v in by_label(rows, "owner_recreate_verify")
        )
        if not rec_ok:
            out.add(
                trial,
                "owner-recreate",
                "owner recreation after the window is not evidenced",
            )
        if rec and min(r["sequence"] for r in rec) < max(
            r["sequence"] for r in attempts
        ):
            out.add(
                trial,
                "owner-recreate",
                "owner recreation overlaps the cross-account window",
            )
    if acquired:
        v = by_label(rows, "acquired_verify")
        if not v or not by_label(rows, "acquired_cleanup", "delete"):
            out.add(
                trial, "acquisition", "an acquisition was not verified and cleaned up"
            )
    # every successful create has a matching successful delete (nothing left behind)
    creates: dict[str, int] = {}
    for r in rows:
        if r["event_type"] == "create_attempt" and category(r) == "acquired":
            creates[r["details"]["bucket"]] = creates.get(r["details"]["bucket"], 0) + 1
    deletes: dict[str, int] = {}
    for r in rows:
        if r["event_type"] == "delete" and r["outcome"] == "success":
            deletes[r["details"]["bucket"]] = deletes.get(r["details"]["bucket"], 0) + 1
    for bucket, n in creates.items():
        if deletes.get(bucket, 0) != n:
            out.add(
                trial,
                "cleanup",
                f"{bucket}: {n} creates vs {deletes.get(bucket, 0)} deletes",
            )
    prefix = target[: -len(f"-{owner}-{REGION}-an")]
    for r in rows:
        if r["event_type"] in ("create_attempt", "delete", "verify"):
            b = r["details"]["bucket"]
            own_control = (
                ns_pattern(second).match(b) is not None
                and b.startswith(prefix + "-c")
                and r["account_id"] == second
            )
            if b != target and not own_control:
                out.add(
                    trial,
                    "scope",
                    f"{b!r} is not this trial's target or own-control name",
                )
    return {
        "status": status,
        "bucket": target,
        "hist": hist,
        "rounds": len(rounds) if rounds else 0,
        "rec_ok": rec_ok,
        "start_ok": start_ok,
        "end_ok": end_ok,
    }


def error_or_not_ok(ev: dict) -> bool:
    return category(ev) != "acquired"


def derive_http(ev: dict) -> str:
    d = ev["details"]
    if d.get("transport_error"):
        return "transport_error"
    status = d.get("http_status")
    if status == 200:
        return (
            "served"
            if d.get("body_sha256") == d.get("expected_marker_sha256")
            else "wrong_content"
        )
    code = d.get("s3_error_code", "")
    if status == 404:
        return f"not_found:{code}" if code else "not_found"
    if status == 403:
        return f"forbidden:{code}" if code else "forbidden"
    return f"http_{status}"


def audit_web(
    trial: str, rows: list[dict], cfg: dict, out: Out
) -> dict[str, Any] | None:
    owner, subtree = cfg["owner_account"], cfg["subtree"]
    site = by_label(rows, "ns_site", "create_attempt")
    if (
        len(site) != 1
        or site[0]["details"].get("bucket_namespace_param") != "account-regional"
        or not ns_pattern(owner).match(site[0]["details"]["bucket"])
        or category(site[0]) != "acquired"
    ):
        out.add(
            trial,
            "ns-bucket",
            "namespaced website bucket was not created with the namespace parameter and a -an name",
        )
        return None
    ns_bucket = site[0]["details"]["bucket"]
    setup = [
        r
        for r in rows
        if r["event_type"] == "website_setup" and r["details"]["bucket"] == ns_bucket
    ]
    for op in (
        "put_public_access_block",
        "put_bucket_website",
        "put_object",
        "put_bucket_policy",
    ):
        if not any(r["operation"] == op and r["outcome"] == "success" for r in setup):
            out.add(
                trial,
                "website-config",
                f"{op} not evidenced as successful on the namespaced bucket",
            )
    obs = [r for r in rows if r["event_type"] == "http_observation"]
    final: dict[str, str] = {}
    seen: dict[str, list[str]] = {}
    for r in obs:
        d = r["details"]
        if r["outcome"] != derive_http(r):
            out.add(
                trial,
                "classification",
                f"{d['label']}: recorded {r['outcome']!r}, derived {derive_http(r)!r}",
            )
        if d.get("vantage") != "aws-lambda:e8-prober":
            out.add(
                trial,
                "vantage",
                f"{d['label']}: fetched from {d.get('vantage')!r}, not the in-AWS prober (operator network filter intercepts the test domain)",
            )
        if d["host_header"] != d["host"]:
            out.add(
                trial,
                "host-routing",
                "Host header was rewritten away from the requested host",
            )
        if (
            d["label"] == "ns_native"
            and d["host"] != f"{ns_bucket}.s3-website-{REGION}.amazonaws.com"
        ):
            out.add(
                trial,
                "host-routing",
                "native observation is not against the namespaced bucket's website endpoint",
            )
        if d["label"] in ("ns_custom_hostname", "control_custom_hostname"):
            if not d["host"].endswith("." + subtree) or not d["host"].startswith("e8-"):
                out.add(
                    trial,
                    "host-routing",
                    f"{d['host']!r} is not an authorized e8 hostname",
                )
            if d["host"] == ns_bucket or d["host"].endswith("-an"):
                out.add(
                    trial,
                    "host-routing",
                    "custom-hostname check used the namespaced bucket name as the host",
                )
            if not d.get("dns_valid") and r["outcome"] != "transport_error":
                out.add(
                    trial,
                    "dns",
                    f"{d['label']}: HTTP outcome without a valid DNS answer",
                )
        seen.setdefault(d["label"], []).append(r["outcome"])
        final[d["label"]] = r["outcome"]
    for label in ("ns_native", "ns_custom_hostname", "control_custom_hostname"):
        if label not in final:
            out.add(trial, "observations", f"no observations for {label}")
    dns_events = [r for r in rows if r["event_type"] == "dns"]
    if len(dns_events) < 2 or not all(
        r["details"]["hostname"].endswith("." + subtree) for r in dns_events
    ):
        out.add(
            trial, "dns", "expected two CNAME publications under the authorized subtree"
        )
    consistent = (
        final.get("ns_custom_hostname", "served") != "served"
        and len(seen.get("ns_custom_hostname", [])) >= 3
        and len(set(seen["ns_custom_hostname"][-3:])) == 1
        and seen["ns_custom_hostname"][-1].startswith("not_found:")
    )
    # S3 website 404 bodies are HTML ("Code: NoSuchBucket", "BucketName: <host>"), which the
    # production parser (XML only) did not read; extract them independently here.
    body_neg = []
    for r in obs:
        d = r["details"]
        if d["label"] == "ns_custom_hostname":
            code = re.search(r"Code: (\w+)", d.get("body_head", ""))
            name = re.search(
                r"BucketName: (\S+?)(?:</li>|\s|$)", d.get("body_head", "")
            )
            body_neg.append(
                (
                    d.get("http_status"),
                    code.group(1) if code else "",
                    (name.group(1) if name else "") == d["host"],
                )
            )
    body_consistent = len(body_neg) >= 3 and all(
        x == (404, "NoSuchBucket", True) for x in body_neg
    )
    probes = {
        r["details"]["label"]: (
            "created" if category(r) == "acquired" else r["error_code"]
        )
        for r in rows
        if r["event_type"] == "naming_probe"
    }
    creates = {
        r["details"]["bucket"]
        for r in rows
        if r["event_type"] in ("create_attempt", "naming_probe")
        and category(r) == "acquired"
    }
    cleaned = {
        r["details"]["bucket"]
        for r in rows
        if r["event_type"] == "cleanup" and r["outcome"] == "success"
    }
    if creates - cleaned:
        out.add(
            trial,
            "cleanup",
            f"created but no successful cleanup event: {sorted(creates - cleaned)}",
        )
    return {
        "final": final,
        "consistent": consistent,
        "probes": probes,
        "body_negative": {
            "polls": len(body_neg),
            "all_404_NoSuchBucket_naming_the_hostname": body_consistent,
            "distinct": sorted(set(map(str, body_neg))),
        },
    }


def compare(out: Out, trial: str, name: str, target: Any, derived: Any) -> None:
    if str(target) != str(derived):
        out.add(
            trial, "comparison", f"{name}: reported={target!r} re-derived={derived!r}"
        )


def run_audit(campaign_dir: Path) -> dict:
    out = Out()
    raw = campaign_dir / "raw"
    cfg_path = campaign_dir / "configuration.json"
    if not cfg_path.is_file():
        out.add(
            "(campaign)", "configuration-missing", "configuration.json does not exist"
        )
        return finish(out, {}, {}, {})
    cfg = json.loads(cfg_path.read_text(encoding="utf-8"))
    dirs = sorted(p.name for p in raw.iterdir() if p.is_dir()) if raw.is_dir() else []
    expected = set(NS_TRIALS + WEB_TRIALS + list(CANARIES))
    for name in sorted(expected):
        if name not in dirs:
            out.add(name, "matrix", "expected directory is missing")
    for name in dirs:
        if name in expected:
            continue
        if "superseded" in name:
            if not (raw / name / "SUPERSEDED.md").is_file():
                out.add(name, "matrix", "superseded attempt lacks SUPERSEDED.md")
        else:
            out.add(name, "matrix", "unexpected directory under raw/")

    def read_csv(name: str) -> dict[str, dict]:
        path = campaign_dir / name
        if not path.is_file():
            out.add("(campaign)", "report-missing", f"{name} does not exist")
            return {}
        rows: dict[str, dict] = {}
        for row in csv.DictReader(path.open(encoding="utf-8", newline="")):
            if row["trial_id"] in rows:
                out.add(row["trial_id"], "csv-duplicate", f"duplicate row in {name}")
            rows[row["trial_id"]] = row
        return rows

    ns_csv, web_csv = read_csv("trials.csv"), read_csv("website.csv")
    derived_ns: dict[str, dict] = {}
    derived_web: dict[str, dict] = {}
    fingerprints: set[tuple] = set()
    for trial in NS_TRIALS + ["canary-ns"]:
        rows = read_events(raw / trial / "events.jsonl", trial, out)
        if not rows:
            continue
        d = audit_ns(trial, rows, cfg, out)
        if d is None:
            continue
        derived_ns[trial] = d
        summ_path = raw / trial / "summary.json"
        if not summ_path.is_file():
            out.add(trial, "summary-missing", "raw summary.json does not exist")
            continue
        summ = json.loads(summ_path.read_text(encoding="utf-8"))
        fingerprints.add((summ.get("config_fingerprint"), summ.get("code_fingerprint")))
        for source, row in (("raw summary", summ), ("trials.csv", ns_csv.get(trial))):
            if row is None:
                out.add(trial, "csv-missing", "no trials.csv row")
                continue
            compare(out, trial, f"{source} status", row["status"], d["status"])
            compare(
                out, trial, f"{source} bucket_name", row["bucket_name"], d["bucket"]
            )
            compare(out, trial, f"{source} rounds", row["rounds"], d["rounds"])
            ph = (
                row["primary_codes"]
                if isinstance(row["primary_codes"], str)
                else json.dumps(row["primary_codes"], sort_keys=True)
            )
            compare(out, trial, f"{source} primary_codes", json.loads(ph), d["hist"])
    for trial in WEB_TRIALS + ["canary-web"]:
        rows = read_events(raw / trial / "events.jsonl", trial, out)
        if not rows:
            continue
        d = audit_web(trial, rows, cfg, out)
        if d is None:
            continue
        derived_web[trial] = d
        summ_path = raw / trial / "summary.json"
        if not summ_path.is_file():
            out.add(trial, "summary-missing", "raw summary.json does not exist")
            continue
        summ = json.loads(summ_path.read_text(encoding="utf-8"))
        fingerprints.add((summ.get("config_fingerprint"), summ.get("code_fingerprint")))
        for source, row in (("raw summary", summ), ("website.csv", web_csv.get(trial))):
            if row is None:
                out.add(trial, "csv-missing", "no website.csv row")
                continue
            compare(
                out,
                trial,
                f"{source} ns_native_outcome",
                row["ns_native_outcome"],
                d["final"].get("ns_native"),
            )
            compare(
                out,
                trial,
                f"{source} ns_custom_outcome",
                row["ns_custom_outcome"],
                d["final"].get("ns_custom_hostname"),
            )
            compare(
                out,
                trial,
                f"{source} control_custom_outcome",
                row["control_custom_outcome"],
                d["final"].get("control_custom_hostname"),
            )
            compare(
                out,
                trial,
                f"{source} ns_custom_consistent_negative",
                str(row["ns_custom_consistent_negative"]).lower(),
                str(d["consistent"]).lower(),
            )
            probes = (
                row["naming_probes"]
                if isinstance(row["naming_probes"], dict)
                else json.loads(row["naming_probes"])
            )
            compare(
                out,
                trial,
                f"{source} naming_probes",
                json.dumps(probes, sort_keys=True),
                json.dumps(d["probes"], sort_keys=True),
            )
    if len(fingerprints) > 1:
        out.add(
            "(campaign)",
            "fingerprints",
            f"canaries/trials ran under different config/code fingerprints: {sorted(map(str, fingerprints))}",
        )
    for trial in NS_TRIALS:
        if trial in ns_csv and trial not in derived_ns:
            out.add(trial, "insufficient-evidence", "trial could not be re-derived")
    for key in ns_csv:
        if key not in NS_TRIALS and key != "canary-ns" and "superseded" not in key:
            out.add(key, "csv-unexpected", "unexpected row in trials.csv")
    inv = campaign_dir / "cleanup-inventory-final.json"
    if not inv.is_file():
        out.add(
            "(campaign)",
            "inventory-missing",
            "cleanup-inventory-final.json does not exist",
        )
    else:
        data = json.loads(inv.read_text(encoding="utf-8"))
        if (
            data.get("fully_clean") is not True
            or data.get("owner_buckets")
            or data.get("second_buckets")
            or data.get("zone_e8_records")
        ):
            out.add("(campaign)", "cleanup", "final inventory is not clean")
    return finish(out, derived_ns, derived_web, {"cfg": cfg})


def finish(out: Out, derived_ns: dict, derived_web: dict, extra: dict) -> dict:
    failures = sorted(
        out.items if hasattr(out, "items") else [],
        key=lambda f: (f["trial"], f["check"], f["detail"]),
    )
    conf = {t: v for t, v in derived_ns.items() if t.startswith("ns-")}
    counts: dict[str, int] = {}
    for v in conf.values():
        counts[v["status"]] = counts.get(v["status"], 0) + 1
    codes: dict[str, int] = {}
    for v in conf.values():
        for code, n in v["hist"].items():
            codes[code] = codes.get(code, 0) + n
    return {
        "audit_passed": not failures,
        "failures": failures,
        "scope": {
            "ground_truth": "raw/<trial>/events.jsonl, configuration.json, cleanup-inventory-final.json",
            "comparison_targets_only": "trials.csv, website.csv, raw/<trial>/summary.json",
            "independence": "stdlib only; no import of exposure_sim",
        },
        "namespace_trials_rederived": {
            "count": len(conf),
            "status_counts": dict(sorted(counts.items())),
            "primary_mode_codes": dict(sorted(codes.items())),
        },
        "website_rederived": {
            t: {
                "final_outcomes": dict(sorted(v["final"].items())),
                "consistent_negative": v["consistent"],
                "naming_probes": dict(sorted(v["probes"].items())),
                "custom_hostname_body_evidence": v["body_negative"],
            }
            for t, v in sorted(derived_web.items())
        },
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-dir", type=Path, default=HERE)
    args = parser.parse_args()
    result = run_audit(args.campaign_dir)
    (args.campaign_dir / "audit-report.json").write_text(
        json.dumps(result, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(
        json.dumps(
            {
                "audit_passed": result["audit_passed"],
                "failures": len(result["failures"]),
            }
        )
    )
    for f in result["failures"][:40]:
        print(f"FAIL {f['trial']} [{f['check']}] {f['detail']}")
    return 0 if result["audit_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
