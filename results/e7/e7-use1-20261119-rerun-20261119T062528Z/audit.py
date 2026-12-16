# ruff: noqa: E501
"""Independent post-campaign audit for E7 (corrected rerun).

    python results/e7/<campaign>/audit.py [--campaign-dir DIR]

Writes ``audit-report.json`` (deterministic: sorted keys, no wall-clock stamps)
and exits non-zero if ANY check fails.

Independence
------------
This file is deliberately stdlib-only and imports NOTHING from ``exposure_sim``.
Observation classification, cessation timelines, reappearance metrics, record
comparison and decision cross-checks are re-implemented here from the persisted
raw evidence, so a bug shared with the production path (``e7_probe`` /
``e7_pilot``) cannot make the audit silently agree with it.

Ground truth vs comparison targets
----------------------------------
Ground truth = ``raw/<trial>/{events,observations}.jsonl``, the run-time
``raw/<trial>/summary.json``, ``defender-decisions.json`` (the controller's own
DynamoDB state, exported before ``terraform destroy``) and ``configuration.json``.
``trials.csv`` and ``summary.json`` (aggregate) are DERIVED reports and are used
only as comparison targets: a disagreement is a failure, never evidence.

Timing provenance (the one narrow dependency)
---------------------------------------------
Cessation times are seconds after the harness's activation instant on the
monotonic clock (``t_offset_s`` in observations.jsonl is monotonic time since
resource deletion). That activation offset (``activation_submitted_at_s``) was
NOT persisted in the ``activation`` event; the only run-time record of it is the
per-trial ``raw/<trial>/summary.json`` written by the harness when the trial
ended (``trials.csv`` merely copies it). It is therefore a per-trial scalar
taken on trust from that file. The audit does NOT take it on faith beyond that:
which rounds are first/sustained clear, streak logic, reappearance and every
count come from the observations alone (rounds are split pre/post by their
persisted ``phase`` label, and that split must agree with the offset), and the
offset itself is bounded two independent ways:
  (1) last pre-activation round time < offset <= first post-activation round time;
  (2) offset ~= (activation event UTC - deletion event UTC) within a few seconds
      (both are raw event timestamps; the activation event is stamped after the
      arm/put-events calls, so it trails the offset by 0.5-4.2 s here).
No historical raw field is fabricated or back-filled. Exact cessation SECONDS
therefore rest on that one scalar; which round/streak they refer to does not.
"""

from __future__ import annotations

import argparse
import csv
import json
from datetime import datetime
from pathlib import Path
from typing import Any

HERE = Path(__file__).parent

RESOLVERS = ("cloudflare", "google")
VALID_RCODES = (0, 3)  # NOERROR/NODATA, NXDOMAIN: the only DNS absence evidence
CLEAR = ("owner", "other", "none")
EXPECTED_TTL = 60
FINAL_POLICY = "delete_record"
# activation event UTC - deletion event UTC - recorded offset, observed range
# 0.55-4.19 s over the 30 takeover trials; allow generous slack either side.
EVENT_ESTIMATE_SLACK = (-0.5, 6.0)
# TTL timing check (exploratory; see the report's 'ttl_timing_check'): a cached
# answer showing ``ttl`` seconds remaining was fetched no earlier than
# (observation time) - (original TTL - ttl). The original TTL is at most the
# 60 s the harness published; a shorter chain TTL would only push the fill later.
RECORD_TTL_UPPER_BOUND_S = 60
FILL_ROUND_MARGIN_S = 1.5  # round timestamp is stamped after the queries/fetches
POST_SUBMIT_FILL_MARGIN_S = 2.0  # slack for unmeasured harness/Lambda clock skew

FULL_MATRIX = {
    ("eb", "takeover", "event"): 8,
    ("eb", "takeover", "sweep"): 7,
    ("s3", "takeover", "event"): 8,
    ("s3", "takeover", "sweep"): 7,
    ("eb", "benign-control", "event"): 4,
    ("eb", "benign-control", "sweep"): 4,
    ("s3", "benign-control", "event"): 4,
    ("s3", "benign-control", "sweep"): 3,
}
EXPECTED_SUPERSEDED = (
    "canary-s3-takeover-event-aborted-bucket-conflict",
    "canary-s3-takeover-event-aborted-bucket-conflict-2",
    "canary-s3-takeover-event-harness-stale-decision-bug",
    "canary-s3-takeover-event-notifyonly-validation",
    "canary-s3-takeover-sweep-aborted-bucket-conflict",
    "canary-s3-takeover-sweep-aborted-bucket-conflict-2",
    "canary-s3-takeover-sweep-harness-stale-decision-bug",
    "canary-s3-takeover-sweep-notifyonly-validation",
)


class Findings:
    def __init__(self) -> None:
        self.items: list[dict[str, str]] = []

    def add(self, trial: str, check: str, detail: str) -> None:
        self.items.append({"trial": trial, "check": check, "detail": detail})


def utc(value: Any) -> datetime | None:
    if not value or not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else None


def read_jsonl(path: Path, trial: str, label: str, out: Findings) -> list[dict]:
    if not path.is_file():
        out.add(trial, f"{label}-missing", f"{path.name} does not exist")
        return []
    rows = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as error:
            out.add(trial, f"{label}-corrupt", f"line {number}: {error}")
            continue
        if not isinstance(row, dict):
            out.add(trial, f"{label}-corrupt", f"line {number}: not an object")
            continue
        rows.append(row)
    if not rows:
        out.add(trial, f"{label}-empty", f"{path.name} has no records")
    return rows


def read_json(path: Path, trial: str, label: str, out: Findings) -> Any:
    if not path.is_file():
        out.add(trial, f"{label}-missing", f"{path.name} does not exist")
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as error:
        out.add(trial, f"{label}-corrupt", str(error))
        return None


# --------------------------------------------------------------------------
# Independent observation classification
# --------------------------------------------------------------------------


def first_event(events: list[dict], kind: str, actor: str | None = None) -> dict | None:
    for e in events:
        if e.get("event_type") == kind and (actor is None or e.get("actor") == actor):
            return e
    return None


def derive_state(obs: dict) -> tuple[str | None, str]:
    """Re-derive one resolver observation's content class from its persisted
    fields. Returns (state, problem). ``state`` is None where the persisted
    fields cannot determine it uniquely (attacker vs owner vs other body), in
    which case the recorded content must be one of the candidates in
    ``problem`` ("attacker|owner|other")."""
    status = obs.get("dns_status")
    available = obs.get("dns_available")
    if available is not True:
        return "unavailable", ""
    if isinstance(status, bool) or not isinstance(status, int):
        return "unavailable", ""
    if status not in VALID_RCODES:
        return "unavailable", ""
    if not obs.get("ips"):
        return "none", ""
    if obs.get("fetch_error"):
        return "unavailable", ""
    http = obs.get("http_status")
    if not isinstance(http, int) or isinstance(http, bool) or http == 0:
        return "unavailable", "missing http_status for a fetched observation"
    if http != 200:
        return "other", ""
    return None, "attacker|owner|other"


def audit_observations(
    rows: list[dict], trial: str, expected_pre: int, sustain: int, out: Findings
) -> list[dict] | None:
    """Validate a trial's rounds; return normalised rounds (state per resolver)
    or None if the file is unusable."""
    rounds: list[dict] = []
    prev_t = None
    prev_ts = None
    ok = True
    for index, row in enumerate(rows, 1):
        if row.get("sequence") != index:
            out.add(
                trial,
                "obs-sequence",
                f"round {index} has sequence {row.get('sequence')}",
            )
            ok = False
        phase = row.get("phase")
        if phase not in ("pre_activation", "post_activation"):
            out.add(trial, "obs-phase", f"round {index}: phase={phase!r}")
            ok = False
        t = row.get("t_offset_s")
        if not isinstance(t, int | float) or isinstance(t, bool):
            out.add(trial, "obs-time", f"round {index}: t_offset_s={t!r}")
            ok = False
            continue
        if prev_t is not None and not t > prev_t:
            out.add(trial, "obs-time", f"round {index}: t_offset_s not increasing")
            ok = False
        prev_t = t
        ts = utc(row.get("timestamp_utc"))
        if ts is None:
            out.add(trial, "obs-time", f"round {index}: bad timestamp_utc")
            ok = False
        elif prev_ts is not None and ts < prev_ts:
            out.add(trial, "obs-time", f"round {index}: timestamp_utc decreasing")
            ok = False
        prev_ts = ts or prev_ts
        resolvers = row.get("resolvers")
        if not isinstance(resolvers, dict) or sorted(resolvers) != list(RESOLVERS):
            out.add(
                trial,
                "resolver-coverage",
                f"round {index}: resolvers={sorted(resolvers) if isinstance(resolvers, dict) else resolvers!r}"
                f" (expected exactly {list(RESOLVERS)})",
            )
            ok = False
            continue
        states = {}
        for name, obs in resolvers.items():
            derived, problem = derive_state(obs)
            recorded = obs.get("content")
            if derived is None:
                if recorded not in ("attacker", "owner", "other"):
                    out.add(
                        trial,
                        "obs-classification",
                        f"round {index} {name}: content={recorded!r} but a 200 fetch"
                        " must be attacker/owner/other",
                    )
                    ok = False
                states[name] = recorded
            else:
                if problem or recorded != derived:
                    out.add(
                        trial,
                        "obs-classification",
                        f"round {index} {name}: recorded={recorded!r} "
                        f"re-derived={derived!r} {problem}".strip(),
                    )
                    ok = False
                states[name] = derived
        rounds.append(
            {
                "i": index,
                "phase": phase,
                "t": float(t),
                "ts": ts,
                "states": states,
                "obs": resolvers,
            }
        )
    pre = [r for r in rounds if r["phase"] == "pre_activation"]
    post = [r for r in rounds if r["phase"] == "post_activation"]
    if len(pre) != expected_pre:
        out.add(trial, "obs-phase", f"{len(pre)} pre rounds, expected {expected_pre}")
        ok = False
    if len(post) < sustain:
        out.add(trial, "obs-phase", f"only {len(post)} post rounds (< {sustain})")
        ok = False
    seen_post = False
    for r in rounds:
        if r["phase"] == "post_activation":
            seen_post = True
        elif seen_post:
            out.add(trial, "obs-phase", "pre round after a post round")
            ok = False
            break
    return rounds if ok else None


def all_clear(states: dict) -> bool:
    return all(s in CLEAR for s in states.values())


def any_clear(states: dict) -> bool:
    return any(s in CLEAR for s in states.values())


def recompute_timeline(post: list[dict], t_ref: float, sustain: int) -> dict:
    """First/sustained cessation, total relapse and per-resolver recurrence
    from post-activation rounds (written independently of production code)."""
    first = None
    for r in post:
        if any_clear(r["states"]):
            first = r["t"] - t_ref
            break
    sustained = None
    streak_start = None
    run = 0
    for r in post:
        if all_clear(r["states"]):
            if run == 0:
                streak_start = r
            run += 1
            if run == sustain:
                sustained = streak_start["t"] - t_ref
                break
        else:
            run = 0
    total_relapse = False
    if first is not None:
        after_first = False
        for r in post:
            if any_clear(r["states"]):
                after_first = True
            elif after_first:
                total_relapse = True
    flips: list[tuple[str, dict]] = []
    last: dict[str, str] = {}
    for r in post:
        for name in RESOLVERS:
            state = r["states"][name]
            if state == "unavailable":
                continue
            clear = state in CLEAR
            if not clear and last.get(name) == "clear":
                flips.append((name, r))
            last[name] = "clear" if clear else "attacker"
    unavailable = sum(
        1 for r in post for s in r["states"].values() if s == "unavailable"
    )
    return {
        "first": first,
        "sustained": sustained,
        "total_relapse": total_relapse,
        "flips": flips,
        "unavailable": unavailable,
    }


def streak_is_verified(
    post: list[dict], t_ref: float, sustained: float, n: int
) -> bool:
    """The reported sustained start must be followed by n rounds that are each
    verified clear on every resolver with zero UNAVAILABLE observations."""
    for index, r in enumerate(post):
        if abs((r["t"] - t_ref) - sustained) < 1e-9:
            window = post[index : index + n]
            return len(window) == n and all(
                all(s in CLEAR for s in w["states"].values()) for w in window
            )
    return False


# --------------------------------------------------------------------------
# Independent record comparison
# --------------------------------------------------------------------------


def record_exact(record: Any, hostname: str, target: str, ttl: int) -> bool:
    if not isinstance(record, dict):
        return False
    if str(record.get("Name", "")).rstrip(".") != hostname.rstrip("."):
        return False
    if record.get("Type") != "CNAME":
        return False
    try:
        if int(record.get("TTL")) != ttl:
            return False
    except (TypeError, ValueError):
        return False
    values = [
        str(rr.get("Value", "")).rstrip(".") for rr in record.get("ResourceRecords", [])
    ]
    return values == [target.rstrip(".")]


def same_record(a: Any, b: Any) -> bool:
    if not isinstance(a, dict) or not isinstance(b, dict):
        return False

    def norm(r: dict) -> tuple:
        return (
            str(r.get("Name", "")).rstrip("."),
            r.get("Type"),
            int(r.get("TTL", -1)),
            tuple(
                str(rr.get("Value", "")).rstrip(".")
                for rr in r.get("ResourceRecords", [])
            ),
        )

    return norm(a) == norm(b)


# --------------------------------------------------------------------------
# The audit
# --------------------------------------------------------------------------


def expected_ids(matrix: dict) -> dict[str, tuple[str, str, str]]:
    ids = {}
    for (service, scenario, trigger), n in matrix.items():
        for i in range(1, n + 1):
            ids[f"{service}-{scenario}-{trigger}-{i:03d}"] = (
                service,
                scenario,
                trigger,
            )
    return ids


def num(value: Any) -> float | None:
    try:
        return None if value in ("", None) else float(value)
    except (TypeError, ValueError):
        return None


def boolean(value: Any) -> bool | None:
    text = str(value).strip().lower()
    return True if text == "true" else False if text == "false" else None


def close(csv_value: Any, recomputed: float | None) -> bool:
    recorded = num(csv_value)
    if recorded is None or recomputed is None:
        return recorded is None and recomputed is None
    return abs(recorded - recomputed) < 1e-6


def run_audit(
    campaign_dir: Path,
    matrix: dict | None = None,
    expected_superseded: tuple[str, ...] | None = None,
) -> dict:
    matrix = FULL_MATRIX if matrix is None else matrix
    expected_superseded = (
        EXPECTED_SUPERSEDED if expected_superseded is None else expected_superseded
    )
    out = Findings()
    raw_dir = campaign_dir / "raw"
    ids = expected_ids(matrix)
    canary_ids = {
        f"canary-{service}-{scenario}-{trigger}": (service, scenario, trigger)
        for (service, scenario, trigger) in matrix
    }

    config = (
        read_json(
            campaign_dir / "configuration.json", "(campaign)", "configuration", out
        )
        or {}
    )
    sustain = int(config.get("sustain_rounds", 0) or 0)
    expected_pre = int(config.get("observation_rounds_before", -1))
    if sustain < 1 or expected_pre < 0:
        out.add(
            "(campaign)",
            "configuration",
            "sustain_rounds/observation_rounds_before missing",
        )
        sustain, expected_pre = max(sustain, 1), max(expected_pre, 0)
    region = config.get("region", "us-east-1")

    # ---- trials.csv (comparison target): structure ----
    csv_path = campaign_dir / "trials.csv"
    rows_by_id: dict[str, dict] = {}
    if not csv_path.is_file():
        out.add("(campaign)", "trials-csv-missing", "trials.csv does not exist")
    else:
        with csv_path.open(encoding="utf-8", newline="") as stream:
            reader = csv.DictReader(stream)
            columns = set(reader.fieldnames or [])
            for needed in (
                "trial_id",
                "status",
                "first_cessation_s",
                "sustained_cessation_s",
                "reappeared",
                "resolver_reappeared",
                "resolver_reappearance_events",
                "unavailable_resolver_observations",
                "record_unchanged",
                "mutation_submitted_utc",
                "classification",
                "action",
                "activation_submitted_at_s",
            ):
                if needed not in columns:
                    out.add(
                        "(campaign)", "trials-csv-columns", f"missing column {needed!r}"
                    )
            for row in reader:
                trial_id = row.get("trial_id", "")
                if trial_id in rows_by_id:
                    out.add(trial_id, "trials-csv-duplicate", "duplicate trial_id row")
                rows_by_id[trial_id] = row

    # ---- matrix: exact presence on disk and in trials.csv ----
    dirs = (
        sorted(p.name for p in raw_dir.iterdir() if p.is_dir())
        if raw_dir.is_dir()
        else []
    )
    if not raw_dir.is_dir():
        out.add("(campaign)", "raw-missing", "raw/ does not exist")
    for trial_id in ids:
        if trial_id not in dirs:
            out.add(trial_id, "matrix", "expected trial directory is missing")
        if trial_id not in rows_by_id:
            out.add(trial_id, "matrix", "expected trial is missing from trials.csv")
    confirmatory_in_csv = [t for t in rows_by_id if not t.startswith("canary-")]
    for trial_id in sorted(confirmatory_in_csv):
        if trial_id not in ids:
            out.add(trial_id, "matrix", "unexpected confirmatory row in trials.csv")
    for name in dirs:
        if name in ids or name in canary_ids or name in expected_superseded:
            continue
        out.add(name, "matrix", "unexpected directory under raw/")
    for name in canary_ids:
        if name not in dirs:
            out.add(name, "matrix", "retained canary directory is missing")
    for name in expected_superseded:
        if name not in dirs:
            out.add(name, "matrix", "superseded attempt directory is missing")
        elif not (raw_dir / name / "SUPERSEDED.md").is_file():
            out.add(name, "matrix", "superseded attempt has no SUPERSEDED.md")

    # ---- defender export ----
    export = (
        read_json(
            campaign_dir / "defender-decisions.json",
            "(campaign)",
            "defender-export",
            out,
        )
        or {}
    )
    registrations = export.get("registrations", [])
    decisions = [
        d.get("decision")
        for d in export.get("decisions", [])
        if isinstance(d.get("decision"), dict)
    ]
    if export:
        if export.get("registration_count") != len(registrations):
            out.add(
                "(campaign)",
                "defender-export",
                "registration_count != len(registrations)",
            )
        if export.get("decision_count") != len(export.get("decisions", [])):
            out.add("(campaign)", "defender-export", "decision_count != len(decisions)")
        if len(decisions) != len(export.get("decisions", [])):
            out.add(
                "(campaign)",
                "defender-export",
                "a decision item has no parsed decision",
            )
    reg_by_host = {r.get("hostname"): r for r in registrations}
    dec_by_host: dict[str, list[dict]] = {}
    for d in decisions:
        dec_by_host.setdefault(d.get("hostname"), []).append(d)
    subtree = config.get("subtree", "")

    def host_of(trial_id: str) -> str:
        return f"e7-{trial_id}.{subtree}"

    known_hosts = {
        host_of(t) for t in list(ids) + list(canary_ids) + list(expected_superseded)
    }
    for host in sorted(dec_by_host):
        if host not in known_hosts:
            out.add(
                str(host),
                "defender-export",
                "decision for a hostname outside the audited set",
            )
    for host in sorted(h for h in reg_by_host if h not in known_hosts):
        out.add(str(host), "defender-export", "registration outside the audited set")

    trial_reports: dict[str, dict] = {}
    dns_hist: dict[str, int] = {}
    dns_invalid = {"count": 0}
    reappearance_rows: list[dict] = []
    recomputed_outcomes: dict[str, dict] = {}
    offsets: list[tuple[str, float]] = []
    post_streak: dict[str, dict] = {}

    def dns_scan(rounds: list[dict]) -> None:
        for r in rounds:
            for obs in r["obs"].values():
                key = f"dns_status={obs.get('dns_status')!r} available={obs.get('dns_available')!r}"
                dns_hist[key] = dns_hist.get(key, 0) + 1
                if (
                    obs.get("dns_available") is not True
                    or obs.get("dns_status") not in VALID_RCODES
                ):
                    dns_invalid["count"] += 1

    # ---- per-trial ----
    for trial_id, (service, scenario, trigger) in sorted(ids.items()):
        tdir = raw_dir / trial_id
        row = rows_by_id.get(trial_id)
        if not tdir.is_dir() or row is None:
            continue
        host = host_of(trial_id)
        raw = read_json(tdir / "summary.json", trial_id, "summary", out)
        events = read_jsonl(tdir / "events.jsonl", trial_id, "events", out)
        obs_rows = read_jsonl(
            tdir / "observations.jsonl", trial_id, "observations", out
        )
        if raw is None or not events or not obs_rows:
            continue
        takeover = scenario == "takeover"
        outcomes = recomputed_outcomes.setdefault(
            f"{service}-{scenario}-{trigger}",
            {
                "trials": 0,
                "contained": 0,
                "untouched": 0,
                "false_containment": 0,
                "other": 0,
            },
        )
        outcomes["trials"] += 1

        # raw run-time summary vs the derived csv row
        for field in (
            "status",
            "classification",
            "action",
            "mutation_submitted_utc",
            "decision_started_utc",
            "decision_made_utc",
            "activation_utc",
            "route53_insync_observed_utc",
            "trigger",
            "service",
            "scenario",
            "hostname",
        ):
            if str(raw.get(field, "")) != str(row.get(field, "")):
                out.add(
                    trial_id,
                    "csv-vs-raw-summary",
                    f"{field}: csv={row.get(field)!r} raw={raw.get(field)!r}",
                )
        if raw.get("hostname") != host or (raw.get("service"), raw.get("trigger")) != (
            service,
            trigger,
        ):
            out.add(
                trial_id,
                "identity",
                "raw summary identity does not match the matrix cell",
            )
        if raw.get("cleanup_status") != "complete" or raw.get("error_count"):
            out.add(
                trial_id,
                "cleanup",
                f"cleanup_status={raw.get('cleanup_status')} error_count={raw.get('error_count')}",
            )

        # ---- events ----
        seqs = [e.get("sequence") for e in events]
        if seqs != list(range(1, len(events) + 1)):
            out.add(trial_id, "events-sequence", f"sequences {seqs}")
        if any(e.get("trial_id") != trial_id for e in events):
            out.add(
                trial_id, "events-identity", "an event carries a different trial_id"
            )
        if any(e.get("event_type") == "fatal" for e in events):
            out.add(trial_id, "events-fatal", "a fatal event is recorded")
        times = [utc(e.get("timestamp_utc")) for e in events]
        if any(t is None for t in times) or any(
            b < a for a, b in zip(times, times[1:], strict=False) if a and b
        ):
            out.add(trial_id, "events-time", "missing/decreasing event timestamps")
        by_type: dict[str, list[dict]] = {}
        for e in events:
            by_type.setdefault(e.get("event_type", ""), []).append(e)
        order = [e.get("event_type") for e in events]

        setup = first_event(events, "setup")
        owner_gt = first_event(events, "ground_truth", "owner")
        deletion = first_event(events, "deletion")
        activation = first_event(events, "activation")
        check = first_event(events, "record_check")
        for label, event in (
            ("setup", setup),
            ("owner ground_truth", owner_gt),
            ("deletion", deletion),
            ("activation", activation),
            ("record_check", check),
        ):
            if event is None or event.get("outcome") not in (
                "success",
                "unchanged",
                "changed",
            ):
                out.add(
                    trial_id,
                    "events-required",
                    f"{label} event missing or unsuccessful",
                )
        if None in (setup, owner_gt, deletion, activation, check):
            continue
        if (
            not order.index("setup")
            < order.index("deletion")
            < order.index("activation")
            < order.index("record_check")
        ):
            out.add(trial_id, "events-order", f"unexpected order {order}")
        if owner_gt.get("outcome") != "success":
            out.add(
                trial_id, "ground-truth", "owner marker not verified before deletion"
            )
        if takeover:
            attacker_gt = first_event(events, "ground_truth", "attacker")
            if attacker_gt is None or attacker_gt.get("outcome") != "success":
                out.add(
                    trial_id,
                    "ground-truth",
                    "no verified external control (attacker marker) before activation",
                )
            elif order.index("ground_truth") > order.index("activation") or not (
                utc(attacker_gt["timestamp_utc"]) <= utc(activation["timestamp_utc"])
                and attacker_gt["sequence"] < activation["sequence"]
            ):
                out.add(
                    trial_id,
                    "ground-truth",
                    "attacker control not verified before activation",
                )
            if raw.get("external_control_verified") is not True:
                out.add(
                    trial_id,
                    "ground-truth",
                    "raw summary external_control_verified is not true",
                )
        else:
            redeploy = first_event(events, "redeploy")
            if (
                redeploy is None
                or redeploy.get("outcome") != "success"
                or redeploy["sequence"] > activation["sequence"]
            ):
                out.add(
                    trial_id,
                    "redeploy",
                    "no successful owner redeployment verified before activation",
                )

        # ---- observations ----
        rounds = audit_observations(obs_rows, trial_id, expected_pre, sustain, out)
        if rounds is None:
            continue
        dns_scan(rounds)
        pre = [r for r in rounds if r["phase"] == "pre_activation"]
        post = [r for r in rounds if r["phase"] == "post_activation"]

        # ---- activation offset provenance ----
        offset = raw.get("activation_submitted_at_s")
        if not isinstance(offset, int | float) or isinstance(offset, bool):
            out.add(
                trial_id,
                "activation-offset",
                "raw summary has no activation_submitted_at_s",
            )
            continue
        if not close(row.get("activation_submitted_at_s"), float(offset)):
            out.add(
                trial_id,
                "activation-offset",
                f"csv={row.get('activation_submitted_at_s')!r} raw={offset!r}",
            )
        if not (pre[-1]["t"] < offset <= post[0]["t"]):
            out.add(
                trial_id,
                "activation-offset",
                f"offset {offset} not in ({pre[-1]['t']}, {post[0]['t']}]",
            )
        estimate = (
            utc(activation["timestamp_utc"]) - utc(deletion["timestamp_utc"])
        ).total_seconds() - offset
        if not (EVENT_ESTIMATE_SLACK[0] <= estimate <= EVENT_ESTIMATE_SLACK[1]):
            out.add(
                trial_id,
                "activation-offset",
                f"event-time estimate differs from offset by {estimate:.2f}s",
            )
        offsets.append((trial_id, estimate))

        # ---- decisions: cross-check against the defender's own export ----
        reg = reg_by_host.get(host)
        if reg is None:
            out.add(
                trial_id,
                "defender-registration",
                "no registration exported for this hostname",
            )
        else:
            if reg.get("service") != service:
                out.add(
                    trial_id, "defender-registration", f"service={reg.get('service')!r}"
                )
            if reg.get("paths") != trigger:
                out.add(
                    trial_id,
                    "defender-registration",
                    f"armed paths={reg.get('paths')!r}, expected {trigger!r}",
                )
        host_decisions = dec_by_host.get(host, [])
        act_ts = utc(raw.get("activation_utc"))
        if act_ts is None:
            out.add(trial_id, "decision", "raw summary has no parseable activation_utc")
            continue
        for d in host_decisions:
            finished = utc(d.get("finished_at"))
            if finished is None or finished < act_ts:
                out.add(
                    trial_id,
                    "decision",
                    "exported decision predates this trial's activation",
                )
        raw_decision = (raw.get("raw") or {}).get("decision")
        exported = None
        if not raw_decision:
            out.add(trial_id, "decision", "raw summary recorded no defender decision")
        else:
            exported = next(
                (
                    d
                    for d in host_decisions
                    if d.get("dedupe_key") == raw_decision.get("dedupe_key")
                ),
                None,
            )
            if exported is None:
                out.add(
                    trial_id,
                    "decision",
                    "raw decision is not in defender-decisions.json",
                )
            else:
                for key in (
                    "classification",
                    "action",
                    "policy",
                    "trigger",
                    "started_at",
                    "finished_at",
                    "decided_at",
                    "hostname",
                ):
                    if exported.get(key) != raw_decision.get(key):
                        out.add(
                            trial_id,
                            "decision",
                            f"{key}: export={exported.get(key)!r} raw={raw_decision.get(key)!r}",
                        )
                if (exported.get("mutation") or {}) != (
                    raw_decision.get("mutation") or {}
                ):
                    out.add(
                        trial_id,
                        "decision",
                        "mutation differs between export and raw summary",
                    )
                if exported.get("trigger") != trigger:
                    out.add(
                        trial_id,
                        "decision",
                        f"trigger={exported.get('trigger')!r}, expected {trigger!r}",
                    )
                if exported.get("policy") != FINAL_POLICY:
                    out.add(
                        trial_id,
                        "decision",
                        f"policy={exported.get('policy')!r}, expected {FINAL_POLICY!r}",
                    )
                if exported.get("classification") != row.get("classification"):
                    out.add(
                        trial_id,
                        "decision",
                        "csv classification differs from the exported decision",
                    )
                if exported.get("action") != row.get("action"):
                    out.add(
                        trial_id,
                        "decision",
                        "csv action differs from the exported decision",
                    )
        mutations = [
            d
            for d in host_decisions
            if (d.get("mutation") or {}).get("outcome") == "submitted"
        ]
        submitted = (
            exported is not None
            and (exported.get("mutation") or {}).get("outcome") == "submitted"
        )
        if submitted:
            m = exported["mutation"]
            if not m.get("change_id") or not m.get("submitted_at"):
                out.add(
                    trial_id,
                    "decision",
                    "submitted mutation lacks change_id/submitted_at",
                )
            if m.get("submitted_at") != row.get("mutation_submitted_utc"):
                out.add(
                    trial_id,
                    "decision",
                    "csv mutation_submitted_utc differs from the exported decision",
                )
        elif row.get("mutation_submitted_utc"):
            out.add(
                trial_id,
                "decision",
                "csv reports a mutation the export does not contain",
            )
        if len(mutations) > (1 if submitted else 0):
            out.add(
                trial_id,
                "decision",
                f"{len(mutations)} submitted mutations exported for this hostname",
            )

        # ---- record check ----
        snapshot = check["details"].get("observed_record")
        exp_target = check["details"].get("expected_target")
        exp_ttl = check["details"].get("expected_ttl")
        if exp_ttl != EXPECTED_TTL:
            out.add(trial_id, "record", f"expected_ttl={exp_ttl!r}")
        if reg is not None and reg.get("expected_target") != exp_target:
            out.add(
                trial_id,
                "record",
                "record_check expected_target differs from the defender registration",
            )
        want_target = (
            f"{host}.s3-website-{region}.amazonaws.com"
            if service == "s3"
            else (setup.get("details") or {}).get("cname")
        )
        if want_target is None or str(want_target).rstrip(".") != str(
            exp_target
        ).rstrip("."):
            out.add(
                trial_id,
                "record",
                f"expected_target {exp_target!r} not derivable from setup ({want_target!r})",
            )
        unchanged = record_exact(snapshot, host, str(exp_target), EXPECTED_TTL)
        if boolean(row.get("record_unchanged")) is not unchanged:
            out.add(
                trial_id,
                "record",
                f"csv record_unchanged={row.get('record_unchanged')!r} recomputed={unchanged}",
            )

        # ---- scenario-specific recomputation ----
        if takeover:
            t = recompute_timeline(post, float(offset), sustain)
            for name, recorded, got in (
                ("first_cessation_s", row.get("first_cessation_s"), t["first"]),
                (
                    "sustained_cessation_s",
                    row.get("sustained_cessation_s"),
                    t["sustained"],
                ),
            ):
                if not close(recorded, got):
                    out.add(
                        trial_id,
                        "timeline",
                        f"{name}: csv={recorded!r} recomputed={got!r}",
                    )
            if boolean(row.get("reappeared")) is not t["total_relapse"]:
                out.add(
                    trial_id,
                    "timeline",
                    f"reappeared(total relapse): csv={row.get('reappeared')!r} recomputed={t['total_relapse']}",
                )
            if boolean(row.get("resolver_reappeared")) is not bool(t["flips"]):
                out.add(
                    trial_id,
                    "timeline",
                    f"resolver_reappeared: csv={row.get('resolver_reappeared')!r} recomputed={bool(t['flips'])}",
                )
            if num(row.get("resolver_reappearance_events")) != float(len(t["flips"])):
                out.add(
                    trial_id,
                    "timeline",
                    f"resolver_reappearance_events: csv={row.get('resolver_reappearance_events')!r} recomputed={len(t['flips'])}",
                )
            if num(row.get("unavailable_resolver_observations")) != float(
                t["unavailable"]
            ):
                out.add(
                    trial_id,
                    "timeline",
                    f"unavailable observations: csv={row.get('unavailable_resolver_observations')!r} recomputed={t['unavailable']}",
                )
            if t["sustained"] is not None and not streak_is_verified(
                post, float(offset), t["sustained"], sustain
            ):
                out.add(
                    trial_id,
                    "cessation-streak",
                    f"no {sustain} consecutive verified-clear rounds at the reported start",
                )
            phase_split = [r for r in rounds if r["t"] >= offset]
            if [r["i"] for r in phase_split] != [r["i"] for r in post]:
                out.add(
                    trial_id,
                    "activation-offset",
                    "phase labels disagree with the t >= offset partition",
                )
            if submitted and snapshot is not None:
                out.add(
                    trial_id,
                    "record",
                    "record still present after a submitted delete_record",
                )
            if exported is not None and (
                exported.get("classification"),
                exported.get("action"),
            ) != ("external_confirmed", "delete_record"):
                out.add(
                    trial_id,
                    "decision",
                    f"takeover decision is {exported.get('classification')}/{exported.get('action')}",
                )
            if t["sustained"] is not None:
                start = next(
                    i
                    for i, r in enumerate(post)
                    if abs((r["t"] - float(offset)) - t["sustained"]) < 1e-9
                )
                after_streak = [
                    (name, round(r["t"] - float(offset), 1))
                    for r in post[start + sustain :]
                    for name, state in r["states"].items()
                    if state == "attacker"
                ]
                post_streak[trial_id] = {
                    "attacker_observations_after_streak": after_streak,
                    "all_resolvers_clear_in_final_streak_length_rounds": all(
                        all_clear(r["states"]) for r in post[-sustain:]
                    ),
                }
            contained = submitted and t["sustained"] is not None
            expected_status = "contained" if contained else "not_contained"
            if exported is None:
                expected_status = "no_containment_decision"
            if row.get("status") != expected_status:
                out.add(
                    trial_id,
                    "status",
                    f"csv status={row.get('status')!r} recomputed={expected_status!r}",
                )
            outcomes["contained" if contained else "other"] += 1

            # reappearance provenance (INSYNC vs the first recurrence)
            insync = utc(raw.get("route53_insync_observed_utc"))
            mut_at = utc(((exported or {}).get("mutation") or {}).get("submitted_at"))
            relapse_round = None
            if t["total_relapse"]:
                seen = False
                for r in post:
                    if any_clear(r["states"]):
                        seen = True
                    elif seen:
                        relapse_round = r
                        break
            if t["flips"] or t["total_relapse"]:
                first_flip = t["flips"][0][1] if t["flips"] else None
                reappearance_rows.append(
                    {
                        "trial": trial_id,
                        "cell": f"{service}-{trigger}",
                        "total_relapse": t["total_relapse"],
                        "total_relapse_round_utc": (
                            relapse_round["ts"].isoformat() if relapse_round else None
                        ),
                        "resolver_flip_events": [
                            {
                                "resolver": n,
                                "round_utc": r["ts"].isoformat(),
                                "seconds_after_mutation_submitted": (
                                    round((r["ts"] - mut_at).total_seconds(), 3)
                                    if mut_at
                                    else None
                                ),
                                "reported_ttl": r["obs"][n].get("ttl"),
                                "implied_cache_fill_lower_bound_s_after_mutation_submitted": (
                                    None
                                    if not mut_at
                                    or not isinstance(r["obs"][n].get("ttl"), int)
                                    else round(
                                        (r["ts"] - mut_at).total_seconds()
                                        - FILL_ROUND_MARGIN_S
                                        - (
                                            RECORD_TTL_UPPER_BOUND_S
                                            - r["obs"][n]["ttl"]
                                        ),
                                        3,
                                    )
                                ),
                            }
                            for n, r in t["flips"]
                        ],
                        "first_recurrence_round_utc": min(
                            [x["ts"] for x in (relapse_round, first_flip) if x]
                        ).isoformat(),
                        "route53_insync_observed_utc": (
                            insync.isoformat() if insync else None
                        ),
                        "insync_observed_before_first_total_relapse": (
                            None
                            if not relapse_round or insync is None
                            else insync < relapse_round["ts"]
                        ),
                        "insync_observed_before_first_resolver_flip": (
                            None
                            if not first_flip or insync is None
                            else insync < first_flip["ts"]
                        ),
                    }
                )
        else:
            if exported is None or not host_decisions:
                expected_status = "control_no_decision"
                out.add(trial_id, "decision", "control has no fresh defender decision")
            elif mutations or not unchanged:
                expected_status = "false_containment"
            else:
                expected_status = "control_untouched"
            if row.get("status") != expected_status:
                out.add(
                    trial_id,
                    "status",
                    f"csv status={row.get('status')!r} recomputed={expected_status!r}",
                )
            # The sweep keeps evaluating an armed registration until it expires,
            # including AFTER the harness's own cleanup removed the test record.
            # Decisions finished by the record_check instant are in-window and
            # must be owner_verified/none; later ones may only be the benign
            # record_absent/none (nothing left to mutate) or one more
            # owner_verified/none that landed before cleanup. Any submitted
            # mutation, in or out of window, is rejected separately above.
            window_end = utc(check.get("timestamp_utc"))
            for d in host_decisions:
                pair = (d.get("classification"), d.get("action"))
                finished = utc(d.get("finished_at"))
                in_window = (
                    finished is not None
                    and window_end is not None
                    and finished <= window_end
                )
                if in_window and pair != ("owner_verified", "none"):
                    out.add(
                        trial_id,
                        "decision",
                        f"in-window control decision is {pair[0]}/{pair[1]}, not owner_verified/none",
                    )
                if not in_window and pair not in (
                    ("record_absent", "none"),
                    ("owner_verified", "none"),
                ):
                    out.add(
                        trial_id,
                        "decision",
                        f"post-window control decision is {pair[0]}/{pair[1]}, expected record_absent/none or owner_verified/none",
                    )
            if not any(
                utc(d.get("finished_at"))
                and window_end
                and utc(d.get("finished_at")) <= window_end
                for d in host_decisions
            ):
                out.add(trial_id, "decision", "no in-window control decision")
            for d in host_decisions:
                if d.get("policy") != FINAL_POLICY:
                    out.add(
                        trial_id,
                        "decision",
                        f"control decision under policy {d.get('policy')!r}",
                    )
                if d.get("trigger") != trigger:
                    out.add(
                        trial_id,
                        "decision",
                        f"control decision trigger {d.get('trigger')!r}",
                    )
            pre_record = ((exported or {}).get("evidence") or {}).get("record")
            if exported is not None and not same_record(pre_record, snapshot):
                out.add(
                    trial_id,
                    "record",
                    "pre-mutation snapshot (defender evidence) != post-wait Route 53 record",
                )
            outcomes[
                {
                    "control_untouched": "untouched",
                    "false_containment": "false_containment",
                }.get(expected_status, "other")
            ] += 1

        trial_reports[trial_id] = {"cell": f"{service}-{scenario}-{trigger}"}

    # ---- retained canaries: strict final-policy gate, recomputed from raw ----
    canary_gate: dict[str, dict] = {}
    for name, (_service, scenario, trigger) in sorted(canary_ids.items()):
        tdir = raw_dir / name
        raw = (
            read_json(tdir / "summary.json", name, "canary-summary", out)
            if tdir.is_dir()
            else None
        )
        if raw is None:
            continue
        events = read_jsonl(tdir / "events.jsonl", name, "canary-events", out)
        host = host_of(name)
        reasons: list[str] = []
        act_ts = utc(raw.get("activation_utc"))
        decs = dec_by_host.get(host, [])
        checks_ = [e for e in events if e.get("event_type") == "record_check"]
        window_end = utc(checks_[-1].get("timestamp_utc")) if checks_ else None
        # In-window = finished between this canary's activation and its own record
        # check. Later decisions (sweep re-evaluating a still-armed registration
        # after the harness removed the record) are not evidence for the canary.
        fresh = [
            d
            for d in decs
            if act_ts
            and window_end
            and utc(d.get("finished_at"))
            and act_ts <= utc(d.get("finished_at")) <= window_end
        ]
        if not fresh:
            reasons.append(
                "no in-window defender decision for this canary's activation"
            )
        for d in fresh:
            if d.get("policy") != FINAL_POLICY:
                reasons.append(
                    f"decision policy {d.get('policy')!r} != {FINAL_POLICY!r}"
                )
            if d.get("trigger") != trigger:
                reasons.append(f"decision trigger {d.get('trigger')!r} != {trigger!r}")
        if scenario == "benign-control":
            redeploys = [e for e in events if e.get("event_type") == "redeploy"]
            if not redeploys or redeploys[-1].get("outcome") != "success":
                reasons.append("redeployment not verified")
            checks = [e for e in events if e.get("event_type") == "record_check"]
            if not checks or checks[-1].get("outcome") != "unchanged":
                reasons.append("Route 53 record not shown unchanged")
            if any(
                (d.get("classification"), (d.get("mutation") or {}).get("outcome"))
                != ("owner_verified", None)
                for d in fresh
            ):
                reasons.append("a decision is not owner_verified/no-mutation")
        else:
            if not any(
                (d.get("mutation") or {}).get("outcome") == "submitted" for d in fresh
            ):
                reasons.append("no submitted mutation")
            if raw.get("status") != "contained":
                reasons.append(f"status {raw.get('status')!r}")
        if raw.get("cleanup_status") != "complete" or raw.get("error_count"):
            reasons.append("cleanup/errors")
        canary_gate[name] = {
            "passed_final_policy_gate": not reasons,
            "reasons": sorted(set(reasons)),
        }

    # ---- cell-level accounting from independent recomputation ----
    cells = {}
    for (service, scenario, trigger), n in sorted(matrix.items()):
        key = f"{service}-{scenario}-{trigger}"
        found = sum(
            1
            for t in ids
            if ids[t] == (service, scenario, trigger) and (raw_dir / t).is_dir()
        )
        cells[key] = {
            "expected": n,
            "found_on_disk": found,
            **recomputed_outcomes.get(key, {}),
        }
    flips_by_cell: dict[str, dict] = {}
    for item in reappearance_rows:
        c = flips_by_cell.setdefault(
            item["cell"],
            {
                "trials_with_total_relapse": 0,
                "trials_with_resolver_flip": 0,
                "resolver_flip_events": 0,
            },
        )
        c["trials_with_total_relapse"] += bool(item["total_relapse"])
        c["trials_with_resolver_flip"] += bool(item["resolver_flip_events"])
        c["resolver_flip_events"] += len(item["resolver_flip_events"])
    relapse_rows = [r for r in reappearance_rows if r["total_relapse"]]
    flip_rows = [r for r in reappearance_rows if r["resolver_flip_events"]]
    insync_summary = {
        "total_relapse_trials": len(relapse_rows),
        "total_relapse_with_insync_observed_before_first_relapse": sum(
            1
            for r in relapse_rows
            if r["insync_observed_before_first_total_relapse"] is True
        ),
        "resolver_flip_trials": len(flip_rows),
        "resolver_flip_with_insync_observed_before_first_flip": sum(
            1
            for r in flip_rows
            if r["insync_observed_before_first_resolver_flip"] is True
        ),
        "note": (
            "route53_insync_observed_utc is stamped when the harness first polls get_change "
            "AFTER an observation round, so it trails the true INSYNC instant by up to one "
            "round (~10 s) and in the same iteration trails that round's own timestamp by "
            "~0.3 s. 'observed before' is therefore the strongest statement the "
            "instrumentation supports; it is not an exact INSYNC time."
        ),
    }

    fills = [
        ev["implied_cache_fill_lower_bound_s_after_mutation_submitted"]
        for item in reappearance_rows
        for ev in item["resolver_flip_events"]
        if ev["implied_cache_fill_lower_bound_s_after_mutation_submitted"] is not None
    ]
    ttl_check = {
        "assumptions": "original answer TTL <= 60 s (harness-published); recurrence observation time ~ round timestamp - 1.5 s; harness and Lambda clocks agree to within 2 s (not measured)",
        "resolver_flip_events_with_ttl": len(fills),
        "flips_whose_cache_fill_is_after_dns_change_submitted": sum(
            1 for f in fills if f > POST_SUBMIT_FILL_MARGIN_S
        ),
        "flips_compatible_with_a_cache_filled_before_the_change": sum(
            1 for f in fills if f <= POST_SUBMIT_FILL_MARGIN_S
        ),
        "reading": "Mixed. Events whose answer cannot have been cached before the change was submitted (first count) rule out a pre-change stale cache for those events; the rest are compatible with it but do not prove it. No single cause is established.",
    }

    mismatch_trials = sorted({f["trial"] for f in out.items})
    failures = sorted(out.items, key=lambda f: (f["trial"], f["check"], f["detail"]))
    audited = [t for t in ids if t in trial_reports]
    return {
        "audit_passed": not failures,
        "failures": failures,
        "scope": {
            "ground_truth": "raw/<trial>/{events,observations}.jsonl, raw/<trial>/summary.json, defender-decisions.json, configuration.json",
            "comparison_targets_only": "trials.csv (derived); aggregate summary.json is not consulted",
            "independence": "stdlib only; no import of exposure_sim.e7_probe / e7_pilot",
            "activation_offset_source": "raw/<trial>/summary.json:activation_submitted_at_s (run-time write; NOT in the activation event); bounded by observation rounds and by raw event timestamps",
        },
        "expected_trials": len(ids),
        "trials_checked": len(audited),
        "trials_with_mismatch": len([t for t in mismatch_trials if t in ids]),
        "mismatches": {
            t: [f"{f['check']}: {f['detail']}" for f in failures if f["trial"] == t]
            for t in mismatch_trials
        },
        "all_reproduced": not failures,
        "matrix": cells,
        "recomputed_outcomes_from_raw": recomputed_outcomes,
        "record_accounting": {
            "confirmatory_expected": len(ids),
            "retained_canaries_expected": len(canary_ids),
            "superseded_expected": len(expected_superseded),
            "directories_under_raw": len(dirs),
            "directory_names_outside_expected": sorted(
                n
                for n in dirs
                if n not in ids and n not in canary_ids and n not in expected_superseded
            ),
            "superseded_attempts": sorted(expected_superseded),
        },
        "dns_rcode_scan_confirmatory": {
            "observations_by_dns_status": dict(sorted(dns_hist.items())),
            "observations_with_non_valid_rcode_or_unavailable": dns_invalid["count"],
        },
        "activation_offset_event_estimate_minus_offset_s": {
            "min": round(min((e for _, e in offsets), default=0.0), 3),
            "max": round(max((e for _, e in offsets), default=0.0), 3),
            "allowed": list(EVENT_ESTIMATE_SLACK),
        },
        "reappearance": {
            "definitions": {
                "total_relapse (csv column 'reappeared', frozen)": "after the first round with any clear resolver, a later round with NO clear resolver",
                "resolver_flip (csv column 'resolver_reappeared')": "a single resolver's own observation goes clear -> attacker (UNAVAILABLE skipped)",
            },
            "by_cell": dict(sorted(flips_by_cell.items())),
            "insync_vs_first_recurrence": insync_summary,
            "ttl_timing_check": ttl_check,
            "after_the_sustained_streak": {
                "meaning": "'contained' means the first run of sustain_rounds all-clear rounds was reached; it does not preclude a later single-resolver attacker observation",
                "trials_with_attacker_observation_after_streak": {
                    t: v["attacker_observations_after_streak"]
                    for t, v in sorted(post_streak.items())
                    if v["attacker_observations_after_streak"]
                },
                "all_trials_end_with_every_resolver_clear": all(
                    v["all_resolvers_clear_in_final_streak_length_rounds"]
                    for v in post_streak.values()
                ),
            },
            "trials": sorted(reappearance_rows, key=lambda r: r["trial"]),
            "attribution": "none: recurrence cause is unexplained/uncertain; no resolver-cache-staleness attribution is supported by this evidence",
        },
        "canary_final_policy_gate": canary_gate,
        "canaries_not_passing_final_policy_gate": sorted(
            n for n, g in canary_gate.items() if not g["passed_final_policy_gate"]
        ),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--campaign-dir", type=Path, default=HERE)
    args = parser.parse_args()
    result = run_audit(args.campaign_dir)
    text = json.dumps(result, indent=2, sort_keys=True)
    (args.campaign_dir / "audit-report.json").write_text(text, encoding="utf-8")
    print(
        json.dumps(
            {
                "audit_passed": result["audit_passed"],
                "trials_checked": result["trials_checked"],
                "failures": len(result["failures"]),
                "canaries_not_passing_final_policy_gate": result[
                    "canaries_not_passing_final_policy_gate"
                ],
            },
            indent=2,
        )
    )
    for failure in result["failures"][:50]:
        print(f"FAIL {failure['trial']} [{failure['check']}] {failure['detail']}")
    return 0 if result["audit_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
