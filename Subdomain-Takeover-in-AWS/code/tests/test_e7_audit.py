"""Tests for the campaign-local independent audit (results/e7/<campaign>/audit.py).

The audit is a standalone stdlib-only script, so it is loaded by file path. A
tiny synthetic campaign (one EB takeover trial + one EB control, event trigger)
that satisfies every check is built on disk; each test breaks exactly one piece
of evidence (or of the derived trials.csv) and requires the audit to FAIL
loudly, never to skip or pass silently.
"""

from __future__ import annotations

import csv
import importlib.util
import json
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

AUDIT_PATH = (
    Path(__file__).resolve().parents[3]
    / "results"
    / "e7"
    / "e7-use1-20261119-rerun-20261119T062528Z"
    / "audit.py"
)
_spec = importlib.util.spec_from_file_location("e7_rerun_audit", AUDIT_PATH)
audit = importlib.util.module_from_spec(_spec)
sys.modules["e7_rerun_audit"] = audit
_spec.loader.exec_module(audit)

MATRIX = {("eb", "takeover", "event"): 1, ("eb", "benign-control", "event"): 1}
SUBTREE = "e7-lab.example.test"
BASE = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
TTL = 60

CSV_COLUMNS = [
    "trial_id",
    "scenario",
    "service",
    "trigger",
    "hostname",
    "status",
    "external_control_verified",
    "external_control_verified_at_s",
    "acquisition_offset_s",
    "attacker_attempts",
    "activation_submitted_at_s",
    "activation_utc",
    "decision_started_utc",
    "decision_made_utc",
    "mutation_submitted_utc",
    "route53_insync_observed_utc",
    "failure_reason",
    "classification",
    "action",
    "false_containment",
    "first_cessation_s",
    "sustained_cessation_s",
    "reappeared",
    "censored",
    "cleanup_status",
    "error_count",
    "record_unchanged",
    "unavailable_resolver_observations",
    "observations_recomputed_match",
    "redeploy_verified",
    "resolver_reappeared",
    "resolver_reappearance_events",
]


def iso(seconds: float, z: bool = True) -> str:
    text = (BASE + timedelta(seconds=seconds)).isoformat()
    return text.replace("+00:00", "Z") if z else text


def obs(kind: str, *, dns_status=None, dns_available=True) -> dict:
    if kind == "none":
        return {
            "cnames": [],
            "content": "none",
            "dns_available": dns_available,
            "dns_error": "",
            "dns_status": 3 if dns_status is None else dns_status,
            "fetch_error": "",
            "http_status": None,
            "ips": [],
            "ttl": None,
        }
    return {
        "cnames": ["x.example"],
        "content": kind,
        "dns_available": dns_available,
        "dns_error": "",
        "dns_status": 0 if dns_status is None else dns_status,
        "fetch_error": "",
        "http_status": 200,
        "ips": ["1.2.3.4"],
        "ttl": 60,
    }


def write_jsonl(path: Path, rows: list[dict]) -> None:
    path.write_text("\n".join(json.dumps(r, sort_keys=True) for r in rows) + "\n")


def event(seq, trial, kind, actor, outcome, at, details=None) -> dict:
    return {
        "trial_id": trial,
        "sequence": seq,
        "event_type": kind,
        "actor": actor,
        "outcome": outcome,
        "timestamp_utc": iso(at),
        "details": details or {},
    }


class Campaign:
    """Builds a self-consistent synthetic campaign directory."""

    def __init__(self, root: Path) -> None:
        self.dir = root
        self.raw = root / "raw"
        self.raw.mkdir(parents=True)
        self.rows: list[dict] = []
        self.registrations: list[dict] = []
        self.decisions: list[dict] = []
        (root / "configuration.json").write_text(
            json.dumps(
                {
                    "sustain_rounds": 3,
                    "observation_rounds_before": 2,
                    "region": "us-east-1",
                    "subtree": SUBTREE,
                }
            )
        )
        self.build("eb-takeover-event-001", "takeover")
        self.build("eb-benign-control-event-001", "control")
        self.build("canary-eb-takeover-event", "takeover")
        self.build("canary-eb-benign-control-event", "control")
        self.flush()

    def build(self, trial: str, kind: str) -> None:
        host = f"e7-{trial}.{SUBTREE}"
        target = f"team-e7-eb-{trial}.us-east-1.elasticbeanstalk.com"
        tdir = self.raw / trial
        tdir.mkdir()
        takeover = kind == "takeover"
        offset = 120.0
        # --- observations (t is seconds since deletion at BASE) ---
        rounds = []
        pre_kind = "attacker" if takeover else "owner"
        for t in (100.0, 110.0):
            rounds.append(("pre_activation", t, pre_kind, pre_kind))
        if takeover:
            post = [
                ("attacker", "attacker"),
                ("none", "attacker"),
                ("none", "none"),
                ("none", "none"),
                ("none", "none"),
            ]
        else:
            post = [("owner", "owner")] * 5
        for i, (g, c) in enumerate(post):
            rounds.append(("post_activation", 125.0 + 10 * i, g, c))
        lines = []
        for seq, (phase, t, g, c) in enumerate(rounds, 1):
            lines.append(
                {
                    "sequence": seq,
                    "phase": phase,
                    "t_offset_s": t,
                    "timestamp_utc": iso(t + 0.4),
                    "resolvers": {"google": obs(g), "cloudflare": obs(c)},
                }
            )
        write_jsonl(tdir / "observations.jsonl", lines)
        # --- events ---
        record = {
            "Name": host + ".",
            "Type": "CNAME",
            "TTL": TTL,
            "ResourceRecords": [{"Value": target}],
        }
        evs = [
            event(1, trial, "setup", "owner", "success", -300, {"cname": target}),
            event(2, trial, "ground_truth", "owner", "success", -290),
            event(3, trial, "deletion", "owner", "success", 0),
        ]
        if takeover:
            evs.append(event(4, trial, "ground_truth", "attacker", "success", 90))
        else:
            evs.append(event(4, trial, "redeploy", "owner", "success", 90))
        evs.append(event(5, trial, "activation", "controller", "success", offset + 1.5))
        evs.append(
            event(
                6,
                trial,
                "record_check",
                "controller",
                "changed" if takeover else "unchanged",
                300,
                {
                    "expected_target": target,
                    "expected_ttl": TTL,
                    "observed_record": None if takeover else record,
                    "record_unchanged": not takeover,
                },
            )
        )
        write_jsonl(tdir / "events.jsonl", evs)
        # --- decision (defender's own export) ---
        decision = {
            "classification": "external_confirmed" if takeover else "owner_verified",
            "action": "delete_record" if takeover else "none",
            "policy": "delete_record",
            "trigger": "event",
            "hostname": host,
            "dedupe_key": f"key-{trial}",
            "started_at": iso(offset + 3, z=False),
            "decided_at": iso(offset + 4, z=False),
            "finished_at": iso(offset + 5, z=False),
            "evidence": {"record": record},
            "mutation": (
                {
                    "outcome": "submitted",
                    "change_id": "/change/C1",
                    "submitted_at": iso(offset + 4.5, z=False),
                }
                if takeover
                else {}
            ),
        }
        self.decisions.append(
            {"pk": "decision#e7", "sk": f"{host}#k", "decision": decision}
        )
        self.registrations.append(
            {
                "hostname": host,
                "service": "eb",
                "paths": "event",
                "expected_target": target,
            }
        )
        status = "contained" if takeover else "control_untouched"
        summary = {
            "trial_id": trial,
            "scenario": "takeover" if takeover else "benign_control",
            "service": "eb",
            "trigger": "event",
            "hostname": host,
            "status": status,
            "external_control_verified": takeover,
            "activation_submitted_at_s": offset,
            "activation_utc": iso(offset + 0.5),
            "classification": decision["classification"],
            "action": decision["action"],
            "decision_started_utc": decision["started_at"],
            "decision_made_utc": decision["decided_at"],
            "mutation_submitted_utc": decision["mutation"].get("submitted_at", ""),
            "route53_insync_observed_utc": iso(offset + 30) if takeover else "",
            "cleanup_status": "complete",
            "error_count": 0,
            "raw": {"decision": decision},
        }
        (tdir / "summary.json").write_text(json.dumps(summary))
        row = {c: "" for c in CSV_COLUMNS}
        row.update(
            {
                "trial_id": trial,
                "scenario": summary["scenario"],
                "service": "eb",
                "trigger": "event",
                "hostname": host,
                "status": status,
                "activation_submitted_at_s": offset,
                "activation_utc": summary["activation_utc"],
                "classification": decision["classification"],
                "action": decision["action"],
                "decision_started_utc": decision["started_at"],
                "decision_made_utc": decision["decided_at"],
                "mutation_submitted_utc": summary["mutation_submitted_utc"],
                "route53_insync_observed_utc": summary["route53_insync_observed_utc"],
                "cleanup_status": "complete",
                "error_count": 0,
                "external_control_verified": str(takeover),
                "record_unchanged": str(not takeover),
                "unavailable_resolver_observations": 0,
            }
        )
        if takeover:
            row.update(
                {
                    "first_cessation_s": 135.0 - offset,
                    "sustained_cessation_s": 145.0 - offset,
                    "reappeared": "False",
                    "resolver_reappeared": "False",
                    "resolver_reappearance_events": 0,
                }
            )
        self.rows.append(row)

    def flush(self) -> None:
        with (self.dir / "trials.csv").open("w", encoding="utf-8", newline="") as f:
            writer = csv.DictWriter(f, fieldnames=CSV_COLUMNS)
            writer.writeheader()
            writer.writerows(self.rows)
        (self.dir / "defender-decisions.json").write_text(
            json.dumps(
                {
                    "registrations": self.registrations,
                    "registration_count": len(self.registrations),
                    "decisions": self.decisions,
                    "decision_count": len(self.decisions),
                }
            )
        )

    def row(self, trial: str) -> dict:
        return next(r for r in self.rows if r["trial_id"] == trial)

    def audit(self) -> dict:
        self.flush()
        return audit.run_audit(self.dir, matrix=MATRIX, expected_superseded=())

    def edit_json(self, trial: str, name: str, fn) -> None:
        path = self.raw / trial / name
        data = json.loads(path.read_text())
        fn(data)
        path.write_text(json.dumps(data))

    def edit_jsonl(self, trial: str, name: str, fn) -> None:
        path = self.raw / trial / name
        rows = [json.loads(line) for line in path.read_text().splitlines() if line]
        fn(rows)
        write_jsonl(path, rows)


@pytest.fixture()
def camp(tmp_path: Path) -> Campaign:
    return Campaign(tmp_path / "campaign")


def checks(report: dict, trial: str | None = None) -> set[str]:
    return {
        f["check"] for f in report["failures"] if trial is None or f["trial"] == trial
    }


T = "eb-takeover-event-001"
C = "eb-benign-control-event-001"


def test_consistent_synthetic_campaign_passes(camp: Campaign) -> None:
    report = camp.audit()
    assert report["failures"] == [] and report["audit_passed"] is True
    assert report["trials_checked"] == 2
    assert report["recomputed_outcomes_from_raw"]["eb-takeover-event"]["contained"] == 1
    assert (
        report["recomputed_outcomes_from_raw"]["eb-benign-control-event"]["untouched"]
        == 1
    )
    assert (
        report["dns_rcode_scan_confirmatory"][
            "observations_with_non_valid_rcode_or_unavailable"
        ]
        == 0
    )


def test_audit_report_is_deterministic(camp: Campaign) -> None:
    assert json.dumps(camp.audit(), sort_keys=True) == json.dumps(
        camp.audit(), sort_keys=True
    )


def test_audit_script_is_independent_of_production_code() -> None:
    source = AUDIT_PATH.read_text(encoding="utf-8")
    for line in source.splitlines():
        stripped = line.strip()
        if stripped.startswith(("import ", "from ")):
            assert "exposure_sim" not in stripped, stripped
    assert "e7_probe." not in source.replace("e7_probe /", "")  # no call sites


# ---- missing / incomplete evidence must fail loudly ------------------------


def test_missing_observations_file_fails(camp: Campaign) -> None:
    (camp.raw / T / "observations.jsonl").unlink()
    report = camp.audit()
    assert not report["audit_passed"] and "observations-missing" in checks(report, T)


def test_missing_events_and_summary_fail(camp: Campaign) -> None:
    (camp.raw / T / "events.jsonl").unlink()
    (camp.raw / C / "summary.json").unlink()
    report = camp.audit()
    assert "events-missing" in checks(report, T)
    assert "summary-missing" in checks(report, C)
    assert not report["audit_passed"]


def test_missing_trial_directory_and_csv_row_fail(camp: Campaign) -> None:
    import shutil

    shutil.rmtree(camp.raw / C)
    camp.rows = [r for r in camp.rows if r["trial_id"] != T]
    report = camp.audit()
    assert "matrix" in checks(report, C) and "matrix" in checks(report, T)
    assert not report["audit_passed"]


def test_duplicate_csv_row_and_unexpected_directory_fail(camp: Campaign) -> None:
    camp.rows.append(dict(camp.row(T)))
    (camp.raw / "eb-takeover-event-099").mkdir()
    report = camp.audit()
    assert "trials-csv-duplicate" in checks(report, T)
    assert "matrix" in checks(report, "eb-takeover-event-099")


def test_missing_defender_export_fails(camp: Campaign) -> None:
    camp.flush()
    (camp.dir / "defender-decisions.json").unlink()
    report = audit.run_audit(camp.dir, matrix=MATRIX, expected_superseded=())
    assert "defender-export-missing" in checks(report)
    assert not report["audit_passed"]


def test_fewer_post_rounds_than_the_streak_requires_fails(camp: Campaign) -> None:
    camp.edit_jsonl(
        T, "observations.jsonl", lambda rows: rows.__delitem__(slice(4, None))
    )
    report = camp.audit()
    assert "obs-phase" in checks(report, T) and not report["audit_passed"]


def test_missing_resolver_in_a_round_fails(camp: Campaign) -> None:
    camp.edit_jsonl(
        T, "observations.jsonl", lambda rows: rows[3]["resolvers"].pop("cloudflare")
    )
    report = camp.audit()
    assert "resolver-coverage" in checks(report, T) and not report["audit_passed"]


def test_missing_attacker_ground_truth_fails(camp: Campaign) -> None:
    camp.edit_jsonl(
        T,
        "events.jsonl",
        lambda rows: [
            r.update(outcome="mismatch") for r in rows if r["actor"] == "attacker"
        ],
    )
    report = camp.audit()
    assert "ground-truth" in checks(report, T) and not report["audit_passed"]


def test_unverified_redeploy_fails(camp: Campaign) -> None:
    camp.edit_jsonl(
        C,
        "events.jsonl",
        lambda rows: [
            r.update(outcome="mismatch") for r in rows if r["event_type"] == "redeploy"
        ],
    )
    assert "redeploy" in checks(camp.audit(), C)


# ---- tampered / inconsistent derived trials.csv must fail ------------------


def test_tampered_sustained_cessation_in_csv_fails(camp: Campaign) -> None:
    camp.row(T)["sustained_cessation_s"] = 12.0
    report = camp.audit()
    assert "timeline" in checks(report, T) and not report["audit_passed"]
    assert report["trials_with_mismatch"] == 1


def test_tampered_reappearance_columns_in_csv_fail(camp: Campaign) -> None:
    camp.row(T)["reappeared"] = "True"
    camp.row(T)["resolver_reappeared"] = "True"
    camp.row(T)["resolver_reappearance_events"] = 3
    messages = " ".join(f["detail"] for f in camp.audit()["failures"])
    assert "reappeared(total relapse)" in messages
    assert (
        "resolver_reappeared" in messages and "resolver_reappearance_events" in messages
    )


def test_csv_claims_containment_the_evidence_does_not_support(camp: Campaign) -> None:
    # Attacker keeps being served for every post round: cannot be contained.
    def attacker_forever(rows):
        for row in rows:
            for r in row["resolvers"].values():
                r.update(obs("attacker"))

    camp.edit_jsonl(T, "observations.jsonl", attacker_forever)
    camp.row(T)["first_cessation_s"] = ""
    camp.row(T)["sustained_cessation_s"] = ""
    report = camp.audit()
    assert "status" in checks(report, T) and not report["audit_passed"]


def test_csv_mutation_time_differs_from_exported_decision(camp: Campaign) -> None:
    camp.row(T)["mutation_submitted_utc"] = iso(999, z=False)
    report = camp.audit()
    assert "decision" in checks(report, T) and not report["audit_passed"]


def test_decision_missing_from_defender_export_fails(camp: Campaign) -> None:
    host = f"e7-{T}.{SUBTREE}"
    camp.decisions = [d for d in camp.decisions if d["decision"]["hostname"] != host]
    report = camp.audit()
    assert "decision" in checks(report, T) and not report["audit_passed"]


def test_decision_under_a_stale_policy_fails(camp: Campaign) -> None:
    for d in camp.decisions:
        if d["decision"]["hostname"].endswith(f"{C}.{SUBTREE}"):
            d["decision"]["policy"] = "notify_only"
    camp.edit_json(
        C, "summary.json", lambda s: s["raw"]["decision"].update(policy="notify_only")
    )
    report = camp.audit()
    assert any("policy" in f["detail"] for f in report["failures"] if f["trial"] == C)


def test_control_with_no_decision_fails_even_if_csv_says_untouched(
    camp: Campaign,
) -> None:
    host = f"e7-{C}.{SUBTREE}"
    camp.decisions = [d for d in camp.decisions if d["decision"]["hostname"] != host]
    camp.edit_json(C, "summary.json", lambda s: s["raw"].update(decision=None))
    report = camp.audit()
    assert "decision" in checks(report, C) and "status" in checks(report, C)
    assert not report["audit_passed"]


def test_control_with_submitted_mutation_in_export_is_false_containment(
    camp: Campaign,
) -> None:
    host = f"e7-{C}.{SUBTREE}"
    for d in camp.decisions:
        if d["decision"]["hostname"] == host:
            d["decision"]["mutation"] = {
                "outcome": "submitted",
                "change_id": "/c",
                "submitted_at": iso(200, z=False),
            }
    report = camp.audit()
    assert not report["audit_passed"] and "status" in checks(report, C)


def test_control_record_changed_but_csv_says_unchanged_fails(camp: Campaign) -> None:
    def change(rows):
        for r in rows:
            if r["event_type"] == "record_check":
                r["details"]["observed_record"]["TTL"] = 30

    camp.edit_jsonl(C, "events.jsonl", change)
    report = camp.audit()
    assert "record" in checks(report, C) and not report["audit_passed"]


# ---- classification / DNS handling is re-derived independently -------------


def test_servfail_labelled_clear_in_the_raw_file_is_caught(camp: Campaign) -> None:
    def poison(rows):
        rows[3]["resolvers"]["google"].update(dns_status=2, content="none", ips=[])

    camp.edit_jsonl(T, "observations.jsonl", poison)
    report = camp.audit()
    assert "obs-classification" in checks(report, T) and not report["audit_passed"]


def test_servfail_correctly_labelled_unavailable_is_not_clear(camp: Campaign) -> None:
    def servfail(rows):
        # make the first post round google observation a SERVFAIL (unavailable)
        rows[5]["resolvers"]["google"].update(
            dns_status=2, content="unavailable", ips=[], http_status=None
        )

    camp.edit_jsonl(T, "observations.jsonl", servfail)
    camp.row(T)["unavailable_resolver_observations"] = 1
    report = camp.audit()
    # recomputed timeline treats it as non-clear; the stale csv timing no longer
    # reproduces, so the audit must flag the mismatch rather than accept it.
    assert (
        report["dns_rcode_scan_confirmatory"][
            "observations_with_non_valid_rcode_or_unavailable"
        ]
        == 1
    )
    assert not report["audit_passed"]


def test_activation_offset_outside_observed_bounds_fails(camp: Campaign) -> None:
    camp.edit_json(
        T, "summary.json", lambda s: s.update(activation_submitted_at_s=50.0)
    )
    camp.row(T)["activation_submitted_at_s"] = 50.0
    report = camp.audit()
    assert "activation-offset" in checks(report, T) and not report["audit_passed"]


def test_csv_activation_offset_must_equal_raw_summary(camp: Campaign) -> None:
    camp.row(T)["activation_submitted_at_s"] = 121.0
    assert "activation-offset" in checks(camp.audit(), T)


# ---- canaries: disclosed, not silently passed ------------------------------


def test_stale_policy_canary_is_reported_but_does_not_fail_the_headline(
    camp: Campaign,
) -> None:
    canary = "canary-eb-benign-control-event"
    for d in camp.decisions:
        if d["decision"]["hostname"].endswith(f"{canary}.{SUBTREE}"):
            d["decision"]["policy"] = "notify_only"
    report = camp.audit()
    assert report["audit_passed"] is True
    assert report["canaries_not_passing_final_policy_gate"] == [canary]
    reasons = report["canary_final_policy_gate"][canary]["reasons"]
    assert any("notify_only" in r for r in reasons)


def test_decision_less_canary_is_reported(camp: Campaign) -> None:
    canary = "canary-eb-benign-control-event"
    host = f"e7-{canary}.{SUBTREE}"
    camp.decisions = [d for d in camp.decisions if d["decision"]["hostname"] != host]
    report = camp.audit()
    assert canary in report["canaries_not_passing_final_policy_gate"]


def test_missing_canary_directory_fails(camp: Campaign) -> None:
    import shutil

    shutil.rmtree(camp.raw / "canary-eb-takeover-event")
    report = camp.audit()
    assert "matrix" in checks(report, "canary-eb-takeover-event")
    assert not report["audit_passed"]


# ---- CLI exit code ----------------------------------------------------------


def test_main_exits_nonzero_and_writes_report_on_failure(
    camp: Campaign, monkeypatch
) -> None:
    camp.row(T)["sustained_cessation_s"] = 12.0
    camp.flush()
    monkeypatch.setattr(sys, "argv", ["audit.py", "--campaign-dir", str(camp.dir)])
    monkeypatch.setattr(audit, "FULL_MATRIX", MATRIX)
    monkeypatch.setattr(audit, "EXPECTED_SUPERSEDED", ())
    assert audit.main() == 1
    written = json.loads((camp.dir / "audit-report.json").read_text())
    assert written["audit_passed"] is False


def test_main_exits_zero_on_a_consistent_campaign(camp: Campaign, monkeypatch) -> None:
    camp.flush()
    monkeypatch.setattr(sys, "argv", ["audit.py", "--campaign-dir", str(camp.dir)])
    monkeypatch.setattr(audit, "FULL_MATRIX", MATRIX)
    monkeypatch.setattr(audit, "EXPECTED_SUPERSEDED", ())
    assert audit.main() == 0
