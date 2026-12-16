"""Audit-failure tests for the independent E8 audit (results/e8/<campaign>/audit.py).

A synthetic campaign is produced by running the REAL trial functions against the
fake S3 service from test_e8, so the audit sees authentic evidence; each test
then breaks one piece of evidence (or of the derived reports) and requires a
loud failure.
"""

from __future__ import annotations

import csv
import importlib.util
import json
import shutil
import sys
from dataclasses import asdict
from pathlib import Path

import pytest
from test_e8 import (
    OWNER,
    SECOND,
    SUBTREE,
    Clock,
    Route53,
    Service,
    make_deps,
    web_deps,
)

from exposure_sim import e8_live as live
from exposure_sim import e8_namespace as ns

AUDIT_PATH = (
    Path(__file__).resolve().parents[3]
    / "results"
    / "e8"
    / "e8-use1-20261120T032214Z"
    / "audit.py"
)
_spec = importlib.util.spec_from_file_location("e8_audit", AUDIT_PATH)
audit = importlib.util.module_from_spec(_spec)
sys.modules["e8_audit"] = audit
_spec.loader.exec_module(audit)


def build(root: Path) -> live.E8Config:
    config = live.E8Config(
        campaign="e8-audit-test",
        results_root=root,
        subtree=SUBTREE,
        zone_id="Z1",
        owner_account=OWNER,
        second_account=SECOND,
    )
    svc, r53 = Service("AccessDenied"), Route53()
    registry = ns.Registry()

    def run_ns(trial_id):
        clock = Clock()
        kind = "canary" if trial_id == live.NS_CANARY else "confirmatory"
        s = ns.run_namespace_trial(
            live.ns_trial_config(config, trial_id),
            make_deps(svc, clock),
            config.raw_dir,
            registry,
            kind=kind,
        )
        return asdict(s)

    def run_web(trial_id):
        clock = Clock()
        kind = "canary" if trial_id == live.WEB_CANARY else "confirmatory"
        deps = web_deps(svc, r53, clock)
        deps["vantage"] = live.PROBER_VANTAGE
        s = ns.run_website_check(
            live.web_trial_config(config, trial_id),
            deps,
            config.raw_dir,
            registry,
            kind=kind,
        )
        return asdict(s)

    live.record_run(config, "test")
    live.run_campaign(config, runners={"ns": run_ns, "web": run_web})
    live.write_reports(config)
    (config.campaign_dir / "cleanup-inventory-final.json").write_text(
        json.dumps(
            {
                "fully_clean": True,
                "owner_buckets": [],
                "second_buckets": [],
                "zone_e8_records": [],
            }
        )
    )
    return config


@pytest.fixture(scope="module")
def pristine(tmp_path_factory) -> Path:
    root = tmp_path_factory.mktemp("e8")
    build(root)
    return root / "e8-audit-test"


@pytest.fixture()
def camp(pristine: Path, tmp_path: Path) -> Path:
    target = tmp_path / "c"
    shutil.copytree(pristine, target)
    return target


def failures(report: dict, trial: str | None = None) -> set[str]:
    return {
        f["check"] for f in report["failures"] if trial is None or f["trial"] == trial
    }


def edit_events(camp: Path, trial: str, fn) -> None:
    path = camp / "raw" / trial / "events.jsonl"
    rows = [json.loads(line) for line in path.read_text().splitlines()]
    out = fn(rows)
    rows = out if out is not None else rows
    path.write_text("\n".join(json.dumps(r) for r in rows) + "\n")


def edit_csv(camp: Path, name: str, trial: str, **changes) -> None:
    path = camp / name
    rows = list(csv.DictReader(path.open(encoding="utf-8", newline="")))
    fields = list(rows[0])
    for row in rows:
        if row["trial_id"] == trial:
            row.update({k: str(v) for k, v in changes.items()})
    with path.open("w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def test_consistent_campaign_passes_and_rederives_the_headline(camp: Path) -> None:
    report = audit.run_audit(camp)
    assert report["failures"] == [] and report["audit_passed"]
    nt = report["namespace_trials_rederived"]
    assert nt["count"] == 15
    assert nt["status_counts"] == {"rejected_control_validated": 15}
    assert (
        report["website_rederived"]["web-001"]["final_outcomes"]["ns_native"]
        == "served"
    )
    assert report["website_rederived"]["web-001"]["consistent_negative"] is True


def test_audit_report_is_deterministic(camp: Path) -> None:
    assert json.dumps(audit.run_audit(camp), sort_keys=True) == json.dumps(
        audit.run_audit(camp), sort_keys=True
    )


def test_audit_script_does_not_import_production_code() -> None:
    for line in AUDIT_PATH.read_text(encoding="utf-8").splitlines():
        if line.strip().startswith(("import ", "from ")):
            assert "exposure_sim" not in line


def test_missing_events_directory_duplicate_row_and_stray_dir_fail(camp: Path) -> None:
    (camp / "raw" / "ns-003" / "events.jsonl").unlink()
    shutil.rmtree(camp / "raw" / "ns-007")
    (camp / "raw" / "ns-099").mkdir()
    rows = (camp / "trials.csv").read_text().splitlines()
    (camp / "trials.csv").write_text("\n".join(rows + [rows[2]]) + "\n")
    report = audit.run_audit(camp)
    assert "events-missing" in failures(report, "ns-003")
    assert "matrix" in failures(report, "ns-007")
    assert "matrix" in failures(report, "ns-099")
    assert not report["audit_passed"]


def test_tampered_csv_status_and_protected_flag_are_caught(camp: Path) -> None:
    edit_csv(camp, "trials.csv", "ns-002", status="acquired")
    summ = camp / "raw" / "ns-004" / "summary.json"
    data = json.loads(summ.read_text())
    data["status"] = "rejected_documented_unavailable"  # stored claim w/o evidence
    summ.write_text(json.dumps(data))
    report = audit.run_audit(camp)
    assert "comparison" in failures(report, "ns-002")
    assert "comparison" in failures(report, "ns-004")


def test_an_acquisition_hidden_by_a_stored_status_is_detected(camp: Path) -> None:
    def forge(rows):
        for r in rows:
            if r["details"].get("label") == audit.PRIMARY:
                r["error_code"] = ""
                r["details"]["http_status"] = 200  # but outcome still 'rejected'
                break

    edit_events(camp, "ns-005", forge)
    report = audit.run_audit(camp)
    assert "classification" in failures(report, "ns-005")
    assert "comparison" in failures(report, "ns-005")


def test_missing_functional_control_makes_rejection_unattributed(camp: Path) -> None:
    edit_events(
        camp,
        "ns-006",
        lambda rows: [
            r for r in rows if r["details"].get("label") != "second_own_start"
        ],
    )
    # keep sequence numbers contiguous so only the control failure is at issue
    edit_events(
        camp,
        "ns-006",
        lambda rows: [dict(r, sequence=i) for i, r in enumerate(rows, 1)],
    )
    report = audit.run_audit(camp)
    assert "functional-control" in failures(report, "ns-006")
    assert "comparison" in failures(report, "ns-006")  # status no longer re-derives


def test_a_403_after_delete_is_not_a_clean_deletion(camp: Path) -> None:
    def forbidden(rows):
        for r in rows:
            if r["details"].get("label") == "owner_post_delete":
                r["error_code"] = "403"

    edit_events(camp, "ns-008", forbidden)
    assert "owner-delete" in failures(audit.run_audit(camp), "ns-008")


def test_truncated_window_and_wrong_target_name_fail(camp: Path) -> None:
    def truncate(rows):
        keep = [
            r
            for r in rows
            if not (
                str(r["details"].get("label", "")).startswith("exact_")
                and r["details"]["since_delete_s"] > 70
            )
        ]
        return [dict(r, sequence=i) for i, r in enumerate(keep, 1)]

    edit_events(camp, "ns-009", truncate)

    def wrong_name(rows):
        for r in rows:
            if str(r["details"].get("label", "")).startswith("exact_m2"):
                r["details"]["bucket"] = "e8-other-" + r["details"]["bucket"]

    edit_events(camp, "ns-010", wrong_name)
    report = audit.run_audit(camp)
    assert "observation-window" in failures(report, "ns-009")
    assert "exact-attempts" in failures(report, "ns-010")


def test_owner_recreation_overlapping_the_window_fails(camp: Path) -> None:
    def move_first(rows):
        rec = next(r for r in rows if r["details"].get("label") == "owner_recreate")
        rows.remove(rec)
        first_exact = next(
            i
            for i, r in enumerate(rows)
            if str(r["details"].get("label", "")).startswith("exact_")
        )
        rows.insert(first_exact, rec)
        return [dict(r, sequence=i) for i, r in enumerate(rows, 1)]

    edit_events(camp, "ns-011", move_first)
    assert "owner-recreate" in failures(audit.run_audit(camp), "ns-011")


def test_website_tampering_is_detected(camp: Path) -> None:
    def forge_served(rows):
        for r in rows:
            if r["details"].get("label") == "ns_custom_hostname":
                r["outcome"] = "served"  # claims success the hashes do not support

    edit_events(camp, "web-001", forge_served)

    def rewrite_host(rows):
        for r in rows:
            if r["details"].get("label") == "ns_custom_hostname":
                r["details"]["host_header"] = "something-else"

    edit_events(camp, "web-002", rewrite_host)

    def use_namespace_name(rows):
        for r in rows:
            if r["details"].get("label") == "control_custom_hostname":
                r["details"]["host"] = "e8-x-" + OWNER + "-us-east-1-an"
                r["details"]["host_header"] = r["details"]["host"]

    edit_events(camp, "web-003", use_namespace_name)
    report = audit.run_audit(camp)
    assert "classification" in failures(report, "web-001")
    assert "host-routing" in failures(report, "web-002")
    assert "host-routing" in failures(report, "web-003")
    assert not report["audit_passed"]


def test_website_csv_outcome_must_match_the_observations(camp: Path) -> None:
    edit_csv(camp, "website.csv", "web-001", ns_custom_outcome="served")
    assert "comparison" in failures(audit.run_audit(camp), "web-001")


def test_missing_or_dirty_inventory_and_mixed_fingerprints_fail(camp: Path) -> None:
    inv = camp / "cleanup-inventory-final.json"
    inv.write_text(
        json.dumps(
            {
                "fully_clean": True,
                "owner_buckets": ["e8-left"],
                "second_buckets": [],
                "zone_e8_records": [],
            }
        )
    )
    assert "cleanup" in failures(audit.run_audit(camp))
    inv.unlink()
    assert "inventory-missing" in failures(audit.run_audit(camp))
    summ = camp / "raw" / "ns-001" / "summary.json"
    data = json.loads(summ.read_text())
    data["code_fingerprint"] = "different"
    summ.write_text(json.dumps(data))
    assert "fingerprints" in failures(audit.run_audit(camp))


def test_superseded_attempt_without_note_fails_with_note_passes(camp: Path) -> None:
    d = camp / "raw" / "canary-ns-superseded-1"
    d.mkdir()
    assert "matrix" in failures(audit.run_audit(camp), "canary-ns-superseded-1")
    (d / "SUPERSEDED.md").write_text("preserved")
    assert audit.run_audit(camp)["audit_passed"]


def test_main_exit_codes(camp: Path, monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["audit.py", "--campaign-dir", str(camp)])
    assert audit.main() == 0
    (camp / "raw" / "ns-002" / "events.jsonl").unlink()
    assert audit.main() == 1
    written = json.loads((camp / "audit-report.json").read_text())
    assert written["audit_passed"] is False


def test_website_fetched_from_the_local_network_is_rejected(camp: Path) -> None:
    def local(rows):
        for r in rows:
            if r["event_type"] == "http_observation":
                r["details"]["vantage"] = "local"

    edit_events(camp, "web-002", local)
    report = audit.run_audit(camp)
    assert "vantage" in failures(report, "web-002")
    assert not report["audit_passed"]
