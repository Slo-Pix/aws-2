"""E5 reproducibility, censoring, held-out comparison and ownership checks."""

from __future__ import annotations

import csv
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from exposure_sim import e5_validation as e5
from exposure_sim.e4_policies import Schedule, schedule_for


def sample(quantity: str, lower: float, upper: float | None) -> e5.Sample:
    return e5.Sample("eb", quantity, "test", "fixture", lower, upper, "interval")


@pytest.mark.parametrize("bounds", [(-1, 2), (3, 2), (0, float("nan"))])
def test_invalid_brackets_rejected(bounds: tuple[float, float]) -> None:
    with pytest.raises(ValueError):
        sample("D_owner", *bounds)


def test_censoring_is_not_a_zero_or_exact_release_delay() -> None:
    s = sample("D_cross", 900, None)
    assert s.value("midpoint", 600) == 900
    with pytest.raises(ValueError, match="right-censoring"):
        s.value("midpoint", 1000)
    assert sample("D_owner", 0, 2).value("midpoint", 600) == 1
    with pytest.raises(ValueError, match="unknown scenario"):
        s.value("typo", 600)


def test_scenarios_separate_measured_bounds_from_assumptions() -> None:
    s = sample("D_owner", 60, 120)
    assert [s.value(v, 600) for v in e5.SCENARIOS] == [90, 60, 120, 0, 90]
    assert sample("E", 10, 10).value("event_plus_15s_assumption", 600) == 25


def test_frozen_e4_immediate_is_retrying_not_single_shot() -> None:
    schedule = schedule_for("immediate", "eb", {"eb": {}}, 600)
    times = e5.schedule_times(schedule, 600)
    assert len(times) == 40
    assert times[:3] == [0, 0.25, 0.5]
    assert times[-1] == 9.75
    assert e5.schedule_times(Schedule("static_wait", 3600, 1, 1), 600) == []


def test_exact_empirical_product_and_input_bootstrap() -> None:
    inputs = [
        sample("D_owner", 0, 0),
        sample("D_owner", 120, 120),
        sample("D_cross", 60, 60),
        sample("E", 0, 0),
    ]
    schedule = Schedule("immediate", 0, 15, 1)
    result = e5.predict(inputs, schedule, "eb", "midpoint", 600, 15, 200, 17)
    assert result.product_episodes == 2
    assert result.takeover_rate == result.permanent_takeover_rate == 0.5
    assert result.input_bootstrap95_lower == 0
    assert result.input_bootstrap95_upper == 1
    assert result == e5.predict(inputs, schedule, "eb", "midpoint", 600, 15, 200, 17)


def test_event_latency_is_added_once_and_units_are_seconds() -> None:
    inputs = [
        sample("D_owner", 60, 60),
        sample("D_cross", 100, 100),
        sample("E", 70, 70),
    ]
    result = e5.predict(
        inputs, Schedule("immediate", 0, 15, 1), "eb", "midpoint", 600, 15, 2, 0
    )
    assert result.takeover_rate == 0
    assert result.input_bootstrap95_lower == result.input_bootstrap95_upper == 0


def test_reclaim_does_not_evict_attacker_or_act_beyond_horizon() -> None:
    inputs = [sample("D_owner", 0, 0), sample("D_cross", 60, 60), sample("E", 0, 0)]
    for offset in (120, 601):
        out = e5.predict(
            inputs,
            Schedule("static_wait", offset, 1, 1),
            "eb",
            "midpoint",
            600,
            15,
            2,
            0,
        )
        assert out.takeover_rate == out.permanent_takeover_rate == 1


def prediction(rate: float) -> e5.Prediction:
    return e5.Prediction("eb", "immediate", "midpoint", 1, rate, rate, rate, rate)


def test_missing_cells_never_use_canaries_or_claim_agreement() -> None:
    rows = [{"trial_id": "canary-eb-immediate", "status": "defender_secured"}]
    cell = e5.compare_cell(prediction(0), rows, 8)
    assert cell["valid"] == 0
    assert cell["excluded_canaries"] == 1
    assert cell["coverage"] == "incomplete"
    assert cell["takeover_agrees"] is None
    assert cell["live_takeover_rate"] is None
    assert cell["live_takeover_wilson95"] is None


def test_live_wilson_comparison_and_transient_takeover_accounting() -> None:
    rows = [{"trial_id": str(i), "status": "defender_secured"} for i in range(8)]
    rows[0]["status"] = "takeover"
    cell = e5.compare_cell(prediction(0.5), rows, 8)
    assert cell["live_takeover"] == 1
    assert cell["live_permanent_takeover"] == 0
    assert cell["invalid"] == 0
    assert cell["takeover_agrees"] is False
    assert cell["permanent_takeover_agrees"] is False
    assert e5.compare_cell(prediction(0), rows, 8)["permanent_takeover_agrees"] is True
    assert e5.compare_cell(prediction(0), rows, 8)["takeover_agrees"] is False


@pytest.mark.parametrize("status", ["ambiguous", "invalid"])
def test_unresolved_outcomes_are_not_success_or_takeover(status: str) -> None:
    rows = [{"trial_id": "unresolved", "status": status}]
    cell = e5.compare_cell(prediction(0), rows, 1)
    assert cell[status] == 1
    assert cell["valid"] == 0
    assert cell["coverage"] == "incomplete"
    assert cell["live_takeover_rate"] is None
    assert cell["permanent_takeover_agrees"] is None


def test_excess_confirmatory_trials_are_not_silently_counted() -> None:
    rows = [{"trial_id": str(i), "status": "no_release"} for i in range(9)]
    with pytest.raises(ValueError, match="sample size"):
        e5.compare_cell(prediction(0), rows, 8)


def test_explicit_trial_selection_excludes_superseded_and_both_canary_forms() -> None:
    rows = [
        {"trial_id": "original", "status": "ambiguous"},
        {"trial_id": "rerun", "status": "defender_secured"},
        {"trial_id": "canary-original", "status": "defender_secured"},
        {"trial_id": "rerun-canary", "status": "defender_secured"},
    ]
    accounting = {
        "reported_confirmatory_trials": ["rerun"],
        "reported_confirmatory_count": 1,
        "canaries_excluded": ["canary-original", "rerun-canary"],
        "canaries_excluded_count": 2,
        "superseded_original_adaptive_eb": ["original"],
        "ambiguous_trials": ["original"],
        "invalid_trials": [],
        "unaccounted_trials": [],
    }
    assert e5.select_reported_trials(rows, accounting) == [rows[1]]
    for mutation in (
        {"reported_confirmatory_trials": ["original", "rerun"]},
        {"superseded_original_adaptive_eb": []},
        {"reported_confirmatory_count": 2},
        {"ambiguous_trials": []},
    ):
        with pytest.raises(ValueError):
            e5.select_reported_trials(rows, accounting | mutation)
    suffix_canary = e5.compare_cell(prediction(0), [rows[-1]], 1)
    assert suffix_canary["excluded_canaries"] == 1
    assert suffix_canary["valid"] == 0


def test_duplicate_or_unknown_live_outcomes_fail_explicitly() -> None:
    row = {"trial_id": "1", "status": "no_release"}
    with pytest.raises(ValueError, match="duplicate"):
        e5.compare_cell(prediction(0), [row, row], 8)
    with pytest.raises(ValueError, match="unknown"):
        e5.compare_cell(prediction(0), [{"trial_id": "1", "status": "typo"}], 8)


def test_dual_ownership_is_flagged_not_reclassified(tmp_path: Path) -> None:
    relative = f"{e5.E4}/raw/test/api-events.jsonl"
    path = tmp_path / relative
    path.parent.mkdir(parents=True)
    path.write_text(
        json.dumps(
            {
                "event_type": "ownership",
                "details": {"owner_holds": True, "attacker_holds": True},
            }
        )
        + "\n"
    )
    rows = [{"trial_id": "test", "status": "takeover"}]
    evidence = e5.Evidence(tmp_path)
    anomalies = e5.ownership_anomalies(evidence, rows)
    assert anomalies[0]["reported_status"] == rows[0]["status"] == "takeover"
    assert anomalies[0]["issue"] == "both_accounts_reported_holding"
    assert evidence.hashes[relative] == hashlib.sha256(path.read_bytes()).hexdigest()


ROOT = Path(__file__).resolve().parents[3] / "results"


def test_saved_campaign_end_to_end_and_reproducibility(tmp_path: Path) -> None:
    first = tmp_path / "first"
    second = tmp_path / "second"
    summary = e5.run_validation(ROOT, first, 20, 7)
    assert summary == e5.run_validation(ROOT, second, 20, 7)
    assert summary["complete_live_cells"] == 10
    assert summary["planned_live_cells"] == 10
    assert summary["evaluated_rate_comparisons"] == 20
    assert summary["agreeing_rate_comparisons"] == 20
    assert all(c["coverage"] == "complete" for c in summary["comparisons"])
    active_s3 = [
        c
        for c in summary["comparisons"]
        if c["service"] == "s3" and c["policy"] in ("immediate", "adaptive")
    ]
    assert len(active_s3) == 2
    assert all(c["valid"] == 8 and c["live_takeover"] == 0 for c in active_s3)
    assert summary["status"] == "analysis_complete_with_documented_limitations"
    assert not summary["ownership_anomalies"]
    assert any(
        a["trial_id"] == "eb-adaptive-002"
        for a in summary["historical_ownership_anomalies"]
    )
    assert len(summary["trial_accounting"]["reported_confirmatory_trials"]) == 80
    assert len(summary["trial_accounting"]["canaries_excluded"]) == 11
    assert len(summary["trial_accounting"]["superseded_original_adaptive_eb"]) == 8
    adaptive = next(
        c
        for c in summary["comparisons"]
        if c["service"] == "eb" and c["policy"] == "adaptive"
    )
    assert adaptive["confirmatory_attempted"] == adaptive["valid"] == 8
    assert adaptive["excluded_superseded"] == 8
    assert adaptive["excluded_canaries"] == 2
    assert adaptive["live_takeover"] == adaptive["live_permanent_takeover"] == 0
    for path in first.iterdir():
        assert path.read_bytes() == (second / path.name).read_bytes()
        if path.suffix == ".csv":
            assert b"\r" not in path.read_bytes()
    manifest = json.loads((first / "manifest.json").read_text())
    assert (
        manifest["base_git_revision"]
        == subprocess.check_output(
            ["git", "-C", str(ROOT.parent), "rev-parse", "HEAD"], text=True
        ).strip()
    )
    for relative, digest in manifest["input_sha256"].items():
        assert hashlib.sha256((ROOT / relative).read_bytes()).hexdigest() == digest
    with (first / "predictions.csv").open() as stream:
        rows = list(csv.DictReader(stream))
    assert len(rows) == 50
    assert {r["scenario"] for r in rows} == set(e5.SCENARIOS)
    inputs = e5.load_samples(e5.Evidence(ROOT))
    assert Counter((s.service, s.quantity) for s in inputs) == {
        ("eb", "D_owner"): 10,
        ("eb", "D_cross"): 15,
        ("eb", "E"): 15,
        ("s3", "D_owner"): 15,
        ("s3", "D_cross"): 1,
        ("s3", "E"): 5,
    }
    assert next(
        s for s in inputs if s.service == "s3" and s.quantity == "D_cross"
    ).lower_s == pytest.approx(3594.6053258999964)
    findings = (first / "findings.md").read_text()
    assert "interval consistency is not general validation" in findings
    assert "superseded and excluded" in findings
    assert "no comparison cells are missing" in findings
    assert "Finish E4's missing S3 cells" not in findings
