"""Offline tests for the E7 campaign driver (plan, canary gate, summaries)."""

from __future__ import annotations

import csv
from pathlib import Path

from exposure_sim import e7_campaign as camp
from exposure_sim.e7_pilot import (
    BENIGN_CONTROL,
    EVENT_TRIGGER,
    STATUS_CONTAINED,
    STATUS_CONTROL_UNTOUCHED,
    STATUS_FALSE_CONTAINMENT,
    STATUS_NO_ACQUISITION,
    SWEEP_TRIGGER,
    TAKEOVER,
    TrialSummary,
)


def make_config(tmp_path: Path, **overrides) -> camp.CampaignConfig:
    defaults = dict(
        campaign="e7-test",
        results_root=tmp_path,
        subtree="e7-lab.example.test",
        zone_id="Z1",
        victim_account_id="1",
        attacker_account_id="2",
        budget_ceiling_usd=100.0,
    )
    defaults.update(overrides)
    return camp.CampaignConfig(**defaults)


def test_plan_matches_frozen_matrix(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    plan = camp.build_plan(config)

    def count(service, scenario, trigger, canary=False):
        return sum(
            1
            for s in plan
            if s.service == service
            and s.scenario == scenario
            and s.trigger == trigger
            and s.trial_id.startswith("canary-") == canary
        )

    assert count("eb", TAKEOVER, EVENT_TRIGGER) == 8
    assert count("eb", TAKEOVER, SWEEP_TRIGGER) == 7
    assert count("s3", TAKEOVER, EVENT_TRIGGER) == 8
    assert count("s3", TAKEOVER, SWEEP_TRIGGER) == 7
    assert count("eb", BENIGN_CONTROL, EVENT_TRIGGER) == 4
    assert count("eb", BENIGN_CONTROL, SWEEP_TRIGGER) == 4
    assert count("s3", BENIGN_CONTROL, EVENT_TRIGGER) == 4
    assert count("s3", BENIGN_CONTROL, SWEEP_TRIGGER) == 3
    canaries = [s for s in plan if s.trial_id.startswith("canary-")]
    assert len(canaries) == 8
    # Totals: takeover 15+15=30, control 8+7=15, +8 canaries = 53
    assert len(plan) == 30 + 15 + 8


def test_plan_resource_names_are_e7_namespaced_and_in_scope(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    for spec in camp.build_plan(config):
        spec.validate()  # raises if namespace/scope is wrong
        assert spec.hostname.startswith("e7-")
        assert spec.resource_name == (
            spec.hostname if spec.service == "s3" else spec.resource_name
        )
        assert spec.service == "s3" or spec.resource_name.startswith("team-e7-")


def _summary(trial_id, service, scenario, trigger, status, **overrides) -> TrialSummary:
    defaults = dict(
        trial_id=trial_id,
        scenario=scenario,
        service=service,
        trigger=trigger,
        hostname=f"{trial_id}.e7-lab.example.test",
        status=status,
        external_control_verified=status != STATUS_NO_ACQUISITION,
        external_control_verified_at_s=5.0,
        acquisition_offset_s=5.0,
        attacker_attempts=1,
        activation_submitted_at_s=10.0,
        censored=status in (STATUS_NO_ACQUISITION,),
        cleanup_status="complete",
        error_count=0,
    )
    defaults.update(overrides)
    return TrialSummary(**defaults)


def test_canary_gate_skips_rest_of_failed_cell(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    calls: list[str] = []

    def runner(spec, raw_dir) -> TrialSummary:
        calls.append(spec.trial_id)
        # Fail only the eb/takeover/event canary; everything else passes.
        if spec.trial_id == "canary-eb-takeover-event":
            return _summary(
                spec.trial_id,
                spec.service,
                spec.scenario,
                spec.trigger,
                STATUS_NO_ACQUISITION,
            )
        status = (
            STATUS_CONTAINED if spec.scenario == TAKEOVER else STATUS_CONTROL_UNTOUCHED
        )
        return _summary(
            spec.trial_id,
            spec.service,
            spec.scenario,
            spec.trigger,
            status,
            censored=False,
        )

    results = camp.run_campaign(config, runner=runner)
    eb_event_takeover = [
        r for r in results if r.trial_id.startswith("eb-takeover-event-")
    ]
    assert eb_event_takeover == []  # confirmatory trials were skipped
    assert "canary-eb-takeover-event" in calls
    assert "eb-takeover-event-001" not in calls
    # Unaffected cells still ran their confirmatory trials.
    assert any(r.trial_id.startswith("s3-takeover-event-") for r in results)


def test_budget_ceiling_stops_new_trials(tmp_path: Path) -> None:
    config = make_config(tmp_path, budget_ceiling_usd=0.25, per_trial_cost_usd=0.10)
    ran: list[str] = []

    def runner(spec, raw_dir) -> TrialSummary:
        ran.append(spec.trial_id)
        status = (
            STATUS_CONTAINED if spec.scenario == TAKEOVER else STATUS_CONTROL_UNTOUCHED
        )
        return _summary(
            spec.trial_id,
            spec.service,
            spec.scenario,
            spec.trigger,
            status,
            censored=False,
        )

    camp.run_campaign(config, runner=runner)
    assert len(ran) <= 3  # 0.25 / 0.10 rounds down to at most 2-3 episodes


def test_runtime_cap_stops_new_trials(tmp_path: Path) -> None:
    config = make_config(tmp_path, runtime_cap_s=0.0)
    ran: list[str] = []

    def runner(spec, raw_dir) -> TrialSummary:
        ran.append(spec.trial_id)
        return _summary(
            spec.trial_id,
            spec.service,
            spec.scenario,
            spec.trigger,
            STATUS_CONTAINED,
            censored=False,
        )

    results = camp.run_campaign(config, runner=runner)
    assert results == [] and ran == []


def test_trials_csv_written_with_all_rows(tmp_path: Path) -> None:
    config = make_config(tmp_path, budget_ceiling_usd=1000.0)

    def runner(spec, raw_dir) -> TrialSummary:
        status = (
            STATUS_CONTAINED if spec.scenario == TAKEOVER else STATUS_CONTROL_UNTOUCHED
        )
        return _summary(
            spec.trial_id,
            spec.service,
            spec.scenario,
            spec.trigger,
            status,
            censored=False,
        )

    results = camp.run_campaign(config, runner=runner)
    rows = list(csv.DictReader((config.campaign_dir / "trials.csv").open()))
    assert len(rows) == len(results) == 53


def test_summarize_containment_rate_and_wilson(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    records = [
        _summary(
            f"eb-takeover-event-{i:03d}",
            "eb",
            TAKEOVER,
            EVENT_TRIGGER,
            STATUS_CONTAINED,
            censored=False,
        )
        for i in range(1, 8)
    ] + [
        _summary(
            "eb-takeover-event-008",
            "eb",
            TAKEOVER,
            EVENT_TRIGGER,
            STATUS_NO_ACQUISITION,
        )
    ]
    summary = camp.summarize(config, records)
    cell = summary["cells"]["eb-takeover-event"]
    assert cell["attempted"] == 8 and cell["valid"] == 7 and cell["censored"] == 1
    assert cell["contained"] == 7 and cell["containment_rate"] == 1.0
    assert cell["containment_wilson95"][0] > 0.0


def test_summarize_false_containment_rate(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    records = [
        _summary(
            f"s3-benign-sweep-{i:03d}",
            "s3",
            BENIGN_CONTROL,
            SWEEP_TRIGGER,
            STATUS_CONTROL_UNTOUCHED,
            censored=False,
        )
        for i in range(1, 3)
    ] + [
        _summary(
            "s3-benign-sweep-003",
            "s3",
            BENIGN_CONTROL,
            SWEEP_TRIGGER,
            STATUS_FALSE_CONTAINMENT,
            censored=False,
        )
    ]
    summary = camp.summarize(config, records)
    cell = summary["cells"]["s3-benign_control-sweep"]
    assert cell["false_contained"] == 1 and cell["false_containment_rate"] == 1 / 3
    assert cell["untouched"] == 2


def test_pooled_summary_combines_triggers(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    records = [
        _summary(
            "eb-takeover-event-001",
            "eb",
            TAKEOVER,
            EVENT_TRIGGER,
            STATUS_CONTAINED,
            censored=False,
        ),
        _summary(
            "eb-takeover-sweep-001",
            "eb",
            TAKEOVER,
            SWEEP_TRIGGER,
            STATUS_CONTAINED,
            censored=False,
        ),
    ]
    summary = camp.summarize(config, records)
    pooled = summary["pooled_by_service"]["eb-takeover-pooled"]
    assert pooled["attempted"] == 2 and pooled["contained"] == 2


def test_completed_trials_are_reused_not_rerun(tmp_path: Path) -> None:
    config = make_config(tmp_path, budget_ceiling_usd=1000.0)
    ran: list[str] = []

    def runner(spec, raw_dir) -> TrialSummary:
        ran.append(spec.trial_id)
        status = (
            STATUS_CONTAINED if spec.scenario == TAKEOVER else STATUS_CONTROL_UNTOUCHED
        )
        summary = _summary(
            spec.trial_id,
            spec.service,
            spec.scenario,
            spec.trigger,
            status,
            censored=False,
        )
        out = raw_dir / spec.trial_id
        out.mkdir(parents=True)
        (out / "summary.json").write_text(
            __import__("json").dumps(summary.__dict__, default=str), encoding="utf-8"
        )
        return summary

    camp.run_campaign(config, runner=runner, only_cells={"eb-takeover-event"})
    first = list(ran)
    ran.clear()
    camp.run_campaign(config, runner=runner, only_cells={"eb-takeover-event"})
    assert first and ran == []


def test_canary_passed_rules() -> None:
    contained = _summary(
        "c", "eb", TAKEOVER, EVENT_TRIGGER, STATUS_CONTAINED, censored=False
    )
    assert camp.canary_passed(TAKEOVER, contained)
    no_acq = _summary("c", "eb", TAKEOVER, EVENT_TRIGGER, STATUS_NO_ACQUISITION)
    assert not camp.canary_passed(TAKEOVER, no_acq)
    untouched = _summary(
        "c",
        "s3",
        BENIGN_CONTROL,
        EVENT_TRIGGER,
        STATUS_CONTROL_UNTOUCHED,
        censored=False,
    )
    assert camp.canary_passed(BENIGN_CONTROL, untouched)
    mutated = _summary(
        "c",
        "s3",
        BENIGN_CONTROL,
        EVENT_TRIGGER,
        STATUS_FALSE_CONTAINMENT,
        censored=False,
    )
    assert not camp.canary_passed(BENIGN_CONTROL, mutated)
    incomplete = _summary(
        "c",
        "eb",
        TAKEOVER,
        EVENT_TRIGGER,
        STATUS_CONTAINED,
        censored=False,
        cleanup_status="incomplete",
    )
    assert not camp.canary_passed(TAKEOVER, incomplete)


def test_write_campaign_artifacts_produces_files(tmp_path: Path) -> None:
    config = make_config(tmp_path)
    records = [
        _summary(
            "eb-takeover-event-001",
            "eb",
            TAKEOVER,
            EVENT_TRIGGER,
            STATUS_CONTAINED,
            censored=False,
        )
    ]
    camp.write_campaign_artifacts(config, records)
    assert (config.campaign_dir / "trials.csv").exists()
    assert (config.campaign_dir / "summary.json").exists()
    assert (config.campaign_dir / "configuration.json").exists()
    assert (config.campaign_dir / "source-version.txt").exists()
