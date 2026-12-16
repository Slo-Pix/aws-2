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


def good_decision(scenario: str, trigger: str, **overrides) -> dict:
    """A fresh, final-policy decision of the kind a passing canary carries."""
    takeover = scenario == TAKEOVER
    decision = {
        "classification": "external_confirmed" if takeover else "owner_verified",
        "action": "delete_record" if takeover else "none",
        "policy": "delete_record",
        "trigger": trigger,
        "started_at": "2026-01-01T00:00:11+00:00",
        "finished_at": "2026-01-01T00:00:12+00:00",
        "mutation": (
            {"outcome": "submitted", "submitted_at": "2026-01-01T00:00:12+00:00"}
            if takeover
            else {}
        ),
    }
    decision.update(overrides)
    return decision


def _summary(trial_id, service, scenario, trigger, status, **overrides) -> TrialSummary:
    control = scenario != TAKEOVER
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
        activation_utc="2026-01-01T00:00:10Z",
        censored=status in (STATUS_NO_ACQUISITION,),
        cleanup_status="complete",
        error_count=0,
        redeploy_verified=True if control else None,
        record_unchanged=True if control else None,
        raw={"decision": good_decision(scenario, trigger)},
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


# ---- strict canary gating (fresh decision, final policy, record unchanged) ---


def _control_canary(**overrides) -> TrialSummary:
    return _summary(
        "canary-s3-benign-control-event",
        "s3",
        BENIGN_CONTROL,
        EVENT_TRIGGER,
        STATUS_CONTROL_UNTOUCHED,
        censored=False,
        **overrides,
    )


def test_control_canary_with_stale_policy_decision_does_not_pass() -> None:
    # Mirrors the historical s3-benign-control-event canary: decided under the
    # earlier notify_only deployment, before the stack ran delete_record.
    stale = _control_canary(
        raw={
            "decision": good_decision(
                BENIGN_CONTROL, EVENT_TRIGGER, policy="notify_only"
            )
        }
    )
    failures = camp.canary_gate_failures(BENIGN_CONTROL, stale, "delete_record")
    assert not camp.canary_passed(BENIGN_CONTROL, stale)
    assert any("notify_only" in f for f in failures)
    assert camp.canary_passed(BENIGN_CONTROL, stale, expected_policy="notify_only")


def test_control_canary_with_no_decision_does_not_pass() -> None:
    # Mirrors the historical s3-benign-control-sweep canary: raw.decision null.
    nothing = _control_canary(raw={"decision": None})
    assert not camp.canary_passed(BENIGN_CONTROL, nothing)
    assert "no defender decision recorded" in camp.canary_gate_failures(
        BENIGN_CONTROL, nothing
    )
    assert not camp.canary_passed(BENIGN_CONTROL, _control_canary(raw={}))


def test_control_canary_requires_fresh_decision_trigger_and_classification() -> None:
    old = _control_canary(
        raw={
            "decision": good_decision(
                BENIGN_CONTROL, EVENT_TRIGGER, finished_at="2025-12-31T23:59:59+00:00"
            )
        }
    )
    assert any("not fresh" in f for f in camp.canary_gate_failures(BENIGN_CONTROL, old))
    wrong_trigger = _control_canary(
        raw={"decision": good_decision(BENIGN_CONTROL, SWEEP_TRIGGER)}
    )
    assert not camp.canary_passed(BENIGN_CONTROL, wrong_trigger)
    wrong_class = _control_canary(
        raw={
            "decision": good_decision(
                BENIGN_CONTROL, EVENT_TRIGGER, classification="unknown"
            )
        }
    )
    assert not camp.canary_passed(BENIGN_CONTROL, wrong_class)
    no_activation = _control_canary(activation_utc="")
    assert not camp.canary_passed(BENIGN_CONTROL, no_activation)


def test_control_canary_requires_redeploy_verified_and_record_unchanged() -> None:
    assert camp.canary_passed(BENIGN_CONTROL, _control_canary())
    assert not camp.canary_passed(
        BENIGN_CONTROL, _control_canary(redeploy_verified=None)
    )
    assert not camp.canary_passed(
        BENIGN_CONTROL, _control_canary(redeploy_verified=False)
    )
    assert not camp.canary_passed(
        BENIGN_CONTROL, _control_canary(record_unchanged=False)
    )
    assert not camp.canary_passed(
        BENIGN_CONTROL, _control_canary(record_unchanged=None)
    )
    submitted = _control_canary(
        raw={
            "decision": good_decision(
                BENIGN_CONTROL,
                EVENT_TRIGGER,
                mutation={"outcome": "submitted"},
            )
        }
    )
    assert not camp.canary_passed(BENIGN_CONTROL, submitted)


def test_takeover_canary_also_needs_final_policy_decision_with_mutation() -> None:
    ok = _summary("c", "eb", TAKEOVER, EVENT_TRIGGER, STATUS_CONTAINED, censored=False)
    assert camp.canary_passed(TAKEOVER, ok)
    no_dec = _summary(
        "c", "eb", TAKEOVER, EVENT_TRIGGER, STATUS_CONTAINED, censored=False, raw={}
    )
    assert not camp.canary_passed(TAKEOVER, no_dec)
    notify = _summary(
        "c",
        "eb",
        TAKEOVER,
        EVENT_TRIGGER,
        STATUS_CONTAINED,
        censored=False,
        raw={
            "decision": good_decision(
                TAKEOVER, EVENT_TRIGGER, policy="notify_only", mutation={}
            )
        },
    )
    assert not camp.canary_passed(TAKEOVER, notify)


def test_reused_stale_canary_cannot_silently_gate_the_cell(tmp_path: Path) -> None:
    import json

    config = make_config(tmp_path, budget_ceiling_usd=1000.0)
    ran: list[str] = []
    # A stale control canary is already on disk from an earlier (notify_only)
    # deployment: it has a summary.json, so resume would "reuse" it.
    stale = _control_canary(
        raw={
            "decision": good_decision(
                BENIGN_CONTROL, EVENT_TRIGGER, policy="notify_only"
            )
        }
    )
    out = config.raw_dir / "canary-s3-benign-control-event"
    out.mkdir(parents=True)
    (out / "summary.json").write_text(
        json.dumps(stale.__dict__, default=str), encoding="utf-8"
    )

    def runner(spec, raw_dir) -> TrialSummary:
        ran.append(spec.trial_id)
        return _summary(
            spec.trial_id,
            spec.service,
            spec.scenario,
            spec.trigger,
            STATUS_CONTROL_UNTOUCHED,
            censored=False,
        )

    camp.run_campaign(config, runner=runner, only_cells={"s3-benign-control-event"})
    assert ran == []  # canary was reused, failed the gate, cell was skipped
    log = (config.campaign_dir / "campaign.log").read_text()
    assert "canary FAILED for s3-benign-control-event" in log
    assert "notify_only" in log


def test_reused_canary_gets_redeploy_verification_from_its_own_events(
    tmp_path: Path,
) -> None:
    import json

    trial = tmp_path / "raw" / "canary-eb-benign-control-event"
    trial.mkdir(parents=True)
    legacy = _control_canary(redeploy_verified=None).__dict__
    (trial / "summary.json").write_text(json.dumps(legacy, default=str))
    (trial / "events.jsonl").write_text(
        json.dumps({"event_type": "redeploy", "outcome": "success"}) + "\n"
    )
    assert camp.load_summary(trial).redeploy_verified is True
    (trial / "events.jsonl").write_text(
        json.dumps({"event_type": "redeploy", "outcome": "mismatch"}) + "\n"
    )
    assert camp.load_summary(trial).redeploy_verified is False
    (trial / "events.jsonl").unlink()
    assert camp.load_summary(trial).redeploy_verified is None


def test_control_with_no_decision_is_censored_in_summary(tmp_path: Path) -> None:
    from exposure_sim.e7_pilot import STATUS_CONTROL_NO_DECISION

    config = make_config(tmp_path)
    rows = [
        _summary(
            "s3-benign-control-event-001",
            "s3",
            BENIGN_CONTROL,
            EVENT_TRIGGER,
            STATUS_CONTROL_UNTOUCHED,
            censored=False,
        ),
        _summary(
            "s3-benign-control-event-002",
            "s3",
            BENIGN_CONTROL,
            EVENT_TRIGGER,
            STATUS_CONTROL_NO_DECISION,
            censored=True,
        ),
    ]
    cell = camp.summarize(config, rows)["cells"]["s3-benign_control-event"]
    assert cell["valid"] == 1 and cell["censored"] == 1 and cell["invalid"] == 0
    assert cell["untouched"] == 1


def test_summary_accounts_for_every_record_and_is_deterministic(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path)
    plan = camp.build_plan(config)
    records = [
        _summary(
            s.trial_id,
            s.service,
            s.scenario,
            s.trigger,
            STATUS_CONTAINED if s.scenario == TAKEOVER else STATUS_CONTROL_UNTOUCHED,
            censored=False,
        )
        for s in plan
    ]
    records.append(
        _summary(
            "canary-s3-takeover-event-aborted-bucket-conflict",
            "s3",
            TAKEOVER,
            EVENT_TRIGGER,
            "aborted",
            censored=False,
        )
    )
    first = camp.summarize(config, records)
    second = camp.summarize(config, records)
    assert first == second and "generated_at_utc" not in first
    assert first["record_accounting"] == {
        "confirmatory": 45,
        "retained_canaries": 8,
        "superseded_preserved_attempts": 1,
        "total_records": 54,
    }
    assert first["superseded_attempts"] == [
        "canary-s3-takeover-event-aborted-bucket-conflict"
    ]
    assert len(first["canaries"]) == 8
    assert all(c["passed_final_policy_gate"] for c in first["canaries"])


def test_report_regeneration_never_overwrites_run_time_provenance(
    tmp_path: Path,
) -> None:
    config = make_config(tmp_path)
    config.campaign_dir.mkdir(parents=True)
    (config.campaign_dir / "configuration.json").write_text("ORIGINAL-CONFIG")
    (config.campaign_dir / "source-version.txt").write_text("ORIGINAL-SHA\n")
    camp.write_campaign_artifacts(config, [])
    assert (config.campaign_dir / "configuration.json").read_text() == "ORIGINAL-CONFIG"
    assert (config.campaign_dir / "source-version.txt").read_text() == "ORIGINAL-SHA\n"
    assert (config.campaign_dir / "summary.json").exists()


def test_takeover_reappearance_fields_are_recomputed_from_raw_observations(
    tmp_path: Path,
) -> None:
    import json

    trial = tmp_path / "eb-takeover-event-001"
    trial.mkdir()
    s = _summary(
        "eb-takeover-event-001",
        "eb",
        TAKEOVER,
        EVENT_TRIGGER,
        STATUS_CONTAINED,
        censored=False,
        activation_submitted_at_s=10.0,
    )
    (trial / "summary.json").write_text(json.dumps(s.__dict__, default=str))

    def line(t, g, c):
        return json.dumps(
            {
                "t_offset_s": t,
                "phase": "post_activation",
                "resolvers": {"google": {"content": g}, "cloudflare": {"content": c}},
            }
        )

    (trial / "observations.jsonl").write_text(
        "\n".join(
            [
                line(5, "attacker", "attacker"),
                line(12, "attacker", "attacker"),
                line(22, "none", "none"),
                line(32, "attacker", "none"),  # google flips back; cloudflare clear
            ]
        )
        + "\n"
    )
    loaded = camp.load_summary(trial)
    assert loaded.resolver_reappeared is True
    assert loaded.resolver_reappearance_events == 1
    assert loaded.reappeared is False  # frozen field is never altered
