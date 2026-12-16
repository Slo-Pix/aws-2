"""Offline tests for the E4 campaign driver (fake runner, no AWS)."""

from __future__ import annotations

from exposure_sim import e4_campaign as camp
from exposure_sim import e4_classify as clf
from exposure_sim.e4_campaign import CampaignConfig, EpisodeSpec, cell_specs
from exposure_sim.experiment_records import EpisodeRecord

TIMING = {
    "eb": {
        "D_cross_seconds": {"mean": 162.54, "p95": 195.734},
        "D_owner_seconds": {
            "p50_lower": 114.3,
            "p95_lower": 179.7,
            "p50_upper": 132.7,
            "p95_upper": 198.0,
        },
    },
    "s3": {
        "D_cross_seconds": {"mean": 20.0, "p95": 45.0},
        "D_owner_seconds": {"p50": 0.0},
    },
}


def _rec(spec: EpisodeSpec, status, *, cleanup="complete", errors=0, control=None):
    return EpisodeRecord(
        trial_id=spec.trial_id,
        cell_id=f"e4-{spec.service}-{spec.policy}-us-east-1",
        started_at_utc="t0",
        ended_at_utc="t1",
        status=status,
        resource_class="elastic_beanstalk" if spec.service == "eb" else "s3",
        endpoint_form="cname",
        region="us-east-1",
        dns_zone="",
        dnssec="not_enabled",
        policy=spec.policy,
        victim_account_id="1",
        attacker_account_id="2",
        resource_name=spec.resource_name,
        marker_id="",
        attempt_interval_s=15.0,
        observation_horizon_s=1800.0,
        attacker_attempts=3,
        defender_attempts=1,
        winning_actor="attacker" if status != clf.DEFENDER_SECURED else "defender",
        winning_account_id="2",
        marker_verified=False,
        release_lower_bound_s=None,
        release_upper_bound_s=None,
        deletion_api_latency_s=0.5,
        event_ingestion_latency_s=5.0,
        dns_observation_latency_s=None,
        attacker_control_duration_s=control,
        detection_latency_s=None,
        containment_latency_s=None,
        censored=False,
        cleanup_status=cleanup,
        estimated_cost_usd=0.2,
        error_count=errors,
        retry_count=0,
    )


def _config(tmp_path, **kw):
    params = dict(
        campaign="c1", results_root=tmp_path, episodes_per_cell=3, services=("eb",)
    )
    params.update(kw)
    return CampaignConfig(**params)


def test_cell_specs_shape():
    config = _config_tmp()
    specs = cell_specs(config, TIMING, "eb", "p95_wait", confirmatory=3)
    assert specs[0].is_canary and specs[0].trial_id == "canary-eb-p95_wait"
    assert len(specs) == 4
    assert specs[0].schedule.policy == "p95_wait"
    assert all(s.resource_name.startswith("team-e4-eb-") for s in specs)


def _config_tmp():
    import tempfile
    from pathlib import Path

    return CampaignConfig(
        campaign="c1",
        results_root=Path(tempfile.mkdtemp()),
        episodes_per_cell=3,
        services=("eb",),
    )


def test_canary_gate_blocks_confirmatory(tmp_path):
    config = _config(tmp_path)
    runs = []

    def runner(spec, _raw):
        runs.append(spec.trial_id)
        # Canary comes back invalid -> cell must be skipped.
        status = clf.INVALID if spec.is_canary else clf.TAKEOVER
        return _rec(
            spec, status, cleanup="incomplete" if spec.is_canary else "complete"
        )

    records = camp.run_campaign(
        config, runner=runner, timing_inputs=TIMING, policies=("no_defence",)
    )
    # Only the canary ran; no confirmatory after a failed canary.
    assert runs == ["canary-eb-no_defence"]
    assert len(records) == 1


def test_passing_canary_runs_confirmatory_and_retains_all(tmp_path):
    config = _config(tmp_path)

    def runner(spec, _raw):
        if spec.is_canary:
            return _rec(spec, clf.DEFENDER_SECURED)
        # mix of outcomes incl. censored/invalid retained
        idx = int(spec.trial_id.split("-")[-1])
        status = {1: clf.TAKEOVER, 2: clf.NO_RELEASE, 3: clf.INVALID}[idx]
        return _rec(spec, status)

    records = camp.run_campaign(
        config, runner=runner, timing_inputs=TIMING, policies=("no_defence",)
    )
    assert len(records) == 4  # canary + 3 confirmatory, nothing dropped
    summary = camp.summarize(config, records)
    cell = summary["cells"]["e4-eb-no_defence-us-east-1"]
    assert cell["attempted"] == 3
    assert cell["valid"] == 2  # TAKEOVER + NO_RELEASE (INVALID excluded from valid)
    assert cell["invalid"] == 1
    assert cell["takeover"] == 1


def test_parallel_runs_all_confirmatory_and_retains(tmp_path):
    import threading

    config = _config(tmp_path, episodes_per_cell=6)
    seen_threads = set()

    def runner(spec, _raw):
        seen_threads.add(threading.current_thread().name)
        return _rec(spec, clf.DEFENDER_SECURED if spec.is_canary else clf.TAKEOVER)

    records = camp.run_campaign(
        config,
        runner=runner,
        timing_inputs=TIMING,
        policies=("no_defence",),
        parallelism=4,
    )
    # canary + 6 confirmatory, nothing dropped
    assert len(records) == 7
    assert sum(1 for r in records if not r.trial_id.startswith("canary-")) == 6
    # confirmatory actually ran on worker threads
    assert any(t != "MainThread" for t in seen_threads)


def test_parallel_skips_cell_on_failed_canary(tmp_path):
    config = _config(tmp_path, episodes_per_cell=4)

    def runner(spec, _raw):
        if spec.is_canary:
            return _rec(spec, clf.INVALID, cleanup="incomplete")
        return _rec(spec, clf.TAKEOVER)

    records = camp.run_campaign(
        config,
        runner=runner,
        timing_inputs=TIMING,
        policies=("no_defence",),
        parallelism=4,
    )
    assert len(records) == 1  # only the failed canary; no confirmatory submitted


def test_budget_cap_stops_confirmatory(tmp_path):
    config = _config(tmp_path, budget_ceiling_usd=0.5, episodes_per_cell=10)

    def runner(spec, _raw):
        return _rec(spec, clf.DEFENDER_SECURED if spec.is_canary else clf.TAKEOVER)

    records = camp.run_campaign(
        config, runner=runner, timing_inputs=TIMING, policies=("no_defence",)
    )
    # canary (0.2) + confirmatory each 0.2; stops once spent >= 0.5 => canary + 2
    assert len(records) == 3


def test_permanent_takeover_counted_in_cell_summary(tmp_path):
    config = _config(tmp_path)
    specs = cell_specs(config, TIMING, "eb", "no_defence", confirmatory=3)
    recs = [
        _rec(specs[1], clf.PERMANENT_TAKEOVER, control=1700.0),
        _rec(specs[2], clf.TAKEOVER, control=100.0),
        _rec(specs[3], clf.DEFENDER_SECURED),
    ]
    cell = camp.summarize_cell(recs)
    assert cell["takeover"] == 2  # permanent counts as a takeover too
    assert cell["permanent_takeover"] == 1
    assert cell["defender_secured"] == 1
    assert cell["attacker_control_lower_max_s"] == 1700.0


def test_artifacts_written(tmp_path):
    config = _config(tmp_path)

    def runner(spec, _raw):
        return _rec(spec, clf.DEFENDER_SECURED if spec.is_canary else clf.TAKEOVER)

    records = camp.run_campaign(
        config, runner=runner, timing_inputs=TIMING, policies=("no_defence",)
    )
    camp.write_campaign_artifacts(config, records, TIMING)
    assert (config.campaign_dir / "summary.json").exists()
    assert (config.campaign_dir / "findings.md").exists()
    assert (config.campaign_dir / "trials.csv").exists()
    assert (config.campaign_dir / "configuration.json").exists()
