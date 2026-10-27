
from __future__ import annotations

import csv
from pathlib import Path

import pytest

from exposure_sim import measured_dart as md


def _write_brackets(path: Path, brackets: list[tuple[object, object]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(["release_lower_bound_s", "release_upper_bound_s"])
        for lower, upper in brackets:
            writer.writerow([lower, upper])


def test_midpoint_estimate_and_censored_skip(tmp_path: Path) -> None:
    path = tmp_path / "e.csv"
    _write_brackets(path, [(3540, 3600), ("", "")])                                  
    delays = md._midpoint_delays_min(path)
    assert delays == [3570.0 / 60.0]                        


def test_build_profile_stats() -> None:
    measured = md.build_profile("x", [59.0, 60.0, 61.0], 75.0)
    assert measured.n == 3
    assert 59.9 < measured.mean_min < 60.1
    assert measured.sd_min > 0.0
    assert measured.profile.horizon_min == 75.0


def test_build_profile_requires_two_delays() -> None:
    with pytest.raises(ValueError):
        md.build_profile("x", [60.0], 75.0)


def _seed_fixtures(tmp_path: Path) -> None:
    for name in md.S3_SOURCES:
        _write_brackets(tmp_path / name, [(3540 + i * 8, 3600 + i * 8) for i in range(15)])
    for name in md.EB_SOURCES:
        _write_brackets(tmp_path / name, [(150 + i * 3, 190 + i * 3) for i in range(15)])


def test_dart_removes_permanent_tail_and_beats_static(tmp_path: Path) -> None:
    _seed_fixtures(tmp_path)
    profiles, rows = md.run_measured_comparison(results_dir=tmp_path, n_trials=800, seed=1)

    assert profiles["s3"].mean_min > 55.0              
    assert profiles["eb"].mean_min < 5.0             

    fastest = min(r.attacker_interval_min for r in rows)
    for name in ("s3_name_measured", "eb_cname_measured"):
        cell = {
            r.policy: r
            for r in rows
            if r.profile == name and r.attacker_interval_min == fastest
        }
                                                                   
        assert cell["DART"].permanent_rate == 0.0
                                                                                  
        assert cell["DART"].takeover_rate <= cell["static w_t"].takeover_rate
        assert cell["DART"].mean_defender_attempts >= 1.0


def test_generate_outputs_writes_artifacts(tmp_path: Path) -> None:
    _seed_fixtures(tmp_path)
    md.generate_outputs(results_dir=tmp_path, n_trials=400, seed=1)
    assert (tmp_path / "headtohead-measured.csv").exists()
    assert (tmp_path / "grace-period-measured.csv").exists()
    table = (tmp_path / "measured-dart-table.md").read_text(encoding="utf-8")
    assert "DART" in table and "S3 name" in table
    assert "No defense" in table and "Safe-delete" in table
    assert "Grace-period budget" in table


def test_comparison_includes_baselines(tmp_path: Path) -> None:
    _seed_fixtures(tmp_path)
    _, rows = md.run_measured_comparison(results_dir=tmp_path, n_trials=800, seed=1)
    fastest = min(r.attacker_interval_min for r in rows)
    for name in ("s3_name_measured", "eb_cname_measured"):
        cell = {
            r.policy: r
            for r in rows
            if r.profile == name and r.attacker_interval_min == fastest
        }
                                                                       
        assert cell["no defense"].permanent_rate > 0.9
                                                                                    
        assert cell["safe-delete"].takeover_rate == 0.0
        assert cell["safe-delete"].permanent_rate == 0.0


def test_grace_period_boundary_tracks_measured_delay(tmp_path: Path) -> None:
    _seed_fixtures(tmp_path)
    _, grace = md.run_grace_period(results_dir=tmp_path, n_trials=800, seed=1)
    s3 = dict(grace["s3"])
    eb = dict(grace["eb"])
                                                                
    assert s3[0.25] == 0.0 and eb[0.25] == 0.0
                                                                                   
    assert eb[5.0] > 0.0
    assert s3[5.0] == 0.0
                                                                    
    assert s3[75.0] > s3[5.0]
