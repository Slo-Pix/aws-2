"""Offline tests for the Elastic IP dangling-A campaign manifest and table."""

import tempfile
from pathlib import Path

from exposure_sim.eip_a_analysis import reacquisition_bound, write_manuscript_table
from exposure_sim.eip_a_campaign import DEFAULT_PREFIX, build_configs


def test_campaign_builds_fifteen_unique_owned_episodes() -> None:
    configs = build_configs(15, 1.0, 900.0, 200, 4)
    assert len(configs) == 15
    assert len({config.trial_id for config in configs}) == 15
    assert len({config.hostname for config in configs}) == 15
    assert configs[0].trial_id == f"{DEFAULT_PREFIX}001"
    assert configs[-1].hostname == "eip-e015.example-testbed.tld"
    assert all(config.max_draws == 200 for config in configs)
    assert all(config.draw_batch_size == 4 for config in configs)
    for config in configs:
        config.validate()


def test_campaign_rejects_non_preregistered_count() -> None:
    try:
        build_configs(14, 1.0, 900.0, 200, 4)
    except ValueError as error:
        assert "exactly 15" in str(error)
    else:
        raise AssertionError("campaign accepted fewer than 15 episodes")


def test_rule_of_three_bound_when_no_reacquisition() -> None:
    assert reacquisition_bound(0, 3000).startswith("< 1.00e-03")
    assert "rule of three" in reacquisition_bound(0, 3000)
    # A hypothetical hit reports an observed rate with a confidence interval.
    assert reacquisition_bound(1, 100).startswith("1.00e-02")


def test_table_counts_reacquired_and_censored() -> None:
    rows = []
    for index in range(15):
        status = "censored"
        rows.append(
            {
                "status": status,
                "censored": "True",
                "cleanup_status": "complete",
                "attacker_attempts": "20",
            }
        )
    stats = {"total_draws": 300, "distinct_ips": 6}
    path = Path(tempfile.mkdtemp()) / "table.md"
    write_manuscript_table(path, rows, stats)
    content = path.read_text(encoding="utf-8")
    assert "Elastic IP (dangling A)" in content
    assert "Distinct attacker IPs" in content
    assert "Distinct/draws" in content
    # 15 episodes, 0 reacquired, 15 censored.
    assert "| 15 | 0 | 15 |" in content
    assert "| 300 | 6 | 0.020 |" in content
    assert "15/15 complete" in content
