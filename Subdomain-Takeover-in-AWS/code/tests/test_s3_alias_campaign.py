"""Offline tests for the S3 alias A campaign manifest and analysis."""

import tempfile
from pathlib import Path

from exposure_sim.s3_alias_analysis import write_manuscript_table
from exposure_sim.s3_alias_campaign import DEFAULT_PREFIX, build_configs


def test_campaign_builds_fifteen_unique_owned_hostnames() -> None:
    configs = build_configs(15, 60.0, 4500.0)
    assert len(configs) == 15
    assert len({config.trial_id for config in configs}) == 15
    assert len({config.hostname for config in configs}) == 15
    assert configs[0].trial_id == f"{DEFAULT_PREFIX}001"
    assert configs[-1].hostname == "s3a-e015.example-testbed.tld"
    assert all(config.bucket_name == config.hostname for config in configs)
    assert all(
        config.alias_dns_name == "s3-website-us-east-1.amazonaws.com"
        for config in configs
    )
    for config in configs:
        config.validate()


def test_campaign_rejects_non_preregistered_count() -> None:
    try:
        build_configs(14, 60.0, 4500.0)
    except ValueError as error:
        assert "exactly 15" in str(error)
    else:
        raise AssertionError("campaign accepted fewer than 15 episodes")


def test_table_counts_only_marker_verified_dns_control() -> None:
    rows = [
        {
            "status": "dns_control_verified" if index < 12 else "marker_mismatch",
            "censored": "False",
            "marker_verified": "True" if index < 12 else "False",
            "cleanup_status": "complete",
            "dns_observation_latency_s": "1.5",
            "attacker_attempts": "60",
        }
        for index in range(15)
    ]
    path = Path(tempfile.mkdtemp()) / "table.md"
    write_manuscript_table(path, rows)
    content = path.read_text(encoding="utf-8")
    assert "S3 website alias A" in content
    assert "| 15 | 12 | 0 |" in content
    assert "12/15" in content
    assert "900" in content
