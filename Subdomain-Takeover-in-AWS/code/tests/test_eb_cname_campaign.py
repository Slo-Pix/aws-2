"""Offline tests for the Elastic Beanstalk CNAME campaign manifest and table."""

import tempfile
from pathlib import Path

from exposure_sim.eb_cname_analysis import write_manuscript_table
from exposure_sim.eb_cname_campaign import DEFAULT_PREFIX, build_configs


def test_campaign_builds_fifteen_unique_owned_episodes() -> None:
    configs = build_configs(15, 60.0, 4500.0)
    assert len(configs) == 15
    assert len({config.trial_id for config in configs}) == 15
    assert len({config.hostname for config in configs}) == 15
    assert len({config.cname_prefix for config in configs}) == 15
    assert configs[0].trial_id == f"{DEFAULT_PREFIX}001"
    assert configs[-1].hostname == "ebc-e015.example-testbed.tld"
    assert configs[-1].cname_prefix == "coll-ebc-e015"
    assert all(not config.claim_environment for config in configs)
    for config in configs:
        config.validate()


def test_campaign_rejects_non_preregistered_count() -> None:
    try:
        build_configs(14, 60.0, 4500.0)
    except ValueError as error:
        assert "exactly 15" in str(error)
    else:
        raise AssertionError("campaign accepted fewer than 15 episodes")


def test_campaign_region_tagging_isolates_cells() -> None:
    configs = build_configs(15, 60.0, 1200.0, region="ap-south-1")
    assert len(configs) == 15
    assert configs[0].trial_id == "ebc-aps1-e001"
    assert configs[0].hostname == "ebc-aps1-e001.example-testbed.tld"
    assert configs[0].cname_prefix == "coll-ebc-aps1-e001"
    assert all(config.region == "ap-south-1" for config in configs)
    assert (
        configs[0].eb_cname == "coll-ebc-aps1-e001.ap-south-1.elasticbeanstalk.com"
    )
    # The new region's names must not collide with the already-collected
    # us-east-1 cell's trial IDs or owned hostnames.
    use1 = build_configs(15, 60.0, 1200.0)
    assert not {c.trial_id for c in configs} & {c.trial_id for c in use1}
    assert not {c.hostname for c in configs} & {c.hostname for c in use1}
    for config in configs:
        config.validate()


def test_campaign_rejects_unapproved_region() -> None:
    try:
        build_configs(15, 60.0, 1200.0, region="us-west-2")
    except ValueError as error:
        assert "approved" in str(error)
    else:
        raise AssertionError("campaign accepted an unapproved region")


def test_table_counts_reclaimable_and_full_claims() -> None:
    rows = []
    for index in range(15):
        if index < 12:
            status = "release_observed"
        elif index < 13:
            status = "dns_control_verified"
        else:
            status = "censored"
        rows.append(
            {
                "status": status,
                "censored": "True" if status == "censored" else "False",
                "cleanup_status": "complete",
                "release_lower_bound_s": "3540.0",
                "attacker_attempts": "60",
            }
        )
    path = Path(tempfile.mkdtemp()) / "table.md"
    write_manuscript_table(path, rows)
    content = path.read_text(encoding="utf-8")
    assert "Reclaimable observed" in content
    assert "Full cross-account claim" in content
    # 13 reclaimable observed (release_observed + dns_control_verified), 2 censored.
    assert "| 15 | 13 | 2 |" in content
    assert "15/15 complete" in content
    assert "900" in content


def test_table_uses_supplied_region() -> None:
    rows = [
        {
            "status": "release_observed",
            "censored": "False",
            "cleanup_status": "complete",
            "release_lower_bound_s": "180.0",
            "attacker_attempts": "6",
        }
    ]
    path = Path(tempfile.mkdtemp()) / "table.md"
    write_manuscript_table(path, rows, "eu-west-1")
    content = path.read_text(encoding="utf-8")
    assert "| Elastic Beanstalk CNAME | eu-west-1 |" in content
