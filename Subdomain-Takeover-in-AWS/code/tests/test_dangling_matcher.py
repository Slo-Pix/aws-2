"""Tests for the dangling-pointer endpoint matcher and its corpus.

Deterministic and offline. Run standalone:
    PYTHONPATH=. python tests/test_dangling_matcher.py
"""

from __future__ import annotations

from exposure_sim.dangling_matcher import (
    ADDRESS_ENDPOINT,
    PROVIDER_RANDOMIZED,
    RECLAIMABLE_NAME,
    classify_record,
    match_target,
)
from exposure_sim import matcher_analysis as corpus


def test_s3_website_cname_is_takeable() -> None:
    result = match_target("shop.s3-website-us-east-1.amazonaws.com")
    assert result.service == "s3_website"
    assert result.takeability == RECLAIMABLE_NAME
    assert result.region == "us-east-1"
    assert result.resource_name == "shop"


def test_s3_website_dot_form_and_case_insensitive() -> None:
    result = match_target("SHOP.S3-Website.AP-South-1.amazonaws.com")
    assert result.service == "s3_website"
    assert result.region == "ap-south-1"
    assert result.resource_name == "shop"


def test_elastic_beanstalk_cname_is_takeable() -> None:
    result = match_target("coll-app.us-east-1.elasticbeanstalk.com")
    assert result.service == "elastic_beanstalk"
    assert result.takeability == RECLAIMABLE_NAME
    assert result.resource_name == "coll-app"


def test_cloudfront_is_provider_randomized_not_takeable() -> None:
    result = match_target("d111111abcdef8.cloudfront.net")
    assert result.service == "cloudfront"
    assert result.takeability == PROVIDER_RANDOMIZED
    assert not result.takeable


def test_elb_is_provider_randomized_not_takeable() -> None:
    result = match_target("coll-alb-1234567890.us-east-1.elb.amazonaws.com")
    assert result.service == "elb"
    assert not result.takeable


def test_public_address_is_address_endpoint() -> None:
    result = match_target("52.6.7.8")
    assert result.service == "elastic_ip"
    assert result.takeability == ADDRESS_ENDPOINT
    assert not result.takeable


def test_private_address_is_not_aws() -> None:
    assert match_target("10.0.3.4").service == "none"


def test_suffix_append_attacks_are_not_aws() -> None:
    # The single most important property: a real AWS host as a sub-label of an
    # attacker-registrable domain must never be flagged AWS/takeable.
    for host in (
        "shop.s3-website-us-east-1.amazonaws.com.evil.com",
        "d111111abcdef8.cloudfront.net.attacker.net",
        "coll-app.us-east-1.elasticbeanstalk.com.phish.io",
        "s3-website-us-east-1.amazonaws.evil.com",
    ):
        result = match_target(host)
        assert result.service == "none", host
        assert not result.takeable, host


def test_registrable_lookalikes_are_not_aws() -> None:
    for host in ("evil-amazonaws.com", "notamazonaws.com", "xn--mazonaws-4me.com"):
        assert match_target(host).service == "none", host


def test_alias_reusable_name_comes_from_record() -> None:
    # Alias-A target is the bare endpoint; the reusable name is the record name.
    verdict = classify_record("img.example-testbed.tld", "A", "s3-website-us-east-1.amazonaws.com")
    assert verdict.takeable
    assert verdict.reusable_name == "img.example-testbed.tld"


def test_cname_reusable_name_comes_from_target() -> None:
    verdict = classify_record("www.example-testbed.tld", "CNAME", "shop.s3-website-us-east-1.amazonaws.com")
    assert verdict.takeable
    assert verdict.reusable_name == "shop"


def test_non_takeable_record_has_no_reusable_name() -> None:
    verdict = classify_record("cdn.example-testbed.tld", "CNAME", "d111111abcdef8.cloudfront.net")
    assert not verdict.takeable
    assert verdict.reusable_name is None


def test_corpus_has_zero_false_positives_and_negatives() -> None:
    evaluation = corpus.evaluate()
    assert evaluation.confusion.false_positive == 0
    assert evaluation.confusion.false_negative == 0
    assert evaluation.confusion.precision == 1.0
    assert evaluation.confusion.recall == 1.0
    assert evaluation.service_errors == ()
    assert evaluation.takeable_errors == ()


def test_generate_outputs_writes_artifacts(tmp_path) -> None:
    corpus.generate_outputs(results_dir=tmp_path)
    assert (tmp_path / "matcher-correctness-table.md").exists()
    assert (tmp_path / "matcher-correctness.csv").exists()


if __name__ == "__main__":
    import sys

    tests = sorted(
        (name, obj)
        for name, obj in list(globals().items())
        if name.startswith("test_") and callable(obj)
    )
    failures = 0
    for name, fn in tests:
        try:
            if "tmp_path" in fn.__code__.co_varnames:
                import tempfile
                from pathlib import Path

                with tempfile.TemporaryDirectory() as directory:
                    fn(Path(directory))
            else:
                fn()
            print(f"PASS  {name}")
        except AssertionError as exc:
            failures += 1
            print(f"FAIL  {name}: {exc}")
    print(f"\n{len(tests) - failures}/{len(tests)} passed")
    sys.exit(1 if failures else 0)
