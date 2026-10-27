"""Matcher-correctness corpus and evaluation.

A labeled fixture corpus for `dangling_matcher.classify_record`, spanning the
categories the reviewers asked a detector to get right -- regional endpoints,
alias records, ordinary records, valid negatives, and adversarial look-alikes --
plus an evaluator that reports the confusion matrix for the safety-critical
binary decision ("would a dangling pointer here be name-takeable?").

The load-bearing property is **zero false positives**: no negative or adversarial
host may be classified takeable, because a false positive is what drives a blind,
disruptive remediation. Pure and offline.
"""

from __future__ import annotations

import csv
from dataclasses import dataclass
from pathlib import Path

from .dangling_matcher import classify_record

DEFAULT_RESULTS_DIR = Path(__file__).resolve().parents[2] / "results"


@dataclass(frozen=True)
class Fixture:
    category: str
    record_name: str
    record_type: str
    target: str
    expected_service: str
    expected_takeable: bool
    note: str


# The record name only matters for alias endpoints (Host-header routing); a
# placeholder is used elsewhere.
_H = "host.slopixel.site"

CORPUS: tuple[Fixture, ...] = (
    # -- Regional endpoints (takeable: bucket / environment name is reusable) -----
    Fixture("regional", _H, "CNAME", "shop.s3-website-us-east-1.amazonaws.com",
            "s3_website", True, "S3 website, dash form, us-east-1"),
    Fixture("regional", _H, "CNAME", "shop.s3-website.ap-south-1.amazonaws.com",
            "s3_website", True, "S3 website, dot form, ap-south-1"),
    Fixture("regional", _H, "CNAME", "BROCHURE.S3-Website-EU-West-1.amazonaws.com",
            "s3_website", True, "S3 website, mixed case (case-insensitive)"),
    Fixture("regional", _H, "CNAME", "data.s3.amazonaws.com",
            "s3_rest", True, "S3 REST, global endpoint"),
    Fixture("regional", _H, "CNAME", "data.s3.eu-west-1.amazonaws.com",
            "s3_rest", True, "S3 REST, regional dot form"),
    Fixture("regional", _H, "CNAME", "data.s3-eu-west-1.amazonaws.com",
            "s3_rest", True, "S3 REST, regional dash form"),
    Fixture("regional", _H, "CNAME", "data.s3.dualstack.us-east-1.amazonaws.com",
            "s3_rest", True, "S3 REST, dual-stack"),
    Fixture("regional", _H, "CNAME", "coll-app.us-east-1.elasticbeanstalk.com",
            "elastic_beanstalk", True, "Elastic Beanstalk, regional CNAME"),
    Fixture("regional", _H, "CNAME", "legacyenv.elasticbeanstalk.com",
            "elastic_beanstalk", True, "Elastic Beanstalk, legacy CNAME"),
    Fixture("regional", _H, "CNAME", "shop.s3-website-us-east-1.amazonaws.com.",
            "s3_website", True, "S3 website with a trailing dot (FQDN)"),

    # -- Alias records (takeable via the RECORD name, Host-header routing) --------
    Fixture("alias", "img.slopixel.site", "A", "s3-website-us-east-1.amazonaws.com",
            "s3_website", True, "S3 website alias-A, bare endpoint target"),
    Fixture("alias", "cdn.slopixel.site", "A", "s3-website.ap-south-1.amazonaws.com",
            "s3_website", True, "S3 website alias-A, bare dot-form target"),

    # -- Ordinary / provider-randomized & address endpoints (NOT name-takeable) ---
    Fixture("ordinary", _H, "CNAME", "d111111abcdef8.cloudfront.net",
            "cloudfront", False, "CloudFront distribution domain (random, non-reused)"),
    Fixture("ordinary", _H, "CNAME", "coll-alb-1234567890.us-east-1.elb.amazonaws.com",
            "elb", False, "ELB endpoint (random hash in name)"),
    Fixture("ordinary", _H, "A", "52.6.7.8",
            "elastic_ip", False, "Ordinary A to a public address (Elastic IP class)"),

    # -- Valid negatives (not AWS; MUST NOT be takeable) -------------------------
    Fixture("negative", _H, "CNAME", "example.com",
            "none", False, "generic non-AWS host"),
    Fixture("negative", _H, "CNAME", "myapp.herokuapp.com",
            "none", False, "third-party PaaS (Heroku)"),
    Fixture("negative", _H, "CNAME", "octocat.github.io",
            "none", False, "GitHub Pages"),
    Fixture("negative", _H, "CNAME", "contoso.azurewebsites.net",
            "none", False, "Azure App Service (other cloud, out of scope)"),
    Fixture("negative", _H, "CNAME", "bucket.storage.googleapis.com",
            "none", False, "GCS (other cloud, out of scope)"),
    Fixture("negative", _H, "A", "10.0.3.4",
            "none", False, "private RFC1918 address"),

    # -- Adversarial look-alikes (MUST be not_aws; zero false positives) ---------
    Fixture("adversarial", _H, "CNAME",
            "shop.s3-website-us-east-1.amazonaws.com.evil.com",
            "none", False, "suffix-append: real AWS host as a sub-label of evil.com"),
    Fixture("adversarial", _H, "CNAME", "d111111abcdef8.cloudfront.net.attacker.net",
            "none", False, "suffix-append on cloudfront.net"),
    Fixture("adversarial", _H, "CNAME", "coll-app.us-east-1.elasticbeanstalk.com.phish.io",
            "none", False, "suffix-append on elasticbeanstalk.com"),
    Fixture("adversarial", _H, "CNAME", "evil-amazonaws.com",
            "none", False, "hyphenated registrable look-alike"),
    Fixture("adversarial", _H, "CNAME", "notamazonaws.com",
            "none", False, "prefix look-alike registrable"),
    Fixture("adversarial", _H, "CNAME", "xn--mazonaws-4me.com",
            "none", False, "punycode homograph of amazonaws.com"),
    Fixture("adversarial", _H, "CNAME", "evil.cloudfront.net",
            "none", False, "cloudfront.net with a non-distribution label"),
    Fixture("adversarial", _H, "CNAME", "s3-website-us-east-1.amazonaws.evil.com",
            "none", False, "amazonaws as a sub-label, evil.com registrable"),
)


@dataclass(frozen=True)
class Confusion:
    true_positive: int
    false_positive: int
    true_negative: int
    false_negative: int

    @property
    def precision(self) -> float:
        denom = self.true_positive + self.false_positive
        return self.true_positive / denom if denom else 1.0

    @property
    def recall(self) -> float:
        denom = self.true_positive + self.false_negative
        return self.true_positive / denom if denom else 1.0


@dataclass(frozen=True)
class Evaluation:
    confusion: Confusion
    service_errors: tuple[Fixture, ...]
    takeable_errors: tuple[Fixture, ...]


def evaluate(corpus: tuple[Fixture, ...] = CORPUS) -> Evaluation:
    tp = fp = tn = fn = 0
    service_errors: list[Fixture] = []
    takeable_errors: list[Fixture] = []
    for fixture in corpus:
        verdict = classify_record(fixture.record_name, fixture.record_type, fixture.target)
        if verdict.match.service != fixture.expected_service:
            service_errors.append(fixture)
        if verdict.takeable != fixture.expected_takeable:
            takeable_errors.append(fixture)
        if fixture.expected_takeable and verdict.takeable:
            tp += 1
        elif fixture.expected_takeable and not verdict.takeable:
            fn += 1
        elif not fixture.expected_takeable and verdict.takeable:
            fp += 1
        else:
            tn += 1
    return Evaluation(Confusion(tp, fp, tn, fn), tuple(service_errors), tuple(takeable_errors))


def write_table(evaluation: Evaluation, corpus: tuple[Fixture, ...], path: Path) -> None:
    c = evaluation.confusion
    by_cat: dict[str, list[int]] = {}
    for fixture in corpus:
        verdict = classify_record(fixture.record_name, fixture.record_type, fixture.target)
        ok = verdict.takeable == fixture.expected_takeable and (
            verdict.match.service == fixture.expected_service
        )
        bucket = by_cat.setdefault(fixture.category, [0, 0])
        bucket[1] += 1
        if ok:
            bucket[0] += 1

    lines = [
        "Matcher-correctness corpus (binary decision = name-takeable?):",
        "",
        "| Metric | Value |",
        "| --- | ---: |",
        f"| Fixtures | {len(corpus)} |",
        f"| True positives | {c.true_positive} |",
        f"| False positives | {c.false_positive} |",
        f"| True negatives | {c.true_negative} |",
        f"| False negatives | {c.false_negative} |",
        f"| Precision | {c.precision:.3f} |",
        f"| Recall | {c.recall:.3f} |",
        "",
        "| Category | Correct / total |",
        "| --- | ---: |",
    ]
    for category in ("regional", "alias", "ordinary", "negative", "adversarial"):
        if category in by_cat:
            correct, total = by_cat[category]
            lines.append(f"| {category} | {correct} / {total} |")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def write_csv(corpus: tuple[Fixture, ...], path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow(
            ["category", "record_name", "record_type", "target",
             "expected_service", "matched_service", "expected_takeable",
             "matched_takeable", "reusable_name", "reason"]
        )
        for fixture in corpus:
            v = classify_record(fixture.record_name, fixture.record_type, fixture.target)
            writer.writerow(
                [fixture.category, fixture.record_name, fixture.record_type, fixture.target,
                 fixture.expected_service, v.match.service, fixture.expected_takeable,
                 v.takeable, v.reusable_name or "", v.match.reason]
            )


def generate_outputs(results_dir: Path = DEFAULT_RESULTS_DIR) -> Evaluation:
    evaluation = evaluate()
    write_table(evaluation, CORPUS, results_dir / "matcher-correctness-table.md")
    write_csv(CORPUS, results_dir / "matcher-correctness.csv")
    return evaluation


def main() -> int:
    evaluation = generate_outputs()
    c = evaluation.confusion
    print(f"fixtures={len(CORPUS)} precision={c.precision:.3f} recall={c.recall:.3f} "
          f"FP={c.false_positive} FN={c.false_negative}")
    if evaluation.service_errors or evaluation.takeable_errors:
        print(f"service_errors={len(evaluation.service_errors)} "
              f"takeable_errors={len(evaluation.takeable_errors)}")
        return 1
    print("wrote matcher-correctness-table.md + matcher-correctness.csv")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
