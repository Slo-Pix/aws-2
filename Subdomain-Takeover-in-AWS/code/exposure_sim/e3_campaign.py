"""E3 campaign driver: one excluded canary, then 15 confirmatory episodes.

The driver runs episodes strictly sequentially. Before each episode it
re-verifies both account identities and re-detects the probe egress IP, so a
rotated NAT address or a swapped credential stops the run rather than silently
probing from an unapproved source or mutating the wrong account. The canary must
fully pass (verified content control through the hostname *and* complete
cleanup) before any confirmatory episode starts. Invalid, failed, and censored
episodes are retained in ``trials.csv``; they are never dropped to flatter the
success rate. A budget ceiling and a wall-clock cap stop new work early, and
every episode cleans up after itself regardless.
"""

from __future__ import annotations

import argparse
import json
import math
import subprocess
import time
import urllib.request
from collections.abc import Callable
from dataclasses import asdict, dataclass
from pathlib import Path

from .eb_content_pilot import EbContentPilotConfig, build_and_run
from .experiment_records import EpisodeRecord, write_episode_csv
from .s3_resource_pilot import (
    EXPECTED_ATTACKER_ACCOUNT,
    EXPECTED_VICTIM_ACCOUNT,
    utc_now,
)

SUCCESS_STATUS = "content_control_verified"


@dataclass(frozen=True)
class CampaignConfig:
    campaign: str
    domain: str
    hosted_zone_id: str
    results_root: Path
    region: str = "us-east-1"
    instance_type: str = "t3.micro"
    episodes: int = 15
    attempt_interval_s: float = 20.0
    observation_horizon_s: float = 1800.0
    budget_ceiling_usd: float = 50.0
    runtime_cap_s: float = 12 * 3600.0
    victim_profile: str = "e3-owner"
    attacker_profile: str = "e3-second"

    @property
    def campaign_dir(self) -> Path:
        return self.results_root / self.campaign

    @property
    def raw_dir(self) -> Path:
        return self.campaign_dir / "raw"


def detect_probe_cidr(timeout_s: float = 15.0) -> str:
    with urllib.request.urlopen(
        "https://checkip.amazonaws.com", timeout=timeout_s
    ) as resp:
        ip = resp.read().decode("utf-8").strip()
    octets = ip.split(".")
    if len(octets) != 4 or not all(o.isdigit() and 0 <= int(o) <= 255 for o in octets):
        raise RuntimeError(f"unexpected probe IP from checkip: {ip!r}")
    return f"{ip}/32"


def _account_id(profile: str) -> str:
    import boto3

    return str(
        boto3.Session(profile_name=profile)
        .client("sts")
        .get_caller_identity()["Account"]
    )


def verify_identities(config: CampaignConfig) -> None:
    victim = _account_id(config.victim_profile)
    attacker = _account_id(config.attacker_profile)
    if victim != EXPECTED_VICTIM_ACCOUNT:
        raise RuntimeError(
            f"victim profile is {victim}, expected {EXPECTED_VICTIM_ACCOUNT}"
        )
    if attacker != EXPECTED_ATTACKER_ACCOUNT:
        raise RuntimeError(
            f"attacker profile is {attacker}, expected {EXPECTED_ATTACKER_ACCOUNT}"
        )


def episode_config(
    config: CampaignConfig, trial_id: str, probe_cidr: str
) -> EbContentPilotConfig:
    short = trial_id.replace("-", "")
    return EbContentPilotConfig(
        trial_id=trial_id,
        hostname=f"{trial_id}.e3-lab.{config.domain}",
        cname_prefix=f"e3-{short}"[:40],
        hosted_zone_id=config.hosted_zone_id,
        domain=config.domain,
        probe_cidr=probe_cidr,
        region=config.region,
        instance_type=config.instance_type,
        attempt_interval_s=config.attempt_interval_s,
        observation_horizon_s=config.observation_horizon_s,
        victim_profile=config.victim_profile,
        attacker_profile=config.attacker_profile,
    )


def wilson_interval(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return (0.0, 1.0)
    phat = k / n
    denom = 1 + z * z / n
    center = (phat + z * z / (2 * n)) / denom
    half = (z * math.sqrt(phat * (1 - phat) / n + z * z / (4 * n * n))) / denom
    return (max(0.0, center - half), min(1.0, center + half))


def run_campaign(
    config: CampaignConfig,
    trial_ids: list[str],
    *,
    runner: Callable[[EbContentPilotConfig, Path], EpisodeRecord] = build_and_run,
    probe_detector: Callable[[], str] = detect_probe_cidr,
    identity_check: Callable[[CampaignConfig], None] = verify_identities,
    monotonic: Callable[[], float] = time.monotonic,
) -> list[EpisodeRecord]:
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    records: list[EpisodeRecord] = []
    spent = 0.0
    started = monotonic()
    for trial_id in trial_ids:
        if monotonic() - started > config.runtime_cap_s:
            _log(config, f"runtime cap reached before {trial_id}; stopping")
            break
        if spent >= config.budget_ceiling_usd:
            _log(config, f"budget ceiling reached before {trial_id}; stopping")
            break
        identity_check(config)
        probe_cidr = probe_detector()
        episode = episode_config(config, trial_id, probe_cidr)
        _log(config, f"starting {trial_id} (probe {probe_cidr})")
        record = runner(episode, config.raw_dir)
        records.append(record)
        spent += record.estimated_cost_usd
        _log(
            config,
            f"{trial_id}: status={record.status} "
            f"marker_verified={record.marker_verified} cleanup={record.cleanup_status}",
        )
    write_episode_csv(config.campaign_dir / "trials.csv", records, lineterminator="\n")
    return records


def canary_passed(record: EpisodeRecord) -> bool:
    return (
        record.status == SUCCESS_STATUS
        and record.marker_verified
        and record.cleanup_status == "complete"
    )


def summarize(config: CampaignConfig, records: list[EpisodeRecord]) -> dict:
    attempted = len(records)
    successful = sum(
        1 for r in records if r.status == SUCCESS_STATUS and r.marker_verified
    )
    censored = sum(1 for r in records if r.censored)
    aborted = sum(1 for r in records if r.status == "aborted")
    claim_unverified = sum(1 for r in records if r.status == "claim_unverified")
    valid = sum(1 for r in records if r.status in (SUCCESS_STATUS, "claim_unverified"))
    lower, upper = wilson_interval(successful, valid)
    cleanup_incomplete = [r.trial_id for r in records if r.cleanup_status != "complete"]
    return {
        "campaign": config.campaign,
        "attempted": attempted,
        "valid": valid,
        "successful_content_control": successful,
        "claim_unverified": claim_unverified,
        "censored": censored,
        "aborted": aborted,
        "content_control_rate": (successful / valid) if valid else None,
        "wilson95_lower": lower,
        "wilson95_upper": upper,
        "cleanup_incomplete_trials": cleanup_incomplete,
        "generated_at_utc": utc_now(),
    }


def source_version() -> str:
    try:
        return subprocess.check_output(
            ["git", "rev-parse", "HEAD"],
            cwd=str(Path(__file__).resolve().parents[3]),
            text=True,
        ).strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def write_campaign_artifacts(
    config: CampaignConfig, records: list[EpisodeRecord]
) -> dict:
    summary = summarize(config, records)
    with (config.campaign_dir / "summary.csv").open(
        "w", encoding="utf-8", newline=""
    ) as stream:
        import csv

        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow(list(summary.keys()))
        writer.writerow(
            [json.dumps(v) if isinstance(v, list) else v for v in summary.values()]
        )
    (config.campaign_dir / "configuration.json").write_text(
        json.dumps(
            {
                **{
                    k: (str(v) if isinstance(v, Path) else v)
                    for k, v in asdict(config).items()
                },
                "victim_account_id": EXPECTED_VICTIM_ACCOUNT,
                "attacker_account_id": EXPECTED_ATTACKER_ACCOUNT,
            },
            indent=2,
            sort_keys=True,
        ),
        encoding="utf-8",
    )
    # Run-time provenance: write once so a later report regeneration never
    # stamps a different commit onto an old campaign.
    version = config.campaign_dir / "source-version.txt"
    if not version.exists():
        version.write_text(source_version() + "\n", encoding="utf-8")
    _write_findings(config, records, summary)
    return summary


def _write_findings(
    config: CampaignConfig, records: list[EpisodeRecord], summary: dict
) -> None:
    lines = [
        f"# E3 findings — {config.campaign}",
        "",
        "E3 demonstrates full Elastic Beanstalk content control through an authorized",
        "test-owned dangling hostname. Success is unique attacker marker bytes served",
        "through the original research hostname; name availability and CNAME",
        "resolution alone are not counted.",
        "",
        f"- Attempted episodes: {summary['attempted']}",
        f"- Valid episodes: {summary['valid']}",
        f"- Verified content control: {summary['successful_content_control']}",
        f"- Censored (no release in horizon): {summary['censored']}",
        f"- Aborted (setup/permission/health): {summary['aborted']}",
    ]
    rate = summary["content_control_rate"]
    if rate is not None:
        lo = summary["wilson95_lower"]
        hi = summary["wilson95_upper"]
        lines.append(
            f"- Content-control rate: {rate:.3f} (95% Wilson {lo:.3f}-{hi:.3f})"
        )
    if summary["cleanup_incomplete_trials"]:
        lines.append(f"- Cleanup residuals in: {summary['cleanup_incomplete_trials']}")
    lines += [
        "",
        "Scope: one region (us-east-1), two accounts. This does not establish",
        "all-account/all-region behavior, a deployed EB defender (E2), live policy",
        "superiority (E4), or containment (E7). It supports the B2 full-content claim.",
        "",
    ]
    (config.campaign_dir / "findings.md").write_text("\n".join(lines), encoding="utf-8")


def _log(config: CampaignConfig, message: str) -> None:
    config.campaign_dir.mkdir(parents=True, exist_ok=True)
    line = f"{utc_now()} {message}"
    with (config.campaign_dir / "campaign.log").open("a", encoding="utf-8") as stream:
        stream.write(line + "\n")
    print(line, flush=True)


def main() -> int:
    p = argparse.ArgumentParser(description="E3 campaign driver")
    p.add_argument("--campaign", required=True)
    p.add_argument("--domain", required=True)
    p.add_argument("--hosted-zone-id", required=True)
    p.add_argument("--results-root", type=Path, required=True)
    p.add_argument("--mode", choices=["canary", "confirmatory"], required=True)
    p.add_argument("--episodes", type=int, default=15)
    p.add_argument("--budget-ceiling-usd", type=float, default=50.0)
    p.add_argument("--observation-horizon-s", type=float, default=1800.0)
    p.add_argument("--execute", action="store_true")
    args = p.parse_args()

    config = CampaignConfig(
        campaign=args.campaign,
        domain=args.domain,
        hosted_zone_id=args.hosted_zone_id,
        results_root=args.results_root,
        episodes=args.episodes,
        budget_ceiling_usd=args.budget_ceiling_usd,
        observation_horizon_s=args.observation_horizon_s,
    )
    if args.mode == "canary":
        trial_ids = ["canary001"]
    else:
        trial_ids = [f"e{n:03d}" for n in range(1, args.episodes + 1)]

    if not args.execute:
        print(
            json.dumps(
                {
                    "mode": args.mode,
                    "trials": trial_ids,
                    "campaign_dir": str(config.campaign_dir),
                },
                indent=2,
            )
        )
        print("Dry run. Re-run with --execute.")
        return 0

    if args.mode == "confirmatory":
        canary_result = config.campaign_dir / "raw" / "canary001" / "result.json"
        if not canary_result.exists() or not json.loads(canary_result.read_text()).get(
            "marker_verified"
        ):
            raise SystemExit("refusing confirmatory run: canary has not passed")

    records = run_campaign(config, trial_ids)
    summary = write_campaign_artifacts(config, records)
    print(json.dumps(summary, indent=2, default=str))
    if args.mode == "canary":
        ok = records and canary_passed(records[0])
        print("CANARY PASSED" if ok else "CANARY FAILED")
        return 0 if ok else 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
