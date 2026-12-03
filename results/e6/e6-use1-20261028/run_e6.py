"""E6 live runner: canary gate, free-tier-guarded confirmatory, trials.csv.

One owner account. Measures the deployed team-e6 responder's latency breakdown.
Strictly bounded to the Step Functions free-tier allowance: queries current
usage, calibrates actual per-trial transitions from one canary per service, then
sizes the confirmatory sample so the worst-case total never crosses CEILING.

    python results/e6/e6-use1-20261028/run_e6.py            # full run
    python results/e6/e6-use1-20261028/run_e6.py --smoke    # 1 canary/service only
"""

from __future__ import annotations

import csv
import json
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

sys.path.insert(0, str(Path("D:/Colloquium/aws-2/Subdomain-Takeover-in-AWS/code")))

from exposure_sim.e6_live import run_e6_trial  # noqa: E402

CAMPDIR = Path("D:/Colloquium/aws-2/results/e6/e6-use1-20261028")
RAW = CAMPDIR / "raw"
REGION = "us-east-1"
OWNER_PROFILE = "e3-owner"
FREE_TIER_LIMIT = 4000
CEILING = 3960  # never let total state transitions cross this
MARGIN_PER_TRIAL = 3  # added to each calibrated per-trial estimate
MAX_PER_SERVICE = 30  # never exceed the collaborator target even if budget allows
PARALLELISM = 4

EB_SCHED = {"start_offset_seconds": 0, "delta_seconds": 240, "max_attempts": 5}
S3_SCHED = {"start_offset_seconds": 0, "delta_seconds": 20, "max_attempts": 5}
# Each trial's cleanup-delete fires a 2nd execution that routes to NoAction (the
# policy was disarmed to max_attempts=0): ~5 transitions for S3, ~1 for EB (the
# EB router rejects the unregistered placeholder termination, so no execution).
CLEANUP_OVERHEAD = {"s3": 5, "eb": 0}

CSV_FIELDS = [
    "trial_id",
    "service",
    "is_canary",
    "status",
    "state_transitions",
    "reclaim_attempts",
    "terminal_state",
    "sfn_status",
    "error_count",
    "estimated_cost_usd",
    "delete_api_s",
    "delete_to_cloudtrail_s",
    "cloudtrail_to_workflow_start_s",
    "workflow_start_to_handler_entry_s",
    "handler_entry_to_first_action_s",
    "first_action_to_accepted_s",
    "accepted_to_verified_ready_s",
    "deletion_to_first_action_s",
    "deletion_to_acquisition_s",
    "deletion_to_verified_ready_s",
    "negative_or_unordered",
    "execution_arn",
    "cloudtrail_event_id",
    "cloudtrail_source",
    "lambda_request_id",
    "route53_stage",
    "notes",
]


def load_deployment() -> dict:
    return json.loads((CAMPDIR / "deployment-config.json").read_text(encoding="utf-8"))


def e6_transitions_so_far() -> int:
    """Authoritative: sum billed transitions over ALL team-e6-reclaim executions."""
    import boto3

    from exposure_sim.e6_stages import count_state_transitions

    sfn = boto3.client("stepfunctions", region_name=REGION)
    arn = load_deployment()["state_machine_arn"]
    total = 0
    token = None
    while True:
        kw = {"stateMachineArn": arn, "maxResults": 100}
        if token:
            kw["nextToken"] = token
        page = sfn.list_executions(**kw)
        for ex in page.get("executions", []):
            events, htok = [], None
            while True:
                hkw = {"executionArn": ex["executionArn"], "maxResults": 1000}
                if htok:
                    hkw["nextToken"] = htok
                hp = sfn.get_execution_history(**hkw)
                events += hp.get("events", [])
                htok = hp.get("nextToken")
                if not htok:
                    break
            total += count_state_transitions(events)
        token = page.get("nextToken")
        if not token:
            break
    return total


def verify_identity(deployment: dict) -> None:
    import boto3

    acct = (
        boto3.Session(profile_name=OWNER_PROFILE)
        .client("sts")
        .get_caller_identity()["Account"]
    )
    if acct != deployment["owner_account"]:
        raise RuntimeError(
            f"owner profile is {acct}, expected {deployment['owner_account']}"
        )


def current_transitions_used() -> int:
    import boto3

    try:
        ft = boto3.Session(profile_name=OWNER_PROFILE, region_name="us-east-1").client(
            "freetier"
        )
        for u in ft.get_free_tier_usage().get("freeTierUsages", []):
            if u.get("service") == "AWS Step Functions" and "State" in u.get(
                "usageType", "StateTransition"
            ):
                return int(float(u.get("actualUsageAmount", 0)))
    except Exception as exc:  # pragma: no cover
        print(f"[warn] free-tier query failed ({exc}); assuming 3435 used")
    return 3435


def to_row(rec: dict) -> dict:
    d = rec.get("durations_s", {})
    return {
        "trial_id": rec["trial_id"],
        "service": rec["service"],
        "is_canary": rec["is_canary"],
        "status": rec["status"],
        "state_transitions": rec.get("state_transitions"),
        "reclaim_attempts": rec.get("reclaim_attempts"),
        "terminal_state": rec.get("terminal_state"),
        "sfn_status": rec.get("sfn_status"),
        "error_count": rec.get("error_count", 0),
        "estimated_cost_usd": rec.get("estimated_cost_usd"),
        "delete_api_s": d.get("delete_api_s"),
        "delete_to_cloudtrail_s": d.get("delete_to_cloudtrail_s"),
        "cloudtrail_to_workflow_start_s": d.get("cloudtrail_to_workflow_start_s"),
        "workflow_start_to_handler_entry_s": d.get("workflow_start_to_handler_entry_s"),
        "handler_entry_to_first_action_s": d.get("handler_entry_to_first_action_s"),
        "first_action_to_accepted_s": d.get("first_action_to_accepted_s"),
        "accepted_to_verified_ready_s": d.get("accepted_to_verified_ready_s"),
        "deletion_to_first_action_s": d.get("deletion_to_first_action_s"),
        "deletion_to_acquisition_s": d.get("deletion_to_acquisition_s"),
        "deletion_to_verified_ready_s": d.get("deletion_to_verified_ready_s"),
        "negative_or_unordered": ";".join(d.get("negative_or_unordered", [])),
        "execution_arn": rec.get("execution_arn"),
        "cloudtrail_event_id": rec.get("cloudtrail_event_id"),
        "cloudtrail_source": rec.get("cloudtrail_source"),
        "lambda_request_id": rec.get("lambda_request_id"),
        "route53_stage": rec.get("route53_stage"),
        "notes": ";".join(rec.get("notes", [])),
    }


SEED_ROWS: list[dict] = (
    []
)  # pre-existing canary rows preserved across a --no-canary run


def load_seed_canaries() -> None:
    """Preserve prior canary rows (e.g. from a smoke run) for accounting."""
    path = CAMPDIR / "trials.csv"
    if not path.exists():
        return
    with path.open(encoding="utf-8", newline="") as fh:
        for row in csv.DictReader(fh):
            if str(row.get("is_canary")).lower() == "true":
                SEED_ROWS.append({k: row.get(k, "") for k in CSV_FIELDS})


def write_csv(records: list[dict]) -> None:
    with (CAMPDIR / "trials.csv").open("w", encoding="utf-8", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS, lineterminator="\n")
        w.writeheader()
        for row in SEED_ROWS:
            w.writerow(row)
        for rec in records:
            w.writerow(to_row(rec))


def run_one(service: str, idx: int, is_canary: bool, deployment: dict) -> dict:
    kind = "canary" if is_canary else f"{idx:03d}"
    trial_id = f"{service}-{kind}"
    name = f"team-e6-{service}-{trial_id}"[:60]
    sched = EB_SCHED if service == "eb" else S3_SCHED
    rec = run_e6_trial(
        deployment=deployment,
        trial_id=trial_id,
        service=service,
        resource_name=name,
        schedule=sched,
        region=REGION,
        owner_profile=OWNER_PROFILE,
        raw_dir=RAW,
        is_canary=is_canary,
    )
    print(
        f"  {trial_id}: status={rec['status']} tx={rec.get('state_transitions')} "
        f"term={rec.get('terminal_state')} d2ready="
        f"{rec.get('durations_s', {}).get('deletion_to_verified_ready_s')}"
    )
    return rec


def main() -> None:
    smoke = "--smoke" in sys.argv
    no_canary = "--no-canary" in sys.argv  # a prior smoke already gated both paths
    RAW.mkdir(parents=True, exist_ok=True)
    deployment = load_deployment()
    verify_identity(deployment)

    used = current_transitions_used()  # pre-E6 baseline (Free Tier API, may lag)
    e6_prior = e6_transitions_so_far()  # E6 executions already spent (e.g. a smoke run)
    budget = CEILING - used - e6_prior
    print(
        f"Step Functions used={used}/{FREE_TIER_LIMIT}; E6 already spent={e6_prior}; "
        f"budget to ceiling={budget}"
    )
    records: list[dict] = []
    tx_used_by_e6 = 0

    # Canary gate (sequential), one per service; measures actual transitions.
    # --no-canary skips it when a prior smoke run already gated both paths; the
    # per-trial cost is then the smoke-calibrated value (EB=11, S3=11).
    per_service_tx = {"eb": 11, "s3": 11}
    if not no_canary:
        for service in ("s3", "eb"):
            print(f"[canary {service}]")
            rec = run_one(service, 0, True, deployment)
            records.append(rec)
            tx = rec.get("state_transitions") or 11
            tx_used_by_e6 += tx
            per_service_tx[service] = tx
            write_csv(records)
            if rec["status"] not in ("valid", "censored"):
                print(f"CANARY {service} FAILED (status={rec['status']}); stopping.")
                return
    else:
        load_seed_canaries()
        print(
            f"--no-canary: preserved {len(SEED_ROWS)} prior canary rows; "
            f"per-trial transitions {per_service_tx}"
        )

    if smoke:
        print("smoke mode: canaries only.")
        write_csv(records)
        return

    # Size the confirmatory sample so the WORST case stays under the ceiling,
    # counting each trial's reclaim AND its cleanup-NoAction overhead.
    remaining = budget - tx_used_by_e6
    est = {
        s: per_service_tx[s] + CLEANUP_OVERHEAD[s] + MARGIN_PER_TRIAL
        for s in ("eb", "s3")
    }
    pair_cost = est["eb"] + est["s3"]
    n = min(MAX_PER_SERVICE, max(0, remaining // pair_cost))
    print(
        f"per-trial est eb={est['eb']} s3={est['s3']}; remaining={remaining}; "
        f"confirmatory per service = {n}"
    )
    if n == 0:
        print("No free-tier budget for confirmatory trials.")
        write_csv(records)
        return

    # Run confirmatory. S3 first (fast, cheap), then EB (parallel batches).
    for service in ("s3", "eb"):
        print(f"[confirmatory {service}] n={n}")
        with ThreadPoolExecutor(max_workers=PARALLELISM) as pool:
            futs = {
                pool.submit(run_one, service, i, False, deployment): i
                for i in range(1, n + 1)
            }
            for f in as_completed(futs):
                rec = f.result()
                records.append(rec)
                tx_used_by_e6 += rec.get("state_transitions") or 0
                write_csv(records)
        print(
            f"  cumulative E6 transitions so far: {tx_used_by_e6} "
            f"(total ~{used + tx_used_by_e6})"
        )

    # Authoritative reconciliation: sum transitions across ALL team-e6 executions
    # (reclaims + cleanup NoActions), after a short settle for late cleanup events.
    time.sleep(45)
    true_added = e6_transitions_so_far()
    total = used + true_added
    recon = {
        "used_at_start": used,
        "e6_added_estimate_from_observed_reclaims": tx_used_by_e6,
        "e6_added_true_all_executions": true_added,
        "total": total,
        "free_tier_limit": FREE_TIER_LIMIT,
        "ceiling": CEILING,
        "within_free_tier": total < FREE_TIER_LIMIT,
    }
    (CAMPDIR / "budget-reconciliation.json").write_text(
        json.dumps(recon, indent=2, sort_keys=True), encoding="utf-8"
    )
    print(
        f"\nDONE. E6 true added={true_added} transitions; "
        f"total={total}/{FREE_TIER_LIMIT} (within_free_tier={recon['within_free_tier']})."
    )
    if total >= FREE_TIER_LIMIT:
        print("WARNING: crossed the free-tier line.")
    write_csv(records)


if __name__ == "__main__":
    main()
