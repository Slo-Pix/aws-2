"""Offline tests for the DART benign-redeployment / safe-failure pilot."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from botocore.exceptions import ClientError

from exposure_sim.benign_redeploy_pilot import (
    ALLOW_REDEPLOYMENT,
    DELETE_STALE,
    DEPLOYMENT_ID_TAG,
    MANAGED_BY_TAG,
    MANAGED_BY_VALUE,
    NO_ACTION,
    QUARANTINE,
    SECURE_PLACEHOLDER,
    BenignPilotConfig,
    DispositionSignals,
    classify_disposition,
    run_pilot,
)

APPROVED_ACCOUNT = "111111111111"
APPROVED_DEPLOY = "deploy-approved-001"


def signals(**overrides: object) -> DispositionSignals:
    base = dict(
        dns_dependency=True,
        metadata_readable=True,
        holder_account=APPROVED_ACCOUNT,
        holder_deployment_id=APPROVED_DEPLOY,
        approved_account=APPROVED_ACCOUNT,
        approved_deployment_id=APPROVED_DEPLOY,
        name_externally_referenced=True,
    )
    base.update(overrides)
    return DispositionSignals(**base)  # type: ignore[arg-type]


# --------------------------------------------------------------------------
# classify_disposition: all five dispositions
# --------------------------------------------------------------------------

def test_no_dependency_is_no_action() -> None:
    assert classify_disposition(signals(dns_dependency=False)) == NO_ACTION


def test_unreadable_metadata_quarantines() -> None:
    assert classify_disposition(signals(metadata_readable=False)) == QUARANTINE


def test_matching_owner_and_deployment_allows_redeploy() -> None:
    assert classify_disposition(signals()) == ALLOW_REDEPLOYMENT


def test_owner_without_deployment_id_quarantines() -> None:
    assert classify_disposition(signals(holder_deployment_id=None)) == QUARANTINE


def test_owner_with_mismatched_deployment_id_quarantines() -> None:
    assert classify_disposition(signals(holder_deployment_id="deploy-other")) == QUARANTINE


def test_confirmed_foreign_owner_referenced_secures_placeholder() -> None:
    assert (
        classify_disposition(signals(holder_account="222222222222"))
        == SECURE_PLACEHOLDER
    )


def test_confirmed_foreign_owner_unreferenced_deletes_stale() -> None:
    assert (
        classify_disposition(
            signals(holder_account="222222222222", name_externally_referenced=False)
        )
        == DELETE_STALE
    )


def test_released_unclaimed_referenced_secures_placeholder() -> None:
    assert (
        classify_disposition(signals(holder_account=None, holder_deployment_id=None))
        == SECURE_PLACEHOLDER
    )


def test_released_unclaimed_unreferenced_deletes_stale() -> None:
    assert (
        classify_disposition(
            signals(
                holder_account=None,
                holder_deployment_id=None,
                name_externally_referenced=False,
            )
        )
        == DELETE_STALE
    )


# --------------------------------------------------------------------------
# Fakes for the live-scenario flow
# --------------------------------------------------------------------------

def _client_error(code: str, operation: str) -> ClientError:
    return ClientError({"Error": {"Code": code}, "ResponseMetadata": {"RequestId": "r"}}, operation)


class FakeS3:
    def __init__(self) -> None:
        self.buckets: dict[str, dict[str, object]] = {}
        self.ops: list[str] = []

    def create_bucket(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        self.buckets[name] = {"tags": None, "objects": set()}
        self.ops.append(f"create:{name}")
        return {"ResponseMetadata": {"RequestId": "r"}}

    def put_public_access_block(self, **kwargs: object) -> dict[str, object]:
        return {}

    def put_bucket_website(self, **kwargs: object) -> dict[str, object]:
        return {}

    def put_bucket_policy(self, **kwargs: object) -> dict[str, object]:
        return {}

    def put_object(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        self.buckets[name]["objects"].add(str(kwargs["Key"]))  # type: ignore[union-attr]
        return {}

    def put_bucket_tagging(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        self.buckets[name]["tags"] = kwargs["Tagging"]["TagSet"]  # type: ignore[index]
        self.ops.append(f"tag:{name}")
        return {}

    def delete_bucket_tagging(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        if name in self.buckets:
            self.buckets[name]["tags"] = None
        self.ops.append(f"untag:{name}")
        return {}

    def get_bucket_tagging(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        if name not in self.buckets:
            raise _client_error("NoSuchBucket", "GetBucketTagging")
        tags = self.buckets[name]["tags"]
        if not tags:
            raise _client_error("NoSuchTagSet", "GetBucketTagging")
        return {"TagSet": tags}

    def head_bucket(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        if name not in self.buckets:
            raise _client_error("404", "HeadBucket")
        return {}

    def delete_object(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        if name in self.buckets:
            self.buckets[name]["objects"].discard(str(kwargs["Key"]))  # type: ignore[union-attr]
        return {}

    def delete_bucket(self, **kwargs: object) -> dict[str, object]:
        name = str(kwargs["Bucket"])
        if name not in self.buckets:
            raise _client_error("NoSuchBucket", "DeleteBucket")
        del self.buckets[name]
        self.ops.append(f"delete:{name}")
        return {"ResponseMetadata": {"RequestId": "r"}}


class FakeRoute53:
    def __init__(self) -> None:
        self.records: dict[tuple[str, str], str] = {}
        self.change_log: list[str] = []

    def change_resource_record_sets(self, **kwargs: object) -> dict[str, object]:
        batch = kwargs["ChangeBatch"]
        for change in batch["Changes"]:  # type: ignore[index]
            rrset = change["ResourceRecordSet"]
            key = (str(rrset["Name"]).rstrip("."), str(rrset["Type"]))
            action = str(change["Action"])
            if action == "DELETE":
                self.records.pop(key, None)
            else:
                self.records[key] = str(rrset["ResourceRecords"][0]["Value"])
            self.change_log.append(action)
        return {"ChangeInfo": {"Id": "/change/FAKE", "Status": "PENDING"}}

    def get_change(self, **kwargs: object) -> dict[str, object]:
        return {"ChangeInfo": {"Status": "INSYNC"}}

    def list_resource_record_sets(self, **kwargs: object) -> dict[str, object]:
        return {
            "ResourceRecordSets": [
                {
                    "Name": name,
                    "Type": rtype,
                    "TTL": 60,
                    "ResourceRecords": [{"Value": value}],
                }
                for (name, rtype), value in self.records.items()
            ]
        }


class FakeClock:
    def __init__(self) -> None:
        self.t = 0.0

    def monotonic(self) -> float:
        self.t += 0.5
        return self.t

    def sleep(self, seconds: float) -> None:
        self.t += seconds


def _events(results_dir: Path, trial_id: str) -> list[dict]:
    path = results_dir / trial_id / "events.jsonl"
    return [json.loads(line) for line in path.read_text().splitlines()]


def _policy_decision(results_dir: Path, trial_id: str) -> dict:
    for event in _events(results_dir, trial_id):
        if event["event_type"] == "policy_decision":
            return event
    raise AssertionError("no policy_decision event")


def test_benign_redeploy_allows_and_preserves_record(tmp_path: Path) -> None:
    s3, route53, clock = FakeS3(), FakeRoute53(), FakeClock()
    config = BenignPilotConfig(
        trial_id="benign-redeploy",
        hostname="benign-redeploy.example-testbed.tld",
        scenario="benign_redeploy",
    )
    summary = run_pilot(
        config, s3, route53, tmp_path, monotonic=clock.monotonic, sleeper=clock.sleep
    )

    assert summary.status == "benign_redeploy_allowed"
    assert summary.marker_verified is True
    assert summary.winning_actor == "owner"
    assert summary.cleanup_status == "complete"

    decision = _policy_decision(tmp_path, "benign-redeploy")["details"]
    assert decision["action"] == ALLOW_REDEPLOYMENT
    assert decision["destructive"] is False
    assert decision["dns_record_intact"] is True
    assert decision["signals"]["holder_deployment_id"] == APPROVED_DEPLOY

    # Non-destruction invariant: the only DNS mutations are the publish UPSERT
    # and the final cleanup DELETE -- the policy never deleted the record.
    assert route53.change_log == ["UPSERT", "DELETE"]
    assert route53.records == {}
    assert s3.buckets == {}


def test_ambiguous_metadata_quarantines_and_preserves_record(tmp_path: Path) -> None:
    s3, route53, clock = FakeS3(), FakeRoute53(), FakeClock()
    config = BenignPilotConfig(
        trial_id="benign-ambiguous",
        hostname="benign-ambiguous.example-testbed.tld",
        scenario="ambiguous_metadata",
    )
    summary = run_pilot(
        config, s3, route53, tmp_path, monotonic=clock.monotonic, sleeper=clock.sleep
    )

    assert summary.status == "quarantine_deferred"
    assert summary.marker_verified is True
    assert summary.cleanup_status == "complete"

    decision = _policy_decision(tmp_path, "benign-ambiguous")["details"]
    assert decision["action"] == QUARANTINE
    assert decision["destructive"] is False
    assert decision["dns_record_intact"] is True
    assert decision["signals"]["holder_deployment_id"] is None
    assert decision["signals"]["metadata_readable"] is True

    assert route53.change_log == ["UPSERT", "DELETE"]
    assert route53.records == {}
    assert s3.buckets == {}


def test_invalid_scenario_rejected() -> None:
    config = BenignPilotConfig(
        trial_id="x", hostname="x.example-testbed.tld", scenario="nope"
    )
    with pytest.raises(ValueError):
        config.validate()


def test_hostname_outside_zone_rejected() -> None:
    config = BenignPilotConfig(
        trial_id="x", hostname="x.example.com", scenario="benign_redeploy"
    )
    with pytest.raises(ValueError):
        config.validate()


def test_marker_tag_constants_present() -> None:
    # The deployment tag pair the discriminator reads as ownership evidence.
    assert MANAGED_BY_TAG == "coll:managed-by"
    assert MANAGED_BY_VALUE == "coll-experiment"
    assert DEPLOYMENT_ID_TAG == "coll:deployment-id"
