"""Offline tests for the reclaim Lambda's Algorithm 1 outcomes.

boto3 is stubbed at import time, so nothing here touches AWS or the network.
"""

from __future__ import annotations

import sys
import types
from pathlib import Path
from typing import Any

import pytest

FRAMEWORK = Path(__file__).resolve().parents[2] / "framework"


class _ClientError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code}}


class _Table:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def put_item(self, Item: dict[str, Any]) -> None:  # noqa: N803 - boto3 kwarg
        self.items.append(Item)

    def query(self, **_kwargs: Any) -> dict[str, Any]:
        return {"Items": []}


class _Dynamo:
    def __init__(self) -> None:
        self.table = _Table()

    def Table(self, _name: str) -> _Table:  # noqa: N802 - boto3 method name
        return self.table


@pytest.fixture
def lambda_module(monkeypatch: pytest.MonkeyPatch):
    """Import reclaim_lambda with boto3 replaced by a stub."""
    dynamo = _Dynamo()
    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.resource = lambda *_a, **_k: dynamo  # type: ignore[attr-defined]
    fake_boto3.client = lambda *_a, **_k: None  # type: ignore[attr-defined]
    exceptions = types.ModuleType("botocore.exceptions")
    exceptions.ClientError = _ClientError  # type: ignore[attr-defined]
    botocore = types.ModuleType("botocore")

    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    monkeypatch.setitem(sys.modules, "botocore", botocore)
    monkeypatch.setitem(sys.modules, "botocore.exceptions", exceptions)
    monkeypatch.syspath_prepend(str(FRAMEWORK))
    sys.modules.pop("reclaim_lambda", None)

    import reclaim_lambda

    reclaim_lambda._test_table = dynamo.table  # type: ignore[attr-defined]
    return reclaim_lambda


def _s3_raising(module, code: str | None):
    def _client(*_a: Any, **_k: Any):
        class _S3:
            def create_bucket(self, **_kw: Any) -> dict[str, Any]:
                if code:
                    raise _ClientError(code)
                return {}

        return _S3()

    module.boto3.client = _client
    return module


def test_free_name_is_success(lambda_module) -> None:
    module = _s3_raising(lambda_module, None)
    assert module._reclaim_s3("b", "us-east-1") == module.SUCCESS


def test_already_ours_is_success(lambda_module) -> None:
    module = _s3_raising(lambda_module, "BucketAlreadyOwnedByYou")
    assert module._reclaim_s3("b", "us-east-1") == module.SUCCESS


def test_operation_aborted_is_retryable(lambda_module) -> None:
    """Deletion still in flight: the workflow must keep retrying."""
    module = _s3_raising(lambda_module, "OperationAborted")
    assert module._reclaim_s3("b", "us-east-1") == module.NOT_YET


def test_already_exists_is_owned_externally(lambda_module) -> None:
    """Another account holds the name: terminal, and must not be a plain retry."""
    module = _s3_raising(lambda_module, "BucketAlreadyExists")
    assert module._reclaim_s3("b", "us-east-1") == module.OWNED_EXTERNALLY


def test_unexpected_error_propagates(lambda_module) -> None:
    module = _s3_raising(lambda_module, "AccessDenied")
    with pytest.raises(_ClientError):
        module._reclaim_s3("b", "us-east-1")


def _event(**over: Any) -> dict[str, Any]:
    base = {
        "action": "reclaim",
        "resource_class": "s3",
        "name": "coll-dart-x",
        "region": "us-east-1",
        "started_at": "2026-01-01T00:00:00+00:00",
        "attempt": 0,
    }
    base.update(over)
    return base


def test_failed_attempt_records_offset_for_bracketing(lambda_module) -> None:
    module = _s3_raising(lambda_module, "OperationAborted")
    result = module.reclaim_once(_event())
    assert result["outcome"] == module.NOT_YET
    assert result["secured"] is False
    assert result["last_fail_offset_seconds"] > 0


def test_success_stores_interval_not_point(lambda_module) -> None:
    """D must be recorded as [last failure, success], per Algorithm 1."""
    module = _s3_raising(lambda_module, None)
    module.reclaim_once(_event(last_fail_offset_seconds=120.0))
    stored = module._test_table.items[-1]
    assert stored["d_lower_seconds"] == "120.0"
    assert float(stored["d_upper_seconds"]) >= 120.0
    assert "observed_d_seconds" not in stored


def test_owned_externally_quarantines_without_touching_dns(lambda_module) -> None:
    module = _s3_raising(lambda_module, "BucketAlreadyExists")
    result = module.reclaim_once(_event())
    assert result["outcome"] == module.OWNED_EXTERNALLY
    stored = module._test_table.items[-1]
    assert stored["reason"] == module.OWNED_EXTERNALLY
    assert stored["class_region"].startswith("quarantine#")


def test_outcome_always_carries_offset_forward(lambda_module) -> None:
    """The state machine passes this field straight back in; it must always exist."""
    for code in (None, "OperationAborted", "BucketAlreadyExists"):
        module = _s3_raising(lambda_module, code)
        assert "last_fail_offset_seconds" in module.reclaim_once(_event())
