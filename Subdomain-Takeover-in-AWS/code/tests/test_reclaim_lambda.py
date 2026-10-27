"""Offline tests for the reclaim Lambda's Algorithm 1 outcomes.

boto3 is stubbed at import time, so nothing here touches AWS or the network.
"""

from __future__ import annotations

import sys
import types
import json
import math
from pathlib import Path
from typing import Any

import pytest

FRAMEWORK = Path(__file__).resolve().parents[2] / "framework"


class _ClientError(Exception):
    def __init__(self, code: str, message: str = "") -> None:
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": message}}


class _Table:
    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def put_item(self, Item: dict[str, Any]) -> None:  # noqa: N803 - boto3 kwarg
        self.items.append(Item)

    def query(self, **_kwargs: Any) -> dict[str, Any]:
        return {"Items": []}

    def get_item(self, Key, **_kwargs):
        return next(({"Item": item} for item in self.items
                     if all(item.get(key) == value for key, value in Key.items())), {})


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
    config = types.ModuleType("botocore.config")
    config.Config = lambda **kwargs: kwargs  # type: ignore[attr-defined]

    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    monkeypatch.setitem(sys.modules, "botocore", botocore)
    monkeypatch.setitem(sys.modules, "botocore.exceptions", exceptions)
    monkeypatch.setitem(sys.modules, "botocore.config", config)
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


@pytest.fixture
def eb_module(lambda_module, monkeypatch):
    settings = {
        "DART_EB_APPLICATION": "coll-e2-app", "DART_EB_TEMPLATE": "isolated",
        "DART_EB_SECURITY_GROUP_ID": "sg-test", "DART_EB_CNAME_PREFIX": "coll-e2-",
        "DART_EB_REGION": "us-east-1", "DART_ACCOUNT_ID": "111111111111",
        "DART_STATE_MACHINE_ARN": "arn:aws:states:us-east-1:111111111111:stateMachine:coll-e2-reclaim",
    }
    for key, value in settings.items():
        monkeypatch.setenv(key, value)
    return lambda_module


class _EB:
    def __init__(self):
        self.environments = []
        self.created = []
        self.error = None
        self.events = []
        self.instances = [{"Id": "i-test"}]
        self.tags = [{"Key": "ManagedBy", "Value": "dart-eb"},
                     {"Key": "CnamePrefix", "Value": "coll-e2-test"}]

    def describe_environments(self, **_kwargs):
        return {"Environments": self.environments}

    def describe_events(self, **_kwargs):
        return {"Events": self.events}

    def create_environment(self, **kwargs):
        self.created.append(kwargs)
        if self.error:
            raise self.error
        return {"EnvironmentId": "e-new", "ResponseMetadata": {"RequestId": "request-1"}}

    def list_tags_for_resource(self, **_kwargs):
        return {"ResourceTags": self.tags}

    def describe_environment_resources(self, **_kwargs):
        return {"EnvironmentResources": {"Instances": self.instances, "LoadBalancers": []}}


class _EC2:
    def __init__(self):
        self.group = "sg-test"
        self.ingress = []

    def describe_instances(self, **_kwargs):
        return {"Reservations": [{"Instances": [{
            "State": {"Name": "running"}, "SecurityGroups": [{"GroupId": self.group}],
        }]}]}

    def describe_security_groups(self, **_kwargs):
        return {"SecurityGroups": [{"IpPermissions": self.ingress}]}


def _eb_clients(module, monkeypatch):
    eb, ec2 = _EB(), _EC2()
    monkeypatch.setattr(module.boto3, "client", lambda service, **_kwargs: {
        "elasticbeanstalk": eb, "ec2": ec2,
    }[service])
    return eb, ec2


def _ready_eb(eb):
    eb.environments = [{
        "EnvironmentId": "e-new", "EnvironmentArn": "arn:eb:test",
        "CNAME": "coll-e2-test.us-east-1.elasticbeanstalk.com", "Status": "Ready",
    }]


def test_eb_create_is_pending_and_deterministic(eb_module, monkeypatch):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    for _ in range(2):
        assert eb_module._reclaim_ebs("coll-e2-test", "us-east-1") == eb_module.PROVISIONING
    assert eb.created[0] == eb.created[1]
    assert eb.created[0]["TemplateName"] == "isolated"
    assert eb.created[0]["CNAMEPrefix"] == "coll-e2-test"

def test_accepted_eb_environment_is_not_created_again_when_temporarily_invisible(eb_module, monkeypatch):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    assert eb_module._reclaim_ebs("coll-e2-test", "us-east-1", allow_create=False) == eb_module.PROVISIONING
    assert not eb.created


def test_accepted_eb_provisioning_failure_is_terminal_even_if_environment_disappeared(eb_module, monkeypatch):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    eb.events = [{"Message": "s3:GetObjectAcl denied"}]
    with pytest.raises(RuntimeError, match="s3:GetObjectAcl denied"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1", allow_create=False)
    assert not eb.created

def test_provider_throttling_is_not_release_window_evidence(eb_module, monkeypatch):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    eb.error = _ClientError("ThrottlingException", "Slow down")
    with pytest.raises(eb_module.EBTransientError):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1")


@pytest.mark.parametrize("code,message,retry", [
    ("InvalidParameterValue", "DNS name (coll-e2-test.us-east-1.elasticbeanstalk.com) is not available.", True),
    ("InvalidParameterValue", "DNS name (another.us-east-1.elasticbeanstalk.com) is not available.", False),
    ("InvalidParameterValue", "Invalid platform", False),
    ("AccessDenied", "Denied", False),
])
def test_eb_only_exact_name_unavailable_is_retryable(eb_module, monkeypatch, code, message, retry):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    eb.error = _ClientError(code, message)
    if retry:
        assert eb_module._reclaim_ebs("coll-e2-test", "us-east-1") == eb_module.NOT_YET
    else:
        with pytest.raises(_ClientError):
            eb_module._reclaim_ebs("coll-e2-test", "us-east-1")


def test_eb_ready_requires_actual_isolation(eb_module, monkeypatch):
    eb, ec2 = _eb_clients(eb_module, monkeypatch)
    _ready_eb(eb)
    assert eb_module._reclaim_ebs("coll-e2-test", "us-east-1") == eb_module.SUCCESS
    ec2.ingress = [{"IpProtocol": "tcp", "FromPort": 80}]
    with pytest.raises(RuntimeError, match="inbound"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1")
    ec2.ingress = []
    ec2.group = "sg-wrong"
    with pytest.raises(RuntimeError, match="security groups"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1")
    eb.instances = []
    with pytest.raises(RuntimeError, match="exactly one"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1")

@pytest.mark.parametrize("tags", [
    [],
    [{"Key": "ManagedBy", "Value": "dart-eb"}],
    [{"Key": "CnamePrefix", "Value": "coll-e2-test"}],
])
def test_launching_eb_waits_for_missing_tags_without_recreating(eb_module, monkeypatch, tags):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    _ready_eb(eb)
    eb.environments[0]["Status"] = "Launching"
    eb.tags = tags
    assert eb_module._reclaim_ebs("coll-e2-test", "us-east-1", allow_create=False) == eb_module.PROVISIONING
    assert not eb.created


def test_launching_eb_never_accepts_conflicting_tags(eb_module, monkeypatch):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    _ready_eb(eb)
    eb.environments[0]["Status"] = "Launching"
    eb.tags = [{"Key": "ManagedBy", "Value": "another-controller"}]
    with pytest.raises(RuntimeError, match="not this controller"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1", allow_create=False)


def test_eb_refuses_conflicting_cname_tags_and_termination(eb_module, monkeypatch):
    eb, _ = _eb_clients(eb_module, monkeypatch)
    _ready_eb(eb)
    eb.environments[0]["CNAME"] = "different"
    with pytest.raises(RuntimeError, match="different CNAME"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1")
    _ready_eb(eb)
    eb.tags = []
    with pytest.raises(RuntimeError, match="not this controller"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1")
    eb.tags = [{"Key": "ManagedBy", "Value": "dart-eb"},
               {"Key": "CnamePrefix", "Value": "coll-e2-test"}]
    eb.environments[0]["Status"] = "Terminating"
    with pytest.raises(RuntimeError, match="unexpected"):
        eb_module._reclaim_ebs("coll-e2-test", "us-east-1")


@pytest.mark.parametrize("prefix,region", [
    ("not-ours", "us-east-1"), ("coll-e2-x", "eu-west-1"),
    ("coll-e2-invalid.name", "us-east-1"),
])
def test_eb_out_of_scope_fails_before_network(eb_module, prefix, region):
    with pytest.raises(ValueError):
        eb_module._reclaim_ebs(prefix, region)


def test_eb_acquisition_is_carried_until_verified_ready(eb_module, monkeypatch):
    outcomes = iter([eb_module.NOT_YET, eb_module.PROVISIONING, eb_module.SUCCESS])
    monkeypatch.setattr(eb_module, "_try_reclaim", lambda *_args: next(outcomes))
    event = _event(resource_class="ebs", name="coll-e2-test")
    first = eb_module.reclaim_once(event)
    assert not first["secured"] and not first["acquired_at"]
    second = eb_module.reclaim_once({**event, **first})
    assert not second["secured"] and second["acquired_at"]
    assert not eb_module._test_table.items
    third = eb_module.reclaim_once({**event, **second})
    assert third["secured"]
    assert third["acquired_at"] == second["acquired_at"]
    assert third["acquired_offset_seconds"] == second["acquired_offset_seconds"]
    item = eb_module._test_table.items[-1]
    assert float(item["d_upper_seconds"]) == math.ceil(second["acquired_offset_seconds"] * 1000) / 1000


def test_failure_lower_bound_uses_call_start(lambda_module, monkeypatch):
    module = _s3_raising(lambda_module, "OperationAborted")
    monkeypatch.setattr(module, "_elapsed_since_t0", lambda _event: 123.0)
    assert module.reclaim_once(_event())["last_fail_offset_seconds"] == 123.0


def test_history_access_error_is_not_silently_cold_start(lambda_module, monkeypatch):
    def denied(**_kwargs):
        raise _ClientError("AccessDenied")
    monkeypatch.setattr(lambda_module._test_table, "query", denied)
    with pytest.raises(_ClientError):
        lambda_module.plan_schedule({"resource_class": "ebs", "region": "us-east-1"})


def _termination():
    return {
        "source": "aws.elasticbeanstalk", "detail-type": "AWS API Call via CloudTrail",
        "account": "111111111111", "region": "us-east-1",
        "detail": {
            "recipientAccountId": "111111111111", "awsRegion": "us-east-1",
            "eventSource": "elasticbeanstalk.amazonaws.com", "eventName": "TerminateEnvironment",
            "eventTime": "2026-10-27T09:00:00Z", "eventID": "cloudtrail-1",
            "requestParameters": {"environmentId": "e-original"},
        },
    }


def _register(module):
    module._test_table.items.append({
        "class_region": "inventory#ebs#us-east-1", "ts": "e-original",
        "expires_at": "9999999999", "original_id": "e-original",
        "original_name": "e2-original-test", "application": "coll-e2-app",
        "cname_prefix": "coll-e2-test",
    })


def test_router_registered_event_starts_deterministic_workflow(eb_module, monkeypatch):
    _register(eb_module)
    calls = []

    class _SFN:
        def start_execution(self, **kwargs):
            calls.append(kwargs)
            return {"executionArn": "arn:execution:test"}

    monkeypatch.setattr(eb_module.boto3, "client", lambda *_args, **_kwargs: _SFN())
    assert not eb_module.handler(_termination(), None)["duplicate"]
    event = _termination()
    event["detail"]["eventID"] = "redelivery-with-another-id"
    eb_module.handler(event, None)
    assert calls[0]["name"] == calls[1]["name"]
    payload = json.loads(calls[0]["input"])
    assert payload["name"] == "coll-e2-test"
    assert payload["started_at"] == "2026-10-27T09:00:00Z"


def test_router_duplicate_and_unexpected_failure(eb_module, monkeypatch):
    _register(eb_module)

    class _SFN:
        code = "ExecutionAlreadyExists"

        def start_execution(self, **_kwargs):
            raise _ClientError(self.code)

    client = _SFN()
    monkeypatch.setattr(eb_module.boto3, "client", lambda *_args, **_kwargs: client)
    assert eb_module.handler(_termination(), None)["duplicate"]
    client.code = "AccessDenied"
    with pytest.raises(_ClientError):
        eb_module.handler(_termination(), None)


def test_router_refuses_unregistered_expired_wrong_account_and_failed_delete(eb_module):
    with pytest.raises(ValueError, match="Unregistered"):
        eb_module.handler(_termination(), None)
    _register(eb_module)
    eb_module._test_table.items[0]["expires_at"] = "0"
    with pytest.raises(ValueError, match="expired"):
        eb_module.handler(_termination(), None)
    event = _termination()
    event["account"] = "222222222222"
    with pytest.raises(ValueError, match="authorized"):
        eb_module.handler(event, None)
    event = _termination()
    event["detail"]["errorCode"] = "AccessDenied"
    with pytest.raises(ValueError, match="authorized"):
        eb_module.handler(event, None)


def test_eb_plan_starts_immediately_and_allows_provisioning(eb_module, monkeypatch):
    monkeypatch.setattr(eb_module, "_load_history", lambda *_args: [100, 200])
    plan = eb_module.plan_schedule({"resource_class": "ebs", "region": "us-east-1"})
    assert plan["start_offset_seconds"] == 0
    assert plan["delta_seconds"] * plan["max_attempts"] >= 1200


def test_state_machine_carries_acquisition_and_stops_only_on_verified_success():
    source = (FRAMEWORK / "statemachine.asl.json").read_text()
    machine = json.loads(source.replace("${reclaim_lambda_arn}", "arn:lambda:test")
                         .replace("${workflow_timeout_seconds}", "1800"))
    assert machine["TimeoutSeconds"] == 1800
    states = machine["States"]
    assert states["Secured?"]["Default"] == "WaitDelta"
    assert states["Reclaim"]["Parameters"]["Payload"]["acquired_at.$"] == "$.recl.acquired_at"
    assert states["Reclaim"]["ResultSelector"]["acquired_offset_seconds.$"] == "$.Payload.acquired_offset_seconds"
    retry = states["Reclaim"]["Retry"][0]
    assert "EBTransientError" in retry["ErrorEquals"]
    assert retry["MaxAttempts"] == 3
    assert "States.ALL" not in retry["ErrorEquals"]
