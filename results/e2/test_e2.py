"""Offline E2 campaign safeguards and saved-evidence verification tests."""

import importlib.util
import hashlib
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


ROOT = Path(__file__).resolve().parent


def load(name, filename):
    spec = importlib.util.spec_from_file_location(name, ROOT / filename)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


runner = load("e2_runner", "run_eb.py")
analyzer = load("e2_analyzer", "analyze.py")
terraform_cli = load("e2_terraform_cli", "terraform_cli.py")
watchdog = load("e2_watchdog", "watch.py")


def config():
    return {
        "account": "333333333333", "region": "us-east-1",
        "application": "coll-e2-eb-20261027", "template": "e2-no-ingress",
        "state_machine_arn": "arn:aws:states:us-east-1:333333333333:stateMachine:coll-e2-reclaim",
        "history_table": "coll-e2-d-history", "function_name": "coll-e2-reclaim",
        "rule_name": "coll-e2-on-eb-delete", "trail_name": "coll-e2-trail",
        "security_group": "sg-isolated",
    }


class SafetyTests(unittest.TestCase):
    def test_watchdog_pages_current_errors_and_ignores_other_trials(self):
        client = Mock()
        client.get_paginator.return_value.paginate.return_value = [
            {"Events": [{"EnvironmentName": "previous-trial", "Message": "old error"}]},
            {"Events": [{"EnvironmentName": "coll-e2-eb-test", "Message": "current error"}]},
        ]
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "status.json").write_text(json.dumps({
                "status": "running", "started_utc": "2026-10-27T16:27:15+00:00",
                "config": config(),
                "trials": [{"original": "e2-original-test", "placeholder": "coll-e2-eb-test"}],
            }))
            self.assertEqual(watchdog.provider_errors(path, client), [
                {"EnvironmentName": "coll-e2-eb-test", "Message": "current error"},
            ])

    def test_original_provisioning_checks_provider_errors_before_polling(self):
        campaign = object.__new__(runner.Campaign)
        campaign.remaining = Mock()
        campaign.check_provider_errors = Mock(side_effect=RuntimeError("provisioning denied"))
        campaign.environments = Mock()
        with self.assertRaisesRegex(RuntimeError, "provisioning denied"):
            campaign.wait("e2-original-test")
        campaign.environments.assert_not_called()

    def test_credential_failure_reports_stderr_not_credential_stdout(self):
        response = Mock(returncode=253, stderr="Session refresh unavailable", stdout="private")
        with patch.object(terraform_cli.subprocess, "run", return_value=response):
            with self.assertRaisesRegex(RuntimeError, "Session refresh unavailable") as error:
                terraform_cli.main()
        self.assertNotIn("private", str(error.exception))

    def test_detached_credential_export_always_specifies_region(self):
        response = Mock(returncode=0, stdout=json.dumps({
            "AccessKeyId": "test-key", "SecretAccessKey": "test-secret", "SessionToken": "test-token",
        }))
        with patch.object(terraform_cli.subprocess, "run", side_effect=[response, Mock(returncode=0)]) as run:
            with self.assertRaises(SystemExit) as result:
                terraform_cli.main()
        self.assertEqual(result.exception.code, 0)
        command = run.call_args_list[0].args[0]
        self.assertEqual(command[command.index("--region") + 1], "us-east-1")

    def test_only_approved_namespace(self):
        runner.validate_config(config())
        for key in ("account", "application", "history_table", "function_name", "security_group"):
            with self.subTest(key=key):
                settings = config()
                settings[key] = "unrelated"
                with self.assertRaises(ValueError):
                    runner.validate_config(settings)

    def test_failed_canary_stops_confirmatory_collection_and_cleans(self):
        campaign = object.__new__(runner.Campaign)
        campaign.status = {"trials": []}
        campaign.save = Mock()
        campaign.preflight = Mock()
        campaign.cleanup_trial = Mock()
        campaign.export_evidence = Mock()

        def fail(index):
            campaign.status["trials"].append({"index": index, "cleanup": "pending"})
            raise RuntimeError("canary failed")

        campaign.trial = Mock(side_effect=fail)
        with self.assertRaisesRegex(RuntimeError, "canary failed"):
            campaign.run()
        campaign.trial.assert_called_once_with(0)
        campaign.cleanup_trial.assert_called_once()
        self.assertEqual(campaign.status["status"], "stopped")

    def test_cleanup_failure_is_reported(self):
        campaign = object.__new__(runner.Campaign)
        campaign.status = {"trials": [{"index": 0, "cleanup": "pending"}]}
        campaign.save = Mock()
        campaign.preflight = Mock(side_effect=RuntimeError("stop"))
        campaign.cleanup_trial = Mock(side_effect=RuntimeError("delete denied"))
        campaign.export_evidence = Mock()
        with self.assertRaisesRegex(RuntimeError, "cleanup failed"):
            campaign.run()
        self.assertEqual(campaign.status["cleanup"], "failed")
        self.assertEqual(campaign.status["cleanup_failures"][0]["error"], "delete denied")

    def test_cleanup_disables_and_unregisters_before_stopping_and_deleting(self):
        campaign = object.__new__(runner.Campaign)
        campaign.config = config()
        campaign.status = {}
        events = []
        campaign.call = lambda operation, *_args, **_kwargs: events.append(operation)
        events_client = Mock()
        sfn = Mock()
        sfn.get_paginator.return_value.paginate.return_value = [
            {"executions": [{"executionArn": "arn:execution:test"}]},
        ]
        campaign.clients = {"events": events_client, "stepfunctions": sfn}
        campaign.table = Mock()
        campaign.terminate = lambda *_args: events.append("terminate")
        campaign.save = Mock()
        trial = {"inventory_keys": [{"class_region": "inventory", "ts": "id"}],
                 "original": "original", "original_id": "e-original",
                 "placeholder": "placeholder", "cname_prefix": "coll-e2-test"}
        with patch.object(runner.time, "sleep", side_effect=lambda _seconds: events.append("drain")):
            campaign.cleanup_trial(trial)
        self.assertEqual(events, [
            "DisableEBRule", "UnregisterOriginal", "drain", "StopExecutionCleanup",
            "drain", "terminate", "terminate",
        ])

    def test_expired_collection_cannot_start_new_trial(self):
        campaign = object.__new__(runner.Campaign)
        campaign.deadline = 0
        with self.assertRaises(TimeoutError):
            campaign.trial(1)

    def test_current_provider_failure_stops_waiting(self):
        campaign = object.__new__(runner.Campaign)
        campaign.config = config()
        campaign.status = {"trials": [{"original": "e2-original-test", "placeholder": "coll-e2-eb-test"}],
                           "started_utc": "2026-10-27T16:04:10+00:00"}
        campaign.clients = {"elasticbeanstalk": Mock()}
        campaign.save = Mock()
        campaign.call = Mock(return_value=({"Events": [
            {"EnvironmentName": "unrelated", "Message": "Historical unrelated error"},
            {"EnvironmentName": "coll-e2-eb-test", "Message": "s3:GetObjectAcl denied"},
        ]}, {}))
        with tempfile.TemporaryDirectory() as folder:
            campaign.path = Path(folder)
            with self.assertRaisesRegex(RuntimeError, "s3:GetObjectAcl denied"):
                campaign.check_provider_errors()
            evidence = json.loads((campaign.path / "provider-errors.json").read_text())
            self.assertEqual(len(evidence), 1)

    def test_retry_cannot_extend_expired_original_deadline(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(TimeoutError, "Original approved"):
                runner.Campaign(config(), Path(folder) / "new", "unused", "2020-01-01T00:00:00+00:00")

    def test_deadline_requires_timezone_before_aws_calls(self):
        with tempfile.TemporaryDirectory() as folder:
            with self.assertRaisesRegex(ValueError, "timezone"):
                runner.Campaign(config(), Path(folder) / "new", "unused", "2030-01-01T00:00:00")

    def test_restart_records_exact_original_deadline(self):
        deadline = (runner.datetime.now(runner.timezone.utc) + runner.timedelta(hours=1)).isoformat()
        with tempfile.TemporaryDirectory() as folder, patch.object(runner.boto3, "Session"):
            campaign = runner.Campaign(config(), Path(folder) / "new", "unused", deadline)
        self.assertEqual(campaign.status["collection_deadline_utc"], deadline)

    def test_analyzer_refuses_incomplete_campaign(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            (path / "status.json").write_text(json.dumps({
                "status": "stopped", "cleanup_failures": [],
                "cleanup": "trial_resources_cleaned",
            }))
            with self.assertRaisesRegex(ValueError, "incomplete"):
                analyzer.analyze(path)

    def test_analyzer_rejects_negative_latency(self):
        with self.assertRaises(ValueError):
            analyzer.seconds("2026-10-27T09:00:00+00:00", "2026-10-27T09:00:01+00:00")

    def test_analyzer_full_synthetic_shape_and_corruption(self):
        # All synthetic evidence stays in a temporary directory, never in results.
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder)
            source = b"synthetic test source"
            (path / "defender-source.py").write_bytes(source)
            status = {
                "status": "collection_complete", "cleanup": "trial_resources_cleaned",
                "cleanup_failures": [], "defender_source_sha256": hashlib.sha256(source).hexdigest(),
                "trials": [],
            }
            logs, observations, environment_observations = [], [], []
            t0, t1, t2 = ("2026-10-27T09:00:00+00:00", "2026-10-27T09:00:01+00:00",
                          "2026-10-27T09:00:02+00:00")
            for index in range(16):
                prefix = f"coll-e2-synthetic-{index}"
                original, replacement = f"original-{index}", f"replacement-{index}"
                inputs = {"original_id": f"e-original-{index}", "name": prefix, "cloudtrail_event_id": f"event-{index}"}
                output = {**inputs, "recl": {"outcome": "SUCCESS", "secured": True,
                                           "acquired_at": t1, "attempt": 2}}
                deletion = {"operation": "TerminateOriginalMeasured", "utc_start": t0,
                            "outcome": "success", "sdk_retries": 0}
                trial = {
                    "index": index, "label": "canary" if index == 0 else "confirmatory",
                    "status": "verified_ready",
                    "cleanup": "environments_terminated_inventory_removed_rule_disabled",
                    "cname_prefix": prefix, "original_id": inputs["original_id"],
                    "original": original, "placeholder": replacement,
                    "reclaimed_environment_id": f"e-reclaimed-{index}",
                    "deletion": deletion, "workflow_output": output,
                    "execution_arn": f"arn:execution:{index}", "deletion_to_verified_ready_s": 3.0,
                }
                status["trials"].append(trial)
                trial_path = path / f"trial-{index:02}"
                trial_path.mkdir()
                execution = {"status": "SUCCEEDED", "input": json.dumps(inputs),
                             "output": json.dumps(output), "startDate": t1, "stopDate": t2}
                (trial_path / "execution.json").write_text(json.dumps(execution))
                (trial_path / "execution-history.json").write_text(json.dumps([
                    {"type": "ExecutionStarted", "executionStartedEventDetails": {"input": json.dumps(inputs)}},
                    {"type": "ExecutionSucceeded", "executionSucceededEventDetails": {"output": json.dumps(output)}},
                ]))
                calls = [deletion]
                for _ in range(2):
                    calls.extend({"operation": operation, "outcome": "success", "sdk_retries": 0}
                                 for operation in ("DescribeEnvironmentResources", "DescribeInstances", "DescribeSecurityGroups"))
                (trial_path / "calls.jsonl").write_text("\n".join(json.dumps(item) for item in calls))
                logs.append({"message": json.dumps({"operation": "VerifyEBReady", "cname": prefix})})
                observations.append({"name": prefix, "d_lower_seconds": "0", "d_upper_seconds": "1"})
                for name, env_id in ((original, inputs["original_id"]),
                                     (replacement, trial["reclaimed_environment_id"])):
                    environment_observations.extend([
                        {"name": name, "environments": [{"Status": "Ready",
                         "CNAME": prefix + ".us-east-1.elasticbeanstalk.com", "EnvironmentId": env_id}]},
                        {"name": name, "environments": []},
                    ])
            (path / "status.json").write_text(json.dumps(status))
            (path / "lambda-logs.json").write_text(json.dumps(logs))
            (path / "history-observations.json").write_text(json.dumps(observations))
            (path / "environment-observations.jsonl").write_text(
                "\n".join(json.dumps(item) for item in environment_observations))
            result = analyzer.analyze(path)
            self.assertEqual(result["valid_confirmatory"], 15)
            self.assertGreater(result["success_wilson_95"][0], .79)
            self.assertEqual(len((path / "trials.csv").read_text().splitlines()), 16)
            self.assertTrue((path / "table.md").exists())
            logs.pop()
            (path / "lambda-logs.json").write_text(json.dumps(logs))
            with self.assertRaisesRegex(ValueError, "readiness log"):
                analyzer.analyze(path)


if __name__ == "__main__":
    unittest.main()
