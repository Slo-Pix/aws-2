import importlib.util
import unittest
import tempfile
from pathlib import Path
from unittest.mock import Mock

from botocore.exceptions import ClientError


SPEC = importlib.util.spec_from_file_location("run_s3", Path(__file__).with_name("run_s3.py"))
RUNNER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(RUNNER)


class AnalysisTests(unittest.TestCase):
    def test_region_parameters(self):
        self.assertEqual(RUNNER.parameters("test", "us-east-1"), {"Bucket": "test"})
        self.assertEqual(
            RUNNER.parameters("test", "eu-west-1")["CreateBucketConfiguration"],
            {"LocationConstraint": "eu-west-1"},
        )

    def test_wilson_not_certainty(self):
        low, high = RUNNER.wilson(15, 15)
        self.assertAlmostEqual(low, 0.7961166989641515)
        self.assertAlmostEqual(high, 1)

    def test_quantile(self):
        self.assertEqual(RUNNER.quantile([3, 1, 2], .5), 2)
        self.assertAlmostEqual(RUNNER.quantile([1, 2, 3], .95), 2.9)

    def client(self):
        client = Mock()
        client.create_bucket.return_value = {}
        client.delete_bucket.return_value = {}
        client.get_public_access_block.return_value = {
            "PublicAccessBlockConfiguration": {
                key: True for key in (
                    "BlockPublicAcls", "IgnorePublicAcls",
                    "BlockPublicPolicy", "RestrictPublicBuckets",
                )
            }
        }
        absent = ClientError({
            "Error": {"Code": "404"},
            "ResponseMetadata": {"HTTPStatusCode": 404},
        }, "HeadBucket")
        client.head_bucket.side_effect = [{}, {}, {}, absent]
        return client

    def test_success_and_verified_cleanup(self):
        client = self.client()
        session = Mock()
        session.client.return_value = client
        with tempfile.TemporaryDirectory() as directory:
            result = RUNNER.trial(
                session, "test-account", "us-east-1",
                Path(directory) / "trial", "canary",
            )
        self.assertEqual(result["status"], "success")
        self.assertEqual(result["cleanup"], "verified_absent")
        self.assertTrue(result["first_attempt_success"])
        self.assertEqual(result["censoring"], "left")
        self.assertEqual(client.delete_bucket.call_count, 2)

    def test_creation_denied_does_not_delete(self):
        client = self.client()
        client.create_bucket.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied"}}, "CreateBucket",
        )
        session = Mock()
        session.client.return_value = client
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(ClientError):
                RUNNER.trial(
                    session, "test-account", "us-east-1",
                    Path(directory) / "trial", "canary",
                )
        client.delete_bucket.assert_not_called()

    def test_external_ownership_is_not_retried(self):
        self.assertNotIn("BucketAlreadyExists", RUNNER.RETRYABLE)

    def test_setup_server_error_preserves_ambiguity(self):
        client = self.client()
        client.create_bucket.side_effect = ClientError({
            "Error": {"Code": "InternalError"},
            "ResponseMetadata": {"HTTPStatusCode": 500},
        }, "CreateBucket")
        session = Mock()
        session.client.return_value = client
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "trial"
            with self.assertRaises(ClientError):
                RUNNER.trial(session, "test-account", "us-east-1", path, "canary")
            import json
            saved = json.loads((path / "result.json").read_text())
            self.assertEqual(saved["cleanup"], "uncertain_setup_outcome")
        client.delete_bucket.assert_not_called()


if __name__ == "__main__":
    unittest.main()
