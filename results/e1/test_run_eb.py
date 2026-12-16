import json
import time
import unittest
from pathlib import Path
from unittest.mock import Mock

from run_eb import Campaign, GROUP, is_name_unavailable


class EbSafetyTests(unittest.TestCase):
    def test_actual_aws_dns_unavailable_response_is_retryable(self):
        self.assertTrue(is_name_unavailable(
            "InvalidParameterValue",
            "DNS name (coll-e1-test.us-east-1.elasticbeanstalk.com) is not available.",
            "coll-e1-test",
        ))

    def test_unrelated_failures_are_not_retryable(self):
        self.assertFalse(is_name_unavailable("AccessDenied", "Denied", "coll-e1-test"))
        self.assertFalse(is_name_unavailable("InvalidParameterValue", "Invalid subnet", "coll-e1-test"))
        self.assertFalse(is_name_unavailable(
            "InvalidParameterValue",
            "DNS name (other.us-east-1.elasticbeanstalk.com) is not available.",
            "coll-e1-test",
        ))

    def test_options_enforce_no_default_ingress(self):
        options = json.loads(Path(__file__).with_name("eb-options.json").read_text())
        settings = {(item["Namespace"], item["OptionName"]): item["Value"] for item in options}
        self.assertEqual(settings[("aws:autoscaling:launchconfiguration", "DisableDefaultEC2SecurityGroup")], "true")
        self.assertEqual(settings[("aws:autoscaling:launchconfiguration", "SecurityGroups")], GROUP)
        self.assertEqual(settings[("aws:elasticbeanstalk:environment", "EnvironmentType")], "SingleInstance")
        self.assertEqual(settings[("aws:ec2:instances", "InstanceTypes")], "t3.micro")

    def test_collection_deadline_stops_creation(self):
        campaign = object.__new__(Campaign)
        campaign.deadline = time.monotonic() - 1
        campaign.call = Mock()
        with self.assertRaises(TimeoutError):
            campaign.create("test", "test-prefix")
        campaign.call.assert_not_called()

    def test_error_still_invokes_cleanup(self):
        campaign = object.__new__(Campaign)
        campaign.status = {}
        campaign.results = []
        campaign.remaining = Mock()
        campaign.trial = Mock(side_effect=RuntimeError("test failure"))
        campaign.save = Mock()
        campaign.cleanup = Mock()
        campaign.capture_failure_evidence = Mock()
        with self.assertRaisesRegex(RuntimeError, "test failure"):
            campaign.run()
        campaign.cleanup.assert_called_once()
        self.assertEqual(campaign.status["status"], "stopped")

    def test_no_next_trial_when_canary_fails(self):
        campaign = object.__new__(Campaign)
        campaign.status = {}
        campaign.results = []
        campaign.remaining = Mock()
        campaign.trial = Mock(side_effect=RuntimeError("canary failed"))
        campaign.save = Mock()
        campaign.cleanup = Mock()
        campaign.capture_failure_evidence = Mock()
        with self.assertRaises(RuntimeError):
            campaign.run()
        campaign.trial.assert_called_once_with(0)


if __name__ == "__main__":
    unittest.main()
