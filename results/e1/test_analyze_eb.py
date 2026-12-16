"""Regression checks against the saved EB evidence, with corruption probes."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from analyze_eb import RUN, verify


class AnalysisTests(unittest.TestCase):
    def test_saved_records_verify(self):
        self.assertEqual(len(verify(RUN)), 10)

    def test_corrupt_status_is_rejected(self):
        changes = (
            ("eligibility_upper_s", -1),
            ("attempts", 1),
            ("cleanup", "pending"),
            ("reclaim_environment_id", "not-the-recorded-id"),
        )
        for key, value in changes:
            with self.subTest(key=key), tempfile.TemporaryDirectory() as folder:
                path = Path(folder)
                for filename in ("status.json", "events.jsonl", "environment-observations.jsonl"):
                    shutil.copyfile(RUN / filename, path / filename)
                status = json.loads((path / "status.json").read_text())
                status["trials"][1][key] = value
                (path / "status.json").write_text(json.dumps(status))
                with self.assertRaises(ValueError):
                    verify(path)


if __name__ == "__main__":
    unittest.main()
