"""Run with python3 -m unittest discover -s .github/ps21."""
from contextlib import redirect_stdout
from io import StringIO
import subprocess
import unittest
from unittest.mock import patch

import review


class RetryTests(unittest.TestCase):
    def setUp(self):
        self.log = StringIO()
        self.enterContext(patch.dict(review.os.environ, RUNNER_TEMP="/tmp"))
        self.enterContext(redirect_stdout(self.log))
        self.enterContext(patch.object(review, "report", lambda line: print(line)))
        self.sleep = self.enterContext(patch.object(review.time, "sleep"))
        self.run = self.enterContext(patch.object(review.subprocess, "run"))
        self.key = "fake-test-value-do-not-print"
        self.timeout = subprocess.TimeoutExpired("gemini", 360, stderr=self.key.encode())
        self.success = subprocess.CompletedProcess([], 0, '{"response":"ok"}', "")

    def tearDown(self):
        self.assertNotIn(self.key, self.log.getvalue())

    def test_timeout_recovery(self):
        self.run.side_effect = [self.timeout, self.success]
        self.assertEqual(review.ask("input", self.key), "ok")
        self.assertEqual(self.run.call_count, 2)
        self.sleep.assert_called_once_with(15)
        self.assertEqual(self.run.call_args.kwargs["timeout"], 360)

    def test_temporary_failure_then_timeout_stops(self):
        self.run.side_effect = [
            subprocess.CompletedProcess([], 1, "", "503 " + self.key), self.timeout]
        with self.assertRaisesRegex(SystemExit, "exceeded the time limit"):
            review.ask("input", self.key)
        self.assertEqual(self.run.call_count, 2)
        self.sleep.assert_called_once()

    def test_permanent_failures_do_not_retry(self):
        for reason in ("API_KEY_INVALID", "RESOURCE_EXHAUSTED", "NOT_FOUND", "unknown"):
            with self.subTest(reason=reason):
                self.run.reset_mock()
                self.run.return_value = subprocess.CompletedProcess([], 1, "", reason + " " + self.key)
                with self.assertRaises(SystemExit) as error:
                    review.ask("input", self.key)
                self.assertNotIn(self.key, str(error.exception))
                self.run.assert_called_once()
                self.sleep.assert_not_called()

    def test_quota_error_before_timeout_stops(self):
        self.run.side_effect = subprocess.TimeoutExpired("gemini", 360, stderr=b"429 quota exceeded")
        with self.assertRaisesRegex(SystemExit, "quota or rate limit"):
            review.ask("input", self.key)
        self.run.assert_called_once()
        self.sleep.assert_not_called()


class DocumentationTests(unittest.TestCase):
    def test_no_change(self):
        self.assertIsNone(review.validate({"sections": []}))

    def test_unknown_and_duplicate_requests_rejected(self):
        for obj in ({"path": "policies.py", "sections": ["files"]},
                    {"sections": ["../results.csv"]}, {"sections": ["files", "files"]}):
            with self.assertRaises(SystemExit):
                review.validate(obj)

    def test_only_missing_sections_added_to_readme(self):
        with patch.object(review, "current", return_value=""):
            path, body = review.validate({"sections": list(review.SECTIONS)})
        self.assertEqual(path, "README.md")
        with patch.object(review, "current", return_value=body):
            self.assertIsNone(review.validate({"sections": list(review.SECTIONS)}))

    def test_block_stale_base_before_writes(self):
        with patch.dict(review.os.environ, GITHUB_SHA="a" * 40), \
                patch.object(review, "api", return_value={"sha": "b" * 40}) as api:
            with self.assertRaises(SystemExit):
                review.publish("README.md", "test")
            api.assert_called_once_with("commits/main")
