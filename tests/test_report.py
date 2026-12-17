"""Report rendering and the --fail-on gate, without any HTTP."""
import json
import unittest

from graphql_audit.findings import Finding, Severity
from graphql_audit.report import render_json, render_text, should_fail
from graphql_audit.scanner import ScanResult


def sample_result():
    return ScanResult(
        target="https://example.invalid/graphql",
        findings=[
            Finding("b-low", "Low thing", Severity.LOW, "ev", "fix it"),
            Finding("a-high", "High thing", Severity.HIGH, "ev", "fix it"),
        ],
    )


class TestReport(unittest.TestCase):
    def test_findings_sorted_worst_first(self):
        ids = [f.check_id for f in sample_result().sorted_findings()]
        self.assertEqual(ids, ["a-high", "b-low"])

    def test_summary_counts(self):
        summary = sample_result().summary()
        self.assertEqual(summary["total"], 2)
        self.assertEqual(summary["high"], 1)
        self.assertEqual(summary["critical"], 0)

    def test_text_report_contents(self):
        text = render_text(sample_result())
        self.assertIn("[HIGH] High thing", text)
        self.assertIn("Summary: 2 finding(s)", text)

    def test_json_report_is_valid(self):
        payload = json.loads(render_json(sample_result()))
        self.assertEqual(payload["findings"][0]["check_id"], "a-high")

    def test_should_fail_thresholds(self):
        result = sample_result()
        self.assertTrue(should_fail(result, "high"))
        self.assertTrue(should_fail(result, "low"))
        self.assertFalse(should_fail(result, "critical"))
        self.assertFalse(should_fail(result, "never"))

    def test_empty_result_never_fails(self):
        empty = ScanResult(target="https://example.invalid/graphql")
        self.assertFalse(should_fail(empty, "info"))
        self.assertIn("No findings", render_text(empty))


if __name__ == "__main__":
    unittest.main()
