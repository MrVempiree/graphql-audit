"""CLI behaviour: text/JSON output, --fail-on gate, error exit codes."""
import io
import json
import unittest
from contextlib import redirect_stderr, redirect_stdout

from graphql_audit.cli import main
from tests.fixture_server import make_server


def run_cli(argv):
    stdout, stderr = io.StringIO(), io.StringIO()
    with redirect_stdout(stdout), redirect_stderr(stderr):
        code = main(argv)
    return code, stdout.getvalue(), stderr.getvalue()


class TestCli(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln_server, cls.vuln_url = make_server("vulnerable")
        cls.hard_server, cls.hard_url = make_server("hardened")

    @classmethod
    def tearDownClass(cls):
        for server in (cls.vuln_server, cls.hard_server):
            server.shutdown()
            server.server_close()

    def test_text_report_and_default_fail_on_high(self):
        code, out, _ = run_cli([self.vuln_url])
        self.assertEqual(code, 1)  # HIGH unauthenticated finding present
        self.assertIn("[HIGH] Protected-looking fields", out)
        self.assertIn("Evidence:", out)
        self.assertIn("Fix:", out)
        self.assertIn("Summary: 7 finding(s)", out)

    def test_fail_on_never_exits_zero(self):
        code, _, _ = run_cli([self.vuln_url, "--fail-on", "never"])
        self.assertEqual(code, 0)

    def test_fail_on_critical_exits_zero_when_none(self):
        code, _, _ = run_cli([self.vuln_url, "--fail-on", "critical"])
        self.assertEqual(code, 0)

    def test_hardened_exits_zero(self):
        code, out, _ = run_cli([self.hard_url, "--fail-on", "low"])
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_json_output(self):
        code, out, _ = run_cli([self.vuln_url, "--json", "--fail-on", "never"])
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "graphql-audit")
        self.assertEqual(payload["target"], self.vuln_url)
        self.assertEqual(payload["summary"]["total"], 7)
        self.assertEqual(payload["summary"]["high"], 1)
        first = payload["findings"][0]
        self.assertEqual(first["severity"], "high")  # sorted worst-first
        for finding in payload["findings"]:
            self.assertTrue(finding["evidence"])
            self.assertTrue(finding["fix"])

    def test_header_option_accepted(self):
        code, out, _ = run_cli(
            [self.hard_url, "--header", "Authorization: Bearer test-token"]
        )
        self.assertEqual(code, 0)
        self.assertIn("No findings", out)

    def test_bad_header_is_usage_error(self):
        with self.assertRaises(SystemExit) as ctx:
            run_cli([self.hard_url, "--header", "no-colon-here"])
        self.assertEqual(ctx.exception.code, 2)

    def test_unreachable_endpoint_exits_two(self):
        code, _, err = run_cli(["http://127.0.0.1:9/graphql", "--timeout", "2"])
        self.assertEqual(code, 2)
        self.assertIn("error:", err)


if __name__ == "__main__":
    unittest.main()
