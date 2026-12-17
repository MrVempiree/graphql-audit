"""Each check against the vulnerable and hardened fixture servers."""
import unittest

from graphql_audit.checks.auth import check_error_verbosity, check_unauthenticated_access
from graphql_audit.checks.batching import check_batching
from graphql_audit.checks.depth import (
    build_alias_query,
    build_depth_query,
    check_alias_overloading,
    check_query_depth,
)
from graphql_audit.checks.introspection import check_introspection
from graphql_audit.checks.suggestions import check_field_suggestions
from graphql_audit.client import GraphQLClient
from graphql_audit.config import ScanConfig
from graphql_audit.findings import Severity
from graphql_audit.scanner import run_scan
from tests.fixture_server import make_server


class FixtureTestCase(unittest.TestCase):
    mode = "vulnerable"

    @classmethod
    def setUpClass(cls):
        cls.server, cls.url = make_server(cls.mode)
        cls.client = GraphQLClient(cls.url, timeout=5)
        cls.config = ScanConfig()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()


class TestVulnerableFixture(FixtureTestCase):
    mode = "vulnerable"

    def test_introspection_detected(self):
        findings = check_introspection(self.client, self.config)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].check_id, "introspection-enabled")
        self.assertEqual(findings[0].severity, Severity.MEDIUM)
        self.assertIn("types disclosed", findings[0].evidence)

    def test_depth_detected(self):
        findings = check_query_depth(self.client, self.config)
        self.assertEqual([f.check_id for f in findings], ["query-depth-unlimited"])

    def test_alias_overloading_detected(self):
        findings = check_alias_overloading(self.client, self.config)
        self.assertEqual([f.check_id for f in findings], ["alias-overloading"])
        self.assertEqual(findings[0].severity, Severity.LOW)

    def test_batching_detected(self):
        findings = check_batching(self.client, self.config)
        self.assertEqual([f.check_id for f in findings], ["batching-enabled"])

    def test_field_suggestions_detected(self):
        findings = check_field_suggestions(self.client, self.config)
        self.assertEqual([f.check_id for f in findings], ["field-suggestion-leakage"])
        self.assertIn("users", findings[0].evidence)

    def test_unauthenticated_access_detected(self):
        findings = check_unauthenticated_access(self.client, self.config)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].severity, Severity.HIGH)
        self.assertIn("me", findings[0].evidence)
        # Values must not be reproduced in the report.
        self.assertNotIn("fixture@example.invalid", findings[0].evidence)

    def test_unauthenticated_probe_strips_supplied_auth(self):
        authed = GraphQLClient(
            self.url, headers={"Authorization": "Bearer test-token"}, timeout=5
        )
        findings = check_unauthenticated_access(authed, self.config)
        self.assertEqual(len(findings), 1)

    def test_verbose_errors_detected(self):
        findings = check_error_verbosity(self.client, self.config)
        self.assertEqual([f.check_id for f in findings], ["verbose-errors"])

    def test_full_scan_finds_everything(self):
        result = run_scan(self.client, self.config)
        ids = {f.check_id for f in result.findings}
        self.assertEqual(
            ids,
            {
                "introspection-enabled",
                "query-depth-unlimited",
                "alias-overloading",
                "batching-enabled",
                "field-suggestion-leakage",
                "unauthenticated-protected-field",
                "verbose-errors",
            },
        )
        self.assertEqual(result.errors, [])
        self.assertEqual(result.summary()["total"], 7)


class TestHardenedFixture(FixtureTestCase):
    mode = "hardened"

    def test_introspection_not_detected(self):
        self.assertEqual(check_introspection(self.client, self.config), [])

    def test_depth_not_detected(self):
        self.assertEqual(check_query_depth(self.client, self.config), [])

    def test_alias_overloading_not_detected(self):
        self.assertEqual(check_alias_overloading(self.client, self.config), [])

    def test_batching_not_detected(self):
        self.assertEqual(check_batching(self.client, self.config), [])

    def test_field_suggestions_not_detected(self):
        self.assertEqual(check_field_suggestions(self.client, self.config), [])

    def test_unauthenticated_access_not_detected(self):
        self.assertEqual(check_unauthenticated_access(self.client, self.config), [])

    def test_authenticated_request_still_works(self):
        authed = GraphQLClient(
            self.url, headers={"Authorization": "Bearer test-token"}, timeout=5
        )
        resp = authed.query("{ me { __typename } }")
        self.assertIsNotNone(resp.graphql_data["me"])
        # ...but the unauthenticated check strips that header, so no finding.
        self.assertEqual(check_unauthenticated_access(authed, self.config), [])

    def test_verbose_errors_not_detected(self):
        self.assertEqual(check_error_verbosity(self.client, self.config), [])

    def test_full_scan_clean(self):
        result = run_scan(self.client, self.config)
        self.assertEqual(result.findings, [])
        self.assertEqual(result.errors, [])


class TestQueryBuilders(unittest.TestCase):
    def test_depth_query_nesting(self):
        query = build_depth_query(4)
        self.assertEqual(query.count("fields"), 4)
        self.assertIn('__type(name: "Query")', query)

    def test_alias_query_count(self):
        query = build_alias_query(3)
        self.assertIn("a0: __typename", query)
        self.assertIn("a2: __typename", query)
        self.assertNotIn("a3:", query)


if __name__ == "__main__":
    unittest.main()
