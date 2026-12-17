"""Edge cases: malformed GraphQL responses and partial probe results.

A scanner pointed at real servers meets non-JSON bodies, error shapes
that do not follow the spec, and probes that half-succeed. These tests
pin that such responses produce no crash and no false finding.
"""
import unittest

from graphql_audit.checks.auth import check_unauthenticated_access
from graphql_audit.checks.batching import check_batching
from graphql_audit.checks.depth import (
    build_alias_query,
    build_depth_query,
    check_alias_overloading,
    check_query_depth,
)
from graphql_audit.cli import _parse_headers, build_parser
from graphql_audit.client import GraphQLClient, Response
from graphql_audit.config import ScanConfig
from graphql_audit.findings import Finding, Severity
from graphql_audit.report import should_fail
from graphql_audit.scanner import ScanResult


class FakeClient:
    """Returns queued responses; records how it was called."""

    endpoint = "https://example.invalid/graphql"

    def __init__(self, responses):
        self.responses = list(responses)
        self.calls = []

    def query(self, query, variables=None, strip_auth=False):
        self.calls.append(("query", query, strip_auth))
        return self.responses.pop(0)

    def post(self, payload, strip_auth=False):
        self.calls.append(("post", payload, strip_auth))
        return self.responses.pop(0)


class ResponseShapeTests(unittest.TestCase):
    def test_malformed_error_shapes_do_not_crash(self):
        for data in (
            None,
            ["not", "a", "dict"],
            {"errors": "not-a-list"},
            {"errors": [{"message": 42}, "junk", {}]},
            {"data": ["not-a-dict"]},
        ):
            resp = Response(200, data, "")
            self.assertIsInstance(resp.errors, list)
            self.assertIsInstance(resp.error_messages, list)
            self.assertTrue(resp.graphql_data is None or isinstance(resp.graphql_data, dict))

    def test_error_messages_stringify_non_string_messages(self):
        resp = Response(400, {"errors": [{"message": 42}]}, "")
        self.assertEqual(resp.error_messages, ["42"])


class ProbeBoundaryTests(unittest.TestCase):
    def test_query_builders_at_zero_and_one(self):
        self.assertNotIn("fields", build_depth_query(0))
        self.assertEqual(build_depth_query(1).count("fields"), 1)
        self.assertNotIn("a0:", build_alias_query(0))
        self.assertIn("a0: __typename", build_alias_query(1))

    def test_partial_alias_execution_is_not_a_finding(self):
        config = ScanConfig(alias_count=3)
        client = FakeClient([Response(200, {"data": {"a0": "Query", "a1": "Query"}}, "")])
        self.assertEqual(check_alias_overloading(client, config), [])

    def test_depth_probe_null_type_is_not_a_finding(self):
        client = FakeClient([Response(200, {"data": {"__type": None}}, "")])
        self.assertEqual(check_query_depth(client, ScanConfig()), [])

    def test_partial_batch_execution_is_not_a_finding(self):
        config = ScanConfig(batch_size=3)
        body = [{"data": {"__typename": "Query"}}, {"data": None}, {"errors": []}]
        client = FakeClient([Response(200, body, "")])
        self.assertEqual(check_batching(client, config), [])
        # A non-list body (batching rejected with an error object) is clean too.
        client = FakeClient([Response(400, {"errors": [{"message": "no batching"}]}, "")])
        self.assertEqual(check_batching(client, config), [])

    def test_unauthenticated_scalar_field_still_flagged_without_values(self):
        config = ScanConfig(protected_fields=("me",))
        client = FakeClient([Response(200, {"data": {"me": "someone@example.invalid"}}, "")])
        findings = check_unauthenticated_access(client, config)
        self.assertEqual(len(findings), 1)
        # Evidence names the field but must not reproduce the returned value.
        self.assertNotIn("someone@example.invalid", findings[0].evidence)
        self.assertTrue(client.calls[0][2])  # strip_auth=True


class ClientAndReportEdgeTests(unittest.TestCase):
    def test_strip_auth_is_case_insensitive_and_keeps_other_headers(self):
        client = GraphQLClient(
            "https://example.invalid/graphql",
            headers={
                "AUTHORIZATION": "Bearer placeholder",
                "Cookie": "session=placeholder",
                "X-Api-Key": "placeholder",
                "X-Trace-Id": "keep-me",
            },
        )
        stripped = client._build_headers(strip_auth=True)
        lowered = {k.lower() for k in stripped}
        self.assertTrue(lowered.isdisjoint({"authorization", "cookie", "x-api-key"}))
        self.assertEqual(stripped["X-Trace-Id"], "keep-me")
        kept = client._build_headers(strip_auth=False)
        self.assertIn("AUTHORIZATION", kept)

    def test_header_value_may_contain_colons(self):
        headers = _parse_headers(["X-Custom: a:b:c"], build_parser())
        self.assertEqual(headers, {"X-Custom": "a:b:c"})

    def test_should_fail_rejects_unknown_level(self):
        result = ScanResult(target="https://example.invalid/graphql")
        with self.assertRaises(ValueError):
            should_fail(result, "bogus")

    def test_summary_and_sort_tie_break_by_check_id(self):
        result = ScanResult(
            target="https://example.invalid/graphql",
            findings=[
                Finding("b-check", "t", Severity.LOW, "e", "f"),
                Finding("a-check", "t", Severity.LOW, "e", "f"),
                Finding("z-check", "t", Severity.HIGH, "e", "f"),
            ],
        )
        self.assertEqual(
            [f.check_id for f in result.sorted_findings()],
            ["z-check", "a-check", "b-check"],
        )
        summary = result.summary()
        self.assertEqual((summary["total"], summary["low"], summary["high"]), (3, 2, 1))
        self.assertEqual(result.to_dict()["errors"], [])


if __name__ == "__main__":
    unittest.main()
