"""Check: GraphQL introspection left enabled in production."""
from __future__ import annotations

from ..findings import Finding, Severity

INTROSPECTION_QUERY = """
query IntrospectionProbe {
  __schema {
    queryType { name }
    mutationType { name }
    types { name kind }
  }
}
""".strip()


def check_introspection(client, config):
    resp = client.query(INTROSPECTION_QUERY)
    data = resp.graphql_data or {}
    schema = data.get("__schema")
    if not isinstance(schema, dict):
        return []
    types = schema.get("types") or []
    names = [t.get("name") for t in types if isinstance(t, dict) and t.get("name")]
    if not names and not schema.get("queryType"):
        return []
    sample = ", ".join(names[:10])
    evidence = (
        f"Full __schema introspection query succeeded (HTTP {resp.status}); "
        f"{len(names)} types disclosed"
        + (f", e.g. {sample}" if sample else "")
        + "."
    )
    return [
        Finding(
            check_id="introspection-enabled",
            title="GraphQL introspection is enabled",
            severity=Severity.MEDIUM,
            evidence=evidence,
            fix=(
                "Disable introspection in production (or restrict it to "
                "authenticated admin users). It hands an attacker a complete "
                "map of queries, mutations and types to target."
            ),
        )
    ]
