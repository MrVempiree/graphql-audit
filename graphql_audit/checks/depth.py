"""Checks: query depth limits and alias-overloading / complexity hints.

These are *hints*, not proof of a denial of service: if a deeply nested or
heavily aliased query is accepted and executed, the server most likely has
no depth/complexity limit configured. Confirm impact manually before
treating it as exploitable.
"""
from __future__ import annotations

from ..findings import Finding, Severity

_LIMIT_WORDS = ("depth", "complexity", "too complex", "max", "limit", "cost")


def build_depth_query(depth: int) -> str:
    fragment = "name"
    for _ in range(depth):
        fragment = f"fields {{ type {{ {fragment} }} }}"
    return f'query DepthProbe {{ __type(name: "Query") {{ {fragment} }} }}'


def build_alias_query(count: int) -> str:
    aliases = " ".join(f"a{i}: __typename" for i in range(count))
    return f"query AliasProbe {{ {aliases} }}"


def _rejected_for_limit(resp) -> bool:
    text = " ".join(resp.error_messages).lower()
    return any(word in text for word in _LIMIT_WORDS)


def check_query_depth(client, config):
    resp = client.query(build_depth_query(config.depth))
    data = resp.graphql_data or {}
    if data.get("__type") is None:
        # Rejected (depth limit, introspection off, ...) — no evidence of a
        # missing limit, so do not report.
        return []
    return [
        Finding(
            check_id="query-depth-unlimited",
            title="No query depth limit observed",
            severity=Severity.MEDIUM,
            evidence=(
                f"A query nested {config.depth} levels deep via "
                f"__type/fields/type was accepted and executed "
                f"(HTTP {resp.status}) with no depth/complexity error."
            ),
            fix=(
                "Enforce a maximum query depth (and ideally a complexity/cost "
                "budget) in the GraphQL server, e.g. depth-limit validation "
                "rules, so nested queries cannot be used for resource "
                "exhaustion."
            ),
        )
    ]


def check_alias_overloading(client, config):
    resp = client.query(build_alias_query(config.alias_count))
    data = resp.graphql_data or {}
    returned = sum(1 for i in range(config.alias_count) if f"a{i}" in data)
    if returned < config.alias_count:
        return []
    return [
        Finding(
            check_id="alias-overloading",
            title="Alias overloading accepted (no complexity limit observed)",
            severity=Severity.LOW,
            evidence=(
                f"One query with {config.alias_count} aliases of __typename "
                f"was executed in full (HTTP {resp.status}); aliasing can be "
                "used to multiply resolver work and bypass per-request rate "
                "limits."
            ),
            fix=(
                "Add query complexity/cost analysis that counts aliases, and "
                "cap the number of aliases per operation."
            ),
        )
    ]
