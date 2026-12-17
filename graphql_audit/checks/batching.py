"""Check: operation batching (array of operations in one HTTP request)."""
from __future__ import annotations

from ..findings import Finding, Severity


def check_batching(client, config):
    payload = [{"query": "{ __typename }"} for _ in range(config.batch_size)]
    resp = client.post(payload)
    if not isinstance(resp.data, list):
        return []
    executed = sum(
        1
        for item in resp.data
        if isinstance(item, dict)
        and isinstance(item.get("data"), dict)
        and item["data"].get("__typename") is not None
    )
    if executed < config.batch_size:
        return []
    return [
        Finding(
            check_id="batching-enabled",
            title="GraphQL operation batching is enabled",
            severity=Severity.MEDIUM,
            evidence=(
                f"An array of {config.batch_size} operations in a single HTTP "
                f"request was executed in full (HTTP {resp.status}, "
                f"{executed} results). Batching lets an attacker multiply "
                "attempts (e.g. credential or OTP guessing) inside one "
                "request, bypassing per-request rate limits."
            ),
            fix=(
                "Disable operation batching, or cap the batch size and apply "
                "rate limiting per operation rather than per HTTP request."
            ),
        )
    ]
