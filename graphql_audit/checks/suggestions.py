"""Check: field-suggestion leakage ("Did you mean ...?").

Even with introspection disabled, many GraphQL servers suggest real field
names when a query contains a near-miss, which lets an attacker enumerate
the schema one typo at a time.
"""
from __future__ import annotations

import re

from ..findings import Finding, Severity

# Near-miss field names likely to trigger a suggestion on a typical schema.
PROBE_FIELDS = ("usr", "userrs", "viewerr", "accunt")
_SUGGESTION_RE = re.compile(r"[Dd]id you mean\s+\"?([A-Za-z_][A-Za-z0-9_]*)\"?")


def check_field_suggestions(client, config):
    for field in PROBE_FIELDS:
        resp = client.query(f"{{ {field} {{ __typename }} }}")
        suggested = []
        for message in resp.error_messages:
            suggested.extend(_SUGGESTION_RE.findall(message))
        if suggested:
            unique = sorted(set(suggested))
            return [
                Finding(
                    check_id="field-suggestion-leakage",
                    title="Field suggestions leak schema field names",
                    severity=Severity.LOW,
                    evidence=(
                        f'Querying non-existent field "{field}" returned a '
                        f'"Did you mean" suggestion naming real field(s): '
                        f"{', '.join(unique)}. This enumerates the schema "
                        "even when introspection is disabled."
                    ),
                    fix=(
                        "Disable field suggestions in production error "
                        "responses (e.g. graphql-js / Apollo suggestion "
                        "masking), or return generic validation errors."
                    ),
                )
            ]
    return []
