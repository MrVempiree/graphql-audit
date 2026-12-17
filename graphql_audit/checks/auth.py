"""Checks: unauthenticated access to protected-looking fields, and
verbose error responses (stack traces / internal details)."""
from __future__ import annotations

import re

from ..findings import Finding, Severity

# A deliberately invalid field used only to see how much the server
# reveals in its error response.
ERROR_PROBE_QUERY = "{ __audit_error_probe__ }"

_VERBOSE_PATTERNS = (
    (re.compile(r"traceback", re.I), "Python traceback"),
    (re.compile(r"stack\s*trace", re.I), "stack trace"),
    (re.compile(r'"stacktrace"', re.I), "stacktrace extension"),
    (re.compile(r"\bat\s+[\w.$]+\s*\([^)]*:\d+:\d+\)"), "JS stack frame"),
    (re.compile(r"(/var/www/|/home/[\w.-]+/|/usr/local/lib/|C:\\\\)"), "server file path"),
    (re.compile(r"\b(SQLSTATE|ORA-\d+|psycopg2|sqlite3\.|MongoError)\b"), "database error detail"),
)


def check_unauthenticated_access(client, config):
    exposed = []
    for field in config.protected_fields:
        # strip_auth: even if the user supplied credentials for other
        # checks, this probe must go out with no auth headers at all.
        resp = client.query(f"{{ {field} {{ __typename }} }}", strip_auth=True)
        data = resp.graphql_data or {}
        value = data.get(field)
        if value is not None:
            keys = sorted(value.keys()) if isinstance(value, dict) else []
            exposed.append((field, keys))
    if not exposed:
        return []
    detail = "; ".join(
        f"{field} (returned keys: {', '.join(keys) if keys else 'scalar/list'})"
        for field, keys in exposed
    )
    return [
        Finding(
            check_id="unauthenticated-protected-field",
            title="Protected-looking fields accessible without authentication",
            severity=Severity.HIGH,
            evidence=(
                "Sent with no Authorization/Cookie/API-key headers, the "
                f"following field(s) returned data: {detail}. Values are "
                "not reproduced in this report; verify manually what data "
                "is exposed."
            ),
            fix=(
                "Require authentication (and per-object authorisation) in "
                "the resolvers for account/admin fields; do not rely on the "
                "client hiding them. Return an authentication error with "
                "null data for anonymous callers."
            ),
        )
    ]


def check_error_verbosity(client, config):
    resp = client.query(ERROR_PROBE_QUERY)
    haystack = resp.text or ""
    hits = [label for pattern, label in _VERBOSE_PATTERNS if pattern.search(haystack)]
    if not hits:
        return []
    return [
        Finding(
            check_id="verbose-errors",
            title="Verbose GraphQL error response leaks internals",
            severity=Severity.MEDIUM,
            evidence=(
                "An invalid-field probe returned internal detail in the "
                f"error response: {', '.join(sorted(set(hits)))} "
                f"(HTTP {resp.status})."
            ),
            fix=(
                "Mask errors in production: return generic error messages "
                "with a correlation ID, log stack traces server-side only, "
                "and strip exception/stacktrace extensions from responses."
            ),
        )
    ]
