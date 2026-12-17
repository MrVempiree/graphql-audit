"""Local fixture GraphQL server for tests (http.server based).

Two modes:
  - "vulnerable": introspection on, no depth/alias limits, batching on,
    field suggestions on, protected fields answer without auth, and
    errors include a stack trace.
  - "hardened": the opposite of each of the above; protected fields
    require an Authorization header.

This is a deliberately tiny pattern-matching fake, not a real GraphQL
implementation. Tests never call any live third-party endpoint.
"""
from __future__ import annotations

import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PROTECTED_FIELDS = ("me", "viewer", "currentUser", "admin", "users")
SUGGESTION_PROBES = {"usr": "users", "userrs": "users", "viewerr": "viewer", "accunt": "account"}


def _error(message, extensions=None):
    err = {"message": message}
    if extensions:
        err["extensions"] = extensions
    return {"data": None, "errors": [err]}


class _Handler(BaseHTTPRequestHandler):
    mode = "vulnerable"  # overridden per-server via subclass attribute

    def log_message(self, *args):  # keep test output clean
        pass

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        try:
            payload = json.loads(raw.decode("utf-8"))
        except ValueError:
            return self._send(400, _error("Invalid JSON"))
        if isinstance(payload, list):
            return self._handle_batch(payload)
        query = str(payload.get("query") or "")
        status, body = self._handle_query(query)
        return self._send(status, body)

    # -- helpers -----------------------------------------------------
    def _send(self, status, body):
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    @property
    def vulnerable(self):
        return self.mode == "vulnerable"

    def _handle_batch(self, payload):
        if not self.vulnerable:
            return self._send(400, _error("Batching is not supported"))
        results = [self._handle_query(str(item.get("query") or ""))[1] for item in payload]
        return self._send(200, results)

    def _handle_query(self, query):
        # Introspection
        if "__schema" in query:
            if not self.vulnerable:
                return 400, _error("GraphQL introspection is disabled")
            return 200, {"data": {"__schema": {
                "queryType": {"name": "Query"},
                "mutationType": {"name": "Mutation"},
                "types": [
                    {"name": "Query", "kind": "OBJECT"},
                    {"name": "Mutation", "kind": "OBJECT"},
                    {"name": "User", "kind": "OBJECT"},
                    {"name": "String", "kind": "SCALAR"},
                ],
            }}}
        # Depth probe (nested __type / fields / type). Note: match
        # "__type(" specifically so "__typename" does not land here.
        if "__type(" in query:
            depth = query.count("fields")
            if not self.vulnerable and depth > 3:
                return 400, _error("Query depth exceeds maximum depth of 5")
            if not self.vulnerable:
                return 400, _error("GraphQL introspection is disabled")
            return 200, {"data": {"__type": {"fields": [{"type": {"name": "User"}}]}}}
        # Alias overloading probe
        aliases = re.findall(r"\b(a\d+)\s*:\s*__typename", query)
        if aliases:
            if not self.vulnerable and len(aliases) > 10:
                return 400, _error("Query complexity exceeds the maximum allowed cost")
            return 200, {"data": {alias: "Query" for alias in aliases}}
        # Verbose-error probe
        if "__audit_error_probe__" in query:
            if self.vulnerable:
                return 500, _error(
                    "Internal server error",
                    extensions={"exception": {"stacktrace": [
                        "Traceback (most recent call last):",
                        '  File "/var/www/app/resolvers.py", line 42, in resolve',
                    ]}},
                )
            return 400, _error("Cannot query field \"__audit_error_probe__\" on type \"Query\".")
        # Field-suggestion probes
        for probe, suggestion in SUGGESTION_PROBES.items():
            if re.search(rf"\b{probe}\b", query):
                if self.vulnerable:
                    return 400, _error(
                        f'Cannot query field "{probe}" on type "Query". '
                        f'Did you mean "{suggestion}"?'
                    )
                return 400, _error(f'Cannot query field "{probe}" on type "Query".')
        # Protected-looking fields
        for field in PROTECTED_FIELDS:
            if re.search(rf"\b{field}\b", query):
                if not self.vulnerable and not self.headers.get("Authorization"):
                    return 200, {
                        "data": {field: None},
                        "errors": [{"message": "Unauthorized: authentication required"}],
                    }
                return 200, {"data": {field: {"__typename": "User", "id": "1", "email": "fixture@example.invalid"}}}
        # Plain __typename / anything else
        if "__typename" in query:
            return 200, {"data": {"__typename": "Query"}}
        return 400, _error("Cannot parse query")


def make_server(mode="vulnerable"):
    handler = type(f"FixtureHandler_{mode}", (_Handler,), {"mode": mode})
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    url = f"http://127.0.0.1:{server.server_address[1]}/graphql"
    return server, url
