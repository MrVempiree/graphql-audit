"""Minimal GraphQL-over-HTTP client built on urllib (stdlib only)."""
from __future__ import annotations

import json
import ssl
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Optional

from . import __version__

AUTH_HEADERS = {"authorization", "cookie", "x-api-key"}


class TransportError(Exception):
    """Raised when the endpoint cannot be reached at all."""


@dataclass
class Response:
    status: int
    data: Any  # parsed JSON, or None if the body was not JSON
    text: str

    @property
    def errors(self) -> list:
        if isinstance(self.data, dict) and isinstance(self.data.get("errors"), list):
            return self.data["errors"]
        return []

    @property
    def error_messages(self) -> list:
        messages = []
        for err in self.errors:
            if isinstance(err, dict) and err.get("message"):
                messages.append(str(err["message"]))
        return messages

    @property
    def graphql_data(self) -> Optional[dict]:
        if isinstance(self.data, dict) and isinstance(self.data.get("data"), dict):
            return self.data["data"]
        return None


class GraphQLClient:
    def __init__(self, endpoint, headers=None, timeout=10.0, insecure=False):
        self.endpoint = endpoint
        self.headers = dict(headers or {})
        self.timeout = timeout
        self._ssl_context = (
            ssl._create_unverified_context() if insecure else None
        )

    def _build_headers(self, strip_auth=False):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": f"graphql-audit/{__version__}",
        }
        for name, value in self.headers.items():
            if strip_auth and name.lower() in AUTH_HEADERS:
                continue
            headers[name] = value
        return headers

    def post(self, payload, strip_auth=False) -> Response:
        body = json.dumps(payload).encode("utf-8")
        request = urllib.request.Request(
            self.endpoint,
            data=body,
            headers=self._build_headers(strip_auth=strip_auth),
            method="POST",
        )
        try:
            with urllib.request.urlopen(
                request, timeout=self.timeout, context=self._ssl_context
            ) as resp:
                text = resp.read().decode("utf-8", errors="replace")
                return Response(resp.status, _parse_json(text), text)
        except urllib.error.HTTPError as exc:
            # An HTTP error status is still a usable GraphQL response.
            text = exc.read().decode("utf-8", errors="replace")
            return Response(exc.code, _parse_json(text), text)
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise TransportError(f"could not reach {self.endpoint}: {exc}") from exc

    def query(self, query, variables=None, strip_auth=False) -> Response:
        payload = {"query": query}
        if variables is not None:
            payload["variables"] = variables
        return self.post(payload, strip_auth=strip_auth)


def _parse_json(text):
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return None
