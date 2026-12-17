"""Offline demo: scan the bundled vulnerable vs hardened fixture servers.

Run from the project root:

    python3 examples/run_local_demo.py

Both servers are the localhost test fixtures from tests/fixture_server.py
(pattern-matching fakes, not real GraphQL implementations). No live
third-party endpoint is contacted.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from graphql_audit.client import GraphQLClient
from graphql_audit.report import render_text
from graphql_audit.scanner import run_scan
from tests.fixture_server import make_server


def main() -> int:
    for mode in ("vulnerable", "hardened"):
        server, url = make_server(mode)
        try:
            result = run_scan(GraphQLClient(url))
        finally:
            server.shutdown()
        print(f"===== {mode} fixture ({url}) =====")
        print(render_text(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
