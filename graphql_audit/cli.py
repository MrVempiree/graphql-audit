"""Command-line entry point.

Exit codes: 0 = scan ran and --fail-on threshold not met,
1 = threshold met (CI gate), 2 = usage error or endpoint unreachable.
"""
from __future__ import annotations

import argparse
import sys

from . import __version__
from .client import GraphQLClient, TransportError
from .config import ScanConfig
from .report import render_json, render_text, should_fail
from .scanner import run_scan


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="graphql-audit",
        description=(
            "GraphQL security scanner: introspection, depth/complexity, "
            "batching, field-suggestion leakage, unauthenticated access "
            "and verbose errors. Authorised use only."
        ),
    )
    parser.add_argument("url", help="GraphQL endpoint URL, e.g. https://example.com/graphql")
    parser.add_argument("--json", action="store_true", help="emit JSON instead of a terminal report")
    parser.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "info", "never"],
        default="high",
        help="exit 1 if a finding at or above this severity exists (default: high)",
    )
    parser.add_argument(
        "--header",
        action="append",
        default=[],
        metavar="'Name: Value'",
        help="extra header to send, repeatable (e.g. 'Authorization: Bearer ...')",
    )
    parser.add_argument("--timeout", type=float, default=10.0, help="per-request timeout in seconds")
    parser.add_argument("--depth", type=int, default=12, help="nesting depth for the depth probe")
    parser.add_argument("--aliases", type=int, default=50, help="alias count for the alias probe")
    parser.add_argument("--batch-size", type=int, default=5, help="operations in the batching probe")
    parser.add_argument("--insecure", action="store_true", help="skip TLS certificate verification")
    parser.add_argument("--output", metavar="FILE", help="also write the report to FILE")
    parser.add_argument("--version", action="version", version=f"graphql-audit {__version__}")
    return parser


def _parse_headers(raw_headers, parser) -> dict:
    headers = {}
    for raw in raw_headers:
        if ":" not in raw:
            parser.error(f"--header must look like 'Name: Value', got: {raw!r}")
        name, value = raw.split(":", 1)
        headers[name.strip()] = value.strip()
    return headers


def main(argv=None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    headers = _parse_headers(args.header, parser)
    client = GraphQLClient(
        args.url, headers=headers, timeout=args.timeout, insecure=args.insecure
    )
    config = ScanConfig(
        depth=args.depth, alias_count=args.aliases, batch_size=args.batch_size
    )
    try:
        result = run_scan(client, config)
    except TransportError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    rendered = render_json(result) if args.json else render_text(result)
    sys.stdout.write(rendered)
    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            handle.write(rendered)
    return 1 if should_fail(result, args.fail_on) else 0


if __name__ == "__main__":
    raise SystemExit(main())
