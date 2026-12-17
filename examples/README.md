# graphql-audit examples

## Offline local demo (no live target)

```bash
python3 examples/run_local_demo.py
```

This starts the two localhost fixture servers from
`tests/fixture_server.py` — a deliberately vulnerable mode
(introspection on, batching on, protected fields answering without
auth, verbose errors) and a hardened mode — scans each, and prints
both reports. Expected shape: the vulnerable fixture produces
findings across the checks; the hardened fixture produces none.
The fixtures are pattern-matching fakes, not real GraphQL servers,
so treat the output as a demonstration of the report format.

## Scanning your own endpoint

Only scan endpoints you own or have explicit permission to test.

```bash
# Basic scan; exit 1 if any HIGH+ finding (default --fail-on high)
python3 -m graphql_audit https://staging.example.com/graphql

# Authenticated scan (the unauthenticated check still strips these)
python3 -m graphql_audit https://staging.example.com/graphql \
  --header "Authorization: Bearer <your-test-token>"

# JSON for tooling, stricter CI gate, saved to a file as well
python3 -m graphql_audit https://staging.example.com/graphql \
  --json --fail-on medium --output report.json
```

Exit codes: `0` gate not tripped, `1` gate tripped, `2` usage error
or endpoint unreachable. See the FAQ in the main README if a scan
reports nothing against an endpoint you expected to flag — the usual
causes are a non-POST transport, a path that is not the GraphQL
endpoint, or limits set higher than the probe sizes
(`--depth`, `--aliases`, `--batch-size`).
