# graphql-audit

> **Badges:** placeholder only — CI/license badges will be added once
> this repository is published and CI has actually run; no badge or CI
> status is claimed yet. License: MIT (see [LICENSE](LICENSE)).
> Python 3.10+, zero runtime dependencies (standard library only).

A lightweight, **stdlib-only** Python CLI that audits a GraphQL endpoint for
common security misconfigurations: introspection left enabled, missing query
depth/complexity limits, operation batching, field-suggestion leakage,
unauthenticated access to protected-looking fields, and verbose error
responses.

Test, verify, report: every finding comes with a severity, the evidence that
triggered it, and a concrete fix. No runtime dependencies — HTTP is plain
`urllib`.

> **Authorised use only.** Only scan endpoints you own or are explicitly
> authorised to test (your own staging environment, or a target in scope of a
> bug-bounty program). See [SECURITY.md](SECURITY.md).

## Features

- Full `__schema` introspection probe
- Query-depth probe (deeply nested `__type`/`fields`/`type`) and
  alias-overloading probe as complexity-limit hints
- Operation-batching check (array of operations in one HTTP request)
- Field-suggestion leakage check ("Did you mean …?" errors that enumerate
  the schema even with introspection off)
- Unauthenticated-access check for protected-looking fields (`me`, `viewer`,
  `currentUser`, `admin`, `users`) — auth headers are deliberately stripped
  for this probe, and returned values are never reproduced in the report
- Verbose-error check (stack traces, server file paths, database error
  detail in error responses)
- Terminal report with severity + evidence + fix per finding, `--json`
  output mode, and a `--fail-on` exit-code gate for CI
- Zero runtime dependencies; Python 3.10+

## Setup

```bash
git clone <this-repo>
cd graphql-audit
python3 -m graphql_audit --help     # run straight from the source tree
# or install the console script:
pip install .
graphql-audit --help
```

## Usage

```bash
# Basic scan (exit 1 if any HIGH+ finding — the default --fail-on)
graphql-audit https://staging.example.com/graphql

# Authenticated scan (the unauthenticated check still strips these headers)
graphql-audit https://staging.example.com/graphql \
  --header "Authorization: Bearer <token>"

# JSON output for tooling, saved to a file as well
graphql-audit https://staging.example.com/graphql --json --output report.json

# CI gate: fail on medium or above
graphql-audit https://staging.example.com/graphql --fail-on medium

# Tune the probes
graphql-audit https://staging.example.com/graphql \
  --depth 15 --aliases 100 --batch-size 10 --timeout 5
```

Exit codes: `0` = threshold not met, `1` = `--fail-on` threshold met,
`2` = usage error or endpoint unreachable.

## Checks

| Check ID | Severity | What it probes |
|---|---|---|
| `unauthenticated-protected-field` | High | `me`/`viewer`/`currentUser`/`admin`/`users` returning data with no auth headers sent |
| `introspection-enabled` | Medium | Full `__schema` introspection query succeeding |
| `query-depth-unlimited` | Medium | A query nested `--depth` levels (default 12) being executed with no depth/complexity error |
| `batching-enabled` | Medium | An array of `--batch-size` operations (default 5) executed in one HTTP request |
| `verbose-errors` | Medium | Stack traces / file paths / DB error detail in an error response |
| `alias-overloading` | Low | `--aliases` aliases (default 50) of `__typename` executed in one query |
| `field-suggestion-leakage` | Low | Near-miss field names returning "Did you mean …?" suggestions |

## Demo

*Illustrative example only — a shortened transcript against a deliberately
vulnerable local test fixture, not a scan of any real service:*

```text
$ graphql-audit http://127.0.0.1:8080/graphql
graphql-audit report
Target: http://127.0.0.1:8080/graphql

[HIGH] Protected-looking fields accessible without authentication
  Check:    unauthenticated-protected-field
  Evidence: Sent with no Authorization/Cookie/API-key headers, the
            following field(s) returned data: me (...); viewer (...); ...
  Fix:      Require authentication (and per-object authorisation) in the
            resolvers for account/admin fields; ...

[MEDIUM] GraphQL introspection is enabled
  Check:    introspection-enabled
  Evidence: Full __schema introspection query succeeded (HTTP 200);
            4 types disclosed, e.g. Query, Mutation, User, String.
  Fix:      Disable introspection in production (or restrict it to
            authenticated admin users). ...

... (batching, depth, verbose-error, alias and suggestion findings omitted)

Summary: 7 finding(s) — critical 0, high 1, medium 4, low 2, info 0
$ echo $?
1
```

## Tests

The test suite uses a local fixture GraphQL server (`tests/fixture_server.py`,
built on `http.server`) with configurable vulnerable vs hardened modes.
No test makes a live third-party call.

```bash
python3 -m unittest discover -s tests -t . -v
```

45 tests, all offline (localhost fixture server plus
unit tests for malformed responses and partial probe results).

## Examples

[examples/](examples/README.md) includes an offline demo that scans
the bundled vulnerable vs hardened localhost fixture servers
(`python3 examples/run_local_demo.py`) — no live target needed to see
the report format — plus commands for scanning your own endpoint.

## FAQ / troubleshooting

- **Exit 2 / endpoint unreachable** — the preflight `__typename` query
  could not reach the endpoint. Check the URL is the GraphQL endpoint
  itself (not the site root), that it accepts POSTed JSON, and raise
  `--timeout` for slow staging environments.
- **No findings, but introspection is on** — some servers require a
  header or a specific path for introspection, or sit behind a WAF
  that blocks `__schema`. Try `--header` with your test credentials;
  the unauthenticated check still strips auth headers itself.
- **Depth/alias probes find nothing** — a limit set higher than the
  probe size is invisible to this tool. Raise `--depth` / `--aliases`
  / `--batch-size` to probe further, and remember an accepted probe
  is a hint, not proof of denial of service.
- **A protected field is flagged but is public by design** — the
  check covers a fixed field list and flags data returned without
  auth for manual review; verify what the field actually exposes
  before treating it as a vulnerability.
- **TLS errors against staging** — `--insecure` skips certificate
  verification for that run; prefer fixing the staging certificate.

## How it compares

GraphQL IDEs and schema explorers show what an endpoint exposes to
*you*; they do not systematically probe depth, aliasing, batching, or
unauthenticated access. Full API security platforms cover far more
surface (auth flows, BOLA/IDOR, fuzzing) with correspondingly more
setup. graphql-audit is the small middle: seven focused probes,
stdlib-only, CI-gateable, with findings labelled as leads to verify.

## Limitations

Honest limits — treat findings as leads to verify, not proof:

- **Depth/alias checks are hints.** An accepted deep or aliased query shows
  no limit was hit at that size; it does not prove a denial of service is
  possible, and a limit set higher than the probe size will be missed.
  Conversely, if introspection is disabled the depth probe cannot run, so a
  missing depth limit can go unreported.
- **Unauthenticated check covers a fixed field list** (`me`, `viewer`,
  `currentUser`, `admin`, `users`) selected as objects (`{ field { __typename } }`).
  Fields with other names, scalar/list shapes, or required arguments are not
  covered, and a field returning public data by design will be flagged for
  manual review. It does not test per-object authorisation (BOLA/IDOR).
- **Suggestion check** tries a few near-miss names; a schema whose fields
  don't resemble them may leak suggestions this tool never triggers.
- **No mutation testing, no auth-flow testing, no persisted-query or
  WebSocket/subscription checks.** GET-based GraphQL endpoints and
  non-JSON transports are not supported; the endpoint is assumed to accept
  POSTed JSON.
- Severity ratings are defaults for triage — real impact depends on what
  data the endpoint exposes.

## Authorised use

This tool sends probing queries, including unauthenticated requests and
batched operations. Run it only against systems you own or have explicit
permission to test. The author is not responsible for misuse.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
