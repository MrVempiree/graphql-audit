# graphql-audit

Rust implementation of [graphql-audit](https://github.com/MrVempiree/graphql-audit):
a zero-dependency CLI that audits a GraphQL endpoint for common security
misconfigurations, with severity, evidence and a concrete fix per finding.
Single binary, no runtime dependencies.

> **Authorised use only.** Only scan endpoints you own or are explicitly
> authorised to test. See [SECURITY.md](SECURITY.md).

## Checks

| Check | Severity | What it probes |
|---|---|---|
| `unauthenticated-protected-field` | High | `me`/`viewer`/`currentUser`/`admin`/`users` returning data with auth headers stripped (values never reproduced) |
| `introspection-enabled` | Medium | Full `__schema` introspection succeeding |
| `query-depth-unlimited` | Medium | Deeply nested query executed with no depth/complexity error |
| `batching-enabled` | Medium | Array of operations executed in one HTTP request |
| `verbose-errors` | Medium | Stack traces / file paths / DB detail in error responses |
| `alias-overloading` | Low | Many aliases of `__typename` executed in one query |
| `field-suggestion-leakage` | Low | Near-miss fields returning "Did you mean …?" suggestions |

## Usage

```bash
cargo build --release
./target/release/graphql-audit http://127.0.0.1:8080/graphql
./target/release/graphql-audit http://staging.example.com/graphql \
  --header "Authorization: Bearer <token>" --json
./target/release/graphql-audit http://staging.example.com/graphql \
  --depth 15 --aliases 100 --batch-size 10 --fail-on medium
```

Exit codes: `0` below `--fail-on` threshold (default high), `1` threshold
met, `2` usage error or endpoint unreachable.

## Demo

*Illustrative example only — shortened output against a deliberately
vulnerable local test fixture, not a scan of any real service:*

```text
$ graphql-audit http://127.0.0.1:8080/graphql
graphql-audit — target: http://127.0.0.1:8080/graphql
Requests: 16
Findings: 7

[High] unauthenticated-protected-field
  Evidence: field(s) ["me", "viewer"] returned data with no auth headers
  Fix: Require authentication and per-object authorisation in resolvers.
...
```

## Limitations

- **HTTPS needs `curl` on PATH.** The zero-dependency binary has no TLS
  stack of its own: `http://` targets use the built-in client, while
  `https://` targets are fetched through the system `curl` subprocess
  (headers/body are passed to curl on stdin, never via argv, so
  credentials stay out of the process list). Without curl, https targets
  fail with a clear error instead of a fake scan.
- Depth/alias checks are hints, not proof of denial of service; a limit
  above the probe size will be missed.
- Unauthenticated check covers a fixed field list; confirm manually
  before reporting. No mutation/auth-flow/subscription testing.

## Tests

```bash
cargo test
```

Offline integration tests run a local fixture GraphQL server
(vulnerable and hardened modes) on localhost. No live third-party calls.

## License

MIT — see [LICENSE](LICENSE). Copyright (c) 2026 Lavish Gangwar.
