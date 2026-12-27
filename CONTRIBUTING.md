# Contributing

## Development

Requirements: Rust stable (see `rust-toolchain.toml`; MSRV 1.89). No other services: tests use SQLite files in temporary
directories.

```bash
cargo build
cargo test --workspace          # unit, property, service integration and end-to-end (real binary over HTTP)
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo deny check                # advisories, licenses, sources (install: cargo install cargo-deny)
```

## Layout

| Path | Contents |
|---|---|
| `crates/guardchange-core` | model, crypto, policy, rotation, audit, store, service — all rules live here |
| `crates/guardchange` | the binary: HTTP server (`server.rs`), CLI (`main.rs`), client and profiles (`client.rs`) |
| `docs/` | design, architecture, ADRs, threat model, API and CLI references, operations |

Dependencies point inward: the binary depends on the core; the core never depends on HTTP or the CLI.

## Rules

- Security-relevant behaviour gets a test that would fail without the fix. Never weaken a test to make CI pass.
- Never put a secret value, token or key in a log line, audit detail, error message or `Debug` output. Types that hold
  them implement a redacting `Debug`.
- Test data is fake. Never commit real credentials, keys, `master.key` files or databases (`.gitignore` covers the
  defaults).
- New storage changes are new migrations (`store.rs`, `MIGRATIONS`); released migrations are never edited.
- Significant decisions get an ADR in `docs/adr/` (Context, Decision, Why, Trade-offs, Alternatives, Revisit when).
- Update `CHANGELOG.md` under "Unreleased".

## Commits

Descriptive messages: what changed and why. One coherent, validated change per commit.
