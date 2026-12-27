# Testing

```bash
cargo test --workspace
```

| Layer | Where | What it proves |
|---|---|---|
| Unit | `crates/secretflow-core/src/*.rs` | path grammar, AEAD binding and tamper detection, key files, token format, HMAC chain, pattern matching, transition table |
| Property | `policy.rs` (proptest) | literal patterns match only themselves; grants are monotonic and never grant other actions |
| State machine | `rotation.rs` | terminal states stay terminal; every step is idempotent; revocation is gated |
| Service integration | `crates/secretflow-core/tests/service.rs` | security invariants on a real SQLite file: no plaintext/token in the DB, WAL, backup, audit or metadata; scoped authorization without an existence oracle; adoption-gated revocation; forced completion records stragglers; cancel restores; idempotency; 8 concurrent rotations admit exactly one; audit tampering (edit, delete, truncation with anchor) and wrong-key detection; token expiry/revocation/disabled identities; grant expiry; expiry warnings; backup/restore with integrity check |
| End-to-end | `crates/secretflow/tests/e2e.rs` | the real binary: init, serve, CLI over HTTP through the lifecycle, exit codes, `run`, `render`, `access inspect`, audit verify, policy validate, backup/check; server logs contain no value or token |
| Server unit | `crates/secretflow/src/server.rs` | verb parsing, plain HTTP refused off loopback |

CI runs the suite on Linux, Windows and macOS, plus clippy `-D warnings`, cargo-deny, gitleaks and CodeQL.

Not yet: fuzzing of the HTTP/JSON surface, fault injection (disk full, crash between rotation steps beyond transaction
rollback), performance benchmarks. See docs/roadmap.md.
