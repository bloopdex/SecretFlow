# Testing

```bash
cargo test --workspace
```

| Layer | Where | What it proves |
|---|---|---|
| Unit | `crates/guardchange-core/src/*.rs` | path grammar, AEAD binding and tamper detection, key files, token format, HMAC chain, pattern matching, transition table |
| Property | `policy.rs` (proptest) | literal patterns match only themselves; grants are monotonic and never grant other actions |
| State machine | `rotation.rs` | terminal states stay terminal; every step is idempotent; revocation is gated |
| Service integration | `crates/guardchange-core/tests/service.rs` | security invariants on a real SQLite file: no plaintext/token in the DB, WAL, backup, audit or metadata; scoped authorization without an existence oracle; adoption-gated revocation; forced completion records stragglers; cancel restores; idempotency; 8 concurrent rotations admit exactly one; audit tampering (edit, delete, truncation with anchor) and wrong-key detection; token expiry/revocation/disabled identities; grant expiry; expiry warnings; backup/restore with integrity check; master-key rotation (re-wrap, re-chain, refusal on a tampered log); rotation steps surviving a restart; posture findings over a pinned clock; adoption deadline reported and audited once, never revoking; schema 1 → 2 upgrade; staged reads are not adoption; provider rotation (verify failure, resume, promote) through the real binary; agent acknowledges only after a successful reload; two-person approval (self-approval refused, no oracle, expiry, unprotect) and break-glass; approvals covering consumer removal and promoted-rotation cancel, bound to their rotation, re-checking the requester; self-issued token TTL cap, reserved names, id oracles; token rows planted, extended or un-revoked by a database writer are refused, sealed on upgrade, recovered offline; lifecycle seal (ADR-016): faked adoption evidence, a removed consumer, an un-revoked version, a moved rotation, a changed secret state or owner all fail closed, a repeated fetch does not re-seal, each sealed table's own change re-seals, a schema-6 seal is extended only when intact; authorization seal (ADR-012): every sealed table edited and undone, rollback, deleted seal events, planted triggers/views/indexes, a sealed database disguised as 1.0, environment changes, a real-shaped 1.0 upgrade sealed once, operator re-seal never validating planted tokens; revocation cascading to self-issued tokens; token and approval caps; failed-auth floods summarized; audit anchor MAC catches truncate-and-regrow; the anchor file (ADR-015): edits under and after the anchor, a rewritten anchored event, truncation and a consistently rewritten log, in the full and the periodic check; owner-only database, WAL and backups (Unix mode; Windows ACL with a single entry) |
| Fuzzing (`tests/fuzz.rs`, proptest, 2000 cases each) | path grammar, pattern matching semantics, master-key decoding, arbitrary ciphertext never opens, any single bit flip detected, ciphertext bound to path and version |
| Fault injection | a flipped ciphertext bit fails closed (integrity_error, audited, other secrets unaffected, reported by `check`); a non-SQLite database file is refused at open |
| Dashboard | guard test: the UI code never calls `:value` and never writes HTML; e2e: `/ui/` is served with the strict CSP. Rendered in headless Edge at 1440 and 375 px, light and dark, with no console errors or CSP violations (2026-12-27, manual) |
| TypeScript SDK (`sdk/typescript`, CI job `sdk-typescript`) | value, acknowledge, 404/401 error mapping and the plain-HTTP refusal against the real binary |
| End-to-end | `crates/guardchange/tests/e2e.rs` | the real binary: init (stdout is the token alone), serve, CLI over HTTP through the lifecycle, exit codes, `run`, `render`, `access inspect`, audit verify, policy validate, backup/check; owner-only files on every OS; `server verify-backup` checks a backup through a private copy, leaves the backup unchanged and nothing behind, and fails on a wrong key, a tampered and a foreign file; a tampered seal stops `check` and `run`, `server reseal` recovers; a database rolled back behind its anchor file (and regrown past it) is refused by `run`, `check` and `anchor` until an audited `--reset`, a missing anchor is refused, the running server re-anchors, key rotation re-anchors; SIGTERM shuts down cleanly (Unix); server logs contain no value or token |
| Server/client unit | `crates/guardchange/src/{server,client}.rs` | verb parsing, plain HTTP refused off loopback, post-quantum group preferred, no tokens over plain HTTP to remote hosts |
| Known-answer | `crypto.rs` | XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256 against published vectors; `on_disk_formats_are_frozen` pins every derivation, associated-data and key-file format that existing installations depend on (output identical to 1.1.0; ADR-014) |
| Upgrade from releases (`scripts/upgrade-from-release.sh`, CI job `upgrade`) | the published 1.0.0 and 1.1.0 Linux binaries (checksums verified) create an installation; this build opens it in place, values, grants and the audit chain intact; the pre-upgrade backup still opens with the old binary |
| TLS end-to-end | `e2e::native_tls_and_plain_http_refusal` | HTTPS with a private CA, untrusted certificate refused, plain HTTP to the TLS port fails |

CI runs the suite on Linux, Windows and macOS, plus clippy `-D warnings`, cargo-deny, gitleaks and CodeQL.

Operator walkthrough: `scripts/operator-walkthrough.sh` drives the release binary through the 22 lifecycle steps,
failure scenarios and a real 1.0.0 → 1.1 upgrade (record: docs/project/operator-walkthrough.md). It is run by hand,
not in CI. Benchmarks: docs/benchmarks.md.

Not yet: fuzzing of the HTTP/JSON surface, fault injection beyond transaction rollback (disk full, crash between
rotation steps). See docs/roadmap.md.
