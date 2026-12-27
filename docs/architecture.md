# Architecture (Phase 2)

A modular monolith: one Rust binary, `guardchange`, that is both the server (`guardchange server …`) and the client CLI.
No other process is required (ADR-002).

## Components and dependency direction

```
            ┌──────────────── crates/guardchange (binary) ────────────────┐
            │  cli/  (clap, ureq HTTP client, profiles)                  │
            │  server/ (axum HTTP API, auth extraction, error mapping)   │
            └───────────────────────────┬────────────────────────────────┘
                                        │ calls
            ┌───────────────────────────▼──── crates/guardchange-core ────┐
            │ service   — every use case; the only caller of the store   │
            │   ├── policy    — authorize(): the single decision point    │
            │   ├── rotation  — pure state machine (transition table)     │
            │   ├── audit     — event building + HMAC chain verification  │
            │   └── crypto    — keyring, envelope seal/open (no SQL)      │
            │ store     — SQLite (rusqlite), migrations, transactions     │
            │ model     — canonical types, path validation               │
            └────────────────────────────────────────────────────────────┘
```

- `model`, `policy`, `rotation`, `crypto` are pure: no I/O, unit- and property-tested.
- `crypto` knows nothing about SQL; `store` never sees plaintext — it receives sealed bytes.
- `service` owns transactions: an operation, its audit event and its consumer-registry update commit together.

## Data flow: fetching a value

```
client ──TLS──▶ server: bearer token ─▶ service.authenticate (SHA-256 lookup, expiry, disabled?)
        ─▶ policy.authorize(read) ─▶ store: load sealed version (current or explicit)
        ─▶ crypto.open (unwrap DEK with KEK, AEAD-open with AAD = path+version)
        ─▶ one transaction: consumer registry (fetched version) + audit event (no value)
        ─▶ response {path, version, value}; Cache-Control: no-store
```

## Trust boundaries

1. **Network → server.** Bearer tokens; TLS (rustls) required unless bound to loopback.
2. **Server → database file.** The DB holds only sealed values and token digests. Reading it yields nothing usable without
   the master key.
3. **Server → master-key file.** Separate path, `0600`, never in the DB, never logged; backups of the DB do not include it.
4. **Consumer process.** Once a value is delivered, GuardChange cannot protect it; delivery modes (env injection, file
   with `0600`) minimize exposure.

## Storage design

SQLite in WAL mode, `foreign_keys=ON`, schema migrations numbered in `store/migrations.rs` and recorded in `PRAGMA
user_version`. Tables: `secrets`, `versions`, `identities`, `tokens`, `grants`, `consumers`, `rotations`, `audit`.
Integrity: partial unique indexes enforce one `current` version per secret and one open rotation per secret — the
database, not the code, is the last line against races.

## Cryptographic architecture (ADR-003)

```
master key (32 random bytes, file) ──HKDF-SHA256(info="secretflow/kek/v1")──▶ KEK  (key id = first 8 bytes of SHA-256(KEK))
                                   └─HKDF-SHA256(info="secretflow/audit/v1")─▶ audit MAC key
per version: DEK = 32 random bytes
  value_ct = XChaCha20-Poly1305(DEK, nonce₁, value, AAD = "secretflow/v1|value|<path>|<n>")
  dek_ct   = XChaCha20-Poly1305(KEK, nonce₂, DEK,   AAD = "secretflow/v1|dek|<path>|<n>|<key id>")
```

A sealed blob moved to another secret or version fails to open. The key id lets several master keys coexist during a
master-key rotation (re-wrap DEKs only; values are not re-encrypted).

## Deployment topology

Single node: `guardchange server run --listen 127.0.0.1:8200` behind a TLS proxy, or `--tls-cert/--tls-key` directly.
Backups: `guardchange server backup` writes a consistent SQLite copy (values remain sealed); the master key is backed up
separately (see `docs/operations.md`). No HA in 1.x — documented limitation.

## Failure handling

- Every multi-step operation is one SQLite transaction; a crash leaves the previous state.
- Rotation steps are separate transactions with persisted state, so a crash between steps resumes from the recorded state.
- Corrupt sealed data fails closed (`500 integrity_error`, audited), never returns partial plaintext.

## Threat model

See `docs/security/threat-model.md`.
