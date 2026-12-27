# Threat model

STRIDE over the trust boundaries in `docs/architecture.md`. Each mitigation names the test that enforces it, or is
marked **(planned)**.

## Assets

Secret values · the master key · bearer tokens · grants (who can read what) · the audit trail · the consumer registry
(it is the evidence for revocation decisions).

## Actors

| Actor | Capabilities assumed |
|---|---|
| Unauthenticated network client | can reach the API port |
| Authenticated identity | holds a valid token with some grants |
| Database-file thief | reads (or writes) the SQLite file or a backup, not the key file |
| Host compromise (root) | everything: **out of scope** — a secrets manager on a compromised host cannot protect what it serves |
| Operator mistake | wrong grant, accidental revoke, lost key |

## Threats and mitigations

| # | Threat | Mitigation | Enforced by |
|---|---|---|---|
| T1 | Token theft from the DB | only SHA-256 digests stored; tokens 256-bit random | `store` tests: no token text in DB |
| T1b | A DB-file writer plants or extends a token | token rows carry an HMAC under a master-key-derived key (ADR-005); failing rows refused and reported by `server check` | `a_database_writer_cannot_plant_or_alter_tokens` |
| T2 | Token brute force, or an unauthenticated flood that fills the audit log | 256-bit tokens make guessing infeasible; the first 20 failed authentications a minute are audited one by one, the rest are counted into one `auth.failures_suppressed` event, so failures stop costing durable writes; per-source rate limiting belongs in the reverse proxy | `failed_authentication_floods_*` test |
| T3 | Authorization bypass (path tricks: `..`, `//`, case, encoding) | strict path grammar validated before any lookup; patterns match on segments, not substrings | `model` + `policy` property tests |
| T4 | Existence oracle | unknown and forbidden secrets both return `404` to identities lacking `list` | API test |
| T5 | Privilege escalation via grants | only `admin` may create identities, tokens for others, or grants | API test |
| T6 | Plaintext at rest | envelope encryption; DB never receives plaintext | test scans DB bytes for the value |
| T7 | Ciphertext swapping between secrets/versions | AAD binds path + version + key id | `crypto` test |
| T8 | DB-file thief reads values | needs master key, which is a separate file | design; operations doc |
| T9 | Audit tampering by a DB writer | HMAC chain keyed from master key; `audit verify` | `audit` tests (edit, delete, reorder) |
| T10 | Audit tail truncation | detectable only against an exported anchor (`audit verify --expect-seq --expect-mac`), including truncate-and-regrow | `audit_chain_detects_tampering_and_wrong_keys` |
| T11 | Secret leakage via logs/errors/metadata | values only in the `:value` response; `Debug` of secret types redacted; error messages fixed strings | test: value absent from logs, audit, errors, metadata |
| T12 | Network eavesdropping, including record-now-decrypt-later | native TLS (rustls, aws-lc-rs, X25519MLKEM768 preferred, ADR-009); server refuses plain HTTP off loopback; CLI refuses to send a token over plain HTTP off loopback | `e2e::native_tls_and_plain_http_refusal`, `server`/`client` unit tests |
| T13 | Old credential stays valid after rotation | revocation gated on adoption; fetches of revoked versions audited as failures | rotation tests |
| T13b | Rotation stalls on a missing consumer; old credential lives on unnoticed | adoption deadline → `overdue_rotation` finding and one audited `rotation.deadline_passed` (ADR-010) | `adoption_deadline_*` test |
| T20 | One compromised or mistaken identity revokes a production secret or forces a rotation | protected secrets need a second identity's approval; break-glass limited to admins, reason required, audited before it runs (ADR-011) | `protected_secrets_*` test, e2e |
| T21 | Script injection in the dashboard steals the operator's token | data rendered with textContent only (guard test), CSP without inline code or foreign origins, no framing, token in per-tab session storage | dashboard guard test, e2e CSP check |
| T14 | Concurrent rotations corrupt state | partial unique index: one open rotation per secret; one current version | concurrency test |
| T15 | Replay of a captured request | TLS prevents capture; operations are idempotent or state-checked | — |
| T16 | Backups expose plaintext | backup = SQLite copy of sealed data; key not included | backup test |
| T17 | Lost master key | unrecoverable by design; operations doc requires an offline key backup | documented |
| T19 | Master key possibly copied (staff change, host incident) | `server rotate-master-key`: verifies the audit chain, re-wraps all data keys, re-chains the audit log, atomically | `master_key_rotation_*` tests, e2e |
| T18 | Memory disclosure | DEKs and plaintext buffers zeroized after use (best effort; Rust cannot guarantee no copies) | — |

## Security invariants (tested)

1. Plaintext values never appear in logs, audit events, error bodies, metadata responses or the database file.
2. Tokens never appear in logs, audit events or the database file.
3. Every value fetch requires a valid token and an `allowed` decision from `policy::authorize`.
4. Sealed data opens only with the right key and the right (path, version) binding.
5. Every state-changing operation and every denied access produces exactly one audit event.
6. The audit chain verifies after any sequence of operations and fails after any modification.
7. There is never more than one `current` version or one open rotation per secret.
