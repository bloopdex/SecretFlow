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
| T1b | A DB-file writer plants or extends a token | token rows carry an HMAC under a master-key-derived key (ADR-005); failing rows refused and reported by `server check`; a re-seal does not make them valid | `a_database_writer_cannot_change_authorization`, `an_operator_reseal_does_not_legitimize_planted_tokens` |
| T1c | A DB-file writer widens grants, re-enables an identity, unprotects or re-scopes a secret, plants an approval, rolls authorization rows back, or changes lifecycle state: fakes adoption evidence, removes a consumer, un-revokes a version, moves a rotation (ADR-016) | one HMAC over all authorization rows, bound to the audit chain; checked before every write and at authentication when another connection wrote; fail closed with `authz_tampered`; a rollback that keeps the chain and seal of an older copy is caught by the audit anchor (T10, ADR-015) | `a_database_writer_cannot_change_authorization`, `a_secret_environment_is_part_of_the_seal`, `a_sealed_database_cannot_be_passed_off_as_a_1_0_upgrade`, `a_database_writer_cannot_change_lifecycle_state`, `every_sealed_table_is_resealed_by_its_own_change`, `a_schema_6_seal_is_extended_only_when_intact` |
| T1d | A DB-file writer plants a trigger, view or index that acts inside the server's transactions | the schema must equal a freshly migrated one before any write; `trusted_schema=OFF`; re-seal refused | `a_planted_trigger_or_view_is_refused_before_it_can_run` |
| T1e | Another local account reads or writes GuardChange files | owner-only files: 0600/0700 on Unix; on Windows a single full-control ACL entry and owner, set before content exists (ADR-013) | `store` ACL tests, `e2e` owner-only checks on Linux, macOS and Windows CI |
| T2 | Token brute force, or an unauthenticated flood that fills the audit log | 256-bit tokens make guessing infeasible; the first 20 failed authentications a minute are audited one by one, the rest are counted into one `auth.failures_suppressed` event, so failures stop costing durable writes; per-source rate limiting belongs in the reverse proxy | `failed_authentication_floods_*` test |
| T3 | Authorization bypass (path tricks: `..`, `//`, case, encoding) | strict path grammar validated before any lookup; patterns match on segments, not substrings | `model` + `policy` property tests |
| T4 | Existence oracle | unknown and forbidden secrets both return `404` to identities lacking `list`; approval and token ids answer like missing ones | `authorization_is_scoped_and_hides_existence`, `tokens_cannot_outlive_*` |
| T5 | Privilege escalation via grants or tokens | only `admin` may create identities, tokens for others, or grants; a self-issued token cannot outlive its issuer, and revoking a token revokes the tokens it issued for itself; approvals re-check the requester | `authorization_is_scoped_and_hides_existence`, `tokens_cannot_outlive_*`, `revoking_a_token_revokes_the_tokens_it_issued_for_itself`, `approvals_cover_*` |
| T6 | Plaintext at rest | envelope encryption; DB never receives plaintext | test scans DB bytes for the value |
| T7 | Ciphertext swapping between secrets/versions | AAD binds path + version + key id | `crypto` test |
| T8 | DB-file thief reads values | needs master key, which is a separate file | design; operations doc |
| T9 | Audit tampering by a DB writer | HMAC chain keyed from master key; `audit verify` | `audit` tests (edit, delete, reorder) |
| T10 | Audit tail truncation, and a whole database rolled back to an older consistent copy (a backup, a snapshot) | anchor file outside the database (ADR-015): startup, `server check` and master-key rotation refuse a database that does not extend it, including truncated-and-regrown logs; the running server re-anchors every 10 s and at shutdown and never over a head that does not extend the anchor; a missing configured file is refused; accepting a restore is audited. Exported heads (`audit verify --expect-seq --expect-mac`) as before. Residual: the 10 s window, and an attacker who can also rewrite the anchor file | `audit_chain_detects_tampering_and_wrong_keys`, `an_anchor_detects_rollback_truncation_and_rewrites`, `e2e::a_database_rolled_back_behind_its_anchor_is_refused` |
| T11 | Secret leakage via logs/errors/metadata | values only in the `:value` response; `Debug` of secret types redacted; error messages fixed strings | test: value absent from logs, audit, errors, metadata |
| T12 | Network eavesdropping, including record-now-decrypt-later | native TLS (rustls, aws-lc-rs, X25519MLKEM768 preferred, ADR-009); server refuses plain HTTP off loopback; CLI refuses to send a token over plain HTTP off loopback | `e2e::native_tls_and_plain_http_refusal`, `server`/`client` unit tests |
| T13 | Old credential stays valid after rotation | revocation gated on adoption; fetches of revoked versions audited as failures | `revocation_waits_for_every_consumer_to_adopt`, `forced_completion_*` |
| T13b | Rotation stalls on a missing consumer; old credential lives on unnoticed | adoption deadline → `overdue_rotation` finding and one audited `rotation.deadline_passed` (ADR-010) | `adoption_deadline_*` test |
| T20 | One compromised or mistaken identity revokes a production secret, forces, cancels or strands a rotation | protected secrets need a second identity's approval (revoke, forced completion, cancelling a promoted rotation, removing a consumer, unprotect), bound to the rotation it was asked for; break-glass limited to admins, reason required, audited before it runs (ADR-011) | `protected_secrets_*`, `approvals_cover_*`, e2e |
| T21 | Script injection in the dashboard steals the operator's token | data rendered with textContent only (guard test), CSP without inline code or foreign origins, no framing, token in per-tab session storage | dashboard guard test, e2e CSP check |
| T14 | Concurrent rotations corrupt state | partial unique index: one open rotation per secret; one current version | concurrency test |
| T15 | Replay of a captured request | TLS prevents capture; operations are idempotent or state-checked | — |
| T16 | Backups expose plaintext | backup = SQLite copy of sealed data; key not included; owner-only file (Unix mode, Windows ACL) | `emergency_revocation_and_backup_restore` |
| T25 | A workload token (JWT) is forged, replayed, issued for another audience or repository, or mapped too widely (ADR-020) | trusted issuers only from the operator's trust file; asymmetric algorithms from an allow-list, the key by `kid` from the issuer's own key set (never a key the token names); `iss`, `aud`, `exp`, `nbf`, `iat` and a 24 h lifetime bound checked; every rule must constrain `sub`, and unknown trust-file fields are refused; `jti` recorded in the issuing transaction, so a second exchange is refused; replay records kept until `exp` plus the verifier's leeway; exchanged tokens are short-lived (at most 12 h) ordinary tokens of an existing, non-admin identity; the CLI never sends a JWT over plain HTTP off loopback. Residual: a database writer who deletes a replay record can replay a captured JWT until it expires (minutes for GitHub) | `oidc::tests`, `oidc_exchange_issues_once_and_prunes_what_expired`, `e2e::oidc_tokens_are_exchanged_once_for_the_mapped_identity`, CI `oidc` job against GitHub Actions |
| T26 | The exchange endpoint is used to flood the audit log or make the server fetch keys repeatedly | refusals and replays share the per-minute failed-authentication budget (T2); keys are cached for an hour and refetched for an unknown `kid` at most once a minute per issuer, with a 10 s timeout, no redirects and a 1 MiB limit, never under a lock; a request that needs keys during a fetch waits for it at most 5 s, so a flood ties up threads only for that long; cached keys expire after 24 h even when the issuer is unreachable; JWTs over 16 KiB are refused unread | `keys_are_discovered_and_unknown_ids_do_not_refetch` |
| T27 | A copy of the host's files (a backup of `/etc`, a disk image, a lost disk) reveals the master key | optionally, the key is a systemd credential encrypted with the TPM2 and/or the host key and decrypted only into the unit's private, memory-backed credentials directory at start; the plain file is deleted; rotation (a shipped script that stops on any failure, verifies the new credential and escrows the new key) keeps the plain keys only under `/run` (ADR-021). Residual: root on the running host can decrypt it; with the host key alone (no TPM2), a copy of the whole root file system includes the host key and therefore the credential; a TPM2 credential bound to no boot measurements (the default of newer systemd) is unsealed by whoever can boot the stolen machine, and one bound to PCR 7 (the default of older ones) stops decrypting after a Secure Boot or firmware change, recoverable only from the escrowed key; until the first rotation after setup, the old plain key survives in free blocks and earlier backups of `/etc`; `/run` is swappable unless swap is encrypted | CI `systemd` job (start, read, backup, `systemd-run` check and the rotation script with the plain key removed; escrow matches; the old credential refused) |
| T28 | A crash, hard kill or full disk midway leaves a half-done state: a truncated backup taken for a good one, a database that neither key opens, a write acknowledged but lost | every change is one SQLite transaction (WAL, synchronous commits); master-key rotation writes and syncs the new key file and its directory entry before the transaction, and removes it if the transaction fails; backups are written as `.partial`, synced and renamed; offline writers are serialized by SQLite locks and each transaction re-verifies the seal, so a second rotation or a server holding the old key fails closed; a full disk is refused as `disk_full` and nothing is written. Residual: a starved offline command is refused as `busy` after 5 s and must be retried | `faults::*` (kills at spread-out moments, concurrency), CI `full-disk` |
| T24 | An unsafe configuration goes unnoticed (key readable by others, no anchor, plain HTTP behind a proxy, wrong key before an upgrade) | `server check-config`: read-only preflight; failures exit 1, unsafe settings are reported as warnings (ADR-018) | `check_config_reports_problems_without_changing_anything`, `preflight_reports_without_changing_the_database` |
| T23 | Metrics publish the inventory or help tune a flood | `/v1/metrics` needs a token; process counters only, labels limited to the status code and the build version, values never derived from request data (ADR-017) | `metrics::tests`, `full_lifecycle_over_http` |
| T22 | A damaged or tampered backup is restored, or a backup turns out unusable when needed | `server verify-backup` checks a backup (versions, chain, token MACs, seal) through a private copy, without changing it; docs/recovery.md | `e2e::a_backup_is_verified_without_being_changed` |
| T17 | Lost master key | unrecoverable by design; operations doc requires an offline key backup | documented |
| T19 | Master key possibly copied (staff change, host incident) | `server rotate-master-key`: verifies the audit chain, re-wraps all data keys, re-seals token rows, re-chains the audit log, atomically | `master_key_rotation_*` tests, e2e |
| T18 | Memory disclosure | DEKs and plaintext buffers zeroized after use (best effort; Rust cannot guarantee no copies) | — |

## Security invariants (tested)

1. Plaintext values never appear in logs, audit events, error bodies, metadata responses or the database file.
2. Tokens never appear in logs, audit events or the database file.
3. Every value fetch requires a valid token and an `allowed` decision from `policy::authorize`.
4. Sealed data opens only with the right key and the right (path, version) binding.
5. Every state-changing operation and every denied access by an authenticated identity produces exactly one audit
   event. Failed authentications are audited one by one up to 20 a minute, then summarized. Requests rejected before
   they reach the service (no `Authorization` header, malformed body) appear in the access log only.
6. The audit chain verifies after any sequence of operations and fails after any modification.
7. There is never more than one `current` version or one open rotation per secret.
