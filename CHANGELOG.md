# Changelog

All notable changes are recorded here. The project follows [Semantic Versioning](https://semver.org/); what the
promise covers from 1.0.0 is in [docs/compatibility.md](docs/compatibility.md).

## Unreleased

## 1.10.1 - 2026-12-28

A packaging release: GuardChange is now on crates.io and npm (D9). No code change from 1.10.0 beyond the version
number; no schema change.

- crates.io: `guardchange` (server and CLI: `cargo install guardchange --locked`), `guardchange-client` (the Rust
  client) and `guardchange-core`. `guardchange-core` is the internal library the other two use: it has no stable
  API, and `guardchange` pins its exact version.
- npm: `guardchange-client`, the TypeScript SDK. The registry file is the attested release asset
  `guardchange-client-1.10.1.tgz`, byte for byte, so its `SHA256SUMS` line and attestation verify it.
- The release workflow publishes to both registries after the GitHub release, from an environment only release
  tags can use; a manual run does a registry dry run.

## 1.10.0 - 2026-12-28

The maturity release (evolution milestone M9, ADR-025): build provenance for every release file and the image, an
installable TypeScript SDK, the compatibility contract for every surface added since 1.0, and the fixes from a full
security review. No schema change: a 1.9 binary still opens a 1.10 database. Not a major version: no stable surface
changed incompatibly.

- Build provenance (ADR-025): every release file and the container image get a signed SLSA build provenance
  attestation; verify with `gh attestation verify` (SECURITY.md, *Verifying a release*).
- The TypeScript SDK is now installable: it was published as TypeScript source, which Node refuses to load from
  `node_modules`. Releases attach `guardchange-client-X.Y.Z.tgz` (compiled JavaScript with type declarations).
- **Security** (full review before 1.10, ADR-025; each with a regression test):
  - Audit verification refuses an event whose `detail` is not stored exactly as GuardChange writes it, and the
    upgrade reads its markers through the same parse the MAC covers. Before, a database writer could rewrite a
    1.0.0 database's first event with a duplicate key that SQLite and the MAC read differently, so the upgrade to
    a later 1.x re-sealed planted token rows without checking them. Only databases still at the 1.0.0 schema were
    exposed.
  - An approval is consumed before its operation runs: a failure between the two could leave an executed request
    pending, approvable again later.
  - Self-issued tokens (200) and approval requests (100) are capped per identity per 24 hours: revoked and decided
    rows stay in the sealed state, so the live caps alone did not bound what every write re-seals. **Upgrade note:**
    an identity without system `admin` that issues itself more than 200 tokens a day (tokens an admin issued for it
    count too) now gets `too_many_tokens`; use OIDC exchange (ADR-020) for per-job tokens, which are not capped by
    this and are pruned.
  - The CLI and the Rust client never send a plain-HTTP (loopback) request through a proxy set in `HTTP_PROXY`,
    `HTTPS_PROXY` or `ALL_PROXY`: it carried the token and the value to the proxy in clear.
  - The TypeScript SDK parses the server URL as `fetch` does before its plain-HTTP check: `http:10.0.0.1` or a
    leading space passed it.
  - The server closes a connection whose request head does not arrive within 30 seconds, idle keep-alive time
    included, and answers `408` to a request body that does not arrive within 30 seconds: before, a client that
    sent nothing, or announced a body and never sent it, held its connection forever.
  - A database made to look like schema 6 is refused when its first audit event fails its MAC, instead of having
    its lifecycle rows sealed as they were.
  - On Windows, an offline `server` command restricts the data directory's ACL only when it holds a database: with
    the default `--data-dir .`, it restricted whatever directory it ran in.
- docs/compatibility.md covers every surface added since 1.0 (anchor and witness formats, the OIDC trust file, the
  provider protocol, metrics, the container image, release assets); SECURITY.md states the support policy.

## 1.9.0 - 2026-12-28

Access review and policy simulation (evolution milestone M8). No schema change: a 1.8 binary still opens a 1.9
database. Grant semantics and existing routes are unchanged; each review adds an `access.review` audit event.

- Access review (ADR-024): `guardchange access review [--unused-days N]` (`GET /v1/access:review`) lists every
  identity with its last audited activity and live tokens, and each grant with the last time it allowed an audited
  operation, derived from the verified audit log. Findings: `inactive`, `unused`, `expired`, `token_without_expiry`,
  `disabled_with_grants`, `admin_everywhere`; `unused` only for grants made of `read`, `write` and `revoke`, whose every
  use is audited. Identities with identical grants are listed together. Refused on a
  broken audit chain; each review is recorded as an `access.review` audit event.
- Policy simulation (ADR-024): `guardchange access simulate FILE` (`POST /v1/access:simulate`) shows every decision a
  grants file would change, and the grants to remove and add. It changes nothing.

## 1.8.0 - 2026-12-28

Database credentials rotated without cutting consumers off (evolution milestone M7). No schema change: a 1.7 binary
still opens a 1.8 database. Existing providers and commands behave as before; the provider script is in
`deploy/providers/`.

- PostgreSQL credentials rotated through two alternating login roles, gated by adoption (ADR-023): the old credential
  keeps working until every consumer adopted the new one, then its role's login is turned off.
  `deploy/providers/guardchange-postgres` (bash over `psql`), tested in CI against PostgreSQL 17.
- Providers can compose the new value (`rotation run --value-from-provider`, a `generate` phase) and retire the old
  credential at the target (`rotation complete PATH -- PROVIDER`, a `retire` phase, rerunnable). Existing providers
  are unaffected.
- No lease engine (per-workload dynamic credentials): ADR-023 explains why.

## 1.7.0 - 2026-12-28

Rollback detection anchored outside the host (evolution milestone M6). No schema change: a 1.6 binary still
opens a 1.7 database. Anchor-file installations keep their messages, exit codes and audit details; `server anchor
--json` adds an `anchor` field.

- Audit witness (ADR-022): `--witness-file` / `GUARDCHANGE_WITNESS_FILE`, an alternative to `--anchor-file` on
  `server run`, `anchor`, `check`, `check-config` and `rotate-master-key`. Each anchored audit head is a new object in
  S3-compatible storage. With a bucket policy that denies the server's credential deletes, a database rolled back
  together with its local files is still refused. Against root on the host, who can reconfigure the server, the
  witness keeps the newer entries as proof (operations.md, *Audit witness*). A witness outage while running is logged
  (`witness_unavailable`) and counted (`guardchange_witness_failures_total`), and the server keeps serving. Tested in
  CI against SeaweedFS. New dependency: `rusty-s3` (BSD-2-Clause; request signing only, over the existing HTTP client).
- `guardchange-rotate-credential` also finds and passes `GUARDCHANGE_WITNESS_FILE`.

## 1.6.0 - 2026-12-28

Key protection and failure behaviour (evolution milestone M5). No schema change: a 1.5 binary still opens a 1.6
database. Archives and the image are unchanged in layout; the systemd drop-in and rotation script are in `deploy/systemd/`.

- The master key can be an encrypted systemd credential (TPM2 or host key): `deploy/systemd/master-key-credential.conf`
  for both units, and `deploy/systemd/guardchange-rotate-credential` to rotate it safely (backup, anchor, a checked
  credential, the new key escrowed, earlier credentials kept). Both are tested in CI (ADR-021). No code or format
  change, and no built-in KMS client (ADR-021 says why).
- Fixed: `server backup` killed or out of space midway could leave a truncated copy under its final name, which
  `guardchange-backup.service` retention and sync tools treat as a backup. The copy is now written as `<out>.partial`,
  synced and renamed when complete; the unit also removes old `.partial` files.
- Fixed: the new master key file written by `server rotate-master-key`, and a finished backup, now have their
  directory entry synced (Unix), so a power loss right after cannot undo the file the database depends on.
- A full disk is reported as `disk_full` with a message saying so, instead of an anonymous storage error.
- A server still running when the master key was rotated under it now refuses with `wrong_master_key` ("restart it
  with the current key") instead of `authz_tampered`, which sent operators toward a restore or a re-seal.
- `server rotate-master-key` removes its new key file when writing it fails, not only when the rotation fails.
- Fault-injection tests (M5): hard kills during master-key rotation, backup and concurrent writes; two rotations at
  once; a rotation under a running server; a full disk (CI job `full-disk`). Operations and recovery docs say how to
  tell which key opens the database after an interrupted rotation.

## 1.5.0 - 2026-12-28

Workload identity (evolution milestone M4). Schema 8: the upgrade is automatic, and a 1.4 binary refuses the
upgraded database, so take a `server backup` first.

### Added

- `POST /v1/auth/oidc` and `guardchange token exchange`: a CI job or workload exchanges the identity token its
  platform issued (GitHub Actions, GitLab CI, Kubernetes, any OpenID Connect issuer) for a short-lived token of an
  existing identity, so no long-lived token has to be stored as a CI secret (ADR-020). Issuers and rules come from
  a trust file given to `server run --oidc-trust-file`; `server check-config` validates it. Every rule must
  constrain `sub`; asymmetric algorithms only; keys discovered and cached per issuer, or pinned; a JWT is exchanged
  at most once (`jti`); every exchange and refusal is audited. Tested in CI against real GitHub Actions tokens.

## 1.4.0 - 2026-12-28

Operations (evolution milestone M3). Drop-in upgrade from 1.3: no schema change, and 1.3 still opens the database
if you go back. Run the new binary's `server check-config` with your settings first.

### Added

- `GET /v1/ready` (no authentication): 503 when the database cannot be read or the authorization seal does not
  verify, for load-balancer and orchestrator probes. `GET /v1/metrics`: Prometheus text format for any valid token
  (HTTP responses by status code, a latency histogram, build info), with no label that names a secret or identity
  (ADR-017).
- `server check-config` takes `server run`'s options and checks them without serving or writing: listen address and
  TLS, data directory, master key (readable by others warns), database (schema, key), authorization seal, audit
  anchor, legacy variables. Exit 1 on a failure, 0 on warnings alone (ADR-018).
- `GUARDCHANGE_BEHIND_TLS_PROXY` sets `--behind-tls-proxy` (for containers and unit files); `true` or `false`, anything
  else is a usage error. `--behind-tls-proxy` no longer conflicts with the TLS options (TLS wins).
- Deployment (ADR-019, docs/deployment.md): hardened systemd units with a daily backup timer that verifies each
  backup and applies retention; a distroless, non-root container image published to `ghcr.io/bloopdex/guardchange`;
  both tested in CI (jobs `systemd` and `container`), the image again on the exact build the release pushes.

### Changed

- `server run --anchor-file` writes the anchor at startup and refuses to start when it cannot (a read-only mount,
  a unit without `ReadWritePaths`), instead of logging a stale anchor every 10 seconds.

## 1.3.0 - 2026-12-28

Integrity and recovery (evolution milestone M2). Drop-in upgrade from 1.2 (schema 7; take a backup first, see
docs/operations.md, *Upgrades*).

### Added

- Audit anchor file (ADR-015): `server anchor` records the audit head outside the database; `server run
  --anchor-file` (or `GUARDCHANGE_ANCHOR_FILE`) refuses a database rolled back behind it and keeps it current;
  `server check` and `server rotate-master-key` take it too.
- `server verify-backup` checks a backup file without changing it or the live data. docs/recovery.md: what to do
  after each kind of incident, with the test that exercises each procedure. A deliberate restore is accepted with `server anchor
  --reset --reason`, audited as `system.anchor_reset`.

### Changed

- The authorization seal also covers the lifecycle state: secret state, version states, consumers and their
  adoption evidence, and rotations (ADR-016). A database writer can no longer fake adoption to trigger a revocation
  or un-revoke a version. Schema 7; the upgrade re-seals once if the existing seal verifies.

### Fixed

- The refusal message of `server run` on a broken authorization seal contained a run of spaces.

## 1.2.0 - 2026-12-27

SecretFlow is now **GuardChange** (ADR-014). The name collided with Ant Group's SecretFlow framework and blocked
publishing to crates.io. This release is a drop-in upgrade from 1.1.

### Changed

- Binary, CLI, crates (`guardchange`, `guardchange-core`, `guardchange-client`), the npm package
  (`guardchange-client`), dashboard, docs and archive names.
- Environment variables are now `GUARDCHANGE_*`.
- New installations use `guardchange.db` and `<config>/guardchange/config.json`.
- The repository moved to `github.com/bloopdex/guardchange` (old links redirect).

### Compatibility

- `SECRETFLOW_*` variables are honoured when the `GUARDCHANGE_*` ones are unset.
- An existing `secretflow.db` and profile keep being used.
- Archives also contain a `secretflow` binary.
- Providers still receive `SECRETFLOW_PATH` and `SECRETFLOW_VERSION`.
- Unchanged: database schema, key files, token format, crypto domain strings and the `/v1` API.

## 1.1.0 - 2026-12-27

Security and stabilization release. Compatible with 1.0: a 1.0 database is migrated in place to schema 6 and sealed
once. 1.0.x binaries refuse an upgraded database; to downgrade, restore a pre-upgrade backup. Upgrade steps:
docs/operations.md (Upgrades).

### Security

- The authorization state (identities, grants, tokens, approvals, each secret's environment and protected flag) is
  sealed with one HMAC bound to the audit chain (ADR-012). Previously a writer of the database file holding any valid
  token could widen its grants or undo a revocation. Changes made outside SecretFlow now fail closed
  (`authz_tampered`); `server run` refuses to start, `server check` reports it.
- The schema must match a freshly migrated database before any write; `PRAGMA trusted_schema=OFF`. A planted trigger
  or view can no longer run inside the server's transactions.
- Windows: the data directory, database and its `-wal`/`-shm`, master key, backups, CLI profile and rendered files
  are owner-only (one full-control ACL entry, owner set), created exclusively and restricted before any content is
  written (ADR-013). 1.0 left them with the inherited ACL.
- Revoking a token revokes the tokens it issued for its own identity.
- At most 50 live self-issued tokens per non-admin identity (`too_many_tokens`) and 20 pending approval requests per
  requester (`too_many_approvals`).
- TypeScript SDK: trailing slashes are trimmed in linear time (CodeQL js/polynomial-redos).

### Added

- `secretflow server reseal --reason`: audited operator recovery after reviewing a broken seal.
- Graceful shutdown on SIGTERM (Unix), as on SIGINT.

### Fixed

- `server init` and `server issue-token` printed an empty line before the token on stdout, so
  `TOKEN=$(secretflow server init ...)` captured a broken token.

## 1.0.0 - 2026-12-27

First release. Self-hosted secrets lifecycle management with a consumer registry and adoption-gated rotation:
encrypted, versioned storage; rotation that revokes the old version only when every registered consumer has adopted
the new one; delivery by API, CLI, environment, files, agent and SDKs; deny-by-default access with expiring grants;
two-person approval and break-glass; a tamper-evident audit log; a read-mostly web dashboard. Schema 5.

### Added

- Phase 0–2 records: research and feasibility (`docs/research/phase-0-research.md`), product and domain design
  (`docs/design.md`), architecture (`docs/architecture.md`), threat model, ADR-001 to ADR-008.
- Core: canonical model; envelope encryption (XChaCha20-Poly1305, HKDF-SHA256, per-version data keys, external master
  key); deny-by-default policy engine with explainable decisions; rotation state machine with adoption-gated
  revocation; consumer registry (fetch and acknowledgement evidence); HMAC-chained audit log; SQLite store with
  migrations and invariant-enforcing indexes.
- HTTP API v1 (`docs/api.md`) and the `secretflow` CLI (`docs/cli.md`): secrets, versions, rotation, consumers,
  identities, tokens, grants, access inspection, audit list/verify, environment injection (`run`), file delivery
  (`render`), offline policy validation, shell completions, profiles, JSON output, documented exit codes.
- Operations: `server init`, `server run`, `server backup`, `server check` (opens every version, verifies the audit chain).
- Native TLS: `server run --tls-cert/--tls-key` (rustls + aws-lc-rs, X25519MLKEM768 preferred; ADR-009); CLI
  `--ca-cert`; the CLI refuses to send tokens over plain HTTP to non-loopback hosts.
- Known-answer tests for XChaCha20-Poly1305 (draft-irtf-cfrg-xchacha A.3.1), HKDF-SHA256 (RFC 5869) and HMAC-SHA256
  (RFC 4231), so crypto dependency upgrades are checked against published vectors.
- `server rotate-master-key`: verifies the audit chain, re-wraps every data key and re-chains the audit log under a new
  master key in one transaction; refuses on a broken chain; removes the unused new key file on failure.
- `status` posture findings: secrets not rotated for 90 days, rotations open for 7 days, consumers silent for 30 days
  or never fetched. Scoped to secrets the caller can list; never carries values.
- Adoption deadlines (`--adopt-within-days`, ADR-010): past the deadline a rotation is an `overdue_rotation` finding
  and the server records one `rotation.deadline_passed` audit event. Nothing is revoked automatically.
  Schema 2 (in-place upgrade).
- `rotation run PATH -- PROVIDER...`: provider plug-in rotation. Stages a generated value, runs `PROVIDER apply` and
  `PROVIDER verify` with the value on stdin, then promotes. A failure leaves the version staged; rerunning resumes
  with the same value. Never cancels on its own.
- Reading a staged version no longer registers the reader as a consumer (it is not adoption).
- Benchmarks (`examples/bench.rs`, docs/benchmarks.md): ~3 µs per seal/open, ~1,000 audited fetches/s (fsync-bound by
  design), ~3 ms per full rotation, ~40 ms startup.
- Property-based fuzzing of parsers and decryption, and storage fault injection.
- Dashboard at `/ui/`, compiled into the binary: overview with posture findings and audit-chain status, secrets,
  secret detail (versions, consumers and their adoption evidence, rotation), rotations, approvals with approve/reject,
  access, audit. Never requests values; CSP `default-src 'none'`, scripts and styles from self only, no framing.
- SDKs: `secretflow-client` (Rust; the CLI now uses it) and a dependency-free TypeScript client (`sdk/typescript`),
  each with `value`, `acknowledge` and typed errors carrying the server's stable codes.
- Protected secrets and two-person approval (ADR-011): `secret protect`, `approval request|list|approve|reject`;
  revoke, forced completion and unprotect need another identity's approval. Admin break-glass (`--break-glass`) with
  a mandatory reason, audited as `approval.bypassed`. Schema 3 (in-place upgrade).
- `secretflow agent`: keeps files in sync with secrets, runs a reload command, and acknowledges a version only after
  the reload succeeds. `--once` for cron/timers.
- Dependencies: RustCrypto chacha20poly1305 0.11, hkdf 0.13, hmac 0.13, sha2 0.11; getrandom 0.4; base64 0.23. The
  known-answer tests pass unchanged, so stored data and audit chains stay readable.
- Tests for rotation steps surviving a restart between them (stage, retry with the idempotency key, promote, complete).

### Security hardening (Phase 8 review, before release)

- Protected secrets: removing a consumer and cancelling a promoted rotation now need approval or break-glass; both
  were ways around the forced-completion rule. Rotation approvals are bound to their rotation, and approving re-checks
  the requester's access (`approval_stale`). Schema 4 (in-place upgrade).
- A self-issued token cannot outlive the token that issues it; token TTLs are overflow-checked.
- `HTTP://` (any case) counts as plain HTTP for the SDKs' token-over-HTTP refusal.
- The dashboard checks secret paths in links, so a crafted `#/secret/a%3Avalue` cannot turn into a value read.
- `Debug` output of new values, created tokens and CLI profiles is redacted.
- Token rows carry an HMAC under a master-key-derived key, so a database-file writer cannot plant a token or extend,
  re-assign or un-revoke one; `server check` reports failing rows. Existing tokens are sealed on upgrade (schema 5).
  `server issue-token` issues a recovery token offline with the master key.
- Failed authentications beyond 20 a minute are counted into one `auth.failures_suppressed` audit event instead of
  one durable write each.
- On Unix the database (and its WAL), backups and a new data directory are owner-only (0600/0700).
- `audit verify --expect-mac` checks the anchor's MAC too, so a tail truncated and regrown past the anchor is caught.
- Identity names `system` and `anonymous` are reserved (they are audit actors).
- Approving an approval on a secret you cannot see, and revoking another identity's token without admin, answer
  `not_found` like a missing id.
- CI: fmt, clippy, tests on Linux/Windows/macOS, cargo-deny, gitleaks, CodeQL; tag-driven release workflow.
