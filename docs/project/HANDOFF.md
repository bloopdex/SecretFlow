# GuardChange: completion handoff

> Superseded on 2026-12-28 by [EVOLUTION_HANDOFF.md](../../EVOLUTION_HANDOFF.md) (1.10.0, end of the evolution
> programme). Kept as the record of the post-1.0 phase; its open decisions were settled there.

The permanent engineering handoff, written at the end of the post-1.0 security and stabilization phase
(2026-12-27). The lifecycle is BloopLab SOT §15. Evidence is in POST_1_0_STATUS.md, the plan in
POST_1_0_ROADMAP.md, and the starting state in POST_1_0_AUDIT.md.

## Status

- **Version:** 1.1.0 (security and stabilization), released 2026-12-27: annotated tag `v1.1.0` on `8759019`, release
  run 52154876886, https://github.com/bloopdex/guardchange/releases/tag/v1.1.0. 1.0.0 is tagged on `12bca84`. The
  published Windows binary was checksum-verified and passed the walkthrough 61/61. Evidence: POST_1_0_STATUS.md.
- **Stage:** MAINTENANCE, with owner decisions open (below).
- **Repository:** https://github.com/bloopdex/guardchange (public); local `A:\BloopLab\GuardChange`.
- **Not published** to crates.io or npm: the name is unresolved (docs/project/naming.md).

## What it is

A self-hosted secrets lifecycle manager in one binary with SQLite and a separate master-key file:

- envelope-encrypted, versioned storage (XChaCha20-Poly1305, HKDF-SHA256);
- a consumer registry and adoption-gated rotation: the old version is revoked only when every registered consumer has
  adopted the new one, or an operator forces it with a recorded reason;
- delivery by API, CLI, environment, files, an agent and Rust/TypeScript SDKs;
- deny-by-default grants, two-person approval and break-glass, an HMAC-chained audit log, a read-mostly dashboard.

## What 1.1 added

- **Sealed authorization state (ADR-012).** One HMAC over identities, grants, tokens, approvals and each secret's
  environment and protected flag, bound to the audit chain:
  - a writer of the database file without the master key can no longer grant, re-enable, unprotect, re-scope,
    approve or un-revoke;
  - rollback is caught unless the whole audit tail is truncated as well, which an exported anchor catches;
  - recovery is a backup restore or the audited `server reseal`.
- **Owner-only files on Windows (ADR-013),** verified on Windows CI.
- **Seven independent-review findings fixed:** two critical, one high, two medium, two low.
- **Two more findings:** one from Windows CI and one from the operator walkthrough.

## Main technical lessons

- **Seal a whole state, not rows.** Per-row MACs miss deletion and rollback. One MAC over the canonical state,
  bound to an append-only chain, catches both.
- **A seal is only as good as the code that runs under it.** A planted trigger executes inside the sealed
  transaction. Verify the schema too.
- **An upgrade path is an attack path.** "Seal on first open" had to become "seal once, only when the database
  provably never had a seal".
- **Windows ACL semantics are not Unix modes.** `/inheritance:r` and `/grant:r` leave explicit entries for others in
  place. The local machine had only inherited entries; the CI runner did not. Verify by reading the result back.
- **Tests that trim output hide bugs.** The e2e test trimmed `init`'s stdout, so a broken
  `TOKEN=$(guardchange server init)` survived into 1.0.0.
- **Mutation-check every security test.** Break the code it guards and watch it fail.

## Reusable capabilities

- **Sealed state bound to an audit chain:**
  - an HMAC over canonical rows, plus a pointer to a seal event in the chain;
  - TEMP triggers mark changes, and re-sealing happens in the same transaction;
  - `PRAGMA data_version` makes the check cost one pragma per request;
  - the expected schema is compared to a fresh in-memory migration.

  It applies to any SQLite-backed tool whose authorization rows must survive a file writer
  (`crates/guardchange-core/src/service.rs`, ADR-012).
- **Owner-only files without `unsafe`:** `store::create_private` and `store::restrict`. They use 0600/0700 on Unix,
  and on Windows `icacls` by SID with no sharing while the ACL is set, then setowner and read-back verification
  (ADR-013).
- **Operator walkthrough script:** `scripts/operator-walkthrough.sh` drives a release binary through a lifecycle,
  including a real upgrade from the previous release binary. Tokens and values never reach the log.

## Remaining limitations

docs/limitations.md. The most important:

- single node;
- the master key is a file (no KMS or HSM);
- rollback combined with audit-tail truncation needs an exported anchor;
- secret lifecycle state is not sealed;
- no Windows service integration;
- adoption evidence is delivery, not usage.

## Open decisions for the owner

1. **Rename:** recommended GuardChange, after a trademark and domain check (docs/project/naming.md).
2. **Publishing** to crates.io and npm under the decided name.
3. **Next capability,** each additive in 1.x (docs/project/proposals.md): an external audit anchor (recommended
   first), OIDC workload identity, or dynamic PostgreSQL credentials.
4. **The SOT entry** (docs/BLOOPLAB_SOT_CHANGE_PROPOSAL.md).

## Maintenance

- Security fixes go to the latest 1.x (SECURITY.md).
- Migrations are additive, upgrades are tested from the previous release, and there is no major version without an
  ADR naming a breaking surface (docs/compatibility.md).
