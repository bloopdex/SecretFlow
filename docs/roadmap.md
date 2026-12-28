# Roadmap and phase tracking

Status is evidence-based: a phase is DONE only when its Definition of Done is checked against the repository.
Versions are milestones, not promises: a major version is cut only at a real compatibility boundary.

| Phase | Name | Status |
|---|---|---|
| 0 | Research and feasibility | **DONE** 2026-12-27 — `docs/research/phase-0-research.md` |
| 1 | Domain and product design | **DONE** 2026-12-27 — `docs/design.md` |
| 2 | Architecture | **DONE** 2026-12-27 — `docs/architecture.md`, threat model, ADR-001…008 |
| 3 | Foundation | **DONE** 2026-12-27 |
| 4 | Core MVP | **DONE** 2026-12-27 (see DoD) |
| 5 | Lifecycle management | **DONE** 2026-12-27 |
| 6 | Advanced capabilities | **DONE** 2026-12-27 |
| 7 | Web dashboard | **DONE** 2026-12-27 |
| 8 | Security and reliability hardening | **DONE** 2026-12-27 |
| 9 | Testing and performance | **DONE** 2026-12-27 |
| 10 | Release 1.0.0 | **DONE** 2026-12-27 — v1.0.0 |
| — | Post-1.0 security and stabilization | **DONE** 2026-12-27 — v1.1.0 (POST_1_0_STATUS.md) |
| — | Evolution programme M1–M9 | **DONE** 2026-12-28 — v1.2.0 to v1.10.0 (EVOLUTION_STATUS.md); no major version, because nothing stable broke (D7) |

**Lifecycle closed on 2026-12-28.** v1.10.1 (the 1.10.0 product, packaged for the registries) is the final release; the project is in maintenance (MAINTENANCE.md). The
phase sections below are the historical Definitions of Done.

## Phase 3 — Foundation: Definition of Done

- [x] Cargo workspace (core + binary), `rust-toolchain.toml`, `rustfmt.toml`, lockfile
- [x] CI: fmt, clippy `-D warnings`, tests on three OSes, cargo-deny, gitleaks, CodeQL
- [x] Error model (`error.rs`), structured JSON logs, health endpoint, configuration via flags/env
- [x] Documentation structure (`docs/`), ADRs
- [x] First hosted CI run: tests green on Linux, Windows, macOS (run 52089254773); gitleaks false positive recorded in `.gitleaksignore`

## Phase 4 — Core MVP: Definition of Done

- [x] Envelope-encrypted, versioned storage; integrity-checked open
- [x] Identities (user/application/service), bearer tokens with expiry and revocation
- [x] Central policy engine, deny by default, environment and time restrictions, explainable decisions
- [x] Secret retrieval through API and CLI; `run` (env injection) and `render` (file delivery)
- [x] HMAC-chained audit for every operation and every denial
- [x] End-to-end test through the real binary

## Phase 5 — Lifecycle management: DONE 2026-12-27

- [x] Rotation from a provider plug-in: `rotation run PATH -- PROVIDER...` (stage → apply → verify → promote; resumable)
- [x] Expiry policy: `max_age_days` drives the `expiring` list in `status`. Scheduled rotation = `rotation run` from the
  operator's scheduler (cron, systemd timer, CI); no server-side scheduler, because only a provider can change the target
- [x] `status`/posture: stale secrets (90 d), stuck rotations (7 d), inactive consumers (30 d or never fetched)
- [x] Consumer adoption deadline per rotation, with an audited timeout outcome. Outcome is escalate-only (finding +
  audit event, ADR-010); automatic force/cancel outcomes deliberately not built
- [x] Crash-between-steps tests for `stage_only` + `promote` + `complete` (`rotation_steps_survive_a_restart_between_them`)
- [x] Master-key rotation command (`server rotate-master-key`, 2026-12-27)

## Phase 6 — Advanced capabilities: DONE 2026-12-27

- ~~Native TLS listener~~ — DONE 2026-12-27 (ADR-009)
- ~~PostgreSQL credentials without cutting consumers off~~ — DONE 2026-12-28 for 1.8.0 (ADR-023): two alternating
  login roles behind the adoption gate, tested in CI against PostgreSQL 17. A lease engine (per-workload dynamic
  credentials) was decided against: it is Vault's core and bypasses the adoption gate; revisit only with user demand
- ~~Approval workflow~~ — DONE 2026-12-27 (ADR-011): protected secrets, two-person approval for revoke, forced
  completion and unprotect; audited break-glass. Approvals for grant changes not built (no requester yet)
- ~~Agent~~ — DONE 2026-12-27: `guardchange agent` (render → reload → acknowledge). First because it strengthens the
  adoption evidence the core differentiator depends on, client-side only
- ~~SDKs~~ — DONE 2026-12-27: `guardchange-client` (Rust; the CLI is built on it) and `sdk/typescript` (no runtime
  dependencies, tested against the real binary in CI). Not on registries (ADR-025): the TypeScript package is a release asset
- ~~OIDC workload identity exchange~~ — DONE 2026-12-28 in 1.5.0 (ADR-020)
- ~~Master key protection and fault injection~~ — DONE 2026-12-28 in 1.6.0 (ADR-021: systemd credentials; kill, full-disk
  and concurrency tests)
- ~~Access review and policy simulation~~ — DONE 2026-12-28 in 1.9.0 (ADR-024): last use per grant derived from the verified audit
  log, findings for unused and expired access; a simulation of a grants file before applying it. Roles were decided
  against until the review's `shared_grant_sets` shows demand
- ~~External audit witness~~ — DONE 2026-12-28 in 1.7.0 (ADR-022: S3-compatible storage, deletes denied by bucket
  policy)
- ~~Maturity release~~ — for 1.10.0 (ADR-025): build provenance attestations, the TypeScript SDK as an installable
  release asset, the compatibility contract for every surface added since 1.0, a full security review. No major
  version: nothing stable changed incompatibly

## Phase 7 — Dashboard: DONE 2026-12-27

Operational views over the real API only (no mock data): overview/posture, inventory, secret detail with versions and
consumers, rotation board with adoption, identities and grants with access explanations, audit with chain status.
Never shows values by default.

## Phase 8 — Security and reliability hardening: DONE 2026-12-27

An independent review of the code against the threat model found 15 issues; all are fixed or documented:
approval gaps (consumer removal, promoted-rotation cancel, approvals bound to their rotation and re-checking the
requester), keyed MACs on token rows with offline recovery (`server issue-token`), audit anchors checked by MAC,
failed-auth flood summarizing, self-issued token TTL cap, id oracles, `Debug` redaction, uppercase `HTTP://`, dashboard
path validation, reserved identity names, owner-only files on Unix. Property-based fuzzing of parsers and decryption,
storage fault injection. Remaining limits are in docs/limitations.md (grants not MACed, no Windows ACLs, no per-source
rate limiting).

## Phase 9 — Testing and performance: DONE 2026-12-27

Benchmarks in docs/benchmarks.md; test catalogue in docs/testing.md; CI on Linux, Windows and macOS.

## Phase 10 — Release 1.0.0: DONE 2026-12-27

Release candidate (workflow_dispatch) green on 12bca84; tag `v1.0.0` released with Linux, Windows and macOS archives and
SHA256SUMS: https://github.com/bloopdex/guardchange/releases/tag/v1.0.0. Rulesets: no force-push or deletion on
`main`; release tags immutable. Compatibility promise: docs/compatibility.md.

## Post-1.0: security and stabilization (1.1.0)

Plan and progress: POST_1_0_ROADMAP.md and POST_1_0_STATUS.md at the repository root. It covers:

- the sealed authorization state (ADR-012), which closes "grants not MACed";
- Windows ACLs (ADR-013);
- a second independent review, the operator walkthrough and benchmark revalidation;
- the naming recommendation (docs/project/naming.md).

## Next concrete task

Evolution, in 1.x minor releases. All three candidates are additive, so none justifies a major version
(docs/project/proposals.md):

1. an external audit anchor;
2. OIDC workload identity;
3. dynamic PostgreSQL credentials (needs a CI service container). Done differently in 1.8.0 (ADR-023).

Signatures on grants are not recommended: ADR-012 covers what they were meant for.
