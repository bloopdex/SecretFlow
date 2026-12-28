# Proposed change to the BloopLab Source of Truth: register GuardChange (formerly SecretFlow)

Status: **proposal.** `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md` was not edited. Other sessions changed it many times
today; its last change seen here was at 19:07 on 2026-12-27, its eleventh backup that day. Apply this on the next
consolidation. Updated 2026-12-28 for the 1.3.0 release. Every fact below is checked against the repository and GitHub (evidence: POST_1_0_STATUS.md).

## 1. New §6.15 (after Tallyset)

### 6.15 GuardChange (formerly SecretFlow): secrets lifecycle with adoption-gated rotation

- **Purpose:** a self-hosted secrets manager whose product is the end of a rotation: a consumer registry, and
  revocation of the old version only once every registered consumer has adopted the new one, or an operator forces
  it with a recorded reason. It runs as one binary with SQLite and a separate master-key file. `[FACT]`
- **Problem:** rotations are easy to start and hard to finish. Nobody knows every consumer, revocation is
  timer-driven, and stragglers break. Phase 0 compared Vault, OpenBao, Infisical, Doppler, Akeyless, SOPS, the cloud
  managers and Kubernetes Secrets (repo `docs/research/phase-0-research.md`, verdict BUILD, narrowed). `[FACT]`
- **Core idea:**
  - envelope encryption (XChaCha20-Poly1305 with HKDF-SHA256, per-version data keys, an external master key);
  - adoption evidence: fetched, acknowledged, or a successful agent reload;
  - deny-by-default grants with explanations, two-person approval and break-glass;
  - an HMAC-chained audit log with exportable anchors;
  - an authorization state sealed by one MAC bound to the chain (ADR-012).

  `[FACT]`
- **Stack:**
  - Rust 2024 with `unsafe_code = "forbid"`: guardchange-core, the server/CLI (axum, rustls with aws-lc-rs and
    post-quantum key exchange preferred), the Rust SDK;
  - a TypeScript SDK with no runtime dependencies;
  - an embedded dashboard with a strict CSP.

  `[FACT]`
- **Releases:**
  - v1.0.0, 2026-12-27 (tag on `12bca84`);
  - **v1.1.0, 2026-12-27** (tag on `8759019`, release run 52154876886): sealed authorization state, owner-only files
    on Windows (ADR-013), and an independent review with 2 critical, 1 high, 2 medium and 2 low findings, all fixed
    with regression tests;
  - **v1.2.0, 2026-12-27** (tag on `2a62e61`, release run 52185212180): renamed to GuardChange (ADR-014) with
    compatibility for 1.x installations; CI upgrades installations made by the published 1.0.0 and 1.1.0 binaries;
  - **v1.3.0, 2026-12-28** (tag on `ef38de8`, release run 52197225894): audit anchor file outside the database
    (ADR-015), lifecycle state sealed with the authorization state (ADR-016, schema 7), `server verify-backup` and a
    recovery guide; CI upgrades installations made by the published 1.0.0, 1.1.0 and 1.2.0 binaries;
  - an operator walkthrough passing 62/62 on the published 1.3.0 binary, including a real 1.0.0 upgrade. `[FACT]`
- **Known limitations (repo `docs/limitations.md`):**
  - single node, with the master key in a file;
  - a rollback combined with audit-tail truncation is caught only with an audit anchor file (ADR-015), and within
    its 10-second refresh window;
  - no Windows service integration;
  - no dynamic credentials or OIDC.

  `[FACT]`
- **Name:** renamed from SecretFlow (collision with Ant Group's framework) after a registry, domain and
  trademark-aggregator check, not legal clearance (repo `EVOLUTION_DECISIONS.md` D1, ADR-014). Not yet published to
  crates.io or npm; the names are free. `[FACT]`
- **Relationships:** possible consumers are Vaultline (backup credentials) and EnvFP / ConfigLang (secret
  references). Tallyset's `secret://` references describe "SecretFlow-style providers". No edge is activated
  (Section 7 rule). Logseq: the `GuardChange` dashboard (formerly `SecretFlow`) and `SecretFlow / …` pages, including
  `SecretFlow / Completion Handoff`.

## 2. New §8 row

| Project | Phase count | Current phase | Repo | Code | Tests | Benchmarks |
|---|---|---|---|---|---|---|
| GuardChange (formerly SecretFlow) | 11 (Phases 0–10) + post-1.0 security phase + evolution programme | **v1.3.0 RELEASED (2026-12-28), EVOLUTION (M3 next).** v1.0.0 (`12bca84`) → v1.1.0 (`8759019`) → v1.2.0 (`2a62e61`) → v1.3.0 (`ef38de8`, run 52197225894) | A:\BloopLab\SecretFlow; github.com/bloopdex/guardchange (public; old URL redirects) | yes: core, server/CLI, agent, Rust and TypeScript SDKs, dashboard | yes: 88 Rust + 2 TypeScript tests on Linux, Windows and macOS CI, plus an upgrade job against published releases; operator walkthrough 62/62 | yes: about 1,000 audited fetches/s (fsync-bound, `synchronous=FULL`); repo `docs/benchmarks.md` |

Also add GuardChange to the "Nothing is implemented EXCEPT …" sentence.

## 3. §21 item 10

Replace the SecretFlow half of "OpsPilot and SecretFlow are not registered here" with: "SecretFlow, renamed
GuardChange in 1.2.0, registered in §6.15 and §8 (2026-12-27)."

## 4. §23 changelog line

`1.0.NN (2026-12-27): registered GuardChange, formerly SecretFlow (§6.15, §8 row, §21); v1.3.0 released.`
