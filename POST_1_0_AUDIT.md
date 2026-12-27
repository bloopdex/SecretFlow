# Post-1.0 audit: starting state

Recorded 2026-12-27, before any post-1.0 change. Everything below was checked against the repository and GitHub at
that moment, not taken from earlier progress notes. Progress since then is in POST_1_0_STATUS.md; the plan is in
POST_1_0_ROADMAP.md.

## Repository

| Item | Evidence |
|---|---|
| Branch, tree | `main`, clean, in sync with `origin/main` |
| Head | `e015040` "Roadmap: 1.0.0 released" (docs only, after the tag) |
| Tag | `v1.0.0` → `12bca84` "Release 1.0.0" |
| Workspace version | 1.0.0 (Cargo.toml, sdk/typescript/package.json) |
| Schema | 5 migrations (`store::MIGRATIONS`) |

## GitHub

| Item | Evidence |
|---|---|
| Release | `gh release view v1.0.0`: "SecretFlow 1.0.0", not draft, not prerelease, published 2026-12-27T11:42:24Z |
| Assets | linux x86_64 tar.gz, macOS aarch64 tar.gz, windows x86_64 zip, SHA256SUMS; GitHub records a sha256 digest per asset |
| Release run | 52102405779 on the tag: ci (lint, test on ubuntu-24.04 / windows-2025 / macos-15, sdk-typescript, supply-chain, secrets-scan), 3 builds, checksums, github-release: all success |
| Latest CI | 52103334759 (ci) and 52103334714 (codeql) on `e015040`: success. Every job passed on all three OSes |
| Earlier runs | Two `ci` runs were cancelled by newer pushes (52101405876, 52100407204); the commits they covered were tested by the next run |
| Pull requests | 7, all Dependabot: #1 and #2 merged, #3–#7 closed. #3–#6 were superseded by the grouped RustCrypto bump; #7 was closed in favour of the manual 0.11 migration |
| Rulesets | 30625215 "main: no force-push or deletion", 30625218 "release tags are immutable" (`refs/tags/v*`), both active |
| Dependabot | Version updates are configured (cargo, npm, actions). **Vulnerability alerts and security updates are disabled.** |
| Secret scanning | Enabled, push protection enabled; 0 alerts |
| Community profile | 100 % |
| **CodeQL** | **6 open alerts, never triaged before the release** (below) |

### Open CodeQL alerts at the start

| # | Rule | Location | First assessment |
|---|---|---|---|
| 5 | js/polynomial-redos (high) | sdk/typescript/src/index.ts:53 `replace(/\/+$/, "")` | **Real**, low impact: quadratic on a server URL with many `/` that are not at the end. Fix |
| 1, 2 | rust/unsafe-deserialization (critical) | crates/secretflow/src/server.rs:222, 231 | Probably a false positive: `serde_json` into typed structs, body limited by axum. Confirm, then dismiss with the reason |
| 4 | rust/hard-coded-cryptographic-value (critical) | crypto.rs:466 | RFC 4231 known-answer test vector, in `#[cfg(test)]`. Dismiss as a test |
| 3, 6 | rust/cleartext-logging, rust/log-injection | crates/secretflow/tests/e2e.rs | Test assertion messages that print a disposable test certificate and an HTTP response. Dismiss as tests |

## Local validation

`cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` on Windows 11:
all passed, 67 tests (core unit 28, property/fuzz 6, service 24, e2e 2, CLI unit 4, client 2, doc 1). The TypeScript
SDK tests run in CI (`sdk-typescript` job: success).

## Outstanding issues found

1. **Authorization state has no integrity protection beyond token rows (high).** Grants, identities, approvals and the
   protected flag are plain rows. Anyone who can write the database file (no master key needed) and holds any valid
   token can add a grant to their identity. They can then read every secret through the server, which decrypts for
   them. A token row can also be replaced by an older sealed copy to undo a revocation. limitations.md lists this, but
   it breaks threat-model invariant 5 (keys separate from data) in practice: write access to the data turns into
   plaintext access. → Fix in 1.x (§3 of the roadmap).
2. **Windows: no file protection (medium).** `store::restrict` is a no-op on Windows. The database, its -wal/-shm
   files, backups, the master key, the CLI profile and `render` output keep inherited ACLs. → Fix with explicit DACLs
   and test on Windows CI.
3. **CodeQL alerts shipped untriaged (process).** → Triage each; fix #5; dismiss the rest with written reasons.
4. **Dependabot vulnerability alerts disabled (process).** → Enable them (non-destructive repository setting).
5. **Not in the BloopLab SOT.** SecretFlow has no row in SOT §6/§8. There is no SOT change proposal and no completion
   handoff. `BloopLab-Project-Lifecycle.md` does not exist; the lifecycle is SOT §15.
6. **README** still said "preparing 1.0.0".

## Execution order

1. Triage the CodeQL alerts; enable Dependabot alerts.
2. Authorization seal (ADR-012), with upgrade, rollback, negative and recovery tests.
3. Windows ACLs (ADR-013), verified on Windows CI.
4. Independent full-system security review; fix what it confirms.
5. Operator lifecycle walkthrough on the release build, including failure and recovery.
6. Benchmarks rerun, including the cost of the seal.
7. Naming research and recommendation (decision for the owner).
8. Proposals for the deferred capabilities (PostgreSQL dynamic credentials, OIDC, signed records).
9. Documentation pass; release 1.1.0 if the changes justify it.
10. Logseq, completion handoff, SOT change proposal.
