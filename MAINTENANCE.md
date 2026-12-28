# Maintenance

GuardChange (formerly SecretFlow) is finished. This file states how it is maintained.

| | |
|---|---|
| **Product baseline** | **v1.10.0**, the completed product: https://github.com/bloopdex/guardchange/releases/tag/v1.10.0 (annotated tag on `1678ecc`) |
| **Lifecycle state** | **CLOSED** (2026-12-28): the development programme (phases 0–10, post-1.0, evolution M1–M9) delivered every objective. No feature development is under way |
| **Operational state** | **MAINTENANCE**: the repository and the released product are supported through the controlled work below |
| **Owner** | GitHub account `bloopdex` (sole maintainer) |

Closed and maintained are different things. Closed means the programme is done: no roadmap, no milestones.
Maintained means fixes keep shipping. A new feature or architectural initiative needs a new, explicit project
authorization from the owner. It starts with its own plan and ADRs (BloopLab SOT, Section 11, EVOLUTION stage). It
is not a continuation of the closed programme.

## What maintenance covers

Done without new authorization:

- critical and high security fixes;
- important dependency and supply-chain security updates;
- reproducible bug fixes, each with a regression test;
- compatibility fixes that keep supported functionality working;
- CI and release infrastructure repairs;
- documentation corrections;
- recovery and operational fixes;
- necessary platform compatibility updates (a runner image, a Rust or Node release).

Not included by default; each needs a new authorization:

- new major features;
- architectural rewrites or new product directions;
- multi-node or HA operation;
- additional rotation backends or new integrations;
- API changes that no fix requires;
- new release targets or package ecosystems without a clear maintenance need.

The opportunities in EVOLUTION_HANDOFF.md (*Future opportunities*) are optional ideas. They are not unfinished work.

## Versions

Semantic versioning, applied honestly (docs/compatibility.md):

- **Patch** (1.10.x): normal maintenance fixes. This is the default.
- **Minor**: only a justified, backward-compatible addition.
- **Major**: only when an ADR names a stable surface that must break, with a migration guide. Never to mark
  progress (D7: no stable surface has broken since 1.0.0, which is why the final version is 1.10.0 and not 4.0.0).

The frozen formats never change: HKDF salt `b"secretflow"`, the `secretflow/*/v1` info strings, `sft_` tokens and
the master-key file. Migrations stay additive, and the SecretFlow compatibility names (`secretflow` binary,
`SECRETFLOW_*`, `secretflow.db`) are kept through 1.x.

## Supported versions and security response

- The latest 1.x minor gets security fixes, as a patch release. Every 1.x installation upgrades to it in place.
- Reports arrive through GitHub private vulnerability reporting (SECURITY.md). They are acknowledged within 7 days.
- A critical or high finding goes before any other work. The fix ships as a patch release with a regression test,
  then the advisory is published.
- Medium findings are fixed or get a written, justified risk acceptance in docs/limitations.md.
- A dismissed code-scanning alert needs the verified code path and the reason in the dismissal.

## Release process

The full checklist is in EVOLUTION_HANDOFF.md (*Maintenance*). In short:

1. Local gates: fmt, clippy `-D warnings`, `cargo test --workspace`, SDK tests, `cargo deny check`.
2. `scripts/operator-walkthrough.sh` (62/62) and `scripts/upgrade-from-release.sh` from the previous published
   release, on a release build.
3. A PR with all required checks green.
4. A dry run (`gh workflow run release.yml --ref main -f version=X.Y.Z`), then an annotated tag `vX.Y.Z`, which
   publishes the release.
5. Verify the published files: `sha256sum -c`, `gh attestation verify ... --source-ref refs/tags/vX.Y.Z`, the image
   digests, and the walkthrough and upgrade on the published binary.
6. Update CHANGELOG.md, EVOLUTION_STATUS.md, the BloopLab SOT and Logseq.

Never move or delete a release tag (a ruleset forbids it). Every release is validated against real published
binaries, not only the test suite.

## Repository safeguards (verified 2026-12-28)

| Setting | State |
|---|---|
| Ruleset "main: no force-push or deletion" | active, no bypass |
| Ruleset "release tags are immutable" (`refs/tags/v*`: no update, deletion or force-push) | active, no bypass |
| Ruleset "main: CI must pass" | active: 17 required checks from GitHub Actions (lint, tests on Linux, Windows and macOS, sdk-typescript, supply-chain, secrets-scan, upgrade, container, systemd, full-disk, witness, postgres, oidc, three CodeQL analyses). Repository admins may bypass, so the owner can still push record commits to `main` directly; every PR, Dependabot's included, must pass |
| Dependabot | alerts on, security updates on; weekly version updates for cargo (RustCrypto crates grouped), npm (`sdk/typescript`) and GitHub Actions (`.github/dependabot.yml`) |
| CodeQL | on push, PR and weekly (`.github/workflows/codeql.yml`): Rust, Actions, JavaScript/TypeScript |
| Secret scanning | on, with push protection. gitleaks also runs in CI. Non-provider patterns and validity checks could not be enabled: the API ignored the request (they need GitHub Secret Protection) |
| Private vulnerability reporting | on |
| Workflow token | read-only by default. `release.yml` grants `id-token`, `attestations`, `packages` and `contents: write` only to the jobs that need them. The SDK package job holds no signing permission |

## Package distribution

The application ships as attested GitHub release assets (Linux, Windows, macOS archives and `SHA256SUMS`) and as
`ghcr.io/bloopdex/guardchange`. The TypeScript SDK ships as the attested release asset
`guardchange-client-X.Y.Z.tgz` (docs/sdk.md). The Rust client is a git dependency pinned to a tag.

**Nothing is on crates.io or npm.** On 2026-12-28 the names `guardchange`, `guardchange-core` and
`guardchange-client` were unclaimed on both registries. Publishing 1.10.0 was not possible:

- **The v1.10.0 source cannot be published as it is.** Every crate has `publish = false`, the workspace path
  dependencies carry no version, and `sdk/typescript/package.json` has `"private": true`. Publishing would need a
  manifest change, so the uploaded "1.10.0" would not be the tagged source.
- **No secure credentials were available.** No token was provisioned through the environment or a credential manager.
  Tokens pasted into a conversation are exposed and must be revoked, not used.
- **The name is cleared for registries only**, not for trademarks (docs/project/naming.md).

If the owner decides to publish, do it as a packaging-only patch release (1.10.1) through the normal release process:

1. Clear the name legally, or accept that risk in writing.
2. In the release PR, remove `publish = false`, give the workspace path dependencies `version = "=X.Y.Z"`, and remove
   `"private": true`.
   Decide whether `guardchange-core` is published as a crate: a published crate makes its API a semver promise
   (D7). The alternative is to publish only `guardchange` (installable with `cargo install`) and `guardchange-client`.
3. Prefer **trusted publishing** (crates.io and npm both accept GitHub Actions OIDC) from `release.yml`, with npm
   provenance. This avoids long-lived tokens altogether. If tokens are used, they must be new and scoped to these
   packages, stored only as GitHub Actions secrets, and never written to the repository or logs.
4. Run `cargo publish --dry-run` and `npm publish --dry-run`, and inspect the file lists: no fixtures, keys or
   development files.
5. Publish in dependency order (`guardchange-core` if published, then `guardchange-client`, then `guardchange`).
6. Install each package from the registry into a clean project, run it, and record the registry URLs here and in
   EVOLUTION_STATUS.md.

## Records

- Status: EVOLUTION_STATUS.md.
- Handoff: EVOLUTION_HANDOFF.md.
- Decisions: EVOLUTION_DECISIONS.md and docs/adr/.
- Limitations and accepted risks: docs/limitations.md.
- Recovery: docs/recovery.md.
- Operations and upgrades: docs/operations.md.
- Lab registration: `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md`, Section 4.8.
- Logseq: `S:\Logseq\pages\SecretFlow.md` (alias GuardChange).
