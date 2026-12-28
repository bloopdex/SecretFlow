# Maintenance

GuardChange (formerly SecretFlow) is finished. This file states how it is maintained.

| | |
|---|---|
| **Product baseline** | **v1.10.1**, the completed product (the 1.10.0 code, packaged for the registries): https://github.com/bloopdex/guardchange/releases/tag/v1.10.1 (annotated tag on `424ff11`) |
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

| Channel | What | How it is published |
|---|---|---|
| GitHub Releases | archives for Linux, Windows and macOS, `guardchange-client-X.Y.Z.tgz`, `SHA256SUMS`, each attested | `release.yml`, on the tag |
| GHCR | `ghcr.io/bloopdex/guardchange`, attested | `release.yml`, on the tag |
| crates.io (pending: see below) | `guardchange` (server and CLI, `cargo install guardchange --locked`), `guardchange-client`, `guardchange-core` (internal, pinned exactly) | `release.yml` job `registries`, after the GitHub release |
| npm (pending: see below) | `guardchange-client`: the attested release file, byte for byte | the same job |

- **State on 2026-12-28:** the 1.10.1 upload was refused by both registries (crates.io: the account email is not
  verified; npm: the token cannot bypass 2FA). After the owner fixes both (EVOLUTION_HANDOFF.md), re-run the failed
  job: `gh run rerun 52357582031 --failed`.
- **Registry ownership:** the npm and crates.io accounts belong to the owner (`bloopdex`). Published versions are
  permanent: crates.io allows only a yank, and npm allows unpublishing only within 72 hours. Never re-use a version
  number.
- **Tokens:** `CARGO_REGISTRY_TOKEN` and `NPM_TOKEN` are secrets of the GitHub environment `registries`, which only
  runs for `v*` tags can use. Never write them anywhere else. Rotate them in the registry account, then replace them
  with `gh secret set NAME --env registries`. Moving to trusted publishing (GitHub OIDC, no stored token) is the
  better setup when the owner configures it on both registries.
- **A release** bumps the workspace version, the two exact pins in `[workspace.dependencies]`,
  `sdk/typescript/package.json` and its lockfile. A manual run of `release.yml` does a registry dry run. On the
  tag, `scripts/publish-registries.sh` publishes `guardchange-core`, `guardchange-client` and `guardchange`, then
  the SDK file. It skips versions already present, so a failed job can be re-run.
- **After publishing:** check the registry pages, install each package into a clean project, and compare the npm
  tarball's SHA-256 with `SHA256SUMS`.

## Records

- Status: EVOLUTION_STATUS.md.
- Handoff: EVOLUTION_HANDOFF.md.
- Decisions: EVOLUTION_DECISIONS.md and docs/adr/.
- Limitations and accepted risks: docs/limitations.md.
- Recovery: docs/recovery.md.
- Operations and upgrades: docs/operations.md.
- Lab registration: `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md`, Section 4.8.
- Logseq: `S:\Logseq\pages\SecretFlow.md` (alias GuardChange).
