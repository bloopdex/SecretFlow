# Evolution status

Read this first when resuming: it is the continuation record (current state, next exact action, resume commands).
Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md. Per-step evidence: EVOLUTION_CHANGELOG.md.

| Item | Value |
|---|---|
| Current release | **1.4.0** (annotated tag `v1.4.0` on `2f35b0b`, release run 52214934697, Latest). Image `ghcr.io/bloopdex/guardchange:1.4.0` = `sha256:40bfa145…c8ac4` (also `1.4`, `1`, `latest`), anonymously pullable |
| Current milestone | M4: workload identity (OIDC token exchange), for 1.5.0 |
| Current objective | ADR-020, then implementation with negative tests and a real GitHub Actions OIDC exchange in CI |
| Last verified commit | `2f35b0b` (main): PR #16 CI (14 checks) and the release run green on Linux, Windows and macOS |
| Repository | github.com/bloopdex/guardchange (renamed from bloopdex/SecretFlow, which redirects) |
| GitHub state | 0 open CodeQL alerts (10 re-opened by the rename's path change were re-verified and dismissed with reasons, 2026-12-28); 0 Dependabot alerts; rulesets: no force-push or deletion on `main`, immutable release tags; no required status checks (merges are made only on all-green CI) |
| Known defects | none open |
| Security findings | none open. Pre-release review of 1.4.0: 5 important and 4 low findings, all fixed before the release (EVOLUTION_CHANGELOG.md) |
| Blockers | none |
| Relevant ADRs | 012, 013, 014, 015, 016, 017 (readiness, metrics), 018 (check-config), 019 (deployment packaging) |

## Completed

- Baseline verified (EVOLUTION_MASTER_PLAN.md, *Baseline*).
- M1, 1.2.0: rename to GuardChange with compatibility (ADR-014), PR #8. F-M1-1 fixed; frozen-format known-answer
  test; CI job `upgrade` from the published 1.0.0 and 1.1.0 binaries. Release verified: dry run 52183181598,
  checksums, the published Windows archive downloaded and checked against `SHA256SUMS`, both binaries print
  `guardchange 1.2.0`, operator walkthrough 62/62 on the published binary, upgrades from published 1.0.0 and 1.1.0.
- M2, 1.3.0: audit anchor file (ADR-015, PR #9), lifecycle seal (ADR-016, schema 7, PR #10), each with an independent
  review whose findings were fixed before merge, and mutation checks; `server verify-backup` and docs/recovery.md
  (PR #11); threat-model row T22. Release verified: dry run 52195948238, checksums (plus an independent hash), the
  published archives checked against `SHA256SUMS`, both Windows binaries print `guardchange 1.3.0`, walkthrough 62/62
  and an upgrade from the published 1.2.0 on the published binary; CI upgrades from published 1.0.0, 1.1.0 and 1.2.0.
- M3, 1.4.0: `/v1/ready` and `/v1/metrics` (ADR-017, PR #13); `server check-config` (ADR-018, PR #14); tested systemd
  units with a verified backup timer, a distroless non-root image on GHCR, no native Windows service (ADR-019, PR #15);
  pre-release review fixes (PR #16). Each change had an independent review with findings fixed before merge, and
  mutation checks. Release verified: dry run 52213498463 (archives against `SHA256SUMS` and an independent hash, image
  tested, not pushed); release run 52214934697; published archives verified (independent hash of the Windows zip
  matches `SHA256SUMS`); both Windows binaries print `guardchange 1.4.0`; walkthrough 62/62 and an upgrade from the
  published 1.3.0 on the published binary; every image tag resolves anonymously to the pushed, tested digest. CI:
  `systemd` (exposure 1.1 ≤ 2.0) and `container` jobs, upgrades from published 1.0.0, 1.1.0, 1.2.0 and 1.3.0.

## Tests last executed

2026-12-28, Windows 11, on the 1.4.0 release branch: fmt, clippy `-D warnings`, 91 Rust tests (0 failed), TypeScript
typecheck and 2 tests, operator walkthrough 62/62 (release build and published binary), upgrade from published 1.3.0.
Hosted CI on `2f35b0b`: lint, tests on Linux, Windows and macOS, TypeScript SDK, upgrade, systemd, container,
supply-chain (cargo-deny), secrets scan (gitleaks), CodeQL.

## Outstanding

- M4 to M8 (EVOLUTION_MASTER_PLAN.md, re-planned after M3).
- Publishing crates and the npm package: decided in the packaging milestone (M8).
- Not available on the development machine: Docker, WSL, cargo-fuzz, cargo-mutants (mutation checks by hand). The
  systemd and container tests run in CI only.

## Next exact action

M4: write ADR-020 (OIDC token exchange: trust file loaded at startup, JWT verification with `jsonwebtoken` on
aws-lc-rs, JWKS fetched and cached per issuer or pinned in the trust file, claim rules mapping to an existing
identity, short-lived `sft_` tokens, replay refusal by `jti`). Then implement with the negative tests listed in the
plan, and a CI job that exchanges a real GitHub Actions OIDC token.

## Resume

```bash
cd A:/BloopLab/SecretFlow   # local directory keeps its old name; remote is bloopdex/guardchange
git status -sb && git log --oneline -5
gh run list -R bloopdex/guardchange --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
