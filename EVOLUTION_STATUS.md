# Evolution status

Read this first when resuming: it is the continuation record (current state, next exact action, resume commands).
Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md. Per-step evidence: EVOLUTION_CHANGELOG.md.

| Item | Value |
|---|---|
| Current release | **1.5.0** (annotated tag `v1.5.0` on `5dface8`, release run 52225397366, Latest). Image `ghcr.io/bloopdex/guardchange:1.5.0` = `sha256:02c81639…0160` (also `1.5`, `1`, `latest`), anonymously pullable |
| Current milestone | M5: key protection and failure behaviour, for 1.6.0 |
| Current objective | ADR-021 (master key from systemd credentials; external KMS evaluated), then fault-injection tests |
| Last verified commit | `5dface8` (main): PR #20 CI (15 checks, including the real GitHub OIDC exchange) and the release run green on Linux, Windows and macOS |
| Repository | github.com/bloopdex/guardchange (renamed from bloopdex/SecretFlow, which redirects) |
| GitHub state | 0 open CodeQL alerts (10 re-opened by the rename's path change were re-verified and dismissed with reasons, 2026-12-28); 0 Dependabot alerts; rulesets: no force-push or deletion on `main`, immutable release tags; no required status checks (merges are made only on all-green CI) |
| Known defects | none open |
| Security findings | none open. M4 had two independent reviews (8 findings, then 5), all fixed before the release; a regression found by the first dry run was fixed in PR #20 (EVOLUTION_CHANGELOG.md) |
| Blockers | none |
| Relevant ADRs | 012, 013, 014, 015, 016, 017 (readiness, metrics), 018 (check-config), 019 (deployment packaging), 020 (OIDC token exchange) |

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
- M4, 1.5.0: OIDC token exchange (ADR-020, PR #17; schema 8). A trust file maps verified JWT claims to an existing
  identity; `POST /v1/auth/oidc` and `guardchange token exchange` issue a short-lived `sft_` token; replays are refused
  by `jti`. Two independent reviews (PR #17, PR #19), findings fixed before the release; mutation checks. The first dry
  run caught a regression (requests refused while the startup key fetch was in flight), fixed in PR #20 with a bounded
  wait and a test. CI job `oidc` exchanges real GitHub Actions tokens. Release verified: dry run 52224367102, release
  run 52225397366, published archives against `SHA256SUMS` and an independent hash, both Windows binaries print
  `guardchange 1.5.0`, walkthrough 62/62 and an upgrade from the published 1.4.0 on the published binary (1.4.0 then
  refuses schema 8), every image tag resolves anonymously to the pushed digest.

## Tests last executed

2026-12-28, Windows 11, on `5dface8`: fmt, clippy `-D warnings`, 97 Rust tests (0 failed), TypeScript typecheck and 2
tests, operator walkthrough 62/62 (release build and published binary), upgrade from published 1.4.0.
Hosted CI on `5dface8`: lint, tests on Linux, Windows and macOS, TypeScript SDK, upgrade (published 1.0.0–1.4.0),
systemd, container, oidc (real GitHub Actions tokens), supply-chain (cargo-deny), secrets scan (gitleaks), CodeQL.

## Outstanding

- M5 to M9 (EVOLUTION_MASTER_PLAN.md, re-planned after M3).
- Deferred: a TypeScript SDK method for the OIDC exchange (no demand evidence yet). The `oidc_exchanges` replay
  marker is not sealed (documented limitation, ADR-020).
- Publishing crates and the npm package: decided in the packaging milestone (M9).
- Not available on the development machine: Docker, WSL, cargo-fuzz, cargo-mutants (mutation checks by hand). The
  systemd and container tests run in CI only.

## Next exact action

M5: write ADR-021 (master key delivered by systemd credentials, `LoadCredentialEncrypted=`, read from
`$CREDENTIALS_DIRECTORY`; external KMS evaluated, implemented only if it can be tested for real). Test it in the
`systemd` CI job. Then add fault-injection tests: kill -9 during a rotation, a master-key rotation and a backup; a full
disk; concurrent administration from two processes.

## Resume

```bash
cd A:/BloopLab/SecretFlow   # local directory keeps its old name; remote is bloopdex/guardchange
git status -sb && git log --oneline -5
gh run list -R bloopdex/guardchange --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
