# Evolution status

Read this first when resuming: it is the continuation record (current state, next exact action, resume commands).
Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md. Per-step evidence: EVOLUTION_CHANGELOG.md.

| Item | Value |
|---|---|
| Current release | **1.7.0** (annotated tag `v1.7.0` on `42916bc`, release run 52249806245, Latest). Image `ghcr.io/bloopdex/guardchange:1.7.0` = `sha256:f6e789b2…7e9c` (also `1.7`, `1`, `latest`), anonymously pullable |
| Current milestone | M7: dynamic PostgreSQL credentials (leases), for the next release |
| Current objective | ADR-023: a lease model (create, renew, revoke, expire, crash recovery) and a PostgreSQL provider tested against a real PostgreSQL in CI; decide in the ADR whether it changes a stable surface |
| Last verified commit | `42916bc` (main): PR #26 CI (17 checks, including the new `witness` job against SeaweedFS) and the release run green on Linux, Windows and macOS |
| Repository | github.com/bloopdex/guardchange (renamed from bloopdex/SecretFlow, which redirects) |
| GitHub state | 0 open CodeQL alerts (10 re-opened by the rename's path change were re-verified and dismissed with reasons, 2026-12-28); 0 Dependabot alerts; rulesets: no force-push or deletion on `main`, immutable release tags; no required status checks (merges are made only on all-green CI) |
| Known defects | none open |
| Security findings | none open. M6: the PR #24 review found 1 important issue (out-of-scheme entry names could be planted to choose the checked entry; fixed with strict names and a decoy test) and 3 low; the pre-release review found 2 important documentation issues (the witness claim overstated protection against root on the host; check-config warned on the recommended file mode) and low items, all fixed before the release |
| Blockers | none |
| Relevant ADRs | 012, 013, 014, 015, 016, 017 (readiness, metrics), 018 (check-config), 019 (deployment packaging), 020 (OIDC token exchange), 021 (master key protection), 022 (audit witness) |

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
- M5, 1.6.0: master key as an encrypted systemd credential with a tested rotation script (ADR-021, PR #21; no KMS
  client, with reasons); fault injection (PR #22): hard kills during master-key rotation, backup and concurrent
  writes, two rotations at once, a rotation under a running server, a full disk. The tests found that a killed
  backup left a truncated copy under its final name (fixed: `.partial` then rename). Review fixes: directory
  entries synced for the new key and backups, `disk_full` named, `wrong_master_key` for a server whose key was
  rotated under it, the rotation script checking everything before it changes anything. Release verified: dry run
  52235727684, release run 52237174629, published archives against `SHA256SUMS` and an independent hash, both
  Windows binaries print `guardchange 1.6.0`, walkthrough 62/62 and an upgrade from the published 1.5.0 on the
  published binary (no schema change, so 1.5.0 still opens the file), every image tag resolves anonymously to the
  pushed digest.
- M6, 1.7.0: audit witness in S3-compatible storage (ADR-022, PR #24): one object per anchored head with
  `If-None-Match: *`, deletes denied to the server's credential by bucket policy, fail closed at startup, logged and
  counted while running, a reset that cannot move the witness back without a bucket administrator. MinIO no longer
  publishes images or binaries, so CI uses SeaweedFS (checked by hand first: conditional writes, a delete-denying
  bucket policy). Reviews: PR #24 (1 important: planted short names; fixed) and pre-release (the root-on-host limit
  documented; check-config's permission rule matched to the documented mode; listing capped; an e2e test for refusing
  an anchor file with a witness). PR #26 corrected the release-notes summary line after the first dry run. Release
  verified: dry runs 52245931883 and 52248247808, release run 52249806245, published archives against `SHA256SUMS`
  and an independent hash (`aa2fbdfc…fa9a`), both Windows binaries print `guardchange 1.7.0`, walkthrough 62/62, an
  upgrade from the published 1.6.0 and the witness test on the published binary; every image tag resolves anonymously
  to the pushed digest.

## Tests last executed

2026-12-28, Windows 11, on `42916bc`: fmt, clippy `-D warnings`, 104 Rust tests (0 failed), TypeScript 2 tests,
operator walkthrough 62/62 (release build and published binary), upgrade from published 1.6.0, `scripts/test-witness.sh`
against SeaweedFS 4.59 (release build and published binary).
Hosted CI on `42916bc`: lint, tests on Linux, Windows and macOS, TypeScript SDK, upgrade (published 1.0.0–1.6.0),
systemd, full-disk, witness (SeaweedFS), container, oidc (real GitHub Actions tokens), supply-chain (cargo-deny),
secrets scan (gitleaks), CodeQL.

## Outstanding

- M7 to M9 (EVOLUTION_MASTER_PLAN.md, re-planned after M3).
- Not tested: the witness path of `guardchange-rotate-credential` (the systemd job covers the anchor file); the
  same-name 412 branch of a witness write; witnesses other than SeaweedFS (AWS S3 needs credentials the project does
  not hold). The rotation script misreads `Environment=` values containing spaces (pre-existing).
- Not testable here: the TPM2 path of the credential (CI runners have no TPM; the host key is tested), systemd
  250 to 252.
- Deferred: a TypeScript SDK method for the OIDC exchange (no demand evidence yet). The `oidc_exchanges` replay
  marker is not sealed (documented limitation, ADR-020).
- Publishing crates and the npm package: decided in the packaging milestone (M9).
- Not available on the development machine: Docker, WSL, cargo-fuzz, cargo-mutants (mutation checks by hand). The
  systemd and container tests run in CI only.

## Next exact action

M7: write ADR-023 (dynamic PostgreSQL credentials). Define the lease model (create, renew, revoke, expiry, recovery
after a crash between creating a role and recording the lease), the provider boundary (only as general as one real
provider needs) and how leases relate to grants and the audit log; test against a real PostgreSQL service container
in CI; decide in the ADR whether any stable surface changes.

## Resume

```bash
cd A:/BloopLab/SecretFlow   # local directory keeps its old name; remote is bloopdex/guardchange
git status -sb && git log --oneline -5
gh run list -R bloopdex/guardchange --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
