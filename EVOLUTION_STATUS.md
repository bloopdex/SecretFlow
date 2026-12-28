# Evolution status

Read this first when resuming: it is the continuation record (current state, next exact action, resume commands).
Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md. Per-step evidence: EVOLUTION_CHANGELOG.md.

| Item | Value |
|---|---|
| Current release | **1.10.1** (annotated tag `v1.10.1` on `424ff11`, release run 52357582031, Latest): a packaging release of the 1.10.0 code (D9). Image `ghcr.io/bloopdex/guardchange:1.10.1` = `sha256:b73a0bcd…e629` (also `1.10`, `1`, `latest`); every file and the image attested. **crates.io and npm: not yet published**: both registries refused the first upload on owner account settings (EVOLUTION_HANDOFF.md, items 1–3); the job re-runs without a new release |
| Lifecycle state | **CLOSED** (2026-12-28): the development programme is complete (phases 0–10, post-1.0, evolution M1–M9); v1.10.1 (the 1.10.0 product, packaged for the registries) is the completed product baseline |
| Operational state | **MAINTENANCE** (MAINTENANCE.md): fixes only; a new feature or architectural initiative needs a new, explicit owner authorization |
| Current objective | none beyond maintenance (MAINTENANCE.md). The future opportunities in EVOLUTION_HANDOFF.md are optional, not unfinished work |
| Last verified commit | `1678ecc` (main, the v1.10.0 tag): PR #31 CI (18 checks) and the release run green on Linux, Windows and macOS. Records commit `cb2ad27`: ci 52333173768 and codeql 52333173749 green. The closure commit follows it (EVOLUTION_CHANGELOG.md) |
| Repository | github.com/bloopdex/guardchange (renamed from bloopdex/SecretFlow, which redirects) |
| GitHub state | 0 open CodeQL alerts (10 re-opened by the rename's path change were re-verified and dismissed with reasons, 2026-12-28); 0 Dependabot alerts; rulesets: no force-push or deletion on `main`, immutable release tags, and (since 2026-12-28) "main: CI must pass" with 17 required checks and an admin bypass; secret scanning with push protection, 0 alerts; PRs #30 and #31 merged, no open PRs, no unmerged branches (MAINTENANCE.md, *Repository safeguards*) |
| Known defects | none open |
| Security findings | none open. M9: full review of the tree (two reviewers) and a review of the fixes: 1 high, 4 medium, 7 low plus 2 gaps in the fixes, all fixed with mutation-checked regression tests or documented with reasons (ADR-025, CHANGELOG 1.10.0). M8: two reviews of PR #29 (findings fixed: unused or inactive findings the audit log could not back, approval attribution) and a pre-release review (2 important: a grant behind an overlapping temporary one was reported unused; a simulated `grant add` dropped the expiry; both fixed with tests before the release). M7: the PR #27 review found 10 low items (fixed: duplicate roles, unvalidated verify input, repeated `{password}`, vacuous test steps; documented: cancel and `--force`); the pre-release review found 2 important (a staged value could set the password of the role in use; the admin-role check trusted `PGUSER`), both fixed with database-side checks and regression cases before the release |
| Blockers | none |
| Relevant ADRs | 012, 013, 014, 015, 016, 017 (readiness, metrics), 018 (check-config), 019 (deployment packaging), 020 (OIDC token exchange), 021 (master key protection), 022 (audit witness), 023 (PostgreSQL alternating roles), 024 (access review and policy simulation), 025 (maturity release) |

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
- M7, 1.8.0: PostgreSQL credentials rotated through two alternating login roles, gated by adoption (ADR-023, PR #27);
  no lease engine (Phase 0's "not another Vault" verdict, and leases would bypass the adoption gate). Providers gain
  optional `generate` and `retire` phases; `deploy/providers/guardchange-postgres`; CI job `postgres` against
  PostgreSQL 17. Reviews: PR #27 (10 low, fixed or documented) and pre-release (2 important, fixed in PR #28). Release
  verified: dry run 52257444796, release run 52258805639, published archives against `SHA256SUMS` and an independent
  hash (`6c5b1296…8a9e`), both Windows binaries print `guardchange 1.8.0`, walkthrough 62/62 and an upgrade from
  the published 1.7.0 on the published binary; every image tag resolves anonymously to the pushed digest.
- M8, 1.9.0: access review and policy simulation over the existing grant model; no roles (ADR-024, PR #29; D6).
  `access review` derives each grant's last use from the verified audit log, with findings (`unused` only where
  every use is audited); `access simulate FILE` lists every decision a grants file would change and the grant
  diff, changing nothing. No schema change. Reviews: PR #29 (two independent reviews, mutation checks 7/7 and 5/5)
  and pre-release (2 important, fixed in PR #30). Release verified: dry run 52312507018, release run 52315455634,
  published archives against `SHA256SUMS` and an independent hash (`2849e2ce…07fc`), the Windows binary prints
  `guardchange 1.9.0`, walkthrough 62/62 and an upgrade from the published 1.8.0 on the published binary; every
  image tag resolves anonymously to the pushed digest.
- M9, 1.10.0: the maturity release (ADR-025, PR #31; D7). Build provenance attestations for every release file and
  the image (verified pinned to the tag; a tampered file fails); the TypeScript SDK compiled and attached as a
  release asset (it could not be used from `node_modules` before); no registry publishing; the compatibility
  contract for every surface added since 1.0 and a support policy; a full security review with every finding fixed
  or documented; 1.10.0, not a major. Release verified: dry run 52327293233, release run 52329572148, published
  files against `SHA256SUMS` and an independent hash (`47ee7902…cefdc`), attestations, the Windows binary prints
  `guardchange 1.10.0`, walkthrough 62/62 and upgrades from published 1.0.0 and 1.9.0 on the published binary, the
  SDK installed from its release URL; every image tag resolves anonymously to the pushed digest.

## Tests last executed

2026-12-28, Windows 11, on `f4cac7b` (= `1678ecc` content): fmt, clippy `-D warnings`, 113 Rust tests (0 failed),
TypeScript 2 tests and the SDK package test, cargo-deny, operator walkthrough 62/62 (release build and published
binary), upgrades from published 1.0.0 and 1.9.0, benchmarks of 1.9.0 and 1.10.0 back to back (docs/benchmarks.md).
Hosted CI on `1678ecc`: lint, tests on Linux, Windows and macOS, TypeScript SDK and its package, upgrade (published
1.0.0–1.9.0), systemd, full-disk, witness (SeaweedFS), postgres (PostgreSQL 17), container, oidc (real GitHub Actions
tokens), supply-chain (cargo-deny), secrets scan (gitleaks), CodeQL.

## Outstanding

- Access review limits (ADR-024): listing, describing, audit reads and admin reads leave no success event, so
  grants with `list`, `audit`, `admin` or `rotate` get no `unused` finding.
- Not tested: the PostgreSQL provider against PostgreSQL other than 17, and with an admin connection using a service
  file or `.pgpass` (the role check asks the database, so it does not depend on them).
- Not tested: the witness path of `guardchange-rotate-credential` (the systemd job covers the anchor file); the
  same-name 412 branch of a witness write; witnesses other than SeaweedFS (AWS S3 needs credentials the project does
  not hold). The rotation script misreads `Environment=` values containing spaces (pre-existing).
- Not testable here: the TPM2 path of the credential (CI runners have no TPM; the host key is tested), systemd
  250 to 252.
- Deferred: a TypeScript SDK method for the OIDC exchange (no demand evidence yet). The `oidc_exchanges` replay
  marker is not sealed (documented limitation, ADR-020).
- Registry publishing (D9): 1.10.1 is publishable and the release job is in place, but the first upload was refused
  by both registries: crates.io needs a verified account email, npm needs a token that bypasses 2FA. Owner actions,
  then `gh run rerun 52357582031 --failed` (EVOLUTION_HANDOFF.md). Rotate the two tokens pasted into the
  conversation afterwards.
- Not available on the development machine: Docker, WSL, cargo-fuzz, cargo-mutants (mutation checks by hand). The
  systemd and container tests run in CI only.

## Next exact action

None. The lifecycle is closed; maintenance follows MAINTENANCE.md. The actions only the owner can take are listed
in EVOLUTION_HANDOFF.md (*Decisions only the maintainer can make*).

## Resume

```bash
cd A:/BloopLab/SecretFlow   # local directory keeps its old name; remote is bloopdex/guardchange
git status -sb && git log --oneline -5
gh run list -R bloopdex/guardchange --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
