# Evolution status

Read this first when resuming. Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md.

| Item | Value |
|---|---|
| Current release | **1.2.0** (annotated tag `v1.2.0` on `2a62e61`, release run 52185212180, Latest) |
| Current milestone | M2: Stage A, integrity and recovery, for 1.3.0 |
| Current objective | Recovery: `server verify-backup`, recovery guide; then threat-model pass and 1.3.0 |
| Last verified commit | `2a62e61` (main): CI 52183137400, CodeQL and the release run green on Linux, Windows and macOS |
| Repository | github.com/bloopdex/guardchange (renamed from bloopdex/SecretFlow, which redirects) |
| Known defects | none open (F-M1-1 fixed before release: EVOLUTION_CHANGELOG.md) |
| Security findings | none open; history in POST_1_0_STATUS.md |
| Blockers | none |
| Relevant ADRs | 012 (authorization seal), 013 (Windows ACLs), 014 (rename), 015 (audit anchor), 016 (lifecycle seal) |

## Completed

- Baseline verified (EVOLUTION_MASTER_PLAN.md, *Baseline*).
- M1, 1.2.0: rename to GuardChange with compatibility (ADR-014), PR #8. F-M1-1 fixed; frozen-format known-answer
  test; CI job `upgrade` from the published 1.0.0 and 1.1.0 binaries. Release verified: dry run 52183181598,
  checksums, the published Windows archive downloaded and checked against `SHA256SUMS`, both binaries print
  `guardchange 1.2.0`, operator walkthrough 62/62 on the published binary, upgrades from published 1.0.0 and 1.1.0.

- M2 in progress (unreleased, on main): audit anchor file (ADR-015, PR #9) and lifecycle seal (ADR-016, schema 7,
  PR #10), each with an independent review whose findings were fixed before merge, and mutation checks.

## Outstanding

- M2 to M8 (EVOLUTION_MASTER_PLAN.md).
- Publishing crates and the npm package (names verified free in D1): deferred until the API is stable for 2.x
  planning; no blocker.

## Next exact action

M2: `server verify-backup` (check a backup file offline without touching live data: open read-only copy, versions,
chain, seal, optional anchor comparison) and docs/recovery.md covering master-key loss, corrupted storage,
interrupted migration, failed rotation/upgrade, compromised credentials, lost admin access; each procedure exercised
by a test or the walkthrough. Then threat-model pass, walkthrough, release 1.3.0.

## Resume

```bash
cd A:/BloopLab/SecretFlow   # local directory keeps its old name; remote is bloopdex/guardchange
git status -sb && git log --oneline -5
gh run list --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
