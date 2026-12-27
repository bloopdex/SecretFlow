# Evolution status

Read this first when resuming. Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md.

| Item | Value |
|---|---|
| Current release | 1.1.0 (tag `v1.1.0` on `8759019`) |
| Current milestone | M1: rename to GuardChange (ADR-014), for 1.2.0 |
| Current objective | Rename on branch `rename-guardchange` (PR #8), with compatibility for 1.x installs |
| Last verified commit | `276c67f` (main), CI 52155903121 green on Linux, Windows and macOS |
| Known defects | none open (F-M1-1, HKDF salt renamed, fixed on the branch before release: EVOLUTION_CHANGELOG.md) |
| Security findings | none open; history in POST_1_0_STATUS.md |
| Blockers | none |

## Completed

- Baseline verified (EVOLUTION_MASTER_PLAN.md, *Baseline*).
- Naming decision D1.
- Rename implemented with compatibility (ADR-014); F-M1-1 fixed; upgrade-from-release CI job.

## Outstanding

M1 to M8 (EVOLUTION_MASTER_PLAN.md).

## Next exact action

PR #8 green on every job (including `upgrade`) → operator walkthrough on a fresh release build → merge → rename the
GitHub repository to `bloopdex/guardchange` → release dry run → tag `v1.2.0` → verify the published release.

## Resume

```bash
cd A:/BloopLab/SecretFlow   # (renamed repository directory: unchanged locally)
git status -sb && git log --oneline -5
gh run list --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
