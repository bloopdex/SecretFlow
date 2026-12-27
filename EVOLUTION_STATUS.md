# Evolution status

Read this first when resuming. Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md.

| Item | Value |
|---|---|
| Current release | 1.1.0 (tag `v1.1.0` on `8759019`) |
| Current milestone | M1: rename to GuardChange (ADR-014), for 1.2.0 |
| Current objective | Rename on branch `rename-guardchange`, with compatibility for 1.x installs |
| Last verified commit | `276c67f` (main), CI 52155903121 green on Linux, Windows and macOS |
| Known defects | none open |
| Security findings | none open; history in POST_1_0_STATUS.md |
| Blockers | none |

## Completed

- Baseline verified (EVOLUTION_MASTER_PLAN.md, *Baseline*).
- Naming decision D1.

## Outstanding

M1 to M8 (EVOLUTION_MASTER_PLAN.md).

## Next exact action

Rename the crates, binary and packages on branch `rename-guardchange`, add the compatibility layer and its tests,
then open a PR.

## Resume

```bash
cd A:/BloopLab/SecretFlow   # (renamed repository directory: unchanged locally)
git status -sb && git log --oneline -5
gh run list --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
