# Evolution status

Read this first when resuming. Plan: EVOLUTION_MASTER_PLAN.md. Decisions: EVOLUTION_DECISIONS.md.

| Item | Value |
|---|---|
| Current release | **1.3.0** (annotated tag `v1.3.0` on `ef38de8`, release run 52197225894, Latest) |
| Current milestone | M3: Stage H, operational maturity, for 1.4.0 |
| Current objective | Readiness endpoint and Prometheus metrics (no secret-bearing labels); config validation command |
| Last verified commit | `ef38de8` (main): PR #12 CI and the release run green on Linux, Windows and macOS |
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

- M2, 1.3.0: audit anchor file (ADR-015, PR #9), lifecycle seal (ADR-016, schema 7, PR #10), each with an independent
  review whose findings were fixed before merge, and mutation checks; `server verify-backup` and docs/recovery.md
  (PR #11); threat-model row T22. Release verified: dry run 52195948238, checksums (plus an independent hash), the
  published archives checked against `SHA256SUMS`, both Windows binaries print `guardchange 1.3.0`, walkthrough 62/62
  and an upgrade from the published 1.2.0 on the published binary; CI upgrades from published 1.0.0, 1.1.0 and 1.2.0.

## Outstanding

- M2 to M8 (EVOLUTION_MASTER_PLAN.md).
- Publishing crates and the npm package (names verified free in D1): deferred until the API is stable for 2.x
  planning; no blocker.

## Next exact action

M3: measure what operators need first. Today the server has `/v1/health` and `/v1/status` only. Add a readiness
endpoint (store open, seal and anchor checks passing) and Prometheus metrics whose labels never carry secret paths
or identities unless decided in an ADR; then `server check-config`. Each with tests, before the Windows service
decision, systemd hardening in CI and the container image.

## Resume

```bash
cd A:/BloopLab/SecretFlow   # local directory keeps its old name; remote is bloopdex/guardchange
git status -sb && git log --oneline -5
gh run list --limit 5
cargo fmt --all --check && cargo clippy --workspace --all-targets --locked -- -D warnings && cargo test --workspace --locked
(cd sdk/typescript && npx tsc --noEmit -p . && npm test)
```
