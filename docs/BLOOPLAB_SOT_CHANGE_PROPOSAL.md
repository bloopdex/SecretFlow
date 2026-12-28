# Proposed change to the BloopLab Source of Truth: bring GuardChange (formerly SecretFlow) to 1.5.0

Status: **proposal.** `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md` was not edited: another session rebuilt it as
version 2.0.0 (last change seen 2026-12-28 00:34), and that version already registers GuardChange, as of 1.2.0.
This file now lists only the delta from that version to the state on 2026-12-28 after the 1.5.0 release. Every
fact below is checked against the repository and GitHub (evidence: `EVOLUTION_STATUS.md`).

The earlier proposal (a new §6.15 and §8 row for the 1.0.x layout) is superseded; it is in git history.

## 1. Project row (SOT line ≈ 245, "Active projects" table)

- Phase column: "Evolution (1.5.0 released; milestone M5 / 1.6.0, key protection and fault injection, next)".
- Version column: **v1.5.0** (2026-12-28).

## 2. Decisions list (SOT line ≈ 1589)

Replace "015 … `[PLANNED]`, implementation in progress" with:

- 015 external audit anchor file, which detects database rollback (released in 1.3.0);
- 016 lifecycle state sealed with the authorization state (1.3.0, schema 7);
- 017 readiness and metrics endpoints (1.4.0);
- 018 `server check-config` read-only preflight (1.4.0);
- 019 deployment packaging: hardened systemd units and a distroless container image (1.4.0);
- 020 OIDC token exchange: workload JWTs traded for short-lived tokens, replay refused (1.5.0, schema 8).

## 3. Release table (SOT line ≈ 1662)

| Version | Commit | Notes |
|---|---|---|
| 1.3.0 | `ef38de8` | "GuardChange 1.3.0"; release run 52197225894; audit anchor, sealed lifecycle state, `verify-backup` |
| **1.4.0** | `2f35b0b` | "GuardChange 1.4.0"; Latest; release run 52214934697; assets `guardchange-1.4.0-*` plus `SHA256SUMS` `[VERIFIED]`; container image `ghcr.io/bloopdex/guardchange:1.4.0` (also `1.4`, `1`, `latest`), digest `sha256:40bfa145…c8ac4`, pullable anonymously `[VERIFIED]` |
| **1.5.0** | `5dface8` | "GuardChange 1.5.0"; Latest; release run 52225397366; OIDC token exchange; assets `guardchange-1.5.0-*` plus `SHA256SUMS` `[VERIFIED]`; image `ghcr.io/bloopdex/guardchange:1.5.0` (also `1.5`, `1`, `latest`), digest `sha256:02c81639…0160` `[VERIFIED]` |

## 4. Status row (SOT line ≈ 2486)

| Project | State | Version | Release | Repo / branch | HEAD | CI | Tests | Phase | Activity | Open issues |
|---|---|---|---|---|---|---|---|---|---|---|
| **SecretFlow** (GuardChange) | Released | 1.5.0 | v1.5.0 (2026-12-28) | `bloopdex/guardchange` / `main` | `5dface8` plus record commits | **Passing** (ci incl. systemd, container and oidc jobs, codeql) | 97 Rust + 2 TypeScript; operator walkthrough 62/62 on the published binary; CI upgrades from published 1.0.0–1.4.0 | **Evolution** (M5 / 1.6.0 next) | Active development | CodeQL: 0 open (all triaged with documented reasons); M5–M9 plan in `EVOLUTION_MASTER_PLAN.md` |

## 5. Changelog line (Appendix C)

`2.0.N (2026-12-28): GuardChange to v1.5.0 (project row, decisions 015–020, release table, status row).`
