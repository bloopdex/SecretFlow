# Proposed change to the BloopLab Source of Truth: bring GuardChange (formerly SecretFlow) to 1.9.0

Status: **proposal.** `A:\BloopLab\BloopLab-SOURCE-OF-TRUTH.md` was not edited: another session rebuilt it as
version 2.0.0 (last change seen 2026-12-28 00:34), and that version already registers GuardChange, as of 1.2.0.
This file now lists only the delta from that version to the state on 2026-12-28 after the 1.9.0 release. Every
fact below is checked against the repository and GitHub (evidence: `EVOLUTION_STATUS.md`).

The earlier proposal (a new §6.15 and §8 row for the 1.0.x layout) is superseded; it is in git history.

## 1. Project row (SOT line ≈ 245, "Active projects" table)

- Phase column: "Evolution (1.9.0 released; milestone M9, maturity release, next)".
- Version column: **v1.9.0** (2026-12-28).

## 2. Decisions list (SOT line ≈ 1589)

Replace "015 … `[PLANNED]`, implementation in progress" with:

- 015 external audit anchor file, which detects database rollback (released in 1.3.0);
- 016 lifecycle state sealed with the authorization state (1.3.0, schema 7);
- 017 readiness and metrics endpoints (1.4.0);
- 018 `server check-config` read-only preflight (1.4.0);
- 019 deployment packaging: hardened systemd units and a distroless container image (1.4.0);
- 020 OIDC token exchange: workload JWTs traded for short-lived tokens, replay refused (1.5.0, schema 8);
- 021 master key as an encrypted systemd credential with a tested rotation script; no KMS client (1.6.0);
- 022 audit witness in S3-compatible storage, deletes denied by bucket policy (1.7.0);
- 023 PostgreSQL credentials rotated through two alternating roles, gated by adoption; no lease engine (1.8.0);
- 024 access review and policy simulation over the existing grants; no roles (1.9.0).

## 3. Release table (SOT line ≈ 1662)

| Version | Commit | Notes |
|---|---|---|
| 1.3.0 | `ef38de8` | "GuardChange 1.3.0"; release run 52197225894; audit anchor, sealed lifecycle state, `verify-backup` |
| **1.4.0** | `2f35b0b` | "GuardChange 1.4.0"; release run 52214934697; assets `guardchange-1.4.0-*` plus `SHA256SUMS` `[VERIFIED]`; container image `ghcr.io/bloopdex/guardchange:1.4.0` (also `1.4`, `1`, `latest`), digest `sha256:40bfa145…c8ac4`, pullable anonymously `[VERIFIED]` |
| **1.5.0** | `5dface8` | "GuardChange 1.5.0"; release run 52225397366; OIDC token exchange; assets `guardchange-1.5.0-*` plus `SHA256SUMS` `[VERIFIED]`; image `ghcr.io/bloopdex/guardchange:1.5.0` (also `1.5`, `1`, `latest`), digest `sha256:02c81639…0160` `[VERIFIED]` |
| **1.6.0** | `49af48d` | "GuardChange 1.6.0"; release run 52237174629; key protection (ADR-021), fault injection; assets `guardchange-1.6.0-*` plus `SHA256SUMS` `[VERIFIED]`; image `ghcr.io/bloopdex/guardchange:1.6.0` (also `1.6`, `1`, `latest`), digest `sha256:af2e8cfe…be29` `[VERIFIED]` |
| **1.7.0** | `42916bc` | "GuardChange 1.7.0"; release run 52249806245; audit witness (ADR-022); assets `guardchange-1.7.0-*` plus `SHA256SUMS` `[VERIFIED]`; image `ghcr.io/bloopdex/guardchange:1.7.0` (also `1.7`, `1`, `latest`), digest `sha256:f6e789b2…7e9c` `[VERIFIED]` |
| **1.8.0** | `21bdf18` | "GuardChange 1.8.0"; release run 52258805639; PostgreSQL alternating roles (ADR-023); assets `guardchange-1.8.0-*` plus `SHA256SUMS` `[VERIFIED]`; image `ghcr.io/bloopdex/guardchange:1.8.0` (also `1.8`, `1`, `latest`), digest `sha256:1c7ddbc3…a098` `[VERIFIED]` |
| **1.9.0** | `17f587f` | "GuardChange 1.9.0"; Latest; release run 52315455634; access review and policy simulation (ADR-024); assets `guardchange-1.9.0-*` plus `SHA256SUMS` `[VERIFIED]`; image `ghcr.io/bloopdex/guardchange:1.9.0` (also `1.9`, `1`, `latest`), digest `sha256:e5360658…997f` `[VERIFIED]` |

## 4. Status row (SOT line ≈ 2486)

| Project | State | Version | Release | Repo / branch | HEAD | CI | Tests | Phase | Activity | Open issues |
|---|---|---|---|---|---|---|---|---|---|---|
| **SecretFlow** (GuardChange) | Released | 1.9.0 | v1.9.0 (2026-12-28) | `bloopdex/guardchange` / `main` | `17f587f` plus record commits | **Passing** (ci incl. systemd, full-disk, witness, postgres, container and oidc jobs, codeql) | 108 Rust + 2 TypeScript; operator walkthrough 62/62 on the published binary; CI upgrades from published 1.0.0–1.8.0 | **Evolution** (M9 next) | Active development | CodeQL: 0 open (all triaged with documented reasons); M9 plan in `EVOLUTION_MASTER_PLAN.md` |

## 5. Changelog line (Appendix C)

`2.0.N (2026-12-28): GuardChange to v1.9.0 (project row, decisions 015–024, release table, status row).`
