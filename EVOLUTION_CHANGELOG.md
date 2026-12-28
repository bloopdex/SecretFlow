# Evolution changelog

Programme-level log: one entry per milestone step, with its evidence. Product changes are in CHANGELOG.md.

## 2026-12-27

- Baseline verified at `276c67f` (EVOLUTION_MASTER_PLAN.md).
- D1: rename to GuardChange decided after a fresh registry, domain and trademark-aggregator check.
- M1 rename implemented on `rename-guardchange` (PR #8): crates, binary, packages, `GUARDCHANGE_*` with `SECRETFLOW_*`
  fallback, an existing `secretflow.db` and client profile kept in place, a `secretflow` copy in the archives.
- Finding F-M1-1 (critical, caught before release): the mechanical rename also changed the HKDF salt (`b"secretflow"`),
  so 1.2 builds could not open any existing database (`wrong_master_key`). Found by the operator walkthrough on a
  real 1.0.0 database; every CI test missed it because each creates its database with the current code. Fixed by
  restoring the salt, a known-answer test over every on-disk format (identical output on the v1.1.0 source;
  mutation-checked), and a CI job `upgrade` that upgrades installations made by the published 1.0.0 and 1.1.0 binaries.
- PR #8 merged (`2a62e61`); repository renamed to `bloopdex/guardchange` (old URL answers 301).
- **1.2.0 released**: dry run 52183181598, tag `v1.2.0` (annotated, `2a62e61`), release run 52185212180 with every
  CI gate including `upgrade`. Published Windows archive verified against `SHA256SUMS`; walkthrough 62/62 and upgrades
  from 1.0.0 and 1.1.0 on the published binary. Build checksums differ between the dry run and the release run
  (builds are not reproducible; noted, not a gate).

## 2026-12-28

- PR #9 merged: audit anchor file (ADR-015). Independent review: no acceptance hole; 5 medium + 4 low robustness
  findings fixed before merge (rotation race, unchecked write, stale temp file, run-time mismatch now stops the
  server, deployment advice). Mutation checks: one surviving mutant led to a new test case.
- PR #10 merged: lifecycle state sealed (ADR-016, schema 7). Independent review: 1 medium (upgrade path re-triggered
  by truncation) closed with a birth marker for new databases and the anchor for upgraded ones; lows fixed. Measured:
  fetch unchanged, rotation +2 ms. CI upgrade job now covers 1.0.0, 1.1.0 and 1.2.0.
- PR #11 merged: `server verify-backup` and docs/recovery.md (each procedure linked to the test that exercises it).
- PR #12 merged: release preparation (version 1.3.0, threat-model row T22 for restoring an unverified backup).
- **1.3.0 released**: dry run 52195948238 (artifacts verified against `SHA256SUMS` and an independent hash), tag
  `v1.3.0` (annotated, `ef38de8`), release run 52197225894 with every CI gate. Published archives verified against
  `SHA256SUMS`; both Windows binaries print `guardchange 1.3.0`; walkthrough 62/62 and an upgrade from the published
  1.2.0 on the published binary.
- PR #13 merged: `/v1/ready` and `/v1/metrics` (ADR-017). Independent review: no code issue; documentation overstatements
  (labels, audit of token-less scrapes) fixed before merge. Mutation: readiness without the seal check is caught. Three
  CodeQL log-injection alerts on e2e assertion messages dismissed as test-only (same as #6).
