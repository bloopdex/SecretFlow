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
