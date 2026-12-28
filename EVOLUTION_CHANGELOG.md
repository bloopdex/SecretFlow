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
- Rename follow-up: 10 CodeQL alerts re-opened under the new paths (`crates/guardchange/...`) were each re-read and
  dismissed with a reason (test-only code, an RFC test vector, typed serde input, CLI messages that print ids, names
  and paths but never a value or token). 0 open after.
- PR #14 merged: `server check-config` (ADR-018). Independent review: 2 important findings fixed before merge (a key
  readable by others failed although `run` accepts it, which would block container secret mounts; no-write tests
  blind to WAL-only writes), and the minor ones. Mutations caught: an always-passing permission check, a preflight
  that skips the seal.
- PR #15 merged: deployment packaging (ADR-019). First runs of the CI jobs: `systemd` exposure 1.1, `container` OK.
- PR #16 merged: release 1.4.0 preparation with the fixes from the independent pre-release review of `v1.3.0..main`:
  5 important findings (the anchor not writable under the hardened unit while the server only logged it, so `run`
  now anchors at startup and refuses; a proxy-variable typo read as true; a non-numeric image user that Kubernetes
  cannot verify; an image tag the docs used but the release never pushed; `latest` movable by an older patch) and
  4 low ones, all fixed.
- **1.4.0 released**: dry run 52213498463, tag `v1.4.0` (annotated, `2f35b0b`), release run 52214934697. Published
  archives verified against `SHA256SUMS` and an independent hash; both Windows binaries print `guardchange 1.4.0`;
  walkthrough 62/62 and an upgrade from published 1.3.0 on the published binary. `ghcr.io/bloopdex/guardchange`
  tags `1.4.0`, `1.4`, `1` and `latest` resolve anonymously to the pushed digest `sha256:40bfa145…c8ac4`.
- Re-plan after M3 (EVOLUTION_MASTER_PLAN.md): M4 OIDC exchange, M5 key protection and fault injection, M6 external
  audit witness, M7 PostgreSQL leases, M8 policy model, M9 maturity release.
- PR #17 merged: OIDC token exchange (ADR-020, schema 8, `jsonwebtoken` 12 on aws-lc-rs). The first CI run of the new
  `oidc` job failed with "no rule matches": GitHub issues this repository's `sub` in the immutable-ID form
  (`repo:bloopdex@76752393/guardchange@1513567103:…`). The CI script now accepts both forms and binds
  `repository_id`, and the docs say so. An independent review found 8 issues, all fixed before merge (ffa42ed): a
  replay window inside the expiry leeway, the CLI sending a JWT over plain HTTP, refusals outside the audit failure
  budget, exchanged tokens counted against the 50-token self-issue cap, the key-cache lock held across a fetch, a
  prune filter too wide, admin identities exchangeable, stale keys used forever (now at most 24 h).
- PR #19 merged: second independent review, 5 findings fixed: an `exp + leeway` boundary re-check in the core, an
  exchanged token minting for others after its identity later gained admin, error mapping and audit detail, a
  cold-cache prefetch at startup, and the unsealed replay marker documented as a limitation.
- PR #18 merged: release 1.5.0 preparation (changelog, versions, walkthrough record, upgrade matrix with 1.4.0).
- Dry run 1 failed in the `oidc` job: "unknown key id", because requests arriving while the startup prefetch was in
  flight were refused (a regression from #19). PR #20 merged: such requests wait at most 5 s on a condition variable;
  a test with a slow local issuer covers it, and a mutation (wait 0) is caught.
- **1.5.0 released**: dry run 52224367102 on `5dface8`, tag `v1.5.0` (annotated), release run 52225397366. Published
  archives verified against `SHA256SUMS`; an independent hash of the Windows zip (`61566c23…b3b3`) matches; both
  Windows binaries print `guardchange 1.5.0`; walkthrough 62/62 and an upgrade from published 1.4.0 on the published
  binary. `ghcr.io/bloopdex/guardchange` tags `1.5.0`, `1.5`, `1` and `latest` resolve anonymously to the pushed
  digest `sha256:02c81639…0160`.
- Records for 1.5.0 committed (17d6595).
- PR #21 merged: master key as an encrypted systemd credential (ADR-021). First CI run failed on a test artifact (two
  backups in the same second). A review found 2 important issues in the documented rotation: a failed encryption
  could be followed by deleting the only copy of the new key, and the new key was never escrowed. Rotation became a
  script the CI job runs.
- PR #22 merged: fault injection. The backup kill test failed at step 6 before the fix: `VACUUM INTO` wrote to the
  final name, so a killed backup left a truncated `guardchange-*.db`. Fixed with `.partial` and a rename. Review
  (low only): directory entries synced for the new key and backups (a power loss could otherwise undo the key file
  the database depends on), `disk_full` named, tests made strict. A starved offline writer gets a retryable `busy`
  (documented, not a defect).
- PR #23 merged: release 1.6.0 preparation. Pre-release review: 4 important (the TPM PCR 7 default and its outage
  risk, the script's preconditions checked only after the re-key, the anchor parsed in one spelling and success
  reported without the server staying up, the converted plain key left on disk) and 7 low, all fixed. A server
  whose key was rotated under it now says `wrong_master_key`, not `authz_tampered`; a first attempt mislabelled
  tampering and was caught by the existing tamper test.
- **1.6.0 released**: dry run 52235727684 on `49af48d`, tag `v1.6.0` (annotated), release run 52237174629. Published
  archives verified against `SHA256SUMS`; an independent hash of the Windows zip (`aa3f5208…1b26`) matches; both
  Windows binaries print `guardchange 1.6.0`; walkthrough 62/62 and an upgrade from published 1.5.0 on the
  published binary. `ghcr.io/bloopdex/guardchange` tags `1.6.0`, `1.6`, `1` and `latest` resolve anonymously to the
  pushed digest `sha256:af2e8cfe…be29`.
- PR #24 merged: audit witness (ADR-022). MinIO's images and binaries were withdrawn (410 Gone, Docker Hub 404), so
  SeaweedFS 4.59 was checked by hand (`If-None-Match: *` gives 412; a bucket policy denies the server's user single
  and multi-object deletes and policy changes; the administrator can still delete) and adopted for CI. Review: 1
  important (a name like `5-x` sorts after every real entry and was accepted, so the server's credential could plant
  a copy of the rolled-back head's entry and make `server check` pass; fixed with strict names; the CI script plants
  that decoy and the old parser fails it), 3 low (a distinct `witness_newer_entries` log code taken; the other two
  documented).
- PR #25 merged: release 1.7.0 preparation. Pre-release review: the docs overstated the witness against root on the
  host, who can repoint its configuration (now stated, with an off-host `audit verify` check); check-config warned on
  the recommended 0640 mode (rule matched); listings capped at 1000 pages; an e2e test that an anchor file and a
  witness are refused together from flags or variables.
- PR #26 merged: the first dry run's notes began "survives a compromised host"; corrected before tagging.
- **1.7.0 released**: dry run 52248247808 on `42916bc`, tag `v1.7.0` (annotated), release run 52249806245. Published
  archives verified against `SHA256SUMS`; an independent hash of the Windows zip (`aa2fbdfc…fa9a`) matches; both
  Windows binaries print `guardchange 1.7.0`; walkthrough 62/62, an upgrade from published 1.6.0 and the witness test
  on the published binary. `ghcr.io/bloopdex/guardchange` tags `1.7.0`, `1.7`, `1` and `latest` resolve anonymously
  to the pushed digest `sha256:f6e789b2…7e9c`. 0 open CodeQL and Dependabot alerts.
- PR #27 merged: PostgreSQL credentials through two alternating roles (ADR-023). The CI job `postgres` passed on its
  first run. Review: 10 low (duplicate roles, unvalidated `verify` input that psql could read as an option, a
  repeated `{password}` leaking to argv, vacuous test steps; cancel and `--force` behaviour documented), fixed before
  merge.
- PR #28 merged: release 1.8.0 preparation. Pre-release review: 2 important (a value staged by someone with write
  access could make `apply` set the password of the role consumers use; the admin-role check compared only with
  `PGUSER`), fixed by asking the database before any change (the only role that can log in is never changed; neither
  role may be the admin connection's role or a superuser) and by requiring values to match the URI template; errors
  after a completion now say the rotation is completed. Regression cases in `scripts/test-postgres.sh`.
- A first local walkthrough run reported 6 failures; the cause was a wrong path to the 1.0.0 binary in the command,
  not the build. Rerun with the right path in an empty directory: 62/62.
- **1.8.0 released**: dry run 52257444796 on `21bdf18`, tag `v1.8.0` (annotated), release run 52258805639. Published
  archives verified against `SHA256SUMS`; an independent hash of the Windows zip (`6c5b1296…8a9e`) matches; both
  Windows binaries print `guardchange 1.8.0`; walkthrough 62/62 and an upgrade from published 1.7.0 on the published
  binary. `ghcr.io/bloopdex/guardchange` tags `1.8.0`, `1.8`, `1` and `latest` resolve anonymously to the pushed
  digest `sha256:1c7ddbc3…a098`. 0 open CodeQL and Dependabot alerts.
- PR #29 merged: access review and policy simulation (ADR-024). Two independent reviews; findings fixed before merge
  (no `unused` or `inactive` finding for grants whose uses are not all audited; approvals attributed to the
  action they request). A unit test checks the audit-to-action map against every authorization in the service.
  Mutation checks 7/7 and 5/5 killed.
- PR #30 merged: release 1.9.0 preparation. Pre-release review: 2 important (a grant behind an overlapping temporary
  grant was reported unused, inviting removal of access about to be needed; a simulated `grant add` dropped the
  file's expiry), fixed with tests: every allowing grant is credited, the add line carries `--expires-in-seconds`.
  Also: a simulation is capped at 1000 grants and checks identities first; the text view marks partial last-use.
- **1.9.0 released**: dry run 52312507018 on `17f587f`, tag `v1.9.0` (annotated), release run 52315455634.
  Published archives verified against `SHA256SUMS`; an independent hash of the Windows zip (`2849e2ce…07fc`)
  matches; the Windows binary prints `guardchange 1.9.0`; walkthrough 62/62 and an upgrade from published 1.8.0
  on the published binary. `ghcr.io/bloopdex/guardchange` tags `1.9.0`, `1.9`, `1` and `latest` resolve
  anonymously to the pushed digest `sha256:e5360658…997f`. 0 open CodeQL and Dependabot alerts.
- M9 (PR #31): build provenance with `actions/attest@v4`, the TypeScript SDK compiled and packed (it was unusable
  from `node_modules`: Node refuses type stripping there), the compatibility contract and support policy (ADR-025).
  Full security review by two independent reviewers, then a review of the fixes. Fixed with mutation-checked tests:
  a non-canonical audit `detail` that let an upgrade re-seal planted tokens (high); plain HTTP through an
  environment proxy, no header or body read timeout, the Windows working-directory ACL, attestation checks
  accepting any branch (medium); approvals replayable after a failure, unbounded dead rows in the sealed state, the
  TypeScript URL check, the attesting job running npm, an unverified first event on the schema-6 path (low).
  Documented: the unsealed OIDC replay records, `--server` keeping the profile's token.
- **1.10.0 released**: dry run 52327293233 on `1678ecc` (the candidate's attestation verifies for `main` and is
  refused when pinned to the tag), tag `v1.10.0` (annotated), release run 52329572148. Published files verified
  against `SHA256SUMS` and an independent hash of the Windows zip (`47ee7902…cefdc`); attestations verify for all
  four files and the image with `--source-ref refs/tags/v1.10.0`, and a tampered copy fails; walkthrough 62/62 and
  upgrades from published 1.0.0 and 1.9.0 on the published binary; the SDK installs from its release URL and
  imports. `ghcr.io/bloopdex/guardchange` tags `1.10.0`, `1.10`, `1` and `latest` resolve anonymously to
  `sha256:bbb4bf4c…abc4`. Benchmarks of 1.9.0 and 1.10.0 back to back: no regression. 0 open CodeQL and Dependabot
  alerts. Evolution programme complete.
- **Formal closure** (D8). Verified first: `main` = `cb2ad27`, clean; ci 52333173768 and codeql 52333173749 green;
  release v1.10.0 Latest, its GitHub asset digests equal `SHA256SUMS`, all 11 releases present; PRs #30 and #31
  merged, none open; 0 CodeQL, Dependabot and secret-scanning alerts. Repository: ruleset "main: CI must pass" added
  (17 required checks, admin bypass); the leftover `dependabot/cargo/chacha20poly1305-0.11.0` branch of closed PR #6
  deleted (its commits stay under the PR ref); secret-scanning extras not available (need Secret Protection). Registry
  publication not performed (D8). MAINTENANCE.md written; README status, limitations header and the `Cargo.toml`
  publishing notes corrected; the BloopLab SOT updated directly (version 2.0.1) and Logseq updated.
  **Lifecycle: CLOSED. Operational state: MAINTENANCE.**
- **1.10.1 released** (D9, the owner's decision to publish to the registries): PR #32 (crates and SDK made
  publishable, exact internal pins, a `registries` job using secrets of a `v*`-tag-only environment, a registry dry
  run on manual runs) and PR #33 (npm read a relative tarball path as a GitHub shorthand, caught by the first dry run
  52351636139). Local: `cargo publish --workspace --dry-run`, 113 Rust tests, SDK and package tests, cargo-deny. Dry
  run 52355168297 green including the registry dry run; candidate files against `SHA256SUMS`, walkthrough 62/62 and
  an upgrade from published 1.10.0. Tag `v1.10.1` (annotated, `424ff11`), release run 52357582031: GitHub release
  (Latest) and image published; published files verified (`sha256sum -c`, independent hash `0959e21d…2dce` of the
  Windows zip, attestations pinned to the tag), walkthrough 62/62 and an upgrade from 1.10.0 on the published binary;
  `1.10.1`, `1.10`, `1` and `latest` resolve to `sha256:b73a0bcd…e629`. **Registries refused the upload**:
  crates.io requires a verified account email; npm requires a token that bypasses 2FA (a direct publish of the
  verified SDK file with the same token got the same 403). Nothing reached either registry. Owner actions recorded in
  EVOLUTION_HANDOFF.md; the failed job re-runs once they are done.
