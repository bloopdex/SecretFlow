# Evolution master plan (1.1.0 → mature platform)

Owner: the evolution programme started 2026-12-27. Status: EVOLUTION_STATUS.md. Decisions: EVOLUTION_DECISIONS.md.
Versions follow docs/compatibility.md: a major version only when an ADR names a stable surface that must break.
4.0.0 is the target, not a promise. If the work does not justify it, the programme says so.

## Baseline (verified 2026-12-27, before any change)

- `main` = `origin/main` = `276c67f`, clean. Tags `v1.0.0` (`12bca84`) and `v1.1.0` (`8759019`). Release 1.1.0 is
  Latest with 4 assets.
- CI 52155903121 and CodeQL 52155903045 on `276c67f`: success. 0 open CodeQL, Dependabot or secret-scanning alerts.
  PRs #1–#7 (Dependabot) closed or merged. Four stale `dependabot/*` branches from closed PRs remain; they were left in
  place.
- Locally on Windows 11:
  - fmt and clippy `-D warnings` clean;
  - 78 Rust tests pass (0 failed, 0 ignored);
  - TypeScript `tsc --noEmit` and 2 tests pass;
  - `cargo deny`: advisories, bans, licenses and sources ok.
- Not installed locally: cargo-fuzz, cargo-mutants. Mutation checks are done by hand (break the code, watch the test
  fail).
- `BloopLab-Project-Lifecycle.md` and `STATUS.md` do not exist. The lifecycle is SOT §15; the status was
  POST_1_0_STATUS.md. SecretFlow is still absent from the SOT (proposal: docs/BLOOPLAB_SOT_CHANGE_PROPOSAL.md).

## Ordered milestones

Each milestone has acceptance criteria. A milestone is done only when they hold on hosted CI and the release is
verified on GitHub.

### M1, 1.2.0: the GuardChange name (ADR-014) (released 2026-12-27, `v1.2.0`)

- Workspace crates, binary, TypeScript package, dashboard, docs and CI renamed. The GitHub repository is renamed;
  GitHub redirects the old URL.
- Compatibility, tested:
  - `SECRETFLOW_*` environment variables still work when the `GUARDCHANGE_*` ones are unset;
  - an existing `secretflow.db` data directory and the old profile location are still used;
  - release archives also contain a `secretflow` binary;
  - on-disk formats, crypto domain strings, the token prefix and the key-file header are unchanged.
- Upgrade from the 1.1.0 binary's data passes in the walkthrough.

### M2, 1.3.0: Stage A, integrity and recovery (released 2026-12-28, `v1.3.0`)

- **External audit anchors (ADR-015).** The audit head is signed into a checkpoint that is written to a place the
  database writer cannot rewrite. The server refuses to start, and `check` fails, when the database is behind the
  newest checkpoint. Tests roll a database back behind a checkpoint, with and without the audit tail.
- **Seal the lifecycle state** (versions, rotations, consumers) or document precisely why not. Tests mirror the
  ADR-012 ones.
- **Recovery:**
  - `server verify-backup` checks a backup without touching live data;
  - recovery guide covering master-key loss, corrupted storage, interrupted migrations, failed rotation and upgrade,
    compromised credentials and lost admin access;
  - each procedure exercised by a test or the walkthrough.
- **Threat model updated; independent review; every confirmed finding fixed with a regression test.**

### M3, 1.4.0: Stage H, operational maturity

- Readiness endpoint and Prometheus metrics without labels that carry secrets. Configuration validation command.
- A Windows service, if it can be done safely without `unsafe`, or a documented decision.
- Systemd hardening tested in CI.
- A container image (distroless, non-root), as Weftcheck does. Backup scheduling guidance; retention.

### M4: Stage B, workload identity (OIDC)

- Trust configuration, JWT verification with a maintained JOSE crate, JWKS caching and rotation, claim rules,
  short-lived tokens, audit.
- Negative tests: expired, wrong issuer or audience, `alg: none`, key confusion, replay, malformed input. A real
  GitHub Actions login in CI.
- Additive, so a 1.x minor, unless the policy work in M5 changes the model.

### M5: Stage D, policy model

- Roles and namespaces, access reviews, expiry, policy simulation and explanation, separation of duties.
- Whether this needs 2.0.0 is decided by ADR: a 2.0.0 only if path or grant semantics must change incompatibly. The
  migration tool, rollback and compatibility tests come first.

### M6: Stage C, dynamic credentials

- A PostgreSQL provider with leases (create, renew, revoke, expire, crash recovery), tested against a real
  PostgreSQL in CI.
- Other providers only with demand and tests.
- A provider architecture that might justify 3.0.0, decided by ADR.

### M7: Stages E, F, G

- Integrations: a GitHub Actions action and Kubernetes delivery through the agent.
- Dashboard work for the new capabilities.
- Scale measurements before any architecture change.

### M8: Maturity release

- A complete security review, the compatibility contract, the support policy, verified artifacts, published packages
  (crates.io and npm) once the name and ownership are settled.
- Labelled 4.0.0 only if earlier majors happened for real reasons and this release carries the mature-platform
  contract. Otherwise the correct version, explained.

## Rejected or deferred up front

- HA, distributed coordination: only if M7 measurements show the single node is insufficient. The 1.0 and 1.1
  benchmarks show fsync-bound throughput of about 1,000 audited fetches/s on one node.
- Signatures on grant rows: ADR-012 covers what they would add.
