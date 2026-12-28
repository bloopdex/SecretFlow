# Evolution master plan (1.1.0 → mature platform)

**Status: CLOSED 2026-12-28.** Every milestone is done (M9 last, 1.10.0); the project is in maintenance
(MAINTENANCE.md). Owner: the evolution programme started 2026-12-27. Status: EVOLUTION_STATUS.md. Decisions: EVOLUTION_DECISIONS.md.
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

### M3, 1.4.0: Stage H, operational maturity (released 2026-12-28, `v1.4.0`)

- Done: readiness and metrics (ADR-017), `server check-config` (ADR-018), tested systemd units with a verified backup
  timer, a distroless non-root image on GHCR, and a documented decision against a native Windows service (ADR-019).

## Re-plan after M3 (2026-12-28)

The remaining milestones were re-ranked against the code, the threat model and the BloopLab decision priorities:
security, then data integrity, then reliability. Each is additive unless its ADR shows a stable surface that must
break. The version numbers below are the expected minors, not promises.

### M4, 1.5.0: workload identity (OIDC token exchange)

- **Done, released as 1.5.0** (ADR-020, PRs #17, #19, #20). Evidence: EVOLUTION_CHANGELOG.md.

- Problem: every CI job or workload needs a long-lived `sft_` token, stored as a CI secret. This is the most common
  way secrets managers leak credentials.
- Plan:
  - an operator-managed trust file (issuer, audience, subject and claim rules, the identity to map to, TTL);
  - `POST /v1/auth/oidc` exchanges a verified JWT for a short-lived `sft_` token of that identity, so grants apply
    unchanged;
  - JWT verification with a maintained JOSE crate; JWKS discovered, cached and refreshed per issuer, or pinned;
  - an explicit algorithm allow-list;
  - replay refused by `jti`;
  - every exchange audited.
- Tests:
  - negative: expired, not yet valid, wrong issuer, wrong audience, `alg: none`, HS256 key confusion, unknown
    `kid`, a bad signature, replay, malformed input, claim mismatch, a disabled identity;
  - a CI job exchanges a real GitHub Actions OIDC token and reads a secret.

### M5, 1.6.0: key protection and failure behaviour

- **Done, released as 1.6.0** (ADR-021, PRs #21, #22, #23). No KMS client: it could not be tested for real (ADR-021).

- Problem: the master key is a plain file next to an operator's other files. Failure modes (a crash mid-rotation,
  disk full, concurrent administration) are covered by reasoning about transactions more than by tests.
- Plan:
  - master key delivered by systemd credentials (`LoadCredentialEncrypted=`, sealed to the TPM2 or the host key),
    documented and tested in the `systemd` CI job;
  - an evaluation of external KMS (envelope with a cloud KMS key) by ADR, implemented only if it can be tested
    for real;
  - fault-injection tests: kill -9 during a rotation, a master-key rotation and a backup; a full disk (a small tmpfs
    in CI); concurrent administration from two processes.

### M6, 1.7.0: an external audit witness — DONE 2026-12-28 (ADR-022; CI against SeaweedFS, MinIO having stopped publishing)

- Problem: ADR-015 anchors to a file, and the same host often controls both the file and the database.
- Plan: an ADR comparing a remote witness, such as S3-compatible object storage with object lock (tested against
  MinIO in CI), with an HTTP witness or a signed checkpoint pushed elsewhere. Implement the simplest one that keeps
  the rollback guarantee when the host is compromised. Define behaviour during unavailability (fail closed or
  degraded, explicit) and recovery after anchor loss.

### M7: dynamic PostgreSQL credentials (leases): DONE in 1.8.0, re-scoped by ADR-023

- Done as two alternating login roles behind a group role, rotated through the adoption gate; no lease engine
  (ADR-023 and D5). No stable surface changed, so a minor release.

Original plan:


- Problem: static database passwords are the most common secret GuardChange holds. Short-lived, per-workload
  credentials remove most of their risk.
- Plan:
  - a lease model (create, renew, revoke, expire, crash recovery) and a PostgreSQL provider, tested against a real
    PostgreSQL in CI;
  - a provider interface only as general as one real provider needs.
- Whether leases change a stable surface enough to need a major version is decided by its ADR.

### M8: policy model: DONE in 1.9.0, re-scoped by ADR-024

- Done as an access review and a policy simulation over the existing grants; no roles, namespaces or new grant
  semantics (ADR-024 and D6). No stable surface changed, so a minor release.

Original plan:

- Roles or namespaces, access reviews, separation of duties, policy simulation.
- A major version only if grant or path semantics must change incompatibly. The migration tool and the
  compatibility tests against real historical data come first.

### M9: maturity release: DONE in 1.10.0 (ADR-025)

- Done: provenance attestations, the TypeScript SDK as a release asset, no registry publishing (D7), the
  compatibility contract and support policy, a full security review, and 1.10.0 as the truthful number: no stable
  surface changed incompatibly, so no major version, and no 4.0.0.

Original plan:

- Packaging decision (crates.io, npm) after a name and ownership check.
- Build provenance (GitHub artifact attestations) for archives and images.
- The compatibility contract and support policy.
- A full independent security review.
- The final version number explained: 4.0.0 only if the history above justified majors for real reasons;
  otherwise the truthful number and why.

## Rejected or deferred up front

- HA, distributed coordination: only if M7 measurements show the single node is insufficient. The 1.0 and 1.1
  benchmarks show fsync-bound throughput of about 1,000 audited fetches/s on one node.
- Signatures on grant rows: ADR-012 covers what they would add.
