# Architecture decision records

| ADR | Decision |
|---|---|
| [001](001-scope-and-name.md) | Scope is the secret lifecycle; working name kept (collision recorded) |
| [002](002-rust-modular-monolith.md) | Rust, one binary, modular monolith |
| [003](003-envelope-encryption.md) | Envelope encryption: XChaCha20-Poly1305, HKDF, external master key |
| [004](004-sqlite.md) | SQLite as the single store |
| [005](005-bearer-tokens.md) | Opaque bearer tokens stored as SHA-256 digests |
| [006](006-central-policy-engine.md) | One deny-by-default, explainable policy function |
| [007](007-audit-hmac-chain.md) | Tamper-evident audit log as an HMAC chain |
| [008](008-adoption-gated-rotation.md) | Rotation state machine; revocation gated on consumer adoption |
| [009](009-native-tls-aws-lc-rs.md) | Native TLS with rustls + aws-lc-rs (post-quantum hybrid key exchange) |
| [010](010-adoption-deadlines-escalate.md) | Adoption deadlines escalate (posture finding, audit event), never revoke |
| [011](011-two-person-approval-and-break-glass.md) | Two-person approval for protected secrets; audited break-glass for admins |
| [012](012-sealed-authorization-state.md) | One keyed MAC over the authorization state, bound to the audit chain; fail closed on tampering |
| [013](013-windows-acls.md) | Owner-only ACLs on Windows (icacls), set before any content is written |
| [014](014-rename-to-guardchange.md) | Rename SecretFlow to GuardChange; format identifiers kept, legacy names supported through 1.x |
| [015](015-external-audit-anchor.md) | Optional anchor file outside the database; the server refuses a database rolled back behind it |
| [016](016-seal-lifecycle-state.md) | The seal also covers version states, consumers and their adoption evidence, rotations and secret state |
| [019](019-deployment-packaging.md) | Tested systemd units with a verified backup timer, a distroless non-root image on GHCR, no native Windows service |
| [018](018-check-config.md) | `server check-config`: read-only preflight of `run`'s configuration; exit 1 on what `run` refuses or what is unsafe |
| [017](017-readiness-and-metrics.md) | `/v1/ready` reflects the seal; `/v1/metrics` serves process counters (labels: status code, build version) to any valid token |
| [020](020-oidc-token-exchange.md) | `POST /v1/auth/oidc`: a verified workload JWT buys a short-lived token of the identity a trust rule maps it to; `jti` replay refused (schema 8) |
| [021](021-master-key-protection.md) | The master key as an encrypted systemd credential (TPM2 or host key) through a drop-in, no code change; no built-in KMS client until one can be tested for real |
| [022](022-external-audit-witness.md) | An optional audit witness in S3-compatible storage: one object per anchored head, deletes denied to the server by bucket policy; fails closed at startup, logged and counted while running |
| [023](023-postgres-alternating-roles.md) | PostgreSQL credentials rotated through two alternating login roles, gated by adoption; provider `generate` and `retire` phases; no lease engine |
| [024](024-access-review-and-simulation.md) | `access review` (last use derived from the verified audit log, findings, audited) and `access simulate` (decisions a grants file would change); no roles |
| [025](025-maturity-release.md) | Build provenance attestations for every release file and the image; the TypeScript SDK as an installable release asset, no registry publishing; the compatibility contract extended; 1.10.0, not a major |
