# Known limitations

Current as of 1.1.0. Each item says what would change it.

| Limitation | Consequence | Plan |
|---|---|---|
| No mutual TLS; certificate reload needs a restart | — | mTLS with workload identity (3.x) |
| Single node, single SQLite writer | No HA; writes serialize | Measure first; PostgreSQL store is a 3.x candidate (ADR-004) |
| Master key in a file; no KMS/HSM client; no unseal | Root of trust is file permissions, or an encrypted systemd credential sealed to the TPM2 or host key (ADR-021); a KMS only through a local agent and `LoadCredential=` | A built-in KMS client once one can be tested for real (ADR-021) |
| Posture thresholds are fixed | 90/7/30 days, not configurable per secret | Per-secret or server-level thresholds when someone needs them |
| Master-key rotation is offline | The server must be stopped for `server rotate-master-key` | Online re-keying if downtime matters |
| Windows ACLs are set with `icacls` (no native API, since `unsafe` is forbidden), and only for files GuardChange creates or opens | A master key kept outside the data directory by a 1.0 install keeps its old ACL until restricted or rotated; administrators can take any file, on Windows as root can on Unix | A safe ACL crate when one is maintained (ADR-013) |
| No Windows service integration | Run under Task Scheduler or an existing service wrapper | Native service support if Windows servers become a target |
| Adoption evidence is delivery, not usage | A consumer that fetched v2 may still hold v1 in memory | Provider-side verification with provider integrations |
| Consumers that never fetch and are not registered are invisible | Revocation cannot wait for them | `consumer add`; documented |
| No per-source rate limiting | Beyond 20 a minute, failed authentications are summarized rather than audited one by one, but requests are not slowed; a flood still competes for the single writer | Rate-limit at the reverse proxy; built-in per-source limits if needed |
| Audit tail truncation and whole-database rollback are detected only against an anchor (anchor file, ADR-015; witness, ADR-022; or an exported head) | Without one, nothing outside the database remembers the newest head. An anchor file does not detect someone who can also rewrite that file. With either, a rollback within the last 10 seconds of a running server is not detected. With a witness, a rollback during a witness outage is not detected (alert on `guardchange_witness_failures_total`). The witness is only as strong as its bucket policy, which must deny the server's credential deletes. Root on the host can repoint the witness configuration; the original witness then proves the rollback, but only an off-host check notices it | Object Lock for the witness bucket |
| `run`, provider and agent children do not get `GUARDCHANGE_TOKEN`, but run as the same user | A child can still read the CLI profile file and its token | Give `run`/`agent` a dedicated identity with only the grants they need; run children as another user where it matters |
| Some lifecycle columns are not sealed (ADR-016): timestamps, descriptions, and a version's creator, creation time and expiry | A DB-file writer can change when a version expires, was created or was last fetched, and so silence posture warnings (stale or expiring versions, inactive consumers, stuck rotations); it cannot change what is served or when a version is revoked | Seal them if posture data becomes decision-relevant |
| Rows already in a 1.0 database when it is upgraded are sealed as they are | A grant planted before the upgrade survives it | Review grants and tokens at upgrade (operations.md) |
| Self-issued tokens and pending approvals are capped (50 live tokens per non-admin identity, 20 pending approvals per requester) | `too_many_tokens` / `too_many_approvals` | Revoke or let expire; raise if a real workload needs more |
| Values are UTF-8 strings ≤ 64 KiB | Binary keys must be base64-encoded by the user | Binary values |
| No dynamic credentials (leases) | Static secrets. PostgreSQL credentials rotate through two alternating roles without cutting consumers off (ADR-023); workloads authenticate with bearer tokens, or exchange an OIDC token for a short-lived one (ADR-020) | A lease engine only with evidence of demand (ADR-023, Revisit) |
| The PostgreSQL provider sends the new password in `ALTER ROLE` | With `log_statement` at `ddl` or `all` for the admin role, the password can reach the database server log; `NOLOGIN` leaves sessions opened before retire running unless `GUARDCHANGE_PG_TERMINATE=1` | Client-side SCRAM verifiers (libpq's `PQencryptPasswordConn`) if psql gains a scriptable form |
| OIDC trust rules match claims exactly; the trust file is read at startup; replay records are not sealed | No globs or claim templating; a restart applies changes; a database writer who deletes a replay record can replay a captured JWT until it expires (ADR-020) | Globs or templating on demand |
| Creating a secret answers `secret_exists` for an existing path | An identity with `write` but not `list` on a path learns the path is taken | Inherent to create; grant `write` where `list` is acceptable |
| Removing a consumer of a protected secret has no approval request | It needs break-glass, or unprotect by approval first | An approval operation carrying the identity, if needed |
| Crates and the npm package are not yet published | Install from GitHub release archives or source | Publish once the release process covers registries (EVOLUTION_MASTER_PLAN.md M8) |
