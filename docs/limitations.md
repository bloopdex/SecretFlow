# Known limitations

Current as of the unreleased 0.1 line. Each item says what would change it.

| Limitation | Consequence | Plan |
|---|---|---|
| No mutual TLS; certificate reload needs a restart | — | mTLS with workload identity (3.x) |
| Single node, single SQLite writer | No HA; writes serialize | Measure first; PostgreSQL store is a 3.x candidate (ADR-004) |
| Master key in a file; no KMS/HSM; no unseal | Root of trust is file permissions | KMS/HSM key wrapping (evolution) |
| Posture thresholds are fixed | 90/7/30 days, not configurable per secret | Per-secret or server-level thresholds when someone needs them |
| Master-key rotation is offline | The server must be stopped for `server rotate-master-key` | Online re-keying if downtime matters |
| Windows: the master key, database, backups, `render`/`agent` output and the CLI profile are not ACL-restricted (on Unix they are 0600, the data directory 0700) | Other local users may read them if the directory allows | Put them in a directory only the service account can open; ACLs if Windows servers become a target |
| Adoption evidence is delivery, not usage | A consumer that fetched v2 may still hold v1 in memory | Provider-side verification with provider integrations |
| Consumers that never fetch and are not registered are invisible | Revocation cannot wait for them | `consumer add`; documented |
| No per-source rate limiting | Beyond 20 a minute, failed authentications are summarized rather than audited one by one, but requests are not slowed; a flood still competes for the single writer | Rate-limit at the reverse proxy; built-in per-source limits if needed |
| Audit tail truncation detectable only against an exported anchor | ADR-007 | Signed external anchors |
| `run`, provider and agent children do not get `SECRETFLOW_TOKEN`, but run as the same user | A child can still read the CLI profile file and its token | Give `run`/`agent` a dedicated identity with only the grants they need; run children as another user where it matters |
| Grants and identities carry no MAC; a token row can be rolled back to an older sealed copy | A DB-file writer with any valid token can widen its grants or undo a revocation | Keep the DB writable only by the server user; MAC the authorization tables (evolution) |
| Values are UTF-8 strings ≤ 64 KiB | Binary keys must be base64-encoded by the user | Binary values |
| No dynamic credentials, OIDC workload identity | Static secrets and bearer tokens only | 2.x/3.x, docs/roadmap.md |
| Creating a secret answers `secret_exists` for an existing path | An identity with `write` but not `list` on a path learns the path is taken | Inherent to create; grant `write` where `list` is acceptable |
| Removing a consumer of a protected secret has no approval request | It needs break-glass, or unprotect by approval first | An approval operation carrying the identity, if needed |
| Name collides with Ant Group's SecretFlow | Not published to package registries | Owner decision (phase-0 §8) |
