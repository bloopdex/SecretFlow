# Known limitations

Current as of the unreleased 0.1 line. Each item says what would change it.

| Limitation | Consequence | Plan |
|---|---|---|
| No native TLS | Non-loopback serving needs a TLS proxy (`--behind-tls-proxy`) | Native rustls listener (next) |
| Single node, single SQLite writer | No HA; writes serialize | Measure first; PostgreSQL store is a 3.x candidate (ADR-004) |
| Master key in a file; no KMS/HSM; no unseal | Root of trust is file permissions | KMS/HSM key wrapping (evolution) |
| No master-key rotation command | The keyring supports several keys and re-wrapping, but no CLI drives it yet | `server rotate-master-key` |
| Windows: `master.key`, `render` output and the CLI profile are not ACL-restricted | Other local users may read them if the directory allows | Set ACLs on Windows |
| Adoption evidence is delivery, not usage | A consumer that fetched v2 may still hold v1 in memory | Provider-side verification with provider integrations |
| Consumers that never fetch and are not registered are invisible | Revocation cannot wait for them | `consumer add`; documented |
| No rate limiting on authentication failures | Failed attempts are audited, not throttled (tokens are 256-bit, so guessing is infeasible; the audit log can grow) | Per-source throttling |
| Audit tail truncation detectable only against an exported anchor | ADR-007 | Signed external anchors |
| Values are UTF-8 strings ≤ 64 KiB | Binary keys must be base64-encoded by the user | Binary values |
| No dashboard, SDKs, agent, dynamic credentials, approvals, OIDC | Roadmap phases 6–7 and 2.x/3.x | docs/roadmap.md |
| Name collides with Ant Group's SecretFlow | Not published to package registries | Owner decision (phase-0 §8) |
