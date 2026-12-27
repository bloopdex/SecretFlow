# Security policy

GuardChange manages credentials. Security reports are the highest-priority work on this project.

## Reporting a vulnerability

Report privately: on GitHub, open **Security → Report a vulnerability** for this repository. Do not open a public
issue.

Include the version (`guardchange --version`), the steps to reproduce and what you expected. **Never include real
secret values, tokens or master keys**: reproduce with throwaway data.

You get an acknowledgement within 7 days. Fixes ship as patch releases; the advisory is published when the fix is
available.

## Supported versions

| Version | Supported |
|---|---|
| 1.x | the latest 1.x minor release gets security fixes; upgrade within 1.x is in place (docs/compatibility.md) |
| 0.x (pre-release) | not supported |

## Scope

In scope: authentication and authorization bypass, secret or token disclosure (API, logs, audit, errors, files),
cryptographic misuse, audit-chain forgery, rotation/revocation state corruption, path handling, denial of service
that corrupts state.

Out of scope: an attacker with root on the GuardChange host or read access to the master-key file (see
[docs/security/threat-model.md](docs/security/threat-model.md)); plain HTTP deliberately enabled with
`--behind-tls-proxy` without a proxy.

## Security design

[docs/security/threat-model.md](docs/security/threat-model.md) lists the threats, mitigations and the tested invariants.
Cryptography: [ADR-003](docs/adr/003-envelope-encryption.md). Audit integrity: [ADR-007](docs/adr/007-audit-hmac-chain.md).
Authorization integrity: [ADR-012](docs/adr/012-sealed-authorization-state.md). Windows file protection:
[ADR-013](docs/adr/013-windows-acls.md).
