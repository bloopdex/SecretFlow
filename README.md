# SecretFlow

Self-hosted secrets lifecycle management. SecretFlow stores credentials encrypted and hands them to authorized
applications, like other secret managers do. What it adds is the **consumer registry**: it records which application
fetched or acknowledged which version of each secret. A rotation does not revoke the old credential until every
registered consumer has moved to the new one, unless an operator forces it with a recorded reason.

> **Status: 1.1.0 released** (sealed authorization state, Windows ACLs, independent-review fixes): see
> [CHANGELOG.md](CHANGELOG.md). Upgrading from 1.0: docs/operations.md (Upgrades). From 1.0.0 the API, CLI, storage format and SDKs follow [docs/compatibility.md](docs/compatibility.md).
> See [docs/roadmap.md](docs/roadmap.md) and [docs/limitations.md](docs/limitations.md).

## The problem

Rotating a credential is easy to start and hard to finish safely. Who uses this database password? Did every service
pick up the new one? Can we revoke the old one now? Most tools answer with a timer: revoke after N hours. Then the batch
job that runs once a day fails in production. SecretFlow answers from recorded evidence:

```text
$ secretflow rotation status database/production
rotation 4 of database/production: v1 → v2  state adopting
adoption 2/3 consumers
waiting for: nightly-report

$ secretflow rotation complete database/production
error: adoption_incomplete: 1 of 3 consumers have no evidence for version 2: nightly-report      (exit 5)
```

## Features

- **Envelope encryption.** Each version is sealed with its own data key (XChaCha20-Poly1305). The data key is wrapped
  with a key-encryption key derived by HKDF-SHA256 from a master key kept in a separate file. Sealed blobs are bound to
  their path and version, so one cannot be swapped in for another
  ([ADR-003](docs/adr/003-envelope-encryption.md)).
- **Versions and rotation.** The rotation states are `staged → adopting → adopted → completed`, plus `cancelled`. The
  previous version stays readable while consumers move. One rotation can be open per secret. Retries with an
  idempotency key are safe ([ADR-008](docs/adr/008-adoption-gated-rotation.md)).
- **Consumer registry.** Fetches by applications and services are recorded automatically. Consumers can also
  acknowledge a version. Consumers that are offline can be registered in advance so a rotation waits for them.
- **Policy engine.** Access is denied unless a grant allows it. A grant covers whole path segments (`database/*`,
  `team/**`) and can be limited to an environment or expire. Every decision comes with its reason
  (`secretflow access inspect`). A secret you may not see returns the same 404 as a secret that does not exist.
- **Tamper-evident audit.** Every operation and every denial is logged in an HMAC chain. Events never contain values or
  tokens. `audit verify` detects edited, deleted and reordered events ([ADR-007](docs/adr/007-audit-hmac-chain.md)).
- **Dashboard.** `/ui/` on the server: posture findings, inventory, secret detail with versions and per-consumer
  adoption evidence, rotations, approvals (approve/reject), identities and grants, audit log with chain status. It
  never requests a value; strict CSP, no third-party assets, token kept only in the tab's session storage.
- **SDKs.** Rust (`crates/secretflow-client`, also what the CLI uses) and TypeScript (`sdk/typescript`, no runtime
  dependencies). Both refuse to send a token over plain HTTP to a remote host. See docs/sdk.md.
- **Distribution.** HTTP API, CLI, environment injection (`secretflow run`), file delivery (`secretflow render`), and an agent (`secretflow agent`) that keeps files current and acknowledges
  each version only after the application's reload command succeeds.
- **One binary, one SQLite file.** Includes backups (`server backup`) and an integrity check (`server check`).

## Architecture

```
secretflow (binary)  ── CLI ── HTTP client ──┐
                     └─ HTTP API (axum) ─────┤
secretflow-core      service ── policy · rotation · audit · crypto ── store (SQLite)
```

A modular monolith with all the rules in `secretflow-core`. Details:
[docs/architecture.md](docs/architecture.md). Domain model: [docs/design.md](docs/design.md). Decisions:
[docs/adr/](docs/adr/INDEX.md).

## Installation

Release archives are on [GitHub Releases](https://github.com/bloopdex/SecretFlow/releases). Or build from source (Rust ≥ 1.89):

```bash
git clone https://github.com/bloopdex/SecretFlow && cd SecretFlow
cargo build --release -p secretflow      # → target/release/secretflow
```

## Quick start

```bash
# 1. Server: create the database and master key (back the key up offline!), then serve on loopback.
secretflow server init --data-dir ./sf --admin alice           # prints alice's token once
secretflow server run  --data-dir ./sf &

# 2. Log in as alice (the token is read from stdin).
secretflow login --url http://127.0.0.1:8200 <<< "sft_..."

# 3. A secret, an application identity, a grant, a token for the application.
printf 'initial-db-password' | secretflow secret create database/production --env production --max-age-days 90 --value-stdin
secretflow identity create api --kind application
secretflow grant add api --actions read --path 'database/*' --env production
API_TOKEN=$(secretflow token create api)

# 4. The application reads the secret (this records it as a consumer).
SECRETFLOW_TOKEN=$API_TOKEN secretflow run -e DB_PASSWORD=database/production -- ./my-app

# 5. Rotate. The old version stays valid until the consumer has adopted the new one.
secretflow secret rotate database/production --generate 40 --reason quarterly
secretflow rotation status database/production
SECRETFLOW_TOKEN=$API_TOKEN secretflow secret get database/production > /dev/null   # api picks up v2
secretflow rotation complete database/production                                    # revokes v1
```

## CLI and API

- CLI: [docs/cli.md](docs/cli.md). Every command has `--json` and documented exit codes.
- HTTP API: [docs/api.md](docs/api.md).

```bash
curl -s -H "Authorization: Bearer $API_TOKEN" http://127.0.0.1:8200/v1/secrets/database/production:value
```

## Security model

- The threat model, mitigations and the invariants the tests enforce are in
  [docs/security/threat-model.md](docs/security/threat-model.md).
- The database holds only sealed values and SHA-256 digests of tokens. Values are never written to logs, the audit log,
  errors or metadata responses, and tests check this.
- Keep the master key apart from the database and its backups. A stolen database without the key yields nothing.
- Native TLS (`--tls-cert/--tls-key`, rustls with post-quantum hybrid key exchange, [ADR-009](docs/adr/009-native-tls-aws-lc-rs.md)). Plain HTTP is served only on loopback, and the CLI will not send a token over plain HTTP to another host.
- Report vulnerabilities privately: [SECURITY.md](SECURITY.md).

## Deployment, backup and recovery

[docs/operations.md](docs/operations.md) covers the systemd unit, the reverse proxy, backups taken while running,
restore with `server check`, audit anchors and upgrades.

## Development and testing

```bash
cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings && cargo deny check
```

What each test layer proves: [docs/testing.md](docs/testing.md). Contributing: [CONTRIBUTING.md](CONTRIBUTING.md).

## Roadmap

[docs/roadmap.md](docs/roadmap.md) covers the remaining lifecycle work, then native TLS, dynamic database credentials,
approvals, an agent and SDKs, the operational dashboard, hardening and benchmarks, and finally 1.0.0.

## Name

SecretFlow is a working name. It is also the name of Ant Group's unrelated privacy-preserving computing framework,
so the crates are not published to crates.io under it.

## License

[Apache-2.0](LICENSE).
