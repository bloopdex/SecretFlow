# ADR-018: `server check-config`, a read-only preflight of a server configuration

- Status: accepted (2026-12-28, for 1.4.0)

**Context.** A GuardChange server is configured by `server run` flags and `GUARDCHANGE_*` variables (legacy
`SECRETFLOW_*` accepted). There is no configuration file. Today, mistakes show up only when the server starts, or
never:
- a wrong or unreadable master key, a missing database, a schema newer than the binary, a broken seal, or an anchor
  the database does not extend all make `run` refuse to start. Each refusal reports one problem, and only after the
  operator has stopped the old server.
- Some mistakes never stop the server:
  - a master key readable by other users;
  - a key kept next to the database, so file-level backups carry both;
  - no audit anchor;
  - plain HTTP behind a proxy;
  - legacy variable names;
  - a pending schema upgrade the operator has not backed up for.

`server check` does not fill this gap. It opens the database for writing (and migrates it) and verifies every
stored version, which is a restore check, not a configuration check.

**Decision.** `guardchange server check-config` takes exactly the arguments of `server run` (the same flattened
struct, the same variables) and runs the checks `run` would run, plus these warnings, without serving and without
writing. One exception: the seal of a database that is waiting for a schema upgrade is checked by the upgrade, not
here.

A failure means `run` would refuse to start or could not serve. A warning means an unsafe or fragile setting
that `run` accepts.

| Check | Fails when | Warns when |
|---|---|---|
| `listen` | plain HTTP on a non-loopback address without `--behind-tls-proxy`; the address cannot be bound | the address is in use (a running server?); plain HTTP on a non-loopback address behind a declared proxy |
| `tls` | the certificate chain or key does not load into the rustls configuration `run` uses | the key file is not owner-only |
| `data_dir` | missing or not a directory | not owner-only |
| `master_key` | missing, unreadable or not a key file | readable by others (a warning, because `run` accepts it and container secret mounts are often 0444); anywhere under the data directory |
| `database` | missing; schema newer than the binary; the key does not verify the newest audit event | a schema upgrade is pending (back up first); file not owner-only |
| `seal` | the authorization and lifecycle seal does not verify | not checked because an upgrade is pending |
| `anchor` | the configured file is missing or not extended by the database | no anchor configured; the anchor file is under the data directory |
| `environment` | — | a legacy `SECRETFLOW_*` variable is in effect |

- The database is opened read-only by `Service::preflight` in the core crate:
  - no migration and no seal extension;
  - `trusted_schema=OFF`;
  - the key is checked on the newest audit event, as `Service::open` does;
  - the seal check reuses `seal_problem`, and the anchor check reuses `audit::check_anchor`.
  - Permissions are inspected, never changed: Unix mode bits, and on Windows the ADR-013 rule of exactly one
    full-control ACL entry, read through `icacls`.
- Exit status:
  - 0 with warnings or none;
  - 1 when any check fails (scripts that must also reject warnings read `--json`);
  - 2 for usage errors (clap), as elsewhere.
  - `--json` gives `{ok, checks: [{check, status, detail}]}`.
- Details name files, schema numbers and reasons, never key material, tokens or values. Error texts come from the
  same constructors as `run`'s, which already obey this rule.

**Alternatives.**
- *A configuration file with a schema.* That would add a second source of truth next to the flags and variables
  without fixing any of the problems above. Deferred until there is a setting that flags cannot express.
- *`server run --dry-run`.* Same checks, but warnings do not belong on the `run` path, and a dry run that binds
  the port would collide with the running server it is meant to validate.
- *Failing on a master key readable by others.* Rejected after review: `run` accepts it, so a gate on the exit code
  would block valid container deployments.
- *Making `server check` do this.* That would mix a read-only preflight with a full, migrating restore check.

**Consequences.**
- "Without writing" means no change to the database. SQLite may create the empty `-wal`/`-shm` companion files of a
  WAL database for a read-only connection, as for any reader. They hold no data from this connection.
- Operators can validate a new configuration, an upgrade or a moved key before a restart, in CI or in a
  configuration-management run.
- Not checked:
  - TLS certificate expiry (needs an X.509 parser dependency; deferred);
  - whether the anchor file is out of reach of the database writer (only whether it is in the same directory);
  - the Windows ACL owner's identity beyond the single full-control entry.
