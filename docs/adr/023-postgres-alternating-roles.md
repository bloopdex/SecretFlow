# ADR-023: PostgreSQL credentials rotated through two alternating roles, gated by adoption; no lease engine

- Status: accepted (2026-12-28, for 1.8.0)

**Context.** Database passwords are the most common static secret GuardChange holds. The evolution plan (M7)
proposed dynamic credentials: a lease engine that creates a PostgreSQL role per workload, renews it and drops it on
expiry. The Phase 0 verdict (docs/research/phase-0-research.md §7) passed the project only in a narrowed form. The
lifecycle and adoption-gated rotation are the product; "another Vault" is the risk it must avoid.

Rotating one PostgreSQL role's password breaks every consumer still using the old one until it reloads. Vault's
static roles do exactly that. GuardChange already has what is missing: a consumer registry and an adoption gate that
refuses to retire the old version until every consumer has evidence for the new one (ADR-008). What it lacks is a way
to keep the old credential working at the database while consumers move over.

**Options.**
- *A lease engine (per-workload dynamic roles).* Vault's core feature. It needs a renewal protocol, an expiry
  sweeper, crash recovery between creating a role and recording its lease, and a built-in database client with the
  admin credential inside the server. Each workload holds its own credential, so there is nothing to adopt: it
  bypasses GuardChange's differentiator instead of using it. Rejected for now; see *Revisit*.
- *Two alternating login roles* (for example `app_blue` and `app_green`, both members of a group role `app` that
  owns the privileges). A rotation sets a new password on the role that consumers are *not* using, so the current
  one keeps working. Consumers move to the new value as they reload, and the agent acknowledges each move. Only when
  the gate says everyone moved does `rotation complete` turn the old role's login off. No consumer is ever cut off by
  the rotation itself.

**Decision.** Two alternating roles, built on the existing client-side provider protocol (`rotation run -- PROVIDER`)
with two additive phases. There is no new server code path and no new dependency.
- `rotation run --value-from-provider`: before staging, GuardChange runs `PROVIDER generate` with the current value
  on stdin. The provider prints the new value on stdout, for PostgreSQL a connection URI naming the other role with
  a fresh password. GuardChange stages exactly that value. `apply` and `verify` follow as today. A resumed staged
  rotation does not generate again.
- `rotation complete PATH -- PROVIDER`: after the old version is revoked (the adoption gate is enforced by the
  server, atomically), GuardChange runs `PROVIDER retire` with the *current* value on stdin. The provider disables the
  role that value does not name. Because retire depends only on the current value, it is idempotent. When a rotation
  is already completed, `rotation complete PATH -- PROVIDER` runs retire again, so a failed retire can simply be
  rerun.
- `deploy/providers/guardchange-postgres`: a bash provider over `psql`. Settings come from environment variables:
  the admin connection, the two role names and the URI template. The admin credential can itself be a GuardChange
  secret, passed with `guardchange run -e ...`. Phases:
  - `generate`: the other role, 32 random bytes from `/dev/urandom` as the password;
  - `apply`: `ALTER ROLE ... LOGIN PASSWORD`, with the password passed as a psql variable, never on a command line;
  - `verify`: a connection with the new URI;
  - `retire`: `ALTER ROLE ... NOLOGIN PASSWORD NULL` on the other role, and optionally terminating its sessions.
- Order of completion: GuardChange first, then the database. A failed retire leaves the old role still able to log
  in after GuardChange has revoked the version. That is the safe side, because every consumer has adopted, and it is
  reported with the rerun command. The reverse order could cut off a consumer that registered between the check and
  the revoke.

**Limits, documented.**
- `ALTER ROLE ... PASSWORD` sends the password to the server in the statement. With `log_statement = 'all'` or `'ddl'`
  it can land in the server log; keep those off for the admin role. PostgreSQL stores the SCRAM verifier only
  (`password_encryption = scram-sha-256`).
- `NOLOGIN` stops new connections only. Sessions that authenticated before stay open until they end, or until retire
  terminates them (`GUARDCHANGE_PG_TERMINATE=1`).
- Objects created while connected as a login role belong to it unless the role switches to the group role.
  The setup makes each login role run `SET ROLE` to the group role by default (`ALTER ROLE ... SET role = app`).
- The provider runs where `guardchange rotation run` runs: on an operator machine or a CI job, not inside the server.
  Scheduled rotation stays outside GuardChange (cron or a CI schedule), as for every provider.
- `--force` overrides the gate in GuardChange, so with a provider it also retires and cuts off consumers that had not
  adopted. A cancel leaves the staged password on the other role; `secret get PATH | guardchange-postgres retire`
  locks it out. Both are covered in operations.md; the cancel path is in the CI test.
- The provider checks the database before it changes anything: neither role may be the admin connection's role or a
  superuser, and `apply` never sets the password of the only role that can log in. Someone who can stage a value
  still chooses the password the other role gets; GuardChange's write permission on the secret is that authority.

**Consequences.**
- A minor release (1.8.0). The CLI gains a flag and an optional provider after `rotation complete`, providers gain two
  optional phases, and existing providers are unaffected.
- CI job `postgres`, against a real PostgreSQL. It sets up the two roles and runs an agent as the consumer. It then
  checks:
  - the old credential keeps working while the rotation waits for adoption;
  - `complete` is refused until the agent acknowledged;
  - after `complete -- PROVIDER`, the old role cannot log in and the new one can;
  - a second rotation moves back to the first role;
  - a retire rerun after completion is harmless;
  - no password appears in the output.

**Revisit** a lease engine if users ask for per-workload credentials that GuardChange's consumer model cannot
express, with evidence (issues, adoption). It would get its own ADR and probably a major version.
