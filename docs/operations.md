# Operations

## Install and initialize

```bash
cargo build --release -p guardchange          # or a release archive (when published)
guardchange server init --data-dir /var/lib/guardchange --master-key-file /etc/guardchange/master.key --admin alice
```

`init` refuses to overwrite an existing database or key file. It prints the admin token once on stdout.

**The master key is the root of trust.** Without it the database is unreadable, by design. Copy it to offline storage
(a password manager, a safe) right after `init`, and keep it apart from database backups.

Run `init` as the account that will run the server. GuardChange makes its files owner-only: mode `0600` (data
directory `0700`) on Unix, and on Windows an ACL with a single full-control entry for that account, which also
becomes the owner (ADR-013). Files initialized by one account cannot be opened by another. Windows data must be on
NTFS or ReFS: if the ACL cannot be set, GuardChange refuses to continue. Administrators (and root) can still take
these files; neither OS defends against its administrator.

## Run

```bash
guardchange server run --data-dir /var/lib/guardchange --master-key-file /etc/guardchange/master.key --listen 127.0.0.1:8200
```

Before starting, restarting or upgrading, run `guardchange server check-config` with the same options (or the same
`GUARDCHANGE_*` variables). It reads, never writes: SQLite may create the database's empty `-wal`/`-shm` companion
files, as any reader does. It lists each check as `ok`, `warn` or `fail` (`--json` for tooling) and exits 1 when
`run` would refuse to start or a setting is unsafe:
- the listen address (plain HTTP off loopback, an address that cannot be bound; one in use only warns, since it may
  be the running server);
- the TLS certificate and key;
- the data directory, the master key (missing or invalid fails; readable by others or under the data directory
  warns), the
  database (missing, newer than the binary, wrong key; a pending schema upgrade is a warning);
- the authorization seal; the audit anchor (missing or not extended; none configured is a warning);
- the OIDC trust file, when given (unreadable or invalid fails);
- legacy `SECRETFLOW_*` variables (a warning).

It does not check TLS certificate expiry (ADR-018).

- To expose GuardChange, serve HTTPS directly: `--tls-cert cert.pem --tls-key key.pem` (PEM; TLS 1.2/1.3, post-quantum
  hybrid key exchange preferred; restart to load a renewed certificate). Plain HTTP is served only on loopback, or behind
  a TLS-terminating proxy with `--behind-tls-proxy`.
- Clients of a server with a private CA or self-signed certificate pass `--ca-cert ca.pem` (or `GUARDCHANGE_CA_CERT`;
  `login --ca-cert` stores it in the profile).
- Logs: JSON lines on stderr (`GUARDCHANGE_LOG=info|debug|warn`). Access lines carry method, path, status and latency —
  never bodies, values or tokens.
- Health: `GET /v1/health` (liveness, no authentication). Readiness: `GET /v1/ready` (no authentication) answers 503
  when the database cannot be read or the authorization seal does not verify; point load-balancer and orchestrator
  readiness probes at it.
- Metrics: `GET /v1/metrics`, Prometheus text format, for any valid token. Give the scraper its own identity with no
  grants (`guardchange identity create prometheus --kind service`, then `guardchange token create prometheus`) and
  store the token in a file Prometheus reads:

  ```yaml
  scrape_configs:
    - job_name: guardchange
      metrics_path: /v1/metrics
      scheme: https
      authorization:
        credentials_file: /etc/prometheus/guardchange.token
      static_configs:
        - targets: ["guardchange.example.internal:8200"]
  ```

  Useful alerts: `up == 0`; a rise in `guardchange_http_responses_total{code="401"}` (token guessing or a revoked
  client); any `code=~"5.."`; latency from the `guardchange_http_request_duration_seconds` histogram. The labels
  never carry secret paths or identity names (ADR-017).
- Rate limiting: GuardChange summarizes floods of failed authentications in the audit log but does not slow clients;
  put per-source limits in the reverse proxy or firewall if the API is reachable by untrusted networks.
- Shutdown: SIGINT/Ctrl-C, and SIGTERM on Unix (what `systemctl stop` sends), stop accepting connections and drain
  in-flight requests. Every operation is a single SQLite
  transaction, so a crash leaves the previous consistent state.
- Startup verifies the newest audit event with the loaded key and refuses to start with the wrong master key. It also
  refuses to start when the authorization seal does not verify (see *Authorization seal*).

Service units (systemd, with a daily verified backup timer), the container image and the Windows options:
[deployment.md](deployment.md).


## Backup and restore

What to do after an incident, procedure by procedure: [recovery.md](recovery.md).

```bash
guardchange server backup --data-dir /var/lib/guardchange --master-key-file /etc/guardchange/master.key --out /backups/sf-$(date +%F).db
```

The backup is a consistent `VACUUM INTO` copy taken while the server may be running. Values in it stay sealed; it does
not contain the master key. It is written as `<out>.partial` and renamed only when complete and synced, so a backup
that is killed or runs out of space never leaves a truncated file under its name. A failure removes the `.partial`
file; after a hard kill it stays and may be deleted. Restore:

```bash
systemctl stop guardchange
cp /backups/sf-2027-01-01.db /var/lib/guardchange/guardchange.db
rm -f /var/lib/guardchange/guardchange.db-wal /var/lib/guardchange/guardchange.db-shm
guardchange server check --data-dir /var/lib/guardchange --master-key-file /etc/guardchange/master.key
systemctl start guardchange
```

`guardchange server verify-backup --backup /backups/sf-2027-01-01.db --data-dir /var/lib/guardchange --master-key-file
/etc/guardchange/master.key` checks a backup the same way without changing it or the live data (it opens a private
temporary copy, migrated as a restore would be): run it on every new backup.

`server check` opens every stored version, verifies the whole audit chain, every token row's MAC and the authorization
seal; it exits non-zero on any failure. With an audit anchor (*Audit anchors*), a restored backup is older than the
anchor and the server refuses it until you accept it: `guardchange server anchor --reset --reason "restored the
2027-01-01 backup after INC-42"` (server stopped), which records the old anchor and the reason in the audit log.
Restoring an older backup brings back versions that were revoked after it was taken: revoke them again (the audit log of
the running system, if kept, says which).

## Agent

`guardchange agent` runs next to an application with that application's token. Every interval it fetches the current
version of each secret. When one changed, it writes the file (owner-only, atomic rename) and runs the reload command.
Only when the reload exits 0 does it acknowledge the version, which is the strongest adoption evidence the rotation
gate uses. A failed reload is retried on the next pass and nothing is acknowledged meanwhile.

```ini
# /etc/systemd/system/app-secrets.service
[Service]
User=app
Environment=GUARDCHANGE_SERVER=https://secrets.internal:8200
EnvironmentFile=/etc/app/guardchange.env        # GUARDCHANGE_TOKEN=..., mode 0600
ExecStart=/usr/local/bin/guardchange agent --render database/production=/run/app/db.pass --interval 30 \
    -- systemctl reload app
Restart=always
```

The reload command does not receive `GUARDCHANGE_TOKEN`. `--once` runs a single pass and exits with its result,
for cron or a systemd timer.

## Provider rotation

A provider is any executable that sets a credential on the target system. `guardchange rotation run` calls it twice,
with `apply` and then `verify` appended to its arguments, the new value on stdin, and `GUARDCHANGE_PATH` and
`GUARDCHANGE_VERSION` in its environment (`GUARDCHANGE_TOKEN` is removed). Exit 0 means success.

```bash
guardchange rotation run database/production --adopt-within-days 7 -- /usr/local/lib/guardchange/my-provider
```

Never put the value on a command line inside the provider (`psql -c "... '$pw'"`): other local users can read
command lines. Pass it on stdin or in the environment of the one child that needs it.

Two optional phases (ADR-023):
- `rotation run --value-from-provider` runs `PROVIDER generate` first, with the current value on stdin. The
  provider prints the new value, which is staged as is.
- `rotation complete PATH -- PROVIDER` runs `PROVIDER retire` after the rotation completed, with the current value
  on stdin, so the target stops accepting the old credential. Run it again on a completed rotation to repeat only
  the retire step, for example after it failed.

Providers must be idempotent: after a failure the version stays staged, and rerunning the same command resumes with
the same value, so `apply` may run twice. GuardChange never cancels on its own, because a failed `apply` may already
have changed the target. Cancel only after checking the target (`rotation cancel PATH --reason ...`). After promotion
the usual adoption gate applies: `rotation complete` once consumers have the new version.

For scheduled rotation, run the same command from cron, a systemd timer or CI, with a token that has `rotate` on the
path.

### PostgreSQL: two alternating roles

`deploy/providers/guardchange-postgres` rotates a database credential without cutting anyone off. Two login roles
share the privileges of a group role. Each rotation sets a new password on the role consumers are *not* using. The
old credential keeps working until every consumer has adopted the new one, and only then does `rotation complete`
turn the old role's login off. The secret's value is a connection URI naming one of the two roles; consumers use it
as is.

Setup, once, as a role with CREATEROLE:

```sql
CREATE ROLE app NOLOGIN;                         -- owns the privileges and the objects
GRANT CONNECT ON DATABASE appdb TO app;          -- and whatever the application needs
CREATE ROLE app_blue NOLOGIN IN ROLE app;
CREATE ROLE app_green NOLOGIN IN ROLE app;
ALTER ROLE app_blue SET role = 'app';            -- objects they create belong to app, not to a login role
ALTER ROLE app_green SET role = 'app';
```

```bash
export GUARDCHANGE_PG_ROLES="app_blue app_green"
export GUARDCHANGE_PG_URI="postgresql://{role}:{password}@db.internal:5432/appdb?sslmode=verify-full"
export PGHOST=db.internal PGDATABASE=appdb PGUSER=guardchange_admin PGSSLMODE=verify-full   # the admin connection
# The first credential: create the secret from a URI for app_blue whose password the provider set
first="postgresql://app_blue:$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')@db.internal:5432/appdb?sslmode=verify-full"
printf '%s' "$first" | guardchange run -e PGPASSWORD=database/admin -- guardchange-postgres apply
printf '%s' "$first" | guardchange secret create database/app --env production --value-stdin
# Each rotation, then completion once consumers adopted
guardchange run -e PGPASSWORD=database/admin -- \
  guardchange rotation run database/app --value-from-provider --adopt-within-days 7 -- guardchange-postgres
guardchange run -e PGPASSWORD=database/admin -- guardchange rotation complete database/app -- guardchange-postgres
```

- The admin password can itself be a GuardChange secret, passed with `guardchange run`. The provider uses libpq's
  variables (`PGHOST`, `PGUSER`, `PGPASSWORD` or `PGPASSFILE`...), so no password is ever an argument.
- `ALTER ROLE ... PASSWORD` carries the password in the statement. Keep `log_statement` below `ddl` for the admin
  role, or it lands in the server log. PostgreSQL stores only the SCRAM verifier when
  `password_encryption = scram-sha-256` (the default since 14).
- `NOLOGIN` stops new connections only. Set `GUARDCHANGE_PG_TERMINATE=1` to also end the old role's open sessions
  at retire; the admin role then needs `pg_signal_backend`.
- If retire fails, GuardChange has already revoked the old version, but the database still accepts it. That is
  the safe side: every consumer adopted. Rerun `rotation complete ... -- guardchange-postgres`.
- `rotation complete --force -- guardchange-postgres` also retires: consumers that had not adopted lose their
  login. Without the provider argument, `--force` changes GuardChange only and the old role keeps working.
- After `rotation cancel`, the other role keeps the password that was staged. Lock it out with
  `guardchange secret get database/app | guardchange-postgres retire` (same settings and admin connection).
- The provider refuses a role named twice, a URI template that does not start `postgresql://{role}:{password}@` or
  repeats `{password}`, and a value that is not the template filled with one of the two roles and 64 hex digits.
  Before changing anything it asks the database: it refuses when either role is the admin connection's own role or a
  superuser, and `apply` refuses to set a password on the only role that can log in (the one consumers use). These
  checks hold against mistakes and against a value staged by someone with write access to the secret; that person can
  still choose the password of the role not in use, as with any provider (the value staged is the value applied).
- `guardchange run` removes `GUARDCHANGE_TOKEN` from what it starts, so the commands above need a stored profile
  (`guardchange login`) for the inner `guardchange`.
- Tested in CI against PostgreSQL 17 (`postgres` job, `scripts/test-postgres.sh`).

## Master-key rotation

Rotate the master key on a schedule, when someone who had access leaves, or when the key file may have been copied:

```bash
systemctl stop guardchange
guardchange server backup --data-dir /var/lib/guardchange --master-key-file /etc/guardchange/master.key --out /backups/pre-rekey.db
guardchange server rotate-master-key --data-dir /var/lib/guardchange --master-key-file /etc/guardchange/master.key \
    --new-master-key-file /etc/guardchange/master.key.new
mv /etc/guardchange/master.key.new /etc/guardchange/master.key     # after backing the new key up offline
systemctl start guardchange
```

In one transaction the command verifies the whole audit chain with the old key (and refuses if it is broken), re-wraps
every data key under the new key, re-seals the token rows and re-chains the audit log; the rotation event records
the previous chain head. If it fails, nothing changed and the new key file is removed. Afterwards only the new key opens
the database. If the command is killed or the machine loses power, the transaction either committed or did not, so
exactly one of the two keys opens the database: `guardchange server check --master-key-file <file>` says which (a
wrong key is refused without any change). If the old key still opens it, delete the new file and run the rotation
again. Keep the server stopped: a server still running with the old key refuses every request after the rotation
and writes nothing, but it is unusable until restarted with the new key. Keep the old key offline only as long as you keep backups taken before the rotation.

Rotating the master key does not rotate the secrets themselves: if the key and the database may both have leaked, rotate
the secrets (`guardchange secret rotate`). Re-encrypting the stored values under fresh data keys would not help there:
whoever held the old key and a copy of the database already has those values.

## Lost admin token

With the server stopped, the master key and the database file are enough to issue a new token for an existing,
enabled identity; the issue is audited as `system`:

```bash
guardchange server issue-token root --ttl-seconds 3600 --data-dir /var/lib/guardchange --master-key-file /etc/guardchange/master.key
```

Every token row carries a MAC under a key derived from the master key, so someone who can write the database file but
does not hold the master key cannot add a token or change one's identity, expiry or revocation; `server check` lists
rows that fail. `issue-token` refuses while the authorization seal is broken.

## Authorization seal

Identities, grants, tokens, approvals and each secret's environment and protected flag are sealed together with one
MAC, bound to the audit chain (ADR-012). A change made to the database file by anything but GuardChange breaks the seal.
Then:

- every request gets `authz_tampered`;
- `server run` refuses to start;
- `server check` reports `authorization seal BROKEN (...)` and exits non-zero.

To recover:

1. Stop the server and keep a copy of the tampered file for investigation.
2. Prefer restoring the newest backup taken before the change (see *Backup and restore*). Backups carry their seal.
3. If no backup fits, review the authorization rows (`identity list`, `grant list` and `token list` against a
   copy, or the tables directly), remove what you did not create, then accept the current rows:

   ```bash
   guardchange server reseal --reason "INC-42: reviewed grants after restore" --data-dir /var/lib/guardchange \
       --master-key-file /etc/guardchange/master.key
   ```

   The re-seal is audited with the reason and the problem it replaced. It does not make planted or edited token rows
   valid (they keep their own MAC; issue new tokens with `issue-token`). It refuses when the database schema itself
   was changed (a planted trigger, view or index): restore a backup then.

A writer who also truncates the whole audit tail can roll the database back undetected by the seal. An exported audit
anchor detects that (*Audit anchors*).

## Access review and policy simulation

`guardchange access review` is the periodic review (ADR-024): every identity with its last audited activity, live
tokens, and each grant with the last time it allowed an audited operation. Keep the `--json` output as the dated
record; the review is also recorded in the audit log (`access.review`, with the audit head it was built from).

```bash
guardchange access review --unused-days 90            # findings: inactive, unused, expired, token_without_expiry ...
guardchange --json access review > access-review-$(date +%F).json
```

- `unused` means the grant allowed no audited operation in the window. It is reported only for grants made of
  `read`, `write` and `revoke`, whose every use is audited. Grants with `list`, `audit`, `admin` or `rotate` show
  their last audited use marked "(partial)", with no `unused` finding (listing, inspecting and reading staged versions leave no attributable
  event), and an identity holding one is never reported `inactive`.
- The audit chain is checked for consistency, not against your anchor: after an incident, run `server check` first.
- The review holds the server while it reads the audit log: on a large log, run it off-peak.
- Overlapping grants are all credited with a use they each allow, so a permanent grant behind a temporary one is not
  reported unused. Use `access simulate` to see whether one of them is redundant.
- `same grants:` lists identities that hold identical grants.
- The review refuses to run on a broken audit chain (`audit_chain_broken`): restore a backup or investigate first.

Before replacing an identity's grants, simulate the change:

```bash
cat > app-grants.json <<'JSON'
[{"identity": "app", "actions": ["read"], "path": "database/app", "environment": "production"}]
JSON
guardchange policy validate app-grants.json
guardchange access simulate app-grants.json    # every decision gained or lost, and the grant commands to get there
```

Each identity named in the file gets exactly the file's grants; identities not named are unchanged. Nothing is
changed: apply the listed `grant remove` and `grant add` yourself.

## Workload identity (OIDC)

CI jobs and workloads can exchange the identity token their platform gives them for a short-lived GuardChange token,
so no long-lived token is stored as a CI secret (ADR-020). List the issuers you trust in a JSON file, readable by the
server and writable by root only (whoever can change it can map any token to any identity):

```json
{"issuers": [{
  "issuer": "https://token.actions.githubusercontent.com",
  "audience": "guardchange",
  "algorithms": ["RS256"],
  "rules": [{"name": "deploy-main", "identity": "deploy",
             "claims": {"sub": "repo:my-org@123456/my-repo@987654:ref:refs/heads/main", "repository_id": "987654"},
             "ttl_seconds": 900}]
}]}
```

```bash
guardchange server run ... --oidc-trust-file /etc/guardchange/oidc.json   # or GUARDCHANGE_OIDC_TRUST_FILE
```

- Keys are discovered from `{issuer}/.well-known/openid-configuration` on first use, or set `jwks_uri`, or pin a
  JWK set with `jwks` for an issuer the server cannot reach.
- A rule's `claims` must all match exactly; a list accepts any of its values. Every rule must constrain `sub`. For
  GitHub, also bind `repository_id` (or `repository_owner_id`): names can be re-registered after a rename, ids
  cannot. GitHub's `sub` is `repo:OWNER/REPO:CONTEXT` for older repositories and
  `repo:OWNER@OWNER_ID/REPO@REPO_ID:CONTEXT` for newer ones; copy it from a token your workflow actually receives. Rules are tried in order; the first match wins.
- The identity must exist (`identity create`), must not hold a system `admin` grant, and carries its own grants;
  the exchanged token has nothing more.
- The file is read at startup: restart after changing it. `server check-config` validates it.
- Every exchange is audited as `token.exchange` (issuer, subject, rule, token id; never the JWT). Refusals are
  audited with their reason; the client only sees `401`.
- Exchanged tokens are pruned from the database once expired; `token revoke` works on them like any token.

## Audit anchors

**Anchor file (ADR-015).** Someone who can replace the database file can put back an older copy: its audit chain and
authorization seal are valid for its own past, so every check inside the database passes, and revoked tokens, removed
grants and retired versions return. An anchor file outside the database records the newest audit head and catches
that:

```bash
guardchange server anchor --data-dir /var/lib/guardchange --anchor-file /var/lib/guardchange-anchor/anchor.json
guardchange server run ... --anchor-file /var/lib/guardchange-anchor/anchor.json   # or GUARDCHANGE_ANCHOR_FILE
```

- The server refuses to start when the file is missing or the database does not extend it. While running it
  re-anchors every 10 seconds when the log grew, and at a clean shutdown; if the database stops extending the anchor
  under it, it logs `anchor_mismatch` and exits. A rollback to a state newer than the last re-anchor (at most 10
  seconds old) is not detected.
- `server check --anchor-file` reports the comparison. `server rotate-master-key --anchor-file` checks the anchor
  first and re-anchors after, since rotation changes every MAC.
- After restoring a backup on purpose, or when the anchor file was lost or damaged: `server anchor --reset --reason
  ...` (server stopped). It is audited (`system.anchor_reset`, with what the file held); a first anchor is audited
  as `system.anchor_created`.
- **Where to keep it decides what it protects.** In the data directory it only catches a restored database file
  alone. The server replaces the file by rename, so it needs a directory of its own that it can write. Put that
  directory on a volume or mount outside whatever replaces or snapshots the database (backup tooling, a storage
  administrator, a volume snapshot), or copy each new anchor to write-once storage. Someone
  holding the server account itself can rewrite both files; that is outside the threat model.

### Audit witness

**Witness in object storage (ADR-022).** Use this when the host itself must not be trusted to keep the anchor. It
replaces the anchor file: `--witness-file` (or `GUARDCHANGE_WITNESS_FILE`) is accepted wherever `--anchor-file` is,
and the two cannot be combined. Each anchored head becomes a new object in S3-compatible storage (AWS S3, Ceph,
SeaweedFS, Garage, R2 and others that support `If-None-Match: *` on PUT). The storage, not GuardChange, refuses to
delete entries:

```json
{"endpoint": "https://s3.eu-west-1.amazonaws.com", "region": "eu-west-1", "bucket": "acme-guardchange-witness",
 "prefix": "prod/", "path_style": false,
 "access_key_id": "AKIA...", "secret_access_key": "..."}
```

```bash
guardchange server anchor --data-dir /var/lib/guardchange --witness-file /etc/guardchange/witness.json
guardchange server run ... --witness-file /etc/guardchange/witness.json
```

- **The bucket policy is the security boundary.** The server's credential needs `s3:PutObject`, `s3:GetObject` and
  `s3:ListBucket` on the prefix, and must be **denied** `s3:DeleteObject` and `s3:DeleteObjectVersion`. It must also
  be unable to change the bucket policy. Deny deletes explicitly, so that a broad allow added later cannot re-grant
  them:

  ```json
  {"Version": "2012-10-17", "Statement": [{"Effect": "Deny",
    "Principal": {"AWS": ["arn:aws:iam::123456789012:user/guardchange"]},
    "Action": ["s3:DeleteObject", "s3:DeleteObjectVersion"],
    "Resource": ["arn:aws:s3:::acme-guardchange-witness/*"]}]}
  ```

  With S3 Object Lock (compliance mode), not even the bucket's administrators can remove entries before retention
  ends. Then a reset after a rollback has to wait for that retention to end, so choose its length with that in mind.
- **The configuration file:** owned by root, group `guardchange`, mode 0640. The server can read it but not rewrite
  it. Whoever can rewrite it can point the server at another, empty prefix. `check-config` warns when others can read
  it or its group can write it. The secret is never logged. `https://` is required except on a loopback address.
  HTTPS_PROXY and NO_PROXY are honoured.
- The server refuses to start when the witness is unreachable, empty, or holds a newer head than the database. While
  running, it adds an entry every 10 seconds when the log grew, and at a clean shutdown. The write happens outside the
  service lock. Each request (a listing, then the write) times out after 10 seconds. A failed write is logged with
  `code=witness_unavailable`, or `witness_newer_entries` when the witness is ahead of the database. Either is counted
  in `guardchange_witness_failures_total`, and the server keeps serving. The next successful write catches up.
  **Alert on that counter:** a rollback during a witness outage is not detected.
- **What it does not stop.** Root on the database host can edit the configuration (or run the server without it) and
  re-anchor a rolled-back database. Nothing on that host can prevent that. What root cannot do is remove the newer
  entries from the original witness, so the rollback stays provable. Check that from another machine on a schedule:
  read the newest entry with any S3 client, then run `guardchange audit verify --expect-seq <seq> --expect-mac <mac>`
  against the live server with an auditor token. It fails if the live log does not extend that entry.
- Moving from an anchor file: set `GUARDCHANGE_WITNESS_FILE` and remove `GUARDCHANGE_ANCHOR_FILE`. With both set,
  every command refuses to run. Then run `server anchor` (server stopped) to write the first entry.
- **After a deliberate restore**, `server anchor --reset --reason ...` refuses while the witness holds entries newer
  than the restored database. It names them, and records nothing in the audit log. A bucket administrator, a
  different authority from the database host, removes those entries (or moves them to an archive prefix). The reset
  then succeeds and is audited.
- An entry's name is `<prefix><audit seq, 20 digits>-<unix ms, 20 digits>`. The newest entry is the one the database
  must extend. Objects under the prefix named otherwise are ignored. Entries can be inspected with any S3 client. The object body is the anchor JSON, and it holds no secret.

**Exported heads.** Independently of the file, `guardchange audit verify` prints the head (`seq`, `mac`). Store it outside the server (a ticket, a log system) regularly;
later, `guardchange audit verify --expect-seq <seq> --expect-mac <mac>` detects a truncated tail, and a log truncated
and regrown (or rolled back to an old copy) past the anchor. `server rotate-master-key` re-chains the log, so export a
fresh anchor after it; its `system.master_key_rotated` event records the previous head to link old anchors to the new chain.

## Upgrades

Schema migrations run automatically at startup, in one transaction. A binary refuses a database written by a newer
version (`schema_too_new`). Take a backup before upgrading.

**Any upgrade from 1.4 on.** Run the new binary's `server check-config` with the server's options first: it reports
the pending schema upgrade, the key and anchor checks, and changes nothing.

**1.2 to 1.3.** Stop the server, take a backup with 1.2, replace the binary, run `server check`, start. The first
open migrates to schema 7 and extends the authorization seal to the lifecycle rows (versions, consumers, rotations,
secret state; ADR-016) once, only if the existing seal verifies: an `authz.sealed` event with `lifecycle: true`. If
`server check` reports a broken seal afterwards, it was broken before the upgrade: restore a backup or re-seal after
review (*Authorization seal*). 1.2 refuses a schema-7 database; going back is restoring the backup. Create an audit
anchor right after upgrading (*Audit anchors*): it is what detects a log truncated back to the last 1.2 seal.

**1.1 to 1.2 (the GuardChange name, ADR-014).** Replace the binary; nothing else is required. An existing data
directory keeps its `secretflow.db`, the old profile location keeps working, and `SECRETFLOW_*` variables are read
whenever the `GUARDCHANGE_*` ones are unset. The archive also contains a `secretflow` binary, so units and scripts
that call it keep working. Database schema, key files and tokens are unchanged. To adopt the new names at your own
pace:

1. Set `GUARDCHANGE_*` variables.
2. Call `guardchange`.
3. Optionally, with the server stopped, rename `secretflow.db` and any `-wal`/`-shm` files to `guardchange.db*`.

**1.0 to 1.1.** Stop the server, take a backup with 1.0, replace the binary, run `server check`, start. The first
open migrates to schema 6 and seals the existing authorization rows once (an `authz.sealed` event with
`initial: true`). It does so only after the whole audit chain verifies with the master key. Rows that were already
in the file at that moment are trusted as they are, so review `grant list` and `token list` around the upgrade (with 1.9 or later,
`guardchange access review`). On
Windows the first open also makes the data directory and database owner-only. A master key file kept outside the
data directory keeps its old ACL: restrict it yourself (`icacls master.key /inheritance:r /grant:r "%USERNAME%:F"`)
or rotate the master key, which writes the new key owner-only. To go back to 1.0, restore the pre-upgrade backup:
1.0 refuses schema 6.

## Dashboard

Open `https://<server>/ui/` and sign in with a token. The dashboard shows only what that token may list; audit and
access views need the `audit` and `admin` grants on `**`. It never displays secret values. The token stays in the
tab's session storage until the tab closes or you sign out. Behind a reverse proxy, forward `/ui/` and `/v1/` to the
same origin; the Content-Security-Policy only allows that origin.
