# Operations

## Install and initialize

```bash
cargo build --release -p secretflow          # or a release archive (when published)
secretflow server init --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key --admin alice
```

`init` refuses to overwrite an existing database or key file. It prints the admin token once on stdout.

**The master key is the root of trust.** Without it the database is unreadable, by design. Copy it to offline storage
(a password manager, a safe) right after `init`, and keep it apart from database backups.

Run `init` as the account that will run the server. SecretFlow makes its files owner-only: mode `0600` (data
directory `0700`) on Unix, and on Windows an ACL with a single full-control entry for that account, which also
becomes the owner (ADR-013). Files initialized by one account cannot be opened by another. Windows data must be on
NTFS or ReFS: if the ACL cannot be set, SecretFlow refuses to continue. Administrators (and root) can still take
these files; neither OS defends against its administrator.

## Run

```bash
secretflow server run --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key --listen 127.0.0.1:8200
```

- To expose SecretFlow, serve HTTPS directly: `--tls-cert cert.pem --tls-key key.pem` (PEM; TLS 1.2/1.3, post-quantum
  hybrid key exchange preferred; restart to load a renewed certificate). Plain HTTP is served only on loopback, or behind
  a TLS-terminating proxy with `--behind-tls-proxy`.
- Clients of a server with a private CA or self-signed certificate pass `--ca-cert ca.pem` (or `SECRETFLOW_CA_CERT`;
  `login --ca-cert` stores it in the profile).
- Logs: JSON lines on stderr (`SECRETFLOW_LOG=info|debug|warn`). Access lines carry method, path, status and latency —
  never bodies, values or tokens.
- Health: `GET /v1/health` (no authentication).
- Rate limiting: SecretFlow summarizes floods of failed authentications in the audit log but does not slow clients;
  put per-source limits in the reverse proxy or firewall if the API is reachable by untrusted networks.
- Shutdown: SIGINT/Ctrl-C, and SIGTERM on Unix (what `systemctl stop` sends), stop accepting connections and drain
  in-flight requests. Every operation is a single SQLite
  transaction, so a crash leaves the previous consistent state.
- Startup verifies the newest audit event with the loaded key and refuses to start with the wrong master key. It also
  refuses to start when the authorization seal does not verify (see *Authorization seal*).

Example systemd unit:

```ini
[Service]
ExecStart=/usr/local/bin/secretflow server run --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key
User=secretflow
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/secretflow
PrivateTmp=true
UMask=0077
```

**Windows.** SecretFlow has no Windows service integration (it does not answer the Service Control Manager). Run
`secretflow server run` from a Task Scheduler task ("run whether the user is logged on or not", at startup, as the
account that ran `init`), or under a service wrapper you already use. Ctrl-C drains requests; a hard stop is safe
too, because every operation is one SQLite transaction.

## Backup and restore

```bash
secretflow server backup --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key --out /backups/sf-$(date +%F).db
```

The backup is a consistent `VACUUM INTO` copy taken while the server may be running. Values in it stay sealed; it does
not contain the master key. Restore:

```bash
systemctl stop secretflow
cp /backups/sf-2027-01-01.db /var/lib/secretflow/secretflow.db
rm -f /var/lib/secretflow/secretflow.db-wal /var/lib/secretflow/secretflow.db-shm
secretflow server check --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key
systemctl start secretflow
```

`server check` opens every stored version, verifies the whole audit chain, every token row's MAC and the authorization
seal; it exits non-zero on any failure.
Restoring an older backup brings back versions that were revoked after it was taken: revoke them again (the audit log of
the running system, if kept, says which).

## Agent

`secretflow agent` runs next to an application with that application's token. Every interval it fetches the current
version of each secret. When one changed, it writes the file (owner-only, atomic rename) and runs the reload command.
Only when the reload exits 0 does it acknowledge the version, which is the strongest adoption evidence the rotation
gate uses. A failed reload is retried on the next pass and nothing is acknowledged meanwhile.

```ini
# /etc/systemd/system/app-secrets.service
[Service]
User=app
Environment=SECRETFLOW_SERVER=https://secrets.internal:8200
EnvironmentFile=/etc/app/secretflow.env        # SECRETFLOW_TOKEN=..., mode 0600
ExecStart=/usr/local/bin/secretflow agent --render database/production=/run/app/db.pass --interval 30 \
    -- systemctl reload app
Restart=always
```

The reload command does not receive `SECRETFLOW_TOKEN`. `--once` runs a single pass and exits with its result,
for cron or a systemd timer.

## Provider rotation

A provider is any executable that sets a credential on the target system. `secretflow rotation run` calls it twice,
with `apply` and then `verify` appended to its arguments, the new value on stdin, and `SECRETFLOW_PATH` and
`SECRETFLOW_VERSION` in its environment (`SECRETFLOW_TOKEN` is removed). Exit 0 means success.

```bash
# provider for a PostgreSQL role (sketch): apply sets the password, verify logs in with it
case "$1" in
  apply)  pw=$(cat); psql -v ON_ERROR_STOP=1 -c "ALTER ROLE app PASSWORD '$pw'" ;;   # quote properly in real use
  verify) PGPASSWORD=$(cat) psql -h db -U app -c 'select 1' >/dev/null ;;
esac
```

```bash
secretflow rotation run database/production --adopt-within-days 7 -- /usr/local/lib/secretflow/pg-provider.sh
```

Providers must be idempotent: after a failure the version stays staged, and rerunning the same command resumes with
the same value, so `apply` may run twice. SecretFlow never cancels on its own, because a failed `apply` may already
have changed the target. Cancel only after checking the target (`rotation cancel PATH --reason ...`). After promotion
the usual adoption gate applies: `rotation complete` once consumers have the new version.

For scheduled rotation, run the same command from cron, a systemd timer or CI, with a token that has `rotate` on the
path.

## Master-key rotation

Rotate the master key on a schedule, when someone who had access leaves, or when the key file may have been copied:

```bash
systemctl stop secretflow
secretflow server backup --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key --out /backups/pre-rekey.db
secretflow server rotate-master-key --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key \
    --new-master-key-file /etc/secretflow/master.key.new
mv /etc/secretflow/master.key.new /etc/secretflow/master.key     # after backing the new key up offline
systemctl start secretflow
```

In one transaction the command verifies the whole audit chain with the old key (and refuses if it is broken), re-wraps
every data key under the new key, re-seals the token rows and re-chains the audit log; the rotation event records
the previous chain head. If it fails, nothing changed and the new key file is removed. Afterwards only the new key opens
the database. Keep the old key offline only as long as you keep backups taken before the rotation.

Rotating the master key does not rotate the secrets themselves: if the key and the database may both have leaked, rotate
the secrets (`secretflow secret rotate`). Re-encrypting the stored values under fresh data keys would not help there:
whoever held the old key and a copy of the database already has those values.

## Lost admin token

With the server stopped, the master key and the database file are enough to issue a new token for an existing,
enabled identity; the issue is audited as `system`:

```bash
secretflow server issue-token root --ttl-seconds 3600 --data-dir /var/lib/secretflow --master-key-file /etc/secretflow/master.key
```

Every token row carries a MAC under a key derived from the master key, so someone who can write the database file but
does not hold the master key cannot add a token or change one's identity, expiry or revocation; `server check` lists
rows that fail. `issue-token` refuses while the authorization seal is broken.

## Authorization seal

Identities, grants, tokens, approvals and each secret's environment and protected flag are sealed together with one
MAC, bound to the audit chain (ADR-012). A change made to the database file by anything but SecretFlow breaks the seal.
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
   secretflow server reseal --reason "INC-42: reviewed grants after restore" --data-dir /var/lib/secretflow \
       --master-key-file /etc/secretflow/master.key
   ```

   The re-seal is audited with the reason and the problem it replaced. It does not make planted or edited token rows
   valid (they keep their own MAC; issue new tokens with `issue-token`). It refuses when the database schema itself
   was changed (a planted trigger, view or index): restore a backup then.

A writer who also truncates the whole audit tail can roll the database back undetected by the seal. An exported audit
anchor detects that (*Audit anchors*).

## Audit anchors

`secretflow audit verify` prints the head (`seq`, `mac`). Store it outside the server (a ticket, a log system) regularly;
later, `secretflow audit verify --expect-seq <seq> --expect-mac <mac>` detects a truncated tail, and a log truncated
and regrown (or rolled back to an old copy) past the anchor. `server rotate-master-key` re-chains the log, so export a
fresh anchor after it; its `system.master_key_rotated` event records the previous head to link old anchors to the new chain.

## Upgrades

Schema migrations run automatically at startup, in one transaction. A binary refuses a database written by a newer
version (`schema_too_new`). Take a backup before upgrading.

**1.0 to 1.1.** Stop the server, take a backup with 1.0, replace the binary, run `server check`, start. The first
open migrates to schema 6 and seals the existing authorization rows once (an `authz.sealed` event with
`initial: true`). It does so only after the whole audit chain verifies with the master key. Rows that were already
in the file at that moment are trusted as they are, so review `grant list` and `token list` around the upgrade. On
Windows the first open also makes the data directory and database owner-only. A master key file kept outside the
data directory keeps its old ACL: restrict it yourself (`icacls master.key /inheritance:r /grant:r "%USERNAME%:F"`)
or rotate the master key, which writes the new key owner-only. To go back to 1.0, restore the pre-upgrade backup:
1.0 refuses schema 6.

## Dashboard

Open `https://<server>/ui/` and sign in with a token. The dashboard shows only what that token may list; audit and
access views need the `audit` and `admin` grants on `**`. It never displays secret values. The token stays in the
tab's session storage until the tab closes or you sign out. Behind a reverse proxy, forward `/ui/` and `/v1/` to the
same origin; the Content-Security-Policy only allows that origin.
