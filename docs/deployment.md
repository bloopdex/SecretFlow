# Deployment

Three supported ways to run a GuardChange server. The systemd units and the container image are tested in CI; the
Windows options are documented, not tested. Day-2 operations (backup, recovery, anchors,
upgrades) are in [operations.md](operations.md) and [recovery.md](recovery.md).

Whatever the method:
- Keep the master key apart from the database and its backups. Losing it loses every secret, so keep an offline copy.
- Serve HTTPS (`GUARDCHANGE_TLS_CERT`/`GUARDCHANGE_TLS_KEY`), or plain HTTP behind a TLS-terminating proxy with
  `GUARDCHANGE_BEHIND_TLS_PROXY=true`. Plain HTTP off loopback is refused.
- Run `guardchange server check-config` with the same settings before every start, restart or upgrade.
- Probe readiness at `/v1/ready`, and liveness at `/v1/health`. Scrape `/v1/metrics` with a grant-less token.
- Back up daily, verify every backup (`server verify-backup`), and keep backups on other storage.
- Verify what you install: `SHA256SUMS` and the build provenance attestation of the archive or image (SECURITY.md,
  *Verifying a release*).

## Linux with systemd

The units are in `deploy/systemd/`. CI job `systemd` installs them on Ubuntu 24.04 and runs
`scripts/test-systemd.sh`:
- start as the service user;
- readiness, the CLI and metrics;
- `systemd-analyze security` exposure 2.0 or lower;
- one backup run;
- the master key as an encrypted credential: start, backup and a key rotation, the old key refused;
- a clean stop;
- no token in the journal.

```bash
sudo install -m 0755 guardchange /usr/local/bin/guardchange
sudo useradd --system --home-dir /var/lib/guardchange --shell /usr/sbin/nologin guardchange
sudo install -d -m 0700 -o guardchange -g guardchange /etc/guardchange /var/lib/guardchange /var/backups/guardchange
sudo install -m 0644 deploy/systemd/guardchange*.service deploy/systemd/guardchange-backup.timer /etc/systemd/system/
sudo -u guardchange GUARDCHANGE_DATA_DIR=/var/lib/guardchange GUARDCHANGE_MASTER_KEY_FILE=/etc/guardchange/master.key \
  guardchange server init          # prints the admin token once: store it in your password manager
sudo -u guardchange GUARDCHANGE_DATA_DIR=/var/lib/guardchange GUARDCHANGE_MASTER_KEY_FILE=/etc/guardchange/master.key \
  guardchange server check-config
sudo systemctl daemon-reload && sudo systemctl enable --now guardchange guardchange-backup.timer
```

Settings beyond the defaults (listen address, TLS files, proxy, anchor file) go in `/etc/guardchange/guardchange.env`
as `GUARDCHANGE_*=…` lines. The unit runs with no capabilities and a read-only system, and can write only its state
directory:
- TLS files must be readable by the `guardchange` user.
- An anchor file's directory must be writable: add `ReadWritePaths=<that directory>` (commented in the unit). The
  server rewrites the anchor while it runs, and refuses to start if it cannot.
- An audit witness (`GUARDCHANGE_WITNESS_FILE`, ADR-022) needs no writable path, only outbound HTTPS to the storage.
  Keep its configuration file `root:guardchange`, mode 0640: it holds the storage credential.
  `guardchange-rotate-credential` finds it as it finds the anchor file.
- A port below 1024 needs a proxy in front, or both `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` in a drop-in (`systemctl edit guardchange`).

`guardchange-backup.timer` runs `guardchange-backup.service` daily:
- it takes a `server backup` into `/var/backups/guardchange/guardchange-<UTC time>.db` while the server runs;
- it runs `server verify-backup` on that copy, and renames a copy that fails to `*.unverified`;
- it deletes copies older than `RETENTION_DAYS` (14; override it in the env file).

A failed verification fails the unit and deletes no older copy. Add `OnFailure=` to alert. Copy the backup directory to
other storage with your usual tooling; the copies hold sealed values only, and no key.

### The master key as an encrypted credential (ADR-021)

On systemd 250 or later, the key need not sit on disk in plain text. systemd decrypts it at each start into the unit's
private credentials directory, which is in memory and, where the kernel permits, never swapped. Use `tpm2` (or
`host+tpm2`) where the machine has a TPM2: then a copy of the disk without the machine does not reveal the key. 
Which boot measurements a `tpm2` credential is bound to depends on the systemd version: many bind it to
PCR 7 (the Secure Boot state) by default, newer ones to none (see systemd-creds(1) on the host). Bound to PCR 7, a
firmware or Secure Boot change (a dbx update, a new shim, Secure Boot toggled) makes the credential undecryptable at
the next boot: the server and backups fail to start until it is re-created from the escrowed key
(docs/recovery.md). Unbound, whoever can boot the machine itself can unseal it. `host`
alone protects only against copies of `/etc` that leave out `/var/lib/systemd/credential.secret`. The CI job
`systemd` tests this setup with the host key.

```bash
sudo systemctl stop guardchange
sudo install -d -m 0700 /etc/credstore.encrypted
sudo systemd-creds encrypt --with-key=tpm2 --name=master.key /etc/guardchange/master.key \
  /etc/credstore.encrypted/guardchange.master.key
# Keep an offline copy of the plain key first (password manager, safe): a lost TPM loses the key.
sudo rm /etc/guardchange/master.key
for u in guardchange guardchange-backup; do
  sudo install -D -m 0644 deploy/systemd/master-key-credential.conf /etc/systemd/system/$u.service.d/master-key-credential.conf
done
sudo systemctl daemon-reload && sudo systemctl start guardchange
```

The old plain key stays recoverable from the disk's free blocks and from earlier backups of `/etc`, and it opens the
live database. Finish the setup with a rotation (below): only then does a copy of the disk stop revealing the key.

Do not set `GUARDCHANGE_MASTER_KEY_FILE` in `guardchange.env`: the env file overrides the drop-in.

**Rotating the master key** with the credential: `deploy/systemd/guardchange-rotate-credential`, the script the CI job
runs. Give it a directory on removable media for the offline copy of the new key:

```bash
sudo install -m 0755 deploy/systemd/guardchange-rotate-credential /usr/local/sbin/
sudo guardchange-rotate-credential /media/usb-key
sudo WITH_KEY=host guardchange-rotate-credential /media/usb-key   # no TPM: the variable goes after sudo
```

Before it changes anything, it checks that it can encrypt with `WITH_KEY` on this machine and write to the escrow
directory. It finds the anchor file or the witness configuration from the unit's `Environment=` and `guardchange.env`
(or `ANCHOR_FILE=` / `WITNESS_FILE=`). It
stops the server, the backup timer and any running backup, then:
- takes a `pre-rekey-<time>.db` backup;
- rotates, passing the anchor file or witness if one is set;
- encrypts the new key and checks that the credential decrypts back to it;
- copies the new key to the escrow directory;
- keeps the previous credential as `guardchange.master.key.<time>.old`, which opens only backups taken before then;
- restarts, and fails loudly if the server does not stay up (for example an anchor it could not find).

A FAT-formatted stick ignores file permissions: the escrowed key is readable by whoever mounts it. Unmount it before
removing it, and store it as you would the key itself.

The plain keys exist only in a root-made directory under `/run`. That is tmpfs, so it can reach swap unless swap is
encrypted. Any failure stops the script. If the database may already be under the new key, it keeps that directory and
says how to find the working key; delete nothing until `server check` has told you.

Other offline commands that need the key (`server check`, `server verify-backup` by hand, `server anchor`,
`server issue-token`, `server check-config`) run in a transient unit with the same credential (tested in CI):

```bash
sudo systemd-run --wait --pipe --quiet -p User=guardchange \
  -p LoadCredentialEncrypted=master.key:/etc/credstore.encrypted/guardchange.master.key \
  -p Environment=GUARDCHANGE_DATA_DIR=/var/lib/guardchange -p EnvironmentFile=-/etc/guardchange/guardchange.env \
  /bin/sh -c 'exec /usr/local/bin/guardchange server check --master-key-file "$CREDENTIALS_DIRECTORY/master.key"'
```

An external KMS can deliver the key instead. `LoadCredential=` (not the `Encrypted` variant) also accepts the path of
an `AF_UNIX` socket: a local agent that unwraps the key with the KMS answers there (systemd.exec(5)). Put that line
and the same `GUARDCHANGE_MASTER_KEY_FILE=%d/master.key` in your own drop-in. GuardChange has no KMS client of its own
(ADR-021).

## Container image

`ghcr.io/bloopdex/guardchange:<version>` is published by the release workflow, after `scripts/test-container.sh` has
passed on the exact image. `<major>.<minor>`, `<major>` and `latest` point at the newest release of their line. The image:
- is based on distroless `cc-debian12`, with no shell;
- runs as the distroless `nonroot` user, `65532:65532`;
- keeps the database in `/data` and the master key in `/keys/master.key`, on separate volumes. Mount both for every
  command, `init` included: an unmounted `/keys` is an anonymous volume that `--rm` deletes, and the key with it;
- has `/backups` as a mount point for backups.

```bash
docker volume create gc-data && docker volume create gc-keys
docker run --rm -v gc-data:/data -v gc-keys:/keys ghcr.io/bloopdex/guardchange:1 server init   # token, once
docker run --rm -v gc-data:/data -v gc-keys:/keys -e GUARDCHANGE_BEHIND_TLS_PROXY=true \
  ghcr.io/bloopdex/guardchange:1 server check-config
docker run -d --name guardchange -p 127.0.0.1:8200:8200 -v gc-data:/data -v gc-keys:/keys:ro \
  -e GUARDCHANGE_BEHIND_TLS_PROXY=true ghcr.io/bloopdex/guardchange:1
```

- Put the TLS-terminating proxy on the same host or network, or mount a certificate and set
  `GUARDCHANGE_TLS_CERT`/`GUARDCHANGE_TLS_KEY` instead of the proxy variable.
- Back up into a third mount (`-v /srv/guardchange-backups:/backups`, owned by 65532), on other storage than
  `/data`:
  `docker exec guardchange guardchange server backup --out /backups/guardchange-$(date -u +%Y%m%dT%H%M%SZ).db`, then
  `server verify-backup --backup` on that file. Apply retention on the host.
- `docker stop` sends SIGTERM, which drains requests.
- The image has no `HEALTHCHECK`, because there is no HTTP client inside. Probe from outside: Kubernetes
  `httpGet` probes on `/v1/ready` (readiness) and `/v1/health` (liveness), or your load balancer.

Kubernetes notes:
- Run one replica: GuardChange is a single-node server on SQLite.
- Use a `ReadWriteOnce` volume for `/data`, and a `Secret` mounted at `/keys` with `defaultMode: 0440`.
- Set the pod `securityContext` to `runAsNonRoot: true`, `runAsUser: 65532`, `runAsGroup: 65532` and `fsGroup: 65532`
  (the volume and the Secret then belong to that group), and the container's to `readOnlyRootFilesystem: true` and
  `allowPrivilegeEscalation: false`.
- The server writes only `/data`, and `/tmp` for `verify-backup`: give `/tmp` an `emptyDir`.
- A Secret readable by its group makes `check-config` warn, not fail.

## Windows

There is no native Windows service (ADR-019). Run `guardchange server run` under the Task Scheduler (at startup,
"run whether the user is logged on or not", as the account that ran `server init`), or under a service wrapper
you already use, such as WinSW or NSSM. Configure it to stop with Ctrl-C and a timeout of about 30 s. A hard stop is
safe too, because every operation is one SQLite transaction. `server init` restricts the data directory and the key
to the account that ran it (ADR-013), so the task or the wrapper must run as that account.

## Upgrades

1. Check the new binary's `server check-config` with the production settings. It reports a pending schema upgrade
   and changes nothing.
2. Take a backup with the old binary and verify it.
3. Replace the binary or image tag.
4. Start, then confirm `/v1/ready`.

Going back means restoring that backup: older binaries refuse a newer schema.
