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

## Linux with systemd

The units are in `deploy/systemd/`. CI job `systemd` installs them on Ubuntu 24.04 and runs
`scripts/test-systemd.sh`:
- start as the service user;
- readiness, the CLI and metrics;
- `systemd-analyze security` exposure 2.0 or lower;
- one backup run;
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
- A port below 1024 needs a proxy in front, or both `CapabilityBoundingSet=CAP_NET_BIND_SERVICE` and
  `AmbientCapabilities=CAP_NET_BIND_SERVICE` in a drop-in (`systemctl edit guardchange`).

`guardchange-backup.timer` runs `guardchange-backup.service` daily:
- it takes a `server backup` into `/var/backups/guardchange/guardchange-<UTC time>.db` while the server runs;
- it runs `server verify-backup` on that copy, and renames a copy that fails to `*.unverified`;
- it deletes copies older than `RETENTION_DAYS` (14; override it in the env file).

A failed verification fails the unit and deletes no older copy. Add `OnFailure=` to alert. Copy the backup directory to
other storage with your usual tooling; the copies hold sealed values only, and no key.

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
