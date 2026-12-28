#!/usr/bin/env bash
# Installs a guardchange binary and the deploy/systemd units on this host and exercises them: init as the service
# user, check-config, start, readiness, the systemd-analyze exposure score, one backup run (backup, verify, retention),
# a clean stop, and no token in the journal. For a disposable host (CI). Usage: sudo scripts/test-systemd.sh BINARY
set -euo pipefail
bin="$1"
max_exposure="${MAX_EXPOSURE:-2.0}"
install -m 0755 "$bin" /usr/local/bin/guardchange
id guardchange >/dev/null 2>&1 || useradd --system --home-dir /var/lib/guardchange --shell /usr/sbin/nologin guardchange
install -d -m 0700 -o guardchange -g guardchange /etc/guardchange /var/backups/guardchange /var/lib/guardchange
install -m 0644 deploy/systemd/guardchange.service deploy/systemd/guardchange-backup.service \
  deploy/systemd/guardchange-backup.timer /etc/systemd/system/
systemctl daemon-reload
as_service() { runuser -u guardchange -- env GUARDCHANGE_DATA_DIR=/var/lib/guardchange \
  GUARDCHANGE_MASTER_KEY_FILE=/etc/guardchange/master.key /usr/local/bin/guardchange "$@"; }
token=$(as_service server init)
as_service server check-config

systemctl start guardchange
for _ in $(seq 30); do curl -fsS http://127.0.0.1:8200/v1/ready >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8200/v1/ready | grep -q '"ready"'
GUARDCHANGE_TOKEN="$token" GUARDCHANGE_SERVER=http://127.0.0.1:8200 /usr/local/bin/guardchange status >/dev/null
curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:8200/v1/metrics | grep -q '^guardchange_build_info'

systemd-analyze security guardchange.service --no-pager | tail -1
score=$(systemd-analyze security guardchange.service --no-pager \
  | sed -n 's/.*Overall exposure level for [^:]*: \([0-9.]*\).*/\1/p')
awk -v s="$score" -v m="$max_exposure" 'BEGIN { exit !(s != "" && s <= m) }' \
  || { echo "exposure $score is above $max_exposure"; exit 1; }

systemctl start guardchange-backup.service
ls /var/backups/guardchange/guardchange-*.db >/dev/null
systemctl is-active --quiet guardchange

# ADR-021: the same installation with the master key as an encrypted credential, the plain key file removed.
# CI runners have no TPM, so the host key encrypts; production uses --with-key=tpm2 or host+tpm2 where available.
export GUARDCHANGE_TOKEN="$token" GUARDCHANGE_SERVER=http://127.0.0.1:8200
printf 'systemd-ci-value' | /usr/local/bin/guardchange secret create ci/credential --env production --value-stdin
wait_ready() { for _ in $(seq 30); do curl -fsS http://127.0.0.1:8200/v1/ready >/dev/null 2>&1 && return; sleep 1; done
  echo "not ready"; journalctl -u guardchange --no-pager | tail -20; exit 1; }
value_is_intact() { test "$(/usr/local/bin/guardchange secret get ci/credential)" = systemd-ci-value; }
cred=/etc/credstore.encrypted/guardchange.master.key
systemctl stop guardchange
# An audit anchor (ADR-015) set the way docs/deployment.md says, quoted in the env file: the rotation script must find it.
install -d -m 0700 -o guardchange -g guardchange /var/lib/guardchange-anchor
as_service server anchor --anchor-file /var/lib/guardchange-anchor/anchor.json >/dev/null
echo 'GUARDCHANGE_ANCHOR_FILE="/var/lib/guardchange-anchor/anchor.json"' >/etc/guardchange/guardchange.env
install -D -m 0644 /dev/stdin /etc/systemd/system/guardchange.service.d/anchor.conf <<'UNIT'
[Service]
ReadWritePaths=/var/lib/guardchange-anchor
UNIT
install -d -m 0700 /etc/credstore.encrypted
systemd-creds encrypt --with-key=host --name=master.key /etc/guardchange/master.key "$cred"
rm /etc/guardchange/master.key
for u in guardchange guardchange-backup; do
  install -D -m 0644 deploy/systemd/master-key-credential.conf "/etc/systemd/system/$u.service.d/master-key-credential.conf"
done
systemctl daemon-reload
systemctl start guardchange
wait_ready
value_is_intact
sleep 1  # backup files are named to the second
systemctl start guardchange-backup.service || { journalctl -u guardchange-backup --no-pager | tail -20; exit 1; }
# Master-key rotation with the credential, through the shipped script (docs/deployment.md).
escrow=$(mktemp -d)
systemctl enable --now --quiet guardchange-backup.timer   # the script restarts it only if it was running
# No TPM on the runner: the script must refuse tpm2 before it changes anything.
if deploy/systemd/guardchange-rotate-credential "$escrow" 2>/dev/null; then echo "tpm2 accepted without a TPM"; exit 1; fi
systemctl is-active --quiet guardchange || { echo "the refused rotation stopped the server"; exit 1; }
ls /var/backups/guardchange/pre-rekey-*.db >/dev/null 2>&1 && { echo "the refused rotation took a backup"; exit 1; }
WITH_KEY=host deploy/systemd/guardchange-rotate-credential "$escrow"
wait_ready
value_is_intact
systemctl is-active --quiet guardchange-backup.timer
ls /var/backups/guardchange/pre-rekey-*.db >/dev/null
# The documented way to run an offline command with the credential.
systemd-run --wait --pipe --quiet -p User=guardchange \
  -p LoadCredentialEncrypted=master.key:"$cred" -p Environment=GUARDCHANGE_DATA_DIR=/var/lib/guardchange \
  -p EnvironmentFile=-/etc/guardchange/guardchange.env \
  /bin/sh -c 'exec /usr/local/bin/guardchange server check --master-key-file "$CREDENTIALS_DIRECTORY/master.key"'
systemd-creds decrypt --name=master.key "$cred" | cmp -s - "$escrow"/guardchange-master-*.key \
  || { echo "the escrowed key is not the one in the credential"; exit 1; }
ls /run/guardchange-rekey.* >/dev/null 2>&1 && { echo "plain keys left on /run"; exit 1; }
# The previous credential, kept under a dated name, no longer opens the database.
old=$(ls "$cred".*.old)
mv "$cred" "$cred.new" && cp "$old" "$cred"
since=$(date '+%Y-%m-%d %H:%M:%S')
systemctl restart guardchange || true
for _ in $(seq 15); do journalctl -u guardchange --since "$since" --no-pager | grep -q wrong_master_key && break; sleep 1; done
journalctl -u guardchange --since "$since" --no-pager | grep -q wrong_master_key || { echo "the old key was not refused"; exit 1; }
systemctl stop guardchange || true
mv -f "$cred.new" "$cred"
systemctl start guardchange
wait_ready
value_is_intact

systemctl stop guardchange
test "$(systemctl show guardchange -p Result --value)" = success
if journalctl -u guardchange -u guardchange-backup --no-pager | grep -qF "$token"; then
  echo "the admin token appears in the journal"; exit 1
fi
echo "OK: systemd units (exposure $score)"
