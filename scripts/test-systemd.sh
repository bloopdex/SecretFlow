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

systemctl stop guardchange
test "$(systemctl show guardchange -p Result --value)" = success
if journalctl -u guardchange -u guardchange-backup --no-pager | grep -qF "$token"; then
  echo "the admin token appears in the journal"; exit 1
fi
echo "OK: systemd units (exposure $score)"
