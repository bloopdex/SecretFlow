#!/usr/bin/env bash
# Upgrade test against a real published binary (CI job `upgrade`; ADR-014 caught a format change this way).
# The old binary creates an installation with an identity, a grant, a secret and a consumer; the new binary must
# open it in place, keep every value readable and the audit chain intact, and the old binary must then refuse it.
# Usage: scripts/upgrade-from-release.sh OLD_BINARY NEW_BINARY EMPTY_WORK_DIR
# Disposable values only; the token and the value are never printed.
set -euo pipefail
OLD="$1"; NEW="$2"; W="$3"
mkdir -p "$W"; D="$W/data"
PORT=$((20000 + RANDOM % 20000))
fail() { echo "FAIL: $*"; exit 1; }
# Both names, so this works for SecretFlow 1.x and GuardChange binaries alike.
export SECRETFLOW_SERVER="http://127.0.0.1:$PORT" GUARDCHANGE_SERVER="http://127.0.0.1:$PORT"
export SECRETFLOW_CONFIG="$W/config.json" GUARDCHANGE_CONFIG="$W/config.json"

# 1.0.0 printed an empty line before the token, so strip whitespace.
ROOT=$("$OLD" server init --data-dir "$D" --admin root 2>/dev/null | tr -d '[:space:]')
[ "${ROOT:0:4}" = "sft_" ] || fail "old init"
serve() { "$1" server run --data-dir "$D" --listen "127.0.0.1:$PORT" 2>"$W/server.log" & SRV=$!
  for _ in $(seq 1 100); do
    if SECRETFLOW_TOKEN="" GUARDCHANGE_TOKEN="" "$1" status >/dev/null 2>&1 || [ $? -ne 6 ]; then return 0; fi
    sleep 0.1
  done; fail "server did not start: $(cat "$W/server.log")"; }
stop() { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null || true; }
as_root() { SECRETFLOW_TOKEN="$ROOT" GUARDCHANGE_TOKEN="$ROOT" "$@"; }

serve "$OLD"
as_root "$OLD" identity create app --kind application >/dev/null
as_root "$OLD" grant add app --actions read --path 'db/*' >/dev/null
printf 'upgrade-check-value' | as_root "$OLD" secret create db/main --env production --value-stdin >/dev/null
as_root "$OLD" consumer add db/main app >/dev/null
stop
# The documented pre-upgrade step: a consistent backup (1.0.0 has no SIGTERM handler, so its WAL may be unmerged).
"$OLD" server backup --data-dir "$D" --out "$W/pre-upgrade.db" >/dev/null || fail "old binary: backup"

as_root "$NEW" server check --data-dir "$D" >/dev/null || fail "new binary: server check on the old database"
serve "$NEW"
[ "$(as_root "$NEW" secret get db/main)" = "upgrade-check-value" ] || fail "value not readable after the upgrade"
as_root "$NEW" audit verify >/dev/null || fail "audit chain after the upgrade"
as_root "$NEW" access inspect app --path db/main >/dev/null || fail "grants after the upgrade"
stop
# Upgrade migrated the database: the old binary refuses it (schema_too_new) unless the versions share a schema.
OLD_SCHEMA_REFUSED=yes; "$OLD" server check --data-dir "$D" >/dev/null 2>&1 && OLD_SCHEMA_REFUSED=no
mkdir -p "$W/restore"; cp "$W/pre-upgrade.db" "$W/restore/$(basename "$D"/*.db)"; cp "$D/master.key" "$W/restore/"
"$OLD" server check --data-dir "$W/restore" >/dev/null || fail "the pre-upgrade backup no longer opens with the old binary"
echo "OK: $("$OLD" --version) -> $("$NEW" --version); old binary refuses the upgraded file: $OLD_SCHEMA_REFUSED"
