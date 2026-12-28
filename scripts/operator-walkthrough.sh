#!/usr/bin/env bash
# Operator walkthrough (docs/project/operator-walkthrough.md), using only documented commands. Disposable values only;
# tokens and values are captured into variables and never printed. Needs node >= 22 (node:sqlite) for the tamper step.
# Usage: scripts/operator-walkthrough.sh NEW_BINARY SECRETFLOW_1_0_0_BINARY EMPTY_WORK_DIR
set -u
NEW=$(realpath "$1")     # release build of the current tree
OLD=$(realpath "$2")     # published 1.0.0 binary
W="$3"        # empty work dir
BASH_EXE="$(command -v bash)"; command -v cygpath >/dev/null && BASH_EXE="$(cygpath -w "$BASH_EXE")"
perms() { if command -v icacls >/dev/null; then icacls "$1" | head -2; else ls -ld "$1"; fi; }   # owner-only check, by eye
mkdir -p "$W" && cd "$W" || exit 1
mkdir -p bin keys
cp "$NEW" bin/guardchange.exe
SF="$W/bin/guardchange.exe"
PASS=0; FAIL=0
step() { echo; echo "== $*"; }
expect() { # expect CODE description -- command...
  local want=$1 what=$2; shift 3
  local out; out=$("$@" 2>&1); local got=$?
  if [ "$got" = "$want" ]; then PASS=$((PASS+1)); echo "ok   [$got] $what"; else FAIL=$((FAIL+1)); echo "FAIL [$got, wanted $want] $what"; echo "$out" | head -5; fi
}
quiet() { "$@" >/dev/null 2>&1; }
jnum() { grep -o "\"$1\": *[0-9]*" | head -1 | tr -dc 0-9; }   # first numeric field from pretty JSON

step "1. install: binary and version"
"$SF" --version
D="$W/data"; K="$W/keys/master.key"
export GUARDCHANGE_CONFIG="$W/config.json"

step "2-3. init with a separate master-key file"
ROOT=$("$SF" server init --data-dir "$D" --master-key-file "$K" --admin root 2>/dev/null)
[ "${ROOT:0:4}" = "sft_" ] && { PASS=$((PASS+1)); echo "ok   admin token issued (not shown)"; } || { FAIL=$((FAIL+1)); echo "FAIL init"; }
expect 5 "second init refuses to overwrite" -- "$SF" server init --data-dir "$D" --master-key-file "$K"
perms "$D"; perms "$K"

step "4. start the server"
PORT=18231
export GUARDCHANGE_SERVER="http://127.0.0.1:$PORT"
start() { "$SF" server run --data-dir "$D" --master-key-file "$K" --listen "127.0.0.1:$PORT" 2>"$W/server.log" & SRV=$!
  for _ in $(seq 1 100); do GUARDCHANGE_TOKEN= "$SF" status >/dev/null 2>&1; [ $? -ne 6 ] && return 0; sleep 0.1; done; echo "server did not start"; }
stop() { kill "$SRV" 2>/dev/null; wait "$SRV" 2>/dev/null; }
start
expect 3 "status without a token is refused" -- env GUARDCHANGE_TOKEN= "$SF" status
expect 3 "a wrong token is refused" -- env GUARDCHANGE_TOKEN=sft_wrong "$SF" status
export GUARDCHANGE_TOKEN="$ROOT"
expect 0 "status with the admin token" -- "$SF" status

step "5-6. identities and tokens"
expect 0 "identity alice (second admin)" -- "$SF" identity create alice --kind user
expect 0 "identity app" -- "$SF" identity create app --kind application
expect 0 "identity ci" -- "$SF" identity create ci --kind service
expect 2 "reserved name refused" -- "$SF" identity create system --kind user
ALICE=$("$SF" token create alice --description walkthrough 2>/dev/null)
APP=$("$SF" token create app --ttl-seconds 86400 2>/dev/null)
CI=$("$SF" token create ci 2>/dev/null)

step "7-9. secrets, environments, grants"
expect 0 "create database/production (value on stdin)" -- bash -c "printf 'walkthrough-pg-pass-1' | '$SF' secret create database/production --env production --max-age-days 90 --value-stdin"
expect 0 "create database/staging (generated)" -- "$SF" secret create database/staging --env staging --generate 32
expect 2 "a value as an argument is not accepted" -- "$SF" secret create x/y --env production walkthrough-value
expect 0 "grant alice admin on **" -- "$SF" grant add alice --actions admin --path '**'
expect 0 "grant app read,list on database/* in production" -- "$SF" grant add app --actions read,list --path 'database/*' --env production
expect 0 "grant ci rotate,read,list on database/*" -- "$SF" grant add ci --actions rotate,read,list --path 'database/*'
expect 0 "access inspect explains" -- "$SF" access inspect app --path database/production

step "10-12. consumers, fetch, acknowledge"
expect 0 "register app as a consumer" -- "$SF" consumer add database/production app
V=$(GUARDCHANGE_TOKEN="$APP" "$SF" secret get database/production 2>/dev/null)
[ "$V" = "walkthrough-pg-pass-1" ] && { PASS=$((PASS+1)); echo "ok   app fetched v1 (value not shown)"; } || { FAIL=$((FAIL+1)); echo "FAIL fetch"; }
expect 4 "app cannot see staging (other environment): not found" -- env GUARDCHANGE_TOKEN="$APP" "$SF" secret get database/staging
expect 0 "app acknowledges v1" -- env GUARDCHANGE_TOKEN="$APP" "$SF" secret ack database/production --version 1

step "13-14. rotate; completion waits for the consumer; deadline"
expect 0 "rotate with a 1-day adoption deadline" -- "$SF" secret rotate database/production --generate 32 --reason walkthrough --adopt-within-days 1
expect 5 "complete refused while app has not adopted" -- "$SF" rotation complete database/production
"$SF" rotation status database/production | head -6
expect 0 "agent renders v2, reload succeeds, acknowledges" -- env GUARDCHANGE_TOKEN="$APP" "$SF" agent --once --render "database/production=$W/app.pass" -- "$BASH_EXE" -c true
perms "$W/app.pass"
expect 0 "complete after adoption (v1 revoked)" -- "$SF" rotation complete database/production
expect 4 "the revoked v1 cannot be fetched" -- env GUARDCHANGE_TOKEN="$APP" "$SF" secret get database/production --version 1

step "15. provider-driven rotation"
cat > "$W/provider.sh" <<EOF
case "\$1" in
  apply)  cat > "$W/target.pass" ;;
  verify) [ "\$(cat)" = "\$(cat "$W/target.pass")" ] ;;
esac
EOF
expect 0 "rotation run with a provider (apply + verify)" -- env GUARDCHANGE_TOKEN="$CI" "$SF" rotation run database/production --generate 24 --reason provider -- "$BASH_EXE" "$W/provider.sh"
expect 0 "the target got the current value" -- bash -c "[ \"\$(GUARDCHANGE_TOKEN='$APP' '$SF' secret get database/production)\" = \"\$(cat '$W/target.pass')\" ]"
expect 0 "a consumer that never adopts: forced completion with a reason" -- "$SF" rotation complete database/production --force --reason "app offline, accepted"

step "16-17. protected operation: approval, then break-glass"
expect 0 "protect database/production" -- "$SF" secret protect database/production
"$SF" secret protect database/staging >/dev/null
expect 5 "revoke of a protected secret needs approval" -- "$SF" secret revoke database/staging --reason "decommission"
expect 0 "root requests approval" -- "$SF" approval request database/staging --operation secret.revoke --reason "decommission staging"
AID=$("$SF" --json approval list 2>/dev/null | jnum id)
expect 3 "self-approval refused" -- "$SF" approval approve "$AID"
expect 0 "alice approves: executed" -- env GUARDCHANGE_TOKEN="$ALICE" "$SF" approval approve "$AID"
quiet "$SF" secret rotate database/production --generate 32 --reason "suspected leak"
expect 5 "forced completion of a protected secret needs approval" -- "$SF" rotation complete database/production --force --reason "leaked in a log"
expect 0 "break-glass forced completion by an admin, audited" -- "$SF" rotation complete database/production --force --reason "leaked in a log" --break-glass
expect 0 "the bypass is on the record" -- bash -c "'$SF' audit list --limit 1000 | grep -q approval.bypassed"

step "18. revoke access"
CIID=$("$SF" --json token list ci 2>/dev/null | jnum id)
expect 0 "revoke ci's token" -- "$SF" token revoke "$CIID"
expect 3 "ci is refused" -- env GUARDCHANGE_TOKEN="$CI" "$SF" secret list
expect 0 "disable app" -- "$SF" identity disable app
expect 3 "app is refused" -- env GUARDCHANGE_TOKEN="$APP" "$SF" secret get database/production
expect 0 "enable app again" -- "$SF" identity enable app

step "21a. audit verify and anchor"
"$SF" audit verify | head -3
SEQ=$("$SF" --json audit verify 2>/dev/null | jnum head_seq)
MAC=$("$SF" --json audit verify 2>/dev/null | grep -o '"head_mac": *"[0-9a-f]*"' | grep -o '[0-9a-f]\{16,\}')
[ -n "$SEQ" ] && [ -n "$MAC" ] && { PASS=$((PASS+1)); echo "ok   anchor exported (seq $SEQ)"; } || { FAIL=$((FAIL+1)); echo "FAIL anchor export"; }

step "20a. backup while running"
expect 0 "backup" -- "$SF" server backup --data-dir "$D" --master-key-file "$K" --out "$W/backup.db"
perms "$W/backup.db"
stop

step "failure: wrong master key"
"$SF" server init --data-dir "$W/other" --master-key-file "$W/keys/other.key" >/dev/null 2>&1
expect 1 "server run with the wrong key refuses to start" -- "$SF" server run --data-dir "$D" --master-key-file "$W/keys/other.key" --listen 127.0.0.1:0

step "failure: tampered authorization rows (planted grant)"
cp "$D/guardchange.db" "$W/pre-tamper.db"
node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec(\"INSERT INTO grants (identity, actions, path, created_by, created_at) VALUES ('app','admin','**','x',0)\")" "$D/guardchange.db" 2>/dev/null || echo "(node:sqlite unavailable; skipped)"
expect 1 "server check reports the broken seal" -- "$SF" server check --data-dir "$D" --master-key-file "$K"
expect 1 "server run refuses to start" -- "$SF" server run --data-dir "$D" --master-key-file "$K" --listen 127.0.0.1:0
node -e "const {DatabaseSync}=require('node:sqlite');const d=new DatabaseSync(process.argv[1]);d.exec(\"DELETE FROM grants WHERE created_by='x'\")" "$D/guardchange.db" 2>/dev/null
expect 0 "after removing the planted row the seal verifies again" -- "$SF" server check --data-dir "$D" --master-key-file "$K"

step "19. master-key rotation (server stopped)"
cp "$K" "$W/keys/master.key.old"   # kept offline as long as pre-rotation backups are (operations.md)
expect 0 "rotate-master-key" -- "$SF" server rotate-master-key --data-dir "$D" --master-key-file "$K" --new-master-key-file "$W/keys/master.key.new"
perms "$W/keys/master.key.new"
expect 1 "the old key no longer opens the data" -- "$SF" server check --data-dir "$D" --master-key-file "$K"
mv "$W/keys/master.key.new" "$K"
expect 0 "the new key does" -- "$SF" server check --data-dir "$D" --master-key-file "$K"

step "20b. restore the backup into a new data dir (needs the pre-rotation key)"
mkdir -p "$W/restored"; cp "$W/backup.db" "$W/restored/guardchange.db"
expect 1 "the new key does not open the old backup" -- "$SF" server check --data-dir "$W/restored" --master-key-file "$K"
expect 0 "the pre-rotation key restores it: every version opens, chain and seal verify" -- "$SF" server check --data-dir "$W/restored" --master-key-file "$W/keys/master.key.old"

step "21b. audit anchor after rotation"
start
expect 1 "the pre-rotation anchor no longer matches (log re-chained; event records the old head)" -- "$SF" audit verify --expect-seq "$SEQ" --expect-mac "$MAC"
expect 0 "audit chain intact" -- "$SF" audit verify
expect 0 "audit lists the rotation event" -- bash -c "'$SF' audit list --limit 1000 | grep -q system.master_key_rotated"
stop

step "22. upgrade a 1.0.0 installation"
U="$W/upgrade"; UK="$W/keys/upgrade.key"
# 1.0.0 prints an empty line before the token on stdout (fixed in 1.1), so strip whitespace.
# The 1.0.0 binary knows only the SecretFlow names (ADR-014); the new one must keep using its secretflow.db.
export SECRETFLOW_SERVER="$GUARDCHANGE_SERVER" SECRETFLOW_CONFIG="$GUARDCHANGE_CONFIG"
UROOT=$("$OLD" server init --data-dir "$U" --master-key-file "$UK" --admin root 2>/dev/null | tr -d '[:space:]')
"$OLD" server run --data-dir "$U" --master-key-file "$UK" --listen "127.0.0.1:$PORT" 2>/dev/null & SRV=$!
for _ in $(seq 1 100); do SECRETFLOW_TOKEN= "$OLD" status >/dev/null 2>&1; [ $? -ne 6 ] && break; sleep 0.1; done
SECRETFLOW_TOKEN="$UROOT" "$OLD" identity create app --kind application >/dev/null
SECRETFLOW_TOKEN="$UROOT" "$OLD" grant add app --actions read --path 'x/*' >/dev/null
printf 'upgrade-value-1' | SECRETFLOW_TOKEN="$UROOT" "$OLD" secret create x/y --env production --value-stdin >/dev/null
stop
cp "$U/secretflow.db" "$W/pre-upgrade.db"
perms "$U/secretflow.db"
expect 0 "the new binary opens the 1.0 database (migrates, seals once)" -- "$SF" server check --data-dir "$U" --master-key-file "$UK"
perms "$U/secretflow.db"
D="$U"; K="$UK"; start
export GUARDCHANGE_TOKEN="$UROOT"
V=$("$SF" secret get x/y 2>/dev/null); [ "$V" = "upgrade-value-1" ] && { PASS=$((PASS+1)); echo "ok   value readable after the upgrade (not shown)"; } || { FAIL=$((FAIL+1)); echo "FAIL upgrade read"; }
expect 0 "the initial seal is on the record" -- bash -c "'$SF' --json audit list --limit 100 | grep -qE '\"initial\": *true'"
stop
[ ! -e "$U/guardchange.db" ] && { PASS=$((PASS+1)); echo "ok   the 1.x secretflow.db was used in place (no second database)"; } || { FAIL=$((FAIL+1)); echo "FAIL a guardchange.db was created next to secretflow.db"; }
expect 5 "1.0.0 refuses the upgraded database (schema_too_new)" -- "$OLD" server check --data-dir "$U" --master-key-file "$UK"
cp "$W/pre-upgrade.db" "$W/downgrade.db"; mkdir -p "$W/down"; cp "$W/pre-upgrade.db" "$W/down/secretflow.db"
expect 0 "downgrade = restore the pre-upgrade backup with 1.0.0" -- "$OLD" server check --data-dir "$W/down" --master-key-file "$UK"

step "corrupted database file"
mkdir -p "$W/bad"; printf 'not a database at all, just bytes' > "$W/bad/guardchange.db"
expect 1 "a corrupted file is refused without a panic" -- "$SF" server check --data-dir "$W/bad" --master-key-file "$UK"

echo; echo "RESULT: $PASS passed, $FAIL failed"
grep -c . "$W/server.log" >/dev/null && { for t in "$ROOT" "$ALICE" "$APP" "$CI" walkthrough-pg-pass-1 upgrade-value-1; do grep -qF "$t" "$W/server.log" && { echo "LEAK in server log"; FAIL=$((FAIL + 1)); }; done; echo "server log checked for tokens and values"; }
[ "$FAIL" -eq 0 ]   # a failed check fails the run
