#!/usr/bin/env bash
# ADR-023 against a real PostgreSQL: a credential rotated between two login roles, gated by adoption. The old
# credential keeps working until the consumer (an agent) has adopted the new one; completion is refused before that;
# after `rotation complete -- PROVIDER` the old role cannot log in. A second rotation moves back; a retire rerun is
# harmless; retire can end the old role's open sessions; after a cancel, retire by hand locks the staged role out;
# unsafe settings and values are refused; no password appears in any output.
# Usage: scripts/test-postgres.sh BINARY, with PG* variables naming an admin connection to a disposable database
# (CI: a PostgreSQL service container). Disposable values only.
set -euo pipefail
bin=$(realpath "$1")
provider=$(realpath "$(dirname "$0")/../deploy/providers/guardchange-postgres")
dir=$(mktemp -d)
srv=
held=
trap '[ -n "$held" ] && kill "$held" 2>/dev/null; [ -n "$srv" ] && { kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null; }; rm -rf "$dir"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
log="$dir/output.log" # everything the commands print, checked for passwords at the end

psql -X -q -v ON_ERROR_STOP=1 <<'SQL'
CREATE ROLE app NOLOGIN;
CREATE ROLE app_blue NOLOGIN IN ROLE app;
CREATE ROLE app_green NOLOGIN IN ROLE app;
ALTER ROLE app_blue SET role = 'app';
ALTER ROLE app_green SET role = 'app';
GRANT CREATE, USAGE ON SCHEMA public TO app;
SQL
export GUARDCHANGE_PG_ROLES="app_blue app_green"
export GUARDCHANGE_PG_URI="postgresql://{role}:{password}@${PGHOST:-127.0.0.1}:${PGPORT:-5432}/${PGDATABASE:-postgres}"
works() { # does this URI log in? (password via the environment)
  local pw=${1#*://*:}
  pw=${pw%%@*}
  PGPASSWORD=$pw PGPASSFILE=/dev/null psql -X -q -At "${1/:$pw@/@}" -c 'SELECT current_user' >/dev/null 2>&1
}

# The first credential: blue, set by the provider's own apply phase.
first="postgresql://app_blue:$(od -An -N32 -tx1 /dev/urandom | tr -d ' \n')@${GUARDCHANGE_PG_URI#*@}"
printf '%s' "$first" | "$provider" apply
works "$first" || fail "the first credential does not log in"
seen=("$first") # every password issued, checked against the logs at the end

# Refused, and nothing changed: a role twice, the admin connection's role (asked of the database), a second
# {password}, values not of the template's shape (one psql would read as an option, one for another host), and a new
# password for the only role that can log in (the one consumers use).
refused() { local out; if out=$("$@" 2>&1); then fail "accepted: $*"; fi; [[ $out == guardchange-postgres:* ]] || fail "$out"; }
refused env GUARDCHANGE_PG_ROLES="app_blue app_blue" "$provider" generate </dev/null
hex() { od -An -N32 -tx1 /dev/urandom | tr -d ' \n'; }
admin_role=$(psql -X -At -c 'SELECT current_user')
refused env GUARDCHANGE_PG_ROLES="app_blue $admin_role" "$provider" apply <<<"postgresql://$admin_role:$(hex)@${GUARDCHANGE_PG_URI#*@}"
refused env GUARDCHANGE_PG_URI="${GUARDCHANGE_PG_URI}?sslpassword={password}" "$provider" generate </dev/null
refused "$provider" verify <<<"-o$dir/x://app_blue:${first#*://app_blue:}"
[ ! -e "$dir/x" ] || fail "verify passed a value to psql as an option"
refused "$provider" verify <<<"postgresql://app_blue:$(hex)@elsewhere.invalid:5432/postgres"
refused "$provider" apply <<<"postgresql://app_blue:$(hex)@${GUARDCHANGE_PG_URI#*@}"
works "$first" || fail "a refused apply changed the live role"
psql -X -At -c 'SELECT 1' >/dev/null || fail "a refused apply changed the admin role"

server() { "$bin" server "$@" --data-dir "$dir/data" --master-key-file "$dir/master.key"; }
mkdir "$dir/data"
token=$(server init)
export GUARDCHANGE_SERVER=http://127.0.0.1:8297 GUARDCHANGE_TOKEN="$token" GUARDCHANGE_CONFIG="$dir/none.json"
"$bin" server run --listen 127.0.0.1:8297 --data-dir "$dir/data" --master-key-file "$dir/master.key" >"$dir/server.log" 2>&1 &
srv=$!
for _ in $(seq 50); do "$bin" status >/dev/null 2>&1 && break; sleep 0.2; done
gc() { "$bin" "$@" >>"$log" 2>&1; }
gc identity create app --kind application
app_token=$("$bin" token create app 2>>"$log")
gc grant add app --actions read,list --path 'database/*' --env production
printf '%s' "$first" | gc secret create database/app --env production --value-stdin
agent() { GUARDCHANGE_TOKEN="$app_token" "$bin" agent --once --render "database/app=$dir/app.uri" -- true >>"$log" 2>&1; }
agent
works "$(cat "$dir/app.uri")" || fail "the rendered credential does not log in"

rotate_and_check() { # $1 the role rotated to, $2 the role retired
  gc rotation run database/app --value-from-provider -- "$provider"
  local old new
  old=$(cat "$dir/app.uri")
  new=$("$bin" secret get database/app 2>>"$log")
  [ "$(role_of "$new")" = "$1" ] || fail "rotated to $(role_of "$new"), expected $1"
  works "$old" || fail "the old credential stopped working before adoption"
  works "$new" || fail "the new credential does not log in"
  seen+=("$new")
  if "$bin" rotation complete database/app -- "$provider" >"$dir/refused" 2>&1; then fail "completed before adoption"; fi
  cat "$dir/refused" >>"$log"
  grep -q "have no evidence for version" "$dir/refused" || fail "completion refused for another reason: $(cat "$dir/refused")"
  works "$old" || fail "a refused completion retired the old role"
  agent
  [ "$(cat "$dir/app.uri")" = "$new" ] || fail "the agent did not render the new credential"
  gc rotation complete database/app -- "$provider"
  if works "$old"; then fail "the old role ($2) still logs in after completion"; fi
  works "$new" || fail "the new credential stopped working"
  gc rotation complete database/app -- "$provider" # a rerun: retire again, harmless
  works "$new" || fail "a retire rerun broke the current credential"
}
role_of() { local r=${1#*://}; printf '%s' "${r%%:*}"; }
rotate_and_check app_green app_blue
rotate_and_check app_blue app_green

# Retire with GUARDCHANGE_PG_TERMINATE=1 ends a session the old role still holds.
gc rotation run database/app --value-from-provider -- "$provider"
old=$(cat "$dir/app.uri")
seen+=("$("$bin" secret get database/app 2>>"$log")")
pw=${old#*://*:}; pw=${pw%%@*}
PGPASSWORD=$pw PGPASSFILE=/dev/null psql -X -q "${old/:$pw@/@}" -c 'SELECT pg_sleep(120)' >/dev/null 2>&1 &
held=$!
for _ in $(seq 50); do
  [ "$(psql -X -At -c "SELECT count(*) FROM pg_stat_activity WHERE usename = 'app_blue'")" -ge 1 ] && break
  sleep 0.2
done
[ "$(psql -X -At -c "SELECT count(*) FROM pg_stat_activity WHERE usename = 'app_blue'")" -ge 1 ] && kill -0 "$held" ||
  fail "the held app_blue session did not start"
agent
GUARDCHANGE_PG_TERMINATE=1 gc rotation complete database/app -- "$provider"
for _ in $(seq 50); do kill -0 "$held" 2>/dev/null || break; sleep 0.2; done
if kill -0 "$held" 2>/dev/null; then fail "the old role's session survived retire with GUARDCHANGE_PG_TERMINATE=1"; fi
held=

# A cancelled rotation leaves the staged password on the other role; retire by hand with the current value locks it out.
current=$("$bin" secret get database/app 2>>"$log")
gc rotation run database/app --value-from-provider -- "$provider"
staged=$("$bin" secret get database/app 2>>"$log")
seen+=("$staged")
gc rotation cancel database/app --reason "test: cancelled"
[ "$("$bin" secret get database/app 2>>"$log")" = "$current" ] || fail "cancel did not restore the current value"
works "$staged" || fail "the staged role should still log in before the manual retire"
"$bin" secret get database/app 2>>"$log" | "$provider" retire >>"$log" 2>&1
if works "$staged"; then fail "the staged role still logs in after the manual retire"; fi
works "$current" || fail "the manual retire broke the current credential"

kill "$srv"; wait "$srv" || true; srv=
for f in "$log" "$dir/server.log"; do
  for v in "${seen[@]}"; do
    p=${v#*://*:}; p=${p%%@*}
    if grep -qF "$p" "$f"; then fail "a password appears in $(basename "$f")"; fi
  done
done
if grep -qF "$token" "$dir/server.log"; then fail "the token appears in the server log"; fi
echo "OK: PostgreSQL alternating roles (two rotations and back, gate enforced, old role retired, sessions ended, cancel retired, unsafe input refused)"
