#!/usr/bin/env bash
# Audit witness (ADR-022) against real S3-compatible storage. The bucket policy denies deletes to the server's user,
# so a rollback of the database is refused even when that user's credential is used to try to hide it, and a reset
# needs the bucket administrator. Also: an unreachable witness stops startup; a witness failing while the server runs
# is logged and counted while the server keeps serving, and the server catches up when it returns.
# Usage: scripts/test-witness.sh BINARY, with the storage running and these set (disposable test values):
#   WITNESS_ENDPOINT (http://127.0.0.1:8333), WITNESS_BUCKET, WITNESS_ADMIN and WITNESS_USER ("access-key:secret"),
#   WITNESS_USER_ARN (the server user as a bucket-policy principal).
set -euo pipefail
bin=$(realpath "$1")
: "${WITNESS_ENDPOINT:?}" "${WITNESS_BUCKET:?}" "${WITNESS_ADMIN:?}" "${WITNESS_USER:?}" "${WITNESS_USER_ARN:?}"
dir=$(mktemp -d)
srv=
trap '[ -n "$srv" ] && { kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null; }; rm -rf "$dir"' EXIT
fail() { echo "FAIL: $*"; exit 1; }
s3() { local who=$1; shift; curl -sS --aws-sigv4 "aws:amz:us-east-1:s3" --user "$who" "$@"; }
bucket="$WITNESS_ENDPOINT/$WITNESS_BUCKET"
prefix="gc-$RANDOM$RANDOM/"
all_keys() { s3 "$WITNESS_ADMIN" "$bucket?list-type=2&prefix=$prefix" | grep -o '<Key>[^<]*</Key>' | sed 's/<[^>]*>//g' || true; }
keys() { all_keys | grep -E "^$prefix[0-9]{20}-[0-9]{20}$" || true; } # entries; the planted decoy below is not one
policy() { # $1: actions denied to the server user
  local p
  p=$(printf '{"Version":"2012-10-17","Statement":[{"Effect":"Deny","Principal":{"AWS":["%s"]},"Action":[%s],"Resource":["arn:aws:s3:::%s/*"]}]}' \
    "$WITNESS_USER_ARN" "$1" "$WITNESS_BUCKET")
  test "$(s3 "$WITNESS_ADMIN" -o /dev/null -w '%{http_code}' -X PUT "$bucket?policy" --data-binary "$p")" = 204 ||
    fail "cannot set the bucket policy"
}
no_delete='"s3:DeleteObject","s3:DeleteObjectVersion"'

s3 "$WITNESS_ADMIN" -o /dev/null -X PUT "$bucket"
policy "$no_delete"
cfg="$dir/witness.json"
printf '{"endpoint":"%s","region":"us-east-1","bucket":"%s","prefix":"%s","path_style":true,"access_key_id":"%s","secret_access_key":"%s"}' \
  "$WITNESS_ENDPOINT" "$WITNESS_BUCKET" "$prefix" "${WITNESS_USER%%:*}" "${WITNESS_USER#*:}" >"$cfg"
chmod 600 "$cfg"
secret="${WITNESS_USER#*:}"
export GUARDCHANGE_WITNESS_FILE="$cfg"
server() { "$bin" server "$@" --data-dir "$dir/data" --master-key-file "$dir/master.key"; }
mkdir "$dir/data"
token=$(server init)
export GUARDCHANGE_SERVER=http://127.0.0.1:8298 GUARDCHANGE_TOKEN="$token" GUARDCHANGE_CONFIG="$dir/none.json"
start() {
  "$bin" server run --listen 127.0.0.1:8298 --data-dir "$dir/data" --master-key-file "$dir/master.key" \
    >>"$dir/server.log" 2>&1 &
  srv=$!
  for _ in $(seq 50); do "$bin" status >/dev/null 2>&1 && return; sleep 0.2; done
  cat "$dir/server.log"
  fail "the server did not start"
}
stop() { kill "$srv"; wait "$srv" || true; srv=; }

# An empty witness is refused like a missing anchor file; `server anchor` creates the first entry.
if server run --listen 127.0.0.1:8298 2>"$dir/err"; then fail "started on an empty witness"; fi
grep -q "holds no entry" "$dir/err" || fail "unexpected refusal: $(cat "$dir/err")"
server anchor
test "$(keys | wc -l)" -eq 1 || fail "server anchor did not write one entry"
server check-config >"$dir/cc" || { cat "$dir/cc"; fail "check-config"; }
grep -q "the database extends the anchor" "$dir/cc" || fail "check-config did not check the witness"
server backup --out "$dir/old.db" # the copy a rollback restores

start
put() { printf '%s' "$2" | "$bin" secret create "$1" --env production --value-stdin >/dev/null; }
put app/db v1-not-a-real-secret
put app/cache v2-not-a-real-secret
sleep 11 # past one re-anchor interval
test "$(keys | wc -l)" -ge 3 || fail "expected entries for the anchor, the start and the periodic re-anchor"
put app/late v3-not-a-real-secret
stop # a clean stop anchors the final head (SIGTERM; not on Windows)
entries=$(keys | wc -l)
[ "$entries" -ge 4 ] || [ "$(uname -o)" = Msys ] || fail "the clean stop did not anchor the final head"
server check

# Rollback: the old database is put back, and the server's credential is used to try to remove the newer entries.
rm -f "$dir/data"/guardchange.db*
cp "$dir/old.db" "$dir/data/guardchange.db"
for k in $(keys); do
  code=$(s3 "$WITNESS_USER" -o /dev/null -w '%{http_code}' -X DELETE "$bucket/$k")
  test "$code" = 403 || fail "the server's credential deleted $k (HTTP $code): the bucket policy is not in force"
done
test "$(keys | wc -l)" -eq "$entries" || fail "entries disappeared"
# Decoy: the rolled-back head's own entry, copied under a short name that sorts after every real entry.
first=$(keys | head -1)
s3 "$WITNESS_USER" "$bucket/$first" >"$dir/decoy.json"
seq=$(sed -n 's/.*"seq":\([0-9]*\).*/\1/p' "$dir/decoy.json")
s3 "$WITNESS_USER" -o /dev/null -X PUT "$bucket/$prefix$seq-x" --data-binary @"$dir/decoy.json"
all_keys | grep -qx "$prefix$seq-x" || fail "the decoy was not written"
if server check >"$dir/err" 2>&1; then fail "server check passed a rolled-back database: $(cat "$dir/err")"; fi
if server run --listen 127.0.0.1:8298 2>"$dir/err"; then fail "started on a rolled-back database"; fi
grep -q "does not extend the audit anchor" "$dir/err" || fail "unexpected refusal: $(cat "$dir/err")"

# A reset cannot move the witness back: it names the entries and records nothing until an administrator removes them.
if server anchor --reset --reason "restore test" 2>"$dir/err"; then fail "a reset moved the witness backwards"; fi
grep -q "bucket administrator must remove" "$dir/err" || fail "unexpected reset refusal: $(cat "$dir/err")"
head=$(sed -n 's/.*newer than this head (\([0-9]*\)).*/\1/p' "$dir/err")
[ -n "$head" ] || fail "the refusal does not name the head"
for k in $(keys); do
  seq=$((10#$(basename "$k" | cut -d- -f1)))
  [ "$seq" -le "$head" ] || s3 "$WITNESS_ADMIN" -o /dev/null -X DELETE "$bucket/$k"
done
server anchor --reset --reason "restore test"
start
stop

# Unreachable witness at startup: refused (fail closed).
sed 's#"endpoint":"[^"]*"#"endpoint":"http://127.0.0.1:9"#' "$cfg" >"$dir/down.json"
if GUARDCHANGE_WITNESS_FILE="$dir/down.json" server run --listen 127.0.0.1:8298 2>"$dir/err"; then
  fail "started without its witness"
fi
grep -q "witness" "$dir/err" || fail "unexpected refusal: $(cat "$dir/err")"

# Witness failing while running: writes denied, the server serves on, logs and counts it, then catches up.
start
policy "$no_delete,\"s3:PutObject\""
before=$(keys | tail -1)
put app/outage v4-not-a-real-secret
sleep 12 # past one re-anchor interval
"$bin" secret get app/outage >/dev/null || fail "the server stopped serving during the outage"
grep -q "witness_unavailable" "$dir/server.log" || fail "the failed witness write was not logged"
curl -sf -H "Authorization: Bearer $token" "$GUARDCHANGE_SERVER/v1/metrics" | grep -Eq '^guardchange_witness_failures_total [1-9]' ||
  fail "the failure was not counted"
test "$(keys | tail -1)" = "$before" || fail "an entry was written while writes were denied"
policy "$no_delete"
sleep 12
test "$(keys | tail -1)" != "$before" || fail "the server did not catch up after the outage"
stop

# Master key rotation checks the witness first and anchors the re-chained head after.
n=$(keys | wc -l)
server rotate-master-key --new-master-key-file "$dir/new.key"
test "$(keys | wc -l)" -eq $((n + 1)) || fail "rotation did not anchor the re-chained head"
mv "$dir/new.key" "$dir/master.key"
server check

if grep -qF "$secret" "$dir/server.log" "$dir/cc"; then fail "the witness secret appears in output"; fi
if grep -qF "$token" "$dir/server.log"; then fail "the token appears in the server log"; fi
echo "OK: audit witness ($(keys | wc -l) entries; rollback refused, cover-up denied, outage survived)"
