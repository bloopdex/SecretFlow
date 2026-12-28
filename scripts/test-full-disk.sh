#!/usr/bin/env bash
# Full disk (M5 fault injection): the data directory on a 4 MiB tmpfs, filled through the API. Once it is full, writes
# must fail cleanly, the server must stay up, and a backup onto the full disk must fail without leaving a file. When
# space returns, writes work again, every acknowledged value is intact and `server check` passes.
# For a disposable host (CI). Usage: sudo scripts/test-full-disk.sh BINARY
set -euo pipefail
bin=$(realpath "$1")
mnt=$(mktemp -d)
keys=$(mktemp -d)
mount -t tmpfs -o size=4m tmpfs "$mnt"
srv=
trap '[ -n "$srv" ] && { kill "$srv" 2>/dev/null; wait "$srv" 2>/dev/null; }; umount "$mnt" 2>/dev/null || true' EXIT
server() { "$bin" server "$@" --data-dir "$mnt" --master-key-file "$keys/master.key"; }

token=$(server init)
export GUARDCHANGE_SERVER=http://127.0.0.1:8299 GUARDCHANGE_TOKEN="$token" GUARDCHANGE_CONFIG="$keys/none.json"
server run --listen 127.0.0.1:8299 >"$keys/server.log" 2>&1 &
srv=$!
for _ in $(seq 50); do "$bin" status >/dev/null 2>&1 && break; sleep 0.2; done
"$bin" status >/dev/null || { echo "the server did not start"; cat "$keys/server.log"; exit 1; }

value() { printf 'value-%05d-' "$1"; head -c 45000 /dev/zero | tr '\0' 'x'; }
ok=0
code=0
for i in $(seq 1000); do
  if value "$i" | "$bin" secret create "fill/s$i" --env production --value-stdin >/dev/null 2>"$keys/err"; then
    ok=$i
  else
    code=$?
    break
  fi
done
[ "$code" -ne 0 ] || { echo "the disk never filled"; exit 1; }
echo "full after $ok secrets: exit $code: $(cat "$keys/err")"
grep -q disk_full "$keys/err" || { echo "the refused write does not say the disk is full"; exit 1; }
[ "$ok" -ge 5 ] || { echo "too few writes before the disk filled"; exit 1; }
kill -0 "$srv" || { echo "the server died on a full disk"; tail -20 "$keys/server.log"; exit 1; }
if server backup --out "$mnt/backup.db" 2>"$keys/err"; then echo "a backup onto a full disk succeeded"; exit 1; fi
grep -q "disk_full\|No space left" "$keys/err" || { echo "the backup failed for another reason: $(cat "$keys/err")"; exit 1; }
if ls "$mnt"/backup.db* 2>/dev/null; then echo "a failed backup left a file"; exit 1; fi

mount -o remount,size=64m "$mnt"
value 9999 | "$bin" secret create fill/after --env production --value-stdin >/dev/null
for i in $(seq "$ok"); do
  test "$("$bin" secret get "fill/s$i")" = "$(value "$i")" || { echo "fill/s$i changed"; exit 1; }
done
# The refused write is absent or whole, never partial.
next=$((ok + 1))
if got=$("$bin" secret get "fill/s$next" 2>/dev/null); then
  test "$got" = "$(value "$next")" || { echo "fill/s$next is partial"; exit 1; }
fi
kill "$srv"
wait "$srv" || true
srv=
server check
if grep -qF "$token" "$keys/server.log"; then echo "the token appears in the server log"; exit 1; fi
echo "OK: full disk ($ok writes, then a clean refusal; nothing lost)"
