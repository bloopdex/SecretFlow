#!/usr/bin/env bash
# Exercises a GuardChange container image: non-root user, init into separate data and key volumes, check-config,
# serve behind a declared TLS proxy, readiness and metrics, a backup verified inside the image, a clean SIGTERM
# stop, and no token in the logs. For a disposable Docker host (CI). Usage: scripts/test-container.sh IMAGE
set -euo pipefail
img="$1"
run=(docker run --rm -v gc-data:/data -v gc-keys:/keys "$img")
cleanup() { docker rm -f gc >/dev/null 2>&1 || true; docker volume rm -f gc-data gc-keys gc-backups >/dev/null 2>&1 || true; }
trap cleanup EXIT
cleanup
test "$(docker inspect -f '{{.Config.User}}' "$img")" = 65532:65532
token=$("${run[@]}" server init)
case "$token" in sft_*) ;; *) echo "init did not print a token"; exit 1 ;; esac
"${run[@]}" server check-config --behind-tls-proxy

docker run -d --name gc -p 127.0.0.1:8200:8200 -v gc-data:/data -v gc-keys:/keys:ro -v gc-backups:/backups \
  -e GUARDCHANGE_BEHIND_TLS_PROXY=true "$img" >/dev/null
for _ in $(seq 30); do curl -fsS http://127.0.0.1:8200/v1/ready >/dev/null 2>&1 && break; sleep 1; done
curl -fsS http://127.0.0.1:8200/v1/ready | grep -q '"ready"'
curl -fsS -H "Authorization: Bearer $token" http://127.0.0.1:8200/v1/metrics | grep -q '^guardchange_build_info'
test "$(docker exec gc /usr/local/bin/guardchange --version | cut -d' ' -f1)" = guardchange

# A backup taken while the server runs, into the /backups mount point, as docs/deployment.md describes.
docker exec gc /usr/local/bin/guardchange server backup --out /backups/backup.db >/dev/null
docker exec gc /usr/local/bin/guardchange server verify-backup --backup /backups/backup.db >/dev/null

docker stop -t 30 gc >/dev/null
test "$(docker inspect -f '{{.State.ExitCode}}' gc)" = 0
if docker logs gc 2>&1 | grep -qF "$token"; then echo "the admin token appears in the logs"; exit 1; fi
echo "OK: container image $img"
