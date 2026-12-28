#!/usr/bin/env bash
# Installs the packed TypeScript SDK into an empty project and imports it as a dependency would.
# Usage: scripts/test-sdk-package.sh guardchange-client-X.Y.Z.tgz
set -euo pipefail
tgz=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
d=$(mktemp -d)
trap 'rm -rf "$d"' EXIT
cd "$d"
npm init -y > /dev/null
npm install --no-audit --no-fund "$tgz" > /dev/null
# Only the compiled client, its types and the license are shipped: no sources, tests or tokens.
files=$(cd node_modules/guardchange-client && find . -type f | sort | tr '\n' ' ')
[ "$files" = "./LICENSE ./dist/index.d.ts ./dist/index.js ./package.json " ] || { echo "unexpected files: $files"; exit 1; }
cat > a.mjs <<'JS'
import { GuardChangeClient, GuardChangeError, isLoopbackUrl } from "guardchange-client";
if (typeof new GuardChangeClient({ server: "http://127.0.0.1:1" }).value !== "function") throw new Error("no value()");
if (new GuardChangeError(404, "not_found", "x").code !== "not_found") throw new Error("bad error type");
if (!isLoopbackUrl("http://127.0.0.1:8200")) throw new Error("bad isLoopbackUrl");
// The loopback rule holds in the packaged build too: no token over plain HTTP to another host.
let refused = false;
try { await new GuardChangeClient({ server: "http://example.invalid", token: "sft_test" }).value("a"); }
catch (e) { refused = e instanceof GuardChangeError && e.code === "invalid_config"; }
if (!refused) throw new Error("token sent over plain HTTP");
console.log("sdk package: ok");
JS
node a.mjs
