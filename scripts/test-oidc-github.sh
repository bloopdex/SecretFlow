#!/usr/bin/env bash
# ADR-020 against the real GitHub Actions issuer: discovery and keys fetched over HTTPS, a real job token exchanged
# once for a short-lived token that reads with its identity's grants; a replay and a token for another audience are
# refused; neither the JWT nor the token reaches the server log. Needs `permissions: id-token: write`.
set -euo pipefail
bin=$(realpath "${1:-target/debug/guardchange}")
: "${ACTIONS_ID_TOKEN_REQUEST_URL:?run in GitHub Actions with permissions: id-token: write}"
work=$(mktemp -d)
pid=
trap '[ -n "$pid" ] && kill "$pid" 2>/dev/null; rm -rf "$work"' EXIT
port=18217
export GUARDCHANGE_CONFIG=$work/config.json GUARDCHANGE_SERVER=http://127.0.0.1:$port GUARDCHANGE_TOKEN=
as_root() { GUARDCHANGE_TOKEN=$root "$bin" "$@"; }
jwt() {
  curl -fsS -H "Authorization: bearer $ACTIONS_ID_TOKEN_REQUEST_TOKEN" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$1" |
    jq -er .value
}

root=$("$bin" server init --admin root --data-dir "$work/data")
# GitHub's default subject, derived from the job's context rather than read from the token: the name form, or the
# immutable form with owner and repository ids that newer repositories get.
if [ "$GITHUB_EVENT_NAME" = pull_request ]; then ctx=pull_request; else ctx="ref:$GITHUB_REF"; fi
sub="repo:$GITHUB_REPOSITORY:$ctx"
sub_ids="repo:$GITHUB_REPOSITORY_OWNER@$GITHUB_REPOSITORY_OWNER_ID/${GITHUB_REPOSITORY#*/}@$GITHUB_REPOSITORY_ID:$ctx"
jq -n --arg sub "$sub" --arg sub_ids "$sub_ids" --arg repo_id "$GITHUB_REPOSITORY_ID" '{issuers: [{
  issuer: "https://token.actions.githubusercontent.com", audience: "guardchange-ci", algorithms: ["RS256"],
  rules: [{name: "ci", identity: "ci", claims: {sub: [$sub, $sub_ids], repository_id: $repo_id}, ttl_seconds: 300}]}]}' \
  >"$work/trust.json"
"$bin" server check-config --data-dir "$work/data" --listen "127.0.0.1:$port" --oidc-trust-file "$work/trust.json"

"$bin" server run --data-dir "$work/data" --listen "127.0.0.1:$port" --oidc-trust-file "$work/trust.json" \
  2>"$work/server.log" &
pid=$!
for _ in $(seq 100); do as_root status >/dev/null 2>&1 && break; sleep 0.2; done
as_root identity create ci --kind service >/dev/null
printf 'oidc-ci-value\n' | as_root secret create ci/value --env ci --value-stdin >/dev/null
as_root grant add ci --actions read --path ci/value >/dev/null

jwt guardchange-ci >"$work/jwt"
token=$("$bin" token exchange --jwt-file "$work/jwt") || {
  # The reason is only in the server log. Claims are not a credential; the signature is not printed.
  grep 'oidc' "$work/server.log" >&2 || true
  echo "expected sub: $sub or $sub_ids; claims:" >&2
  p=$(cut -d. -f2 "$work/jwt" | tr '_-' '/+')
  while [ $((${#p} % 4)) -ne 0 ]; do p="$p="; done
  printf %s "$p" | base64 -d | jq . >&2 || true
  exit 1
}
[ "$(GUARDCHANGE_TOKEN=$token "$bin" secret get ci/value)" = oidc-ci-value ]
echo "exchanged a GitHub Actions token for subject $sub and read with it"

refused() {
  local code=0
  "$bin" token exchange --jwt-file "$1" >/dev/null 2>&1 || code=$?
  [ "$code" -eq 3 ] || { echo "expected exit 3 (refused) for $1, got $code" >&2; exit 1; }
}
refused "$work/jwt"
jwt someone-else >"$work/other-audience"
refused "$work/other-audience"
echo "replay and wrong audience refused"

as_root audit list --limit 100 --json | jq -e '[.[] | select(.action == "token.exchange")] | length >= 3' >/dev/null
if grep -qF "$(cat "$work/jwt")" "$work/server.log" || grep -qF "$token" "$work/server.log"; then
  echo "a JWT or token reached the server log" >&2
  exit 1
fi
echo "OIDC exchange against GitHub Actions: OK"
