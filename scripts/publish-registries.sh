#!/usr/bin/env bash
# Publish release VERSION to crates.io and npm (D9): the three crates in dependency order, then the TypeScript SDK
# file the release attested (the same bytes as in SHA256SUMS). Run from the repository root at the release tag.
#   scripts/publish-registries.sh VERSION SDK_TGZ [--dry-run]
# Needs CARGO_REGISTRY_TOKEN and an npm login (NODE_AUTH_TOKEN through setup-node) unless --dry-run.
# A version already on a registry is skipped, so a run that failed half-way can simply be re-run.
set -euo pipefail
version=$1 tgz=$2 mode=${3:-}
test -f "$tgz"
# npm reads a bare "dir/file.tgz" as a GitHub user/repo shorthand: give it an explicit path.
case $tgz in /* | ./*) ;; *) tgz=./$tgz ;; esac

if [ "$mode" = --dry-run ]; then
  cargo publish --workspace --locked --dry-run
  npm publish "$tgz" --access public --dry-run
  exit 0
fi

ua="guardchange-release (https://github.com/bloopdex/guardchange)"
for crate in guardchange-core guardchange-client guardchange; do
  if curl -sf -A "$ua" "https://crates.io/api/v1/crates/$crate/$version" > /dev/null; then
    echo "$crate $version is already on crates.io"
  else
    cargo publish --locked -p "$crate"
  fi
done

if [ "$(npm view "guardchange-client@$version" version 2> /dev/null)" = "$version" ]; then
  echo "guardchange-client $version is already on npm"
else
  npm publish "$tgz" --access public
fi
