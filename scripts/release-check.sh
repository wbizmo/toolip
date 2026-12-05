#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT="$(pwd)"
PACKAGE_NAME="$(node -p "require('./package.json').name")"
VERSION="$(node -p "require('./package.json').version")"
TARBALL="${PACKAGE_NAME}-${VERSION}.tgz"
readonly EMPTY_GLOBAL_CONFIG="$(mktemp "${TMPDIR:-/tmp}/toolip-empty-global.npmrc.XXXXXX")"
trap 'rm -f "$EMPTY_GLOBAL_CONFIG"' EXIT

rm -f "${PACKAGE_NAME}"-*.tgz

npm ci --ignore-scripts --registry=https://registry.npmjs.org/ --userconfig=/dev/null --globalconfig="$EMPTY_GLOBAL_CONFIG"
npm run verify
npm pack --ignore-scripts

[[ -f "$TARBALL" ]] || {
  echo "Release blocked: expected tarball $TARBALL was not created." >&2
  exit 1
}

node scripts/verify-tarball.mjs "$TARBALL"

printf '\nRelease candidate verified: %s@%s\n' "$PACKAGE_NAME" "$VERSION"
printf 'Artifact: %s/%s\n' "$ROOT" "$TARBALL"
printf 'Do not publish unless this command exits successfully.\n'
