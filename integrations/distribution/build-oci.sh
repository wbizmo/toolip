#!/bin/sh
# Run in an approved trusted build environment. Local OCI archive only.
set -eu
[ "$#" -eq 4 ] || { echo 'Usage: build-oci.sh VERSION SOURCE_SHA CONTEXT NEW_OCI_ARCHIVE' >&2; exit 64; }
version=$1; revision=$2; context=$3; output=$4
printf '%s' "$version" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'
printf '%s' "$revision" | grep -Eq '^[a-f0-9]{40}$'
[ -d "$context/bundles/amd64" ] && [ -d "$context/bundles/arm64" ] || { echo 'Both verified platform contexts are required.' >&2; exit 1; }
[ ! -e "$output" ] && [ ! -L "$output" ] || exit 1
case "$output" in /*) ;; *) exit 1;; esac
exec docker buildx build --platform linux/amd64,linux/arm64 --network none --provenance=mode=max --sbom=true \
  --build-arg "TOOLIP_VERSION=$version" --build-arg "SOURCE_REVISION=$revision" \
  --output "type=oci,dest=$output" "$context"
