#!/bin/sh
# Run only from a separately reviewed, operator-controlled pipeline.
set -eu
: "${TOOLIP_TRUSTED_ROOT:?Set the verified immutable Toolip installation directory}"
: "${TOOLIP_TARGET:?Set the read-only immutable target checkout directory}"
: "${TOOLIP_EXPECTED_COMMIT:?Set the approved exact source commit}"
: "${TOOLIP_OUTPUT:?Set a new artifact directory outside the target}"
: "${TOOLIP_ORG_POLICY:?Set the external signed organization policy file}"
: "${TOOLIP_ORG_PUBLIC_KEY:?Set the external public key file}"
: "${TOOLIP_ORG_KEY_ID:?Set the approved signer ID}"
: "${TOOLIP_ORG_ISSUER:?Set the approved issuer}"
: "${TOOLIP_ORG_PAYLOAD_SHA256:?Set the approved canonical signed payload digest}"
case "$TOOLIP_EXPECTED_COMMIT" in *[!a-f0-9]*|'') exit 1;; esac
case "${#TOOLIP_EXPECTED_COMMIT}" in 40|64) ;; *) exit 1;; esac
actual=$(git -C "$TOOLIP_TARGET" -c core.fsmonitor=false rev-parse --verify HEAD)
[ "$actual" = "$TOOLIP_EXPECTED_COMMIT" ] || { echo 'Toolip CI: unexpected source revision' >&2; exit 1; }
# The operator must make the checkout immutable and disable all repository execution.
[ -z "$(git -C "$TOOLIP_TARGET" -c core.fsmonitor=false status --porcelain=v1 --untracked-files=all)" ] || {
  echo 'Toolip CI: target checkout has changes' >&2; exit 1;
}
case "${1:-}" in
  gitlab) set -- --gitlab-native ;;
  sarif) set -- ;;
  *) echo 'Toolip CI: invalid report format' >&2; exit 1 ;;
esac
exec node "$TOOLIP_TRUSTED_ROOT/integrations/ci/run-policy.mjs" \
  "$TOOLIP_TRUSTED_ROOT/dist/src/index.js" "$TOOLIP_TARGET" "$TOOLIP_OUTPUT" \
  "${TOOLIP_TIMEOUT_MS:-120000}" "$@" \
  --organization-policy "$TOOLIP_ORG_POLICY" \
  --organization-policy-public-key "$TOOLIP_ORG_PUBLIC_KEY" \
  --organization-policy-key-id "$TOOLIP_ORG_KEY_ID" \
  --organization-policy-issuer "$TOOLIP_ORG_ISSUER" \
  --organization-policy-sha256 "$TOOLIP_ORG_PAYLOAD_SHA256"
