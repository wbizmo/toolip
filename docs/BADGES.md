# Verified scoped policy badges (candidate)

Generate a policy report using policy check with the signed organization
policy options and the four explicit evidence options:
--evidence-output, --evidence-signing-key, --evidence-signing-key-id and
--evidence-project-id. Keep the owner-only signing key outside the project.
Sign only evidence from a trusted immutable scanner and captured checkout.

Run toolip report badge on the signed report with --trust-store, --key-id,
--commit, --policy-sha256, --scanner-artifact-sha256 and --source-tree-sha256.
All expected identity values must come from an independently trusted
orchestrator, not from the untrusted report. Use --format json to retain
scope, commit, policy, scanner, issue time and expiry. The default SVG is
fixed markup and contains no raw finding values. A nonpassing state returns
a nonzero exit code.

States are policy-passing, findings, incomplete, stale, unverified and failed.
Only complete signed policy evidence with verified organization authority,
all rule sets, zero recorded suppressions, complete coverage and matching
commit/source/scanner/policy identity can yield policy-passing. This does
not mean zero vulnerabilities or coverage of excluded files.

Static images cannot update themselves after expiry or after a branch changes.
Never publish an evergreen green badge from a prior commit. A separately
trusted publisher must regenerate or remove it at expiry and on every
relevant commit, and must not publish a green status if a protected gate
failed or evidence cannot be reverified. The JSON metadata is the verifiable
companion. No hosted badge service is required.
