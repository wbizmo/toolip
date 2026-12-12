# CI quickstart

Run Toolip in CI to check repository policy and export security findings. No Toolip account or shared provider API key is required.

## Choose your CI provider

- GitHub: [security workflow](../integrations/github/security.yml). Use an immutable Toolip revision and an administrator-controlled Stage A workflow before executing untrusted pull request code.
- GitLab: [security workflow](../integrations/gitlab/security.yml). Require both the policy job and the native report job. Import reports only from successful producers.
- Azure DevOps: [security workflow](../integrations/azure-devops/security.yml). The Bash policy step blocks failures and publishes scoped artifacts.
- Bitbucket: [security workflow](../integrations/bitbucket/bitbucket-pipelines.yml). Use an isolated runner and collect only the declared artifact directory.

## Configure a protected runner

1. Install Toolip from a verified immutable artifact before receiving target data.
2. Mount the exact target revision read-only, separately from the scanner and report directory.
3. Keep pipeline definitions, runner images, expected revisions, signed policies and credentials under administrator control. Use read-only credentials for fork scans.
4. Configure the variables in `integrations/ci/run-protected.sh`. Use the canonical signed-envelope payload SHA-256 for the policy digest.
5. Restrict report uploads and retention to approved destinations and durations.

See [protected CI configuration](../integrations/ci/README.md) for runner setup. Policy exit codes are 0 (pass), 2 (blocking findings), 3 (incomplete), and 1 (configuration or evidence failure).

GitLab native reports support source-anchored SAST findings and root npm-family lockfile vulnerabilities with exact resolved identity. Unmapped findings mark native export incomplete. Use SARIF for broader report coverage.

Provider references:

- https://docs.gitlab.com/development/integrations/secure/
- https://docs.gitlab.com/ci/yaml/artifacts_reports/
- https://learn.microsoft.com/en-us/azure/devops/pipelines/artifacts/pipeline-artifacts
- https://support.atlassian.com/bitbucket-cloud/docs/use-bitbucket-artifacts-in-step/

## Dependency-bearing offline gates

Refresh the provider snapshot on a trusted machine using `toolip scan` with `--data-snapshot`, `--snapshot-signing-key` and `--snapshot-signing-key-id`. Enable public scoped package lookups only when needed. Verify the signed snapshot and transfer it to CI without the signing key.

Set `TOOLIP_DATA_SNAPSHOT`, `TOOLIP_SNAPSHOT_PUBLIC_KEY` and `TOOLIP_SNAPSHOT_PUBLIC_KEY_ID` on the protected runner. Use absolute paths outside the scanned repository for the snapshot and public key. Alternatively, pass `--data-snapshot`, `--snapshot-public-key` and `--snapshot-public-key-id` to `toolip policy check --offline`.

Toolip checks Ed25519 signatures, exact package identities, advisory and npm health records, and freshness. Missing, stale or mismatched records produce incomplete coverage without contacting registries. See [advisory snapshots](ADVISORY-SNAPSHOTS.md).
