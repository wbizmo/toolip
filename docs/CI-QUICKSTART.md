# CI quickstart

The GitHub Action and protected external CI templates reuse the Toolip policy
engine. No Toolip account or centrally supplied provider API key is required.
Install the reviewed immutable revision or verified release artifact. Use the provider-specific templates as starting points.

- GitHub: [security workflow](../integrations/github/security.yml) is a read-only starting recipe
  for a trusted workflow. Replace the Toolip SHA only with a reviewed immutable
  revision. Administrator-controlled protected workflow bootstrap is required
  before accepting untrusted PR source. This is not a replacement for Stage A.
- GitLab: [security workflow](../integrations/gitlab/security.yml) separates native report ingestion
  from the required blocking policy job. GitLab may ingest native findings
  only from a successful producing job. Require both jobs; never mark the
  policy gate optional. Native export omissions prevent successful ingestion.
- Azure: [security workflow](../integrations/azure-devops/security.yml) uses a blocking Bash step and
  publishes scoped artifacts even when the check fails.
- Bitbucket: [security workflow](../integrations/bitbucket/bitbucket-pipelines.yml) uses an isolated
  operator-owned runner and captures only the declared artifact directory.

External CI templates use an operator-controlled pipeline and a runner that
provisions the exact immutable, read-only target checkout separately from the
trusted Toolip installation and artifact directory. Install/build Toolip
from a verified immutable artifact before receiving target data. Do not use a
target-controlled YAML file, mutable install scripts, untrusted runner image,
shared workspace, or write-capable token for scanning a fork. Protect the
expected commit and signed organization policy inputs; see integrations/ci/README.md.

The protected launcher requires the environment variables documented in
integrations/ci/run-protected.sh. The policy digest is the canonical
signed-envelope payload SHA-256, not the raw file digest. Artifact collection
and upload permissions are the operator's responsibility. Retain private
reports only for the approved duration. The policy exit statuses are 0 (pass),
2 (findings block), 3 (incomplete), and 1 (configuration/evidence failure).
The native GitLab exporter supports source-anchored SAST and root npm-family
lockfile vulnerabilities with exact resolved identity; unsupported or
unmapped findings are counted and native export marked incomplete. SARIF
remains the canonical broader transport. No invented file or version is used.

Provider references:

- https://docs.gitlab.com/development/integrations/secure/
- https://docs.gitlab.com/ci/yaml/artifacts_reports/
- https://learn.microsoft.com/en-us/azure/devops/pipelines/artifacts/pipeline-artifacts
- https://support.atlassian.com/bitbucket-cloud/docs/use-bitbucket-artifacts-in-step/

## Dependency-bearing offline gates

Refresh the provider snapshot on a trusted operator machine with permitted
provider access: use Toolip scan with --data-snapshot, --snapshot-signing-key
and --snapshot-signing-key-id, then verify and transfer the signed snapshot
outside the untrusted target. Explicitly consent to public scoped metadata
lookups only if needed. Do not transfer the signing key to CI. The scan
records exact public npm health facts along with its advisory records. An
empty, unsigned, missing, mismatched or stale record does not establish
coverage. Offline CI must not contact registries to repair missing records.

Set TOOLIP_DATA_SNAPSHOT, TOOLIP_SNAPSHOT_PUBLIC_KEY and
TOOLIP_SNAPSHOT_PUBLIC_KEY_ID in the independently controlled runner,
using absolute external paths for the first two. Policy check accepts the
corresponding --data-snapshot, --snapshot-public-key and
--snapshot-public-key-id options with --offline. Toolip verifies the
Ed25519 signature and per-record freshness before using the data. Never
obtain the trusted public key from the scanned repository. A signed
snapshot is not proof of completeness by itself.
