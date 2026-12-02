# CI integration quickstart (development candidate)

The GitHub Action and protected external CI templates reuse the Toolip policy
engine. No Toolip account or centrally supplied provider API key is required.
Install the reviewed immutable revision or verified release artifact. The
candidate templates are not proof of marketplace or provider-hosted acceptance.

- GitHub: integrations/github/security.yml is a read-only starting recipe
  for a trusted workflow. Replace the Toolip SHA only with a reviewed immutable
  revision. Administrator-controlled protected workflow bootstrap is required
  before accepting untrusted PR source. This is not a replacement for Stage A.
- GitLab: integrations/gitlab/security.yml separates native report ingestion
  from the required blocking policy job. GitLab may ingest native findings
  only from a successful producing job. Require both jobs; never mark the
  policy gate optional. Native export omissions prevent successful ingestion.
- Azure: integrations/azure-devops/security.yml uses a blocking Bash step and
  publishes scoped artifacts even when the check fails.
- Bitbucket: integrations/bitbucket/bitbucket-pipelines.yml uses an isolated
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
