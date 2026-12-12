# GitHub Action

<img src="assets/toolip-logo.png" alt="Toolip" width="96">

Run a policy check in GitHub Actions with `wbizmo/toolip@v3.2.1`. See the [quick start](../README.md#github-actions) for a complete minimal workflow and [Marketplace publishing](MARKETPLACE.md) for release setup.

The composite action in `action.yml` runs `toolip policy check`, writes a
redacted SARIF 2.1.0 file, and returns the policy command's exit status. It
installs the action revision's locked dependencies with lifecycle scripts
disabled, verifies registry signatures, and then builds that pinned Toolip
revision. It does not install or execute scripts from the scanned repository.
SARIF artifact URIs are encoded from relative paths only. Absolute paths, URI
schemes, traversal segments, control characters, overlong paths and malformed
rule IDs are omitted or replaced with safe identifiers; the invocation is
marked unsuccessful when such input is encountered. Stable fingerprints omit
line numbers, preserve distinct same-rule occurrences and are schema-tested
against the official SARIF 2.1.0 schema.

SARIF upload is available as an explicit opt-in with `upload-sarif: 'true'`.
The composite action uses a pinned CodeQL uploader and only uploads for a PR
whose head and base repository IDs are present and match, with the head marked
as non-fork. The condition compares `toJSON(head.repo.fork)` to the literal
string `false`; this prevents GitHub expression loose-equality coercion from
treating a missing (`null`) fork field as boolean false. This covers
same-repository `pull_request` and `pull_request_target` events and fails closed
if repository metadata is absent.
For non-PR events, only `push`, `schedule`, `workflow_dispatch`, and `release`
are allowed. `workflow_run`, `merge_group`, and unknown event types are skipped
because their PR source cannot be verified by this event payload. The calling
job must grant `security-events: write`; the action cannot grant permissions
itself. Use the separate upload-job example below when the workflow should
keep that permission off the scanning job.

Pin the action to a reviewed immutable commit SHA. Keep the workflow token
read-only for scanning, and grant `security-events: write` only to a separate
SARIF upload step when the event and repository permissions allow it. Fork PRs
must not receive publishing, deployment, or other write-scoped secrets. The
SARIF upload action should also be pinned to an immutable SHA.

```yaml
permissions:
  contents: read

jobs:
  scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@<reviewed-immutable-sha>
        with:
          persist-credentials: false
      - uses: wbizmo/toolip@<reviewed-immutable-sha>
        with:
          repository-path: .
          policy-file: .toolip/policy.yaml
          fail-on: high
          offline: 'true'
          timeout-ms: '120000'
          sarif-output: toolip.sarif
      - uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: toolip-sarif
          path: toolip.sarif
          if-no-files-found: error

  upload:
    needs: scan
    if: (((github.event_name == 'pull_request' || github.event_name == 'pull_request_target') && github.event.pull_request.head.repo.id > 0 && github.event.pull_request.base.repo.id > 0 && github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id && toJSON(github.event.pull_request.head.repo.fork) == 'false') || contains(fromJSON('["push","schedule","workflow_dispatch","release"]'), github.event_name))
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/download-artifact@d3f86a106a0bac45b974a628896c90dbdf5c8093 # v4.3.0
        with:
          name: toolip-sarif
      - uses: github/codeql-action/upload-sarif@24c54180a607b1449ed407dd24f251e4e9147c8d # v4.38.3
        if: (((github.event_name == 'pull_request' || github.event_name == 'pull_request_target') && github.event.pull_request.head.repo.id > 0 && github.event.pull_request.base.repo.id > 0 && github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id && toJSON(github.event.pull_request.head.repo.fork) == 'false') || contains(fromJSON('["push","schedule","workflow_dispatch","release"]'), github.event_name))
        with:
          sarif_file: toolip.sarif
```

Pin Toolip to a reviewed immutable commit SHA. The scan job has read
permissions only; the separate upload job receives `security-events: write`
only for the same-repository PR contexts or allowlisted non-PR events above.
The artifact actions and GitHub Code Scanning uploader are also pinned to
immutable SHAs. Fork scans never receive a write-scoped token.

For a trust boundary that must run before `npm ci`, builds, or repository-owned
commands, use Toolip's separate Stage A workflow. This action is a policy and
SARIF integration for an already-running workflow; it is not a replacement for
Stage A. GitHub repository rulesets, required checks, independent reviews,
CODEOWNERS, signed-commit requirements, and restricted push rights remain
server-side settings that maintainers must configure and verify.

## GitHub Code Scanning ingestion

GitHub requires physical file locations on SARIF results. The composite action preserves its full SARIF report at `sarif-output` and prepares a separate bounded upload artifact. Findings without a usable location remain in the original report; the upload reports the omitted count and preserves the original invocation executionSuccessful value. Omitting a locationless finding is an upload limitation, not an analysis execution failure. It never invents file locations or turns an incomplete policy decision into a pass. Upload still uses the existing allowlist and least-privilege permissions.
