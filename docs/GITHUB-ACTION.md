# GitHub Action

<img src="assets/toolip-logo.png" alt="Toolip" width="96">

Run a policy check in GitHub Actions with `wbizmo/toolip@v3.2.1` after that version is published. The v2.2.1 release does not include this Action. To evaluate the pre-release integration, pin `wbizmo/toolip@b9180402518a012d28e195aca6ff91f63de1a942`, the existing reviewed main revision. See the [quick start](../README.md#github-actions) and [Marketplace publishing](MARKETPLACE.md).

The action runs `toolip policy check`, writes redacted SARIF 2.1.0 and returns the policy exit status. It builds its pinned scanner revision with locked dependencies, disabled lifecycle scripts and verified registry signatures. Target repository scripts are never executed.

Set `upload-sarif: 'true'` to enable GitHub Code Scanning uploads. Uploads require `security-events: write` and verified same-repository, non-fork pull requests, or `push`, `schedule`, `workflow_dispatch` and `release` events. Missing repository identity and other events skip upload. SARIF paths and identifiers are validated; malformed inputs fail the invocation. Fingerprints remain stable across line-number changes and preserve distinct occurrences.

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

The scan job uses read-only permissions. The separate upload job receives `security-events: write` only for the verified events shown above. All actions use pinned commit SHAs.

Use the separate Stage A workflow to scan untrusted code before dependency installation or builds. Configure required checks, CODEOWNERS, signed commits, reviews and restricted pushes in GitHub repository settings.

## GitHub Code Scanning ingestion

GitHub requires physical file locations on SARIF results. The composite action preserves its full SARIF report at `sarif-output` and prepares a separate bounded upload artifact. Findings without a usable location remain in the original report; the upload reports the omitted count and preserves the original invocation executionSuccessful value. Locationless findings remain in the original SARIF and count toward the policy decision. The upload preserves the analysis status.
