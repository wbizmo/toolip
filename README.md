<p align="center">
  <img src="docs/assets/toolip-logo.png" alt="Toolip" width="144">
</p>

<h1 align="center">Toolip</h1>

<p align="center"><strong>Security for every stage of software development.</strong></p>

<p align="center">
  <a href="https://github.com/wbizmo/toolip/releases"><img src="https://img.shields.io/github/v/release/wbizmo/toolip" alt="GitHub release"></a>
  <a href="https://www.npmjs.com/package/toolip"><img src="https://img.shields.io/npm/v/toolip?logo=npm" alt="npm version"></a>
  <a href="https://www.npmjs.com/package/toolip"><img src="https://img.shields.io/npm/dm/toolip" alt="Monthly npm downloads"></a>
  <a href="docs/RUNTIME-AND-DEPENDENCY-SECURITY.md"><img src="https://img.shields.io/badge/Node.js-22%20%7C%2024-339933?logo=node.js&logoColor=white" alt="Node.js 22 or 24"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-PolyForm%20Noncommercial-blue" alt="PolyForm Noncommercial"></a>
  <a href="https://github.com/wbizmo/homebrew-tap"><img src="https://img.shields.io/badge/Homebrew-3.2.1-FBB040?logo=homebrew&amp;logoColor=white" alt="Homebrew release"></a>
  <a href="https://github.com/wbizmo/homebrew-tap/pkgs/container/toolip"><img src="https://img.shields.io/badge/GHCR-3.2.1-181717?logo=docker&amp;logoColor=white" alt="OCI release"></a>
  <a href="https://github.com/marketplace/actions/toolip-security-policy"><img src="https://img.shields.io/badge/Marketplace-Toolip%20Security%20Policy-2088FF?logo=githubactions&amp;logoColor=white" alt="GitHub Action Marketplace"></a>
</p>

<p align="center"><a href="https://www.zivoralabs.xyz/open-source/toolip/">Website</a> · <a href="docs/INDEX.md">Documentation</a> · <a href="CHANGELOG.md">Changelog</a> · <a href="https://github.com/wbizmo/toolip/issues">Issues</a></p>

Toolip is a local-first security scanner for source code, dependencies, secrets and software supply chains. Find security issues from your terminal, prevent risky commits, and enforce policy in CI without executing the code you scan.

## Features

- **Source security:** JavaScript and TypeScript AST analysis, taint tracking, dangerous execution paths, configuration and infrastructure checks.
- **Dependency intelligence:** resolved dependency graphs, vulnerability matching, package health, license analysis, reachability and dependency confusion.
- **Secrets and Git:** detect exposed credentials, inspect commit history, evaluate ignore rules and protect staged changes.
- **Supply-chain evidence:** generate CycloneDX and SPDX SBOMs, verify signed reports and attestations, and work with VEX assessments.
- **Developer workflows:** GitHub Actions, Git hooks, pull request security diffs, CI templates, local editor integrations and read-only MCP.
- **Local-first operation:** offline analysis, signed advisory snapshots, configurable policies and encrypted local secrets.

## Installation

Toolip v3.2.1 is available on [npm](https://www.npmjs.com/package/toolip/v/3.2.1) and [GitHub Releases](https://github.com/wbizmo/toolip/releases/tag/v3.2.1).

Install Toolip with npm on Node.js 22.24.0+ (22.x) or 24.24.0+ (24.x).

```sh
npm install -g toolip@3.2.1
toolip --version
toolip self-test
```

Or run Toolip without a global installation:

```sh
npx toolip@3.2.1 scan --offline --fail-on-incomplete
```

### Homebrew

```sh
brew install wbizmo/tap/toolip
toolip self-test
```

### OCI container

```sh
docker pull ghcr.io/wbizmo/toolip:3.2.1
```

See the [OCI guide](docs/OCI-DISTRIBUTION.md) for the verified digest, registry access and offline scan command.

### Distribution channels

- **Portable archives and installers:** [Linux, macOS and Windows](docs/STANDALONE-BINARIES.md).
- **Homebrew:** [macOS and Linux tap](docs/HOMEBREW.md).
- **OCI containers:** [Verified image build and use](docs/OCI-DISTRIBUTION.md).
- **GitHub:** [Toolip Security App](docs/GITHUB-APP.md) and [Toolip Security Policy Action](https://github.com/marketplace/actions/toolip-security-policy).
- **Editors and agents:** [VS Code](integrations/vscode/README.md), [JetBrains](integrations/jetbrains/README.md) and [MCP](docs/MCP.md).
- **Source:** [Build from source](docs/DISTRIBUTION.md#source-build).

Editor integrations are available as source integrations; no VS Code or JetBrains marketplace release is announced here.

See [installation and distribution](docs/DISTRIBUTION.md) for channel availability, upgrades and removal, and [runtime requirements](docs/RUNTIME-AND-DEPENDENCY-SECURITY.md).

## Quick start

From your project directory:

```sh
toolip scan --offline --fail-on-incomplete
toolip doctor
toolip score --offline
toolip vulnerabilities --offline
toolip sbom --format cyclonedx -o sbom.json
```

Start without an account or configuration file. Use [signed advisory snapshots](docs/ADVISORY-SNAPSHOTS.md) for offline vulnerability coverage, or enable provider queries for current public dependency intelligence. Reports distinguish complete, partial and failed analysis.

### Protect commits

```sh
toolip hook install
toolip pre-commit --path .
```

Toolip checks staged content and preserves your existing hooks. See [Git hook integrations](docs/HOOK-INTEGRATIONS.md).

### Scan changes

```sh
toolip pr-scan origin/main HEAD --path . --json --sarif toolip-pr.sarif
```

Review security findings introduced between two Git revisions. See [pull request analysis](docs/PR-SECURITY-DIFF.md).

### GitHub Actions

Create `.toolip/policy.yaml`:

```yaml
version: 1
minimumSeverity: high
minimumCoverage: 1
blockKnownExploited: true
ruleSets:
  - all
```

Add a workflow using Toolip Security Policy. The v3.2.1 Action is available directly from its immutable release.

```yaml
name: Security
on: [push, pull_request]
permissions:
  contents: read
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683
        with:
          persist-credentials: false
      - uses: wbizmo/toolip@v3.2.1
        with:
          policy-file: .toolip/policy.yaml
          offline: 'true'
          fail-on: high
```

For offline dependency checks, provision a verified advisory snapshot as described in the [CI guide](docs/CI-QUICKSTART.md). Pin production workflows to reviewed immutable commit SHAs. See the [Action guide](docs/GITHUB-ACTION.md) for signed organization policies, advisory snapshots and SARIF uploads.

### GitHub App and editors

Toolip Security is the GitHub App for automated PR security reviews and repository checks. Its existing hosted runtime is in controlled pilot; public Marketplace onboarding follows qualification. See the [GitHub App guide](docs/GITHUB-APP.md) for hosted and self-hosted options. Connect Toolip to your editor through [VS Code](integrations/vscode/README.md), [JetBrains](integrations/jetbrains/README.md) and [MCP](docs/MCP.md).

## Supported ecosystems

| Ecosystem               | Inputs                                              |
| ----------------------- | --------------------------------------------------- |
| JavaScript / TypeScript | npm, pnpm, Yarn lockfiles; source AST               |
| Python                  | requirements, pip-tools, Poetry, uv                 |
| Go                      | modules, workspaces, resolved graph evidence        |
| Rust                    | Cargo manifests, lockfiles, target profiles         |
| Java                    | Maven and Gradle resolved graph evidence            |
| PHP                     | Composer manifests and lockfiles, including Laravel |

See [ecosystem support](docs/ECOSYSTEMS.md) for exact resolution requirements.

## Performance

Measured on deterministic synthetic workloads. Timings are elapsed wall time.

| Workload                                    |             Time | Result                                            |
| ------------------------------------------- | ---------------: | ------------------------------------------------- |
| 100k source files, repeated cold / warm p95 |  40.86s / 14.59s | Full scorecard                                    |
| 250k source files, repeated cold / warm p95 | 117.61s / 43.06s | Full scorecard                                    |
| 500k npm dependencies, converging graph     |           62.33s | Complete shared graph                             |
| 1M npm dependencies, wide graph             |          121.15s | Complete shared graph                             |
| 1M source files, cold                       |          870.04s | Full scorecard; 100/100 planted findings          |
| 2M files, bounded stress                    |          211.85s | 4,000 security samples; 40/40 planted findings    |
| 5M files, bounded stress                    |          529.31s | 10,000 security samples; 100/100 planted findings |
| 10M files, bounded stress                   |          792.57s | 20,000 security samples; 200/200 planted findings |

Bounded stress uses sequential 100k-file shards, verifies every file's inventory and size, and reads and analyzes a deterministic 0.2% sample. At 10M files, peak process RSS was 662 MiB. See [benchmarks and raw measurements](docs/BENCHMARKS.md) for exact revisions, hardware and methodology.

## Documentation

[Command reference](docs/CLI-REFERENCE.md) · [Configuration](docs/CONFIGURATION.md) · [Policies](docs/POLICY-AS-CODE.md) · [CI](docs/CI-QUICKSTART.md) · [MCP](docs/MCP.md) · [Privacy](docs/PRIVACY-AND-EGRESS.md) · [Security](SECURITY.md)

## Contributing and license

Report bugs and propose improvements through [GitHub Issues](https://github.com/wbizmo/toolip/issues). See [contributing](CONTRIBUTING.md) and [security reporting](SECURITY.md).

Toolip v3.2.1 is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). [Commercial licensing](COMMERCIAL-LICENSING.md) is available for use outside its permitted purposes. Earlier MIT grants remain intact.

Built by Ashibuogwu Williams and maintained by Zivora Labs, a brand of Zivora Logic Ventures.
