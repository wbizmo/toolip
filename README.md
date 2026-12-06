# Toolip

[![GitHub release](https://img.shields.io/github/v/release/wbizmo/toolip?display_name=tag)](https://github.com/wbizmo/toolip/releases)
[![npm version](https://img.shields.io/npm/v/toolip?logo=npm&logoColor=white)](https://www.npmjs.com/package/toolip)
[![Node.js](https://img.shields.io/badge/Node.js-22%20%7C%2024-339933?logo=node.js&logoColor=white)](docs/RUNTIME-AND-DEPENDENCY-SECURITY.md)
[![License: PolyForm Noncommercial](https://img.shields.io/badge/license-PolyForm%20Noncommercial%201.0.0-blue)](LICENSE)

Local-first security for software projects. Toolip analyzes source code, exact dependency inventories, secrets, Git history, supply-chain risks and security policy from the terminal, editor or CI pipeline.

**v3.2.1 documentation** · [npm package](https://www.npmjs.com/package/toolip) · [Releases](https://github.com/wbizmo/toolip/releases) · [Changelog](CHANGELOG.md) · [Documentation](docs/CLI-REFERENCE.md)

## Requirements and installation

Use a supported patched Node.js 22 or 24 runtime. See the [runtime security guide](docs/RUNTIME-AND-DEPENDENCY-SECURITY.md) for minimum patch versions. The currently published npm version is 2.2.1. This guide covers the v3.2.1 source tree; features added since 2.2.1, including GitHub App reviews, require a source build until the new package is published.

```sh
npm install --global toolip
toolip --version
toolip self-test
```

## Quick start

Run from your repository root. No account or project configuration is required for baseline local analysis.

```sh
toolip scan --offline --fail-on-incomplete
toolip doctor
toolip score --offline
toolip vulnerabilities --offline
toolip sbom --format cyclonedx
```

Toolip distinguishes complete, incomplete and failed analysis. Offline advisory coverage depends on the verified snapshots you provide. Without the offline option, score and vulnerability analysis can query registry/advisory providers using public dependency names and resolved versions; scoped npm names are withheld from OSV by default. Use the command's help for options and [analysis status](docs/ANALYSIS-STATUS.md) for exit codes.

## Capabilities

- **Dependency security:** exact resolved inventories, vulnerability intelligence, dependency health, license checks, dependency confusion, install-script analysis, reachability, SBOM and VEX.
- **Source and repository security:** JS/TS compiler-backed AST analysis, secrets, Git history, malicious content, configuration, infrastructure-as-code and container analysis.
- **Development workflows:** Git hooks, security diffs, isolated upgrade PRs, monorepos, watch mode, reports, notifications, VS Code, JetBrains and read-only MCP.
- **Governance:** policy as code, signed rule packs, signed evidence, offline advisory snapshots and protected CI gates.
- **Local secrets:** encrypted vault and safe export.

Recognized ecosystems include npm, pnpm, Yarn, Python, Go, Rust, Java and PHP Composer. Exact resolution depends on lockfiles and target evidence. See [ecosystem support](docs/ECOSYSTEMS.md).

## GitHub App and CI

Toolip Security supports signed GitHub App webhooks, commit-scoped checks and opt-in pull request reviews. The review engine compares immutable Git revisions and publishes bounded, redacted annotations without executing repository code. Use the [GitHub App guide](docs/GITHUB-APP.md) for self-hosting and the controlled hosted pilot, or integrate [GitHub Actions](docs/GITHUB-ACTION.md), [CI policy](docs/CI-QUICKSTART.md) and [Git hooks](docs/HOOK-INTEGRATIONS.md).

## Benchmarks

Controlled Linux x64 / Node 24.22.1 measurements:

- 100k-source-file repeated cold/warm p95: 40.86/14.59 seconds.
- 250k-source-file repeated cold/warm p95: 117.61/43.06 seconds.
- 250k-source-file polyglot cold scan: 92.99 seconds; 200/200 planted JS/TS findings.
- 250k resolved pnpm instances: 20.65 seconds, complete.
- 250k resolved Yarn and Poetry instances: 6.13 and 5.85 seconds, complete.

Source scans and graph-only measurements are different workloads. The [benchmark report](docs/BENCHMARKS.md) contains hardware, exact revisions, raw results, incomplete cases and methodology.

## Documentation and license

[CLI reference](docs/CLI-REFERENCE.md) · [Architecture](docs/ARCHITECTURE.md) · [Configuration](docs/CONFIGURATION.md) · [Policy](docs/POLICY-AS-CODE.md) · [Offline advisories](docs/ADVISORY-SNAPSHOTS.md) · [Security](SECURITY.md) · [Contributing](CONTRIBUTING.md)

Toolip v3.2.1 is source-available under the [PolyForm Noncommercial License 1.0.0](LICENSE). Commercial use outside its permitted purposes requires a [commercial license](COMMERCIAL-LICENSING.md). Previously granted MIT rights remain unchanged. Developed by Ashibuogwu Williams and maintained by Zivora Labs, a brand of Zivora Logic Ventures.
