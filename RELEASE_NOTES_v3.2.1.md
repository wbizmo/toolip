# Toolip v3.2.1

Security for every stage of software development.

## Highlights

- Local-first scanning for source, secrets, configurations and exact dependency inventories.
- Expanded JavaScript and TypeScript AST analysis and malicious-content execution-chain detection.
- Signed advisory snapshots, vulnerability intelligence, package provenance and SBOM verification.
- Staged Git protection, pull request security diffs, policy gates, SARIF and CI integrations.
- Local editor diagnostics, read-only MCP, notification adapters and scoped external-vault operations.
- Large dependency graphs and independent-source analysis with bounded resource usage.

## Performance

The benchmark suite includes complete 500k and 1M npm dependency graphs, a complete million-source-file cold scorecard, and cumulative bounded stress through 10 million files. Bounded stress uses 100k-file shards with exact inventory verification and deterministic 0.2% security sampling. See [benchmarks](docs/BENCHMARKS.md) for timings, hardware and raw evidence.

## Install

```sh
npm install -g toolip@3.2.1
toolip self-test
```

Use Node.js 22.24.0+ or 24.24.0+. [Documentation](docs/README.md) · [Changelog](CHANGELOG.md) · [GitHub Action](docs/GITHUB-ACTION.md).

Toolip v3.2.1 uses the PolyForm Noncommercial License 1.0.0. Commercial licensing is available; earlier MIT grants remain intact.
