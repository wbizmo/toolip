# Zero-configuration scanning

[Install Toolip](DISTRIBUTION.md), then run `toolip scan --offline --fail-on-incomplete` from the repository root. Install the package in advance when working without network access.

No project configuration, Toolip account or API key is required to start
a baseline local scan. A policy file is optional: initialize one explicitly
with `toolip config init`. Do not execute target installation or build scripts.

| Ecosystem | Recognized inputs and limits                          |
| --------- | ----------------------------------------------------- |
| npm       | package.json and package-lock.json                    |
| pnpm/Yarn | package manifest and manager lockfiles                |
| Python    | requirements/pip-tools, Poetry and uv manifests/locks |
| Go        | go.mod, go.sum, go.work and exact graph evidence      |
| Rust      | Cargo.toml, Cargo.lock and target-profile evidence    |
| Java      | Maven/Gradle declarations and resolved graph evidence |
| PHP       | composer.json, composer.lock (including Laravel)      |

Toolip recognizes mixed-language repositories automatically. Provide resolved lockfiles and graph evidence for exact dependency versions and target profiles. Missing resolution or advisory data results in partial coverage.

Use `-o report.json` to save a report, `--fail-on high` to block high-severity findings, and an output directory outside the target for immutable evidence capture. See [analysis status](ANALYSIS-STATUS.md) for exit codes.

## Validation examples

2026-12-02, Linux x64, Node 24.22.3. A locally packed candidate was installed
into an empty temporary directory using npm install --ignore-scripts. Eight
separate no-config fixtures (empty, npm, Python, Go, Rust, Maven, Composer,
mixed) each emitted a JSON report and returned exit 3 with partial analysis
under --offline --fail-on-incomplete. No credentials or project installation
were required. This Linux test measured zero-configuration startup and offline exit status across the eight fixtures. See [benchmark methodology](BENCHMARK-METHODOLOGY.md) for the larger test suite.
