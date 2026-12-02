# Zero-configuration scanning

Install a verified Toolip package using a supported patched Node.js release.
From the repository root, run `toolip scan --offline --fail-on-incomplete`.
For npm users, a version-pinned npx invocation can download the package
before the CLI starts; npx itself is not an offline operation.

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

A mixed repository may contain several of these. Exact resolver coverage
depends on the graph and target profile. A declared version range is not a
resolved installed dependency. Unsupported or absent resolution evidence,
unavailable advisory data and skipped analysis must remain unknown/partial.
See the existing ecosystem-specific inventory documents for exact contracts.
For structured output use `-o report.json`; put outputs outside a target
when using immutable evidence capture. For finding gates add `--fail-on high`.
See ANALYSIS-STATUS.md for exit codes.

## Candidate smoke evidence

2026-12-02, Linux x64, Node 24.22.3. A locally packed candidate was installed
into an empty temporary directory using npm install --ignore-scripts. Eight
separate no-config fixtures (empty, npm, Python, Go, Rust, Maven, Composer,
mixed) each emitted a JSON report and returned exit 3 with partial analysis
under --offline --fail-on-incomplete. No credentials or project installation
were required. This validates invocation and honest incomplete status, not
all package-manager permutations, exact graph completeness or Windows/macOS.
See BENCHMARK-METHODOLOGY.md and #110/#55 for larger-scale qualification.
