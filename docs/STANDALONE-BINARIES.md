# Standalone distribution feasibility (candidate)

The npm CLI remains authoritative. A Linux x64 feasibility run on
2026-12-02 used Bun 1.4.5 and Node 24.22.3 in an isolated engineering
checkout based on 5207d233. Bun compiled 1003 modules and produced a 118 MiB
executable. In a clean environment without Node on PATH, both --version
and self-test failed: the executable could not resolve the Toolip
package.json from the bundled virtual filesystem. No standalone runtime
parity or supported platform is claimed.

Do not release this executable. A future standalone candidate must embed
authenticated version/metadata and account for runtime guards, worker
entrypoints, signed scanner artifact identity, WASM resources, dependency
licenses and process behavior. Compare Node SEA and maintained packagers;
verify every claimed OS/architecture and command with no installed runtime.
The Homebrew formula, OCI images and installers must consume only immutable
owner-approved artifacts with authenticated digests and provenance.
