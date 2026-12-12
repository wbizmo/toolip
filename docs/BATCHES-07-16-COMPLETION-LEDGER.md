# Batches 07–16 implementation ledger

## Current delivery checkpoint — 2026-12-12

All implementation issues in Batches 00–18 and 18A are closed. The active release gate is [Batch 19 #55](https://github.com/wbizmo/toolip/issues/55); the remaining managed service work is [Batch 20 #157](https://github.com/wbizmo/toolip/issues/157). The owner accepted the existing 2M bounded stress measurement in place of a full 2M scorecard. See the [current status](V3.2.1-IMPLEMENTATION-STATUS.md#current-delivery-checkpoint--2026-12-12) and [release validation](RELEASE-VALIDATION.md). Historical implementation and acceptance records follow.

## Archived planning and evidence

The material below is preserved for audit and describes earlier checkpoints. Statements about open issues, draft PRs, counts or release sequencing below are historical, not current status.

This ledger is deliberately conservative. A passing general test suite does not
complete an issue. Mark an issue complete only after its live acceptance list,
positive/negative/adversarial tests, production integration and required
verification have each been reviewed. **No GitHub issue in this ledger is currently accepted/closed.**
The independent code-completion matrix at the end records which source
implementations are ready for verification and which still require coding. The original baseline is `cf94e2103e7d2ced05a0acf68251bcc8fd7ab125`.

| Batch / issue | Acceptance focus                                                                                                    | Current implementation and test locations                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                | Verification status                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| ------------- | ------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 07 / #54      | MCP capability allowlists, read-only defaults, containment, per-call budgets and cancellation                       | `src/mcp/server.ts`, `src/mcp/workspace-boundary.ts`, `src/core/sbom/generate.ts`, `src/application/concurrency.ts`, `src/core/file-walker.ts`; `tests/mcp-output.test.ts`, `tests/mcp-stdio-smoke.test.ts`, `tests/core/scan-budget.test.ts`, `tests/file-walker.test.ts`, `tests/core/sbom.test.ts`                                                                                                                                                                                                                                                                                                                                                                                    | Partial; closed authorization matrix, read-only defaults, frozen canonical-root containment, response limits and call/concurrency budgets exist; policy scans and SBOM share bounded snapshots, external access stays offline unless explicitly enabled, and cancellation now reaches SBOM serialization with event-loop yields across large component and edge lists; MCP handlers also do not start when the client aborts before queued work begins. Focused CycloneDX/SPDX cancellation tests pass; no remote/write tools exist to validate future approval flows                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 07 / #56      | Immutable snapshots, content-hash invalidation, shared canonical state and bounded scheduling                       | `src/application/project-snapshot.ts`, `src/application/task-scheduler.ts`, `src/core/scanner-context.ts`, `src/application/security-scorecard.ts`, `src/core/security-doctor.ts`, `src/analyzers/ast/source-analysis.ts`, `src/analyzers/ast/project-analysis-worker.ts`, `src/analyzers/ast/project-analysis-worker-client.ts`; `tests/analyzers/ast-project-analysis-worker.test.ts`, `tests/application/project-snapshot.test.ts`, `tests/application/security-scorecard.test.ts`, `tests/application/task-scheduler.test.ts`, `tests/security-doctor-fixtures.test.ts`                                                                                                              | Partial; immutable snapshots and content/dependency-aware finding caches remain bounded. AST project-cache chunks now use stable path identity plus per-file content, weak-import-component and transitive dependency fingerprints; an edit invalidates its connected import component and importers while unrelated chunks remain reusable. Script files, declarations, ambient modules and global augmentations retain project-wide analysis fallback. Corrupt/truncated fingerprint or digest data is rejected and recomputed; regressions cover independent edits, changed helpers/importers, findings equivalence, malformed cache data, eviction and no-store budgets. Linux Node 24 synthetic 1k/10k/50k incremental runs reused 62/63, 624/625 and 3,124/3,125 chunks respectively; at 50k one edit took 4.57 s and 1.27 GB process RSS after cold/warm passes. Full cache/context cancellation audit, concurrency memory, multi-platform verification and remaining acceptance remain open.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 07 / #57      | Versioned deterministic policy, safe suppressions, configurable gates and shared CLI/MCP/report integration         | `src/core/policy-as-code.ts`, `src/commands/policy.ts`, `src/mcp/server.ts`, `action.yml`, `src/core/sarif.ts`; `tests/core/policy-as-code.test.ts`, `tests/commands/policy.test.ts`, `tests/mcp-stdio-smoke.test.ts`, `tests/core/github-action.test.ts`, `tests/core/sarif.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                    | Partial; strict deterministic evaluator and decision provenance now run through CLI, MCP, SARIF and GitHub Action; MCP reads policy and scan bytes from one snapshot and does not trust repository suppressions; independent organization profile provisioning and broader CI contract fixtures remain                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 08 / #28      | Frozen installs, inert lifecycle handling, isolated worktree tests, cancellation and rollback                       | `src/core/github/upgrade-pr.ts`; `tests/core/upgrade-pr.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Partial; frozen worktree test/cancel regression tests pass; remaining provider and rollback acceptance review pending                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 08 / #36      | Reachability tied to exact installed package instances and resolved versions                                        | `src/analyzers/reachability/reachability-analyzer.ts`, `src/analyzers/reachability/import-graph.ts`; `tests/analyzers/reachability.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              | Partial; exact npm duplicate-instance, pnpm virtual-store symlink and Yarn node_modules physical resolution remain covered. Yarn PnP source imports now resolve through a statically parsed, never-executed `.pnp.cjs`/`.pnp.data.json` map cross-checked against lockfile workspace edges; malformed, mismatched and out-of-root mappings stay unknown. A regression proves two workspaces importing different versions map to the correct instances and an escaping PnP location fails closed. The focused reachability/resolver run passes 18 tests. Archive content verification, runtime-generated imports and supported-platform CI remain open acceptance work.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 08 / #37      | Canonical npm package URLs in CycloneDX and SPDX                                                                    | `src/core/sbom/generate.ts`, `src/core/vex.ts`; `tests/core/sbom.test.ts`, `tests/core/vex.test.ts`, `tests/fixtures/spdx-2.3.1-schema.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Partial; PURLs round-trip through independent `packageurl-js`, CycloneDX 1.5 and SPDX 2.3 outputs validate against fixed official schemas, SPDX timestamps follow its whole-second grammar, and scoped/escaped/alias/duplicate-instance cases are tested; a complete workspace and lockfile-format acceptance matrix remains                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| 08 / #38      | Bounded deps.dev/license lookups, throttling, retry and provider-failure states                                     | `src/providers/depsdev/client.ts`, `src/core/license-analysis.ts`; `tests/providers/depsdev-client.test.ts`, `tests/license-analysis.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Partial; bounded worker pool, exact request coalescing, deterministic canonical output, explicit unknown/unavailable findings, 429/5xx bounded retry with jitter/Retry-After, cancellation and per-lookup overall deadline across retries are covered; timeout, retry exhaustion, 404, cache expiry/eviction, and budget expiry have regression tests; duplicate exact instances preserve production classification and mixed registry origins are withheld; successful public metadata uses a bounded process-local TTL/LRU cache, with strict offline mode bypassing the provider; integrated full-suite verification remains pending                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| 08 / #43      | Requirements, tags and workspace ranges never treated as installed versions                                         | `src/core/dependency-scan.ts`, `src/core/dependencies/inventory.ts`; `tests/dependency-scan.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     | Partial; npm no-lock unknown handling exists; complete ecosystem/protocol matrix absent                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| 08 / #64      | Accurate npm, pnpm and Yarn lock/workspace/provenance graph resolution                                              | `src/core/package-manager.ts`, `src/core/dependencies/inventory.ts`, `src/core/dependencies/lockfile-resolvers.ts`; `tests/core/package-manager.test.ts`, `tests/core/package-manager-resolvers.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Partial; npm, pnpm and Yarn exact graph/workspace resolution remain bounded and fail closed on unsupported formats. Yarn Berry preserves distinct virtual peer-context identities when multiple locators share one archive; static PnP runtime locators are cross-checked during reachability. pnpm importer npm aliases resolve the exact target locator, including scoped names. pnpm v9 now creates identities from peer-qualified snapshot locators, joins them to shared package metadata through bounded locator/name-version-suffix indexes, and follows snapshot dependency edges; a pnpm 12.18.0-generated React 18/19 workspace shape proves two `react-dom` peer contexts and their exact scheduler edges stay distinct. Null/non-object package metadata and snapshot records now produce incomplete graphs; pnpm v9 treats an empty snapshots map as authoritative. Five focused resolver, inventory, dependency-scan, reachability and SBOM suites pass 45 tests; TypeScript typecheck passes. Full protocol, optional peer binding matrices, registry provenance and cross-platform golden fixtures still need review. All acceptance remains partial.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 09 / #39      | AST symbols, references and rules map to defensible identities                                                      | `src/analyzers/ast/source-analysis.ts`, `src/analyzers/ast/ast-security-analyzer.ts`, `src/analyzers/ast/rules.ts`, `src/analyzers/ast/project-analysis-worker.ts`, `src/analyzers/ast/project-analysis-worker-client.ts`, `docs/AST-SECURITY.md`; `tests/analyzers/ast-project-analysis-worker.test.ts`, `tests/analyzers/ast-security-analyzer.test.ts`, `tests/analyzers/ast-false-positive-corpus.test.ts`                                                                                                                                                                                                                                                                           | Partial; lexical scopes and bounded TypeScript checker graphs resolve exact snapshot source. A one-pass index resolves named, namespace and default ESM imports through named, star and default exports plus static CommonJS exports; type-only exports and shadowed CommonJS globals are excluded. Mutable exported aliases apply ordered writes after lexical bindings are collected, so an unrelated same-named nested local does not mutate the exported binding; conditional/closure writes remain low-confidence. Resolution is capped at 256 depth, 8M work units and 1M cached results, with budget exhaustion reported incomplete. Worker/inline parity covers these routes. The 29-case corpus asserts locations and redacted evidence (15/15 positive, 14/14 negative). Focused AST, authorization, concurrency and sensitive-flow suites pass 73 tests; typecheck passes. Dynamic/external resolution, broader wrappers and framework semantics, full taint/source-sink coverage and independent review remain open.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| 09 / #40      | Remove avoidable quadratic discovery/correlation/graph traversals                                                   | `src/core/dependency-tree.ts`, `src/core/file-walker.ts`, `src/core/secret-utils.ts`, `src/core/sbom/generate.ts`, `src/analyzers/ast/source-analysis.ts`; `tests/dependency-tree.test.ts`, `tests/file-walker.test.ts`, `tests/core/secret-utils.test.ts`, `tests/analyzers/ast-security-analyzer.test.ts`                                                                                                                                                                                                                                                                                                                                                                              | Partial; indexed/bounded graph, source-walk, secret-location, SBOM and AST paths remain. AST project import/export/write indexing is `O(N+T+I+X+L+W log W)` time and `O(I+X+L+W)` space; memoized resolution is capped at 8M work units and 1M entries. One frozen Linux Node 24 cold full-scorecard sample per size completed at 1k/10k/50k in 1.14/5.03/20.79 s, with sampled RSS 394/633/967 MiB, all eight planted findings detected and zero provider calls; the 50k case opened 50,003 files and read 25,600,244 bytes. Raw evidence and its source-diff provenance are in `docs/BENCHMARKS.md`. Full repository-wide hot-path census, shared context reuse, cache/concurrency memory and independent dimensional evidence remain open.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 09 / #86      | Reproducible 1k/10k/50k benchmarks, fuzz and soak infrastructure                                                    | `scripts/benchmark-dependency-graph.ts`, `scripts/soak-analysis.ts`, `docs/BENCHMARKS.md`, `docs/BENCHMARK-FIXTURES.md`, `docs/BENCHMARK-METHODOLOGY.md`, `docs/benchmarks/`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Partial; historical one-run 1k/10k/50k and five-run 50k raw evidence remains preserved. The final AST resolver-specific sweep records one cold full-scorecard sample per size with complete coverage, eight of eight planted findings and zero providers. It is not p50/p95 or release verification. Per user instruction, the existing five-run campaign was not repeated; independent dimension combinations, post-change variance data, crash/soak and cross-platform evidence remain open. Time-to-first-finding is unavailable through the aggregate scorecard API.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| 10 / #58      | EPSS, KEV, source attribution and evidence-based risk ordering                                                      | `src/providers/exploit-intel/client.ts`, `src/providers/exploit-intel/types.ts`, `src/analyzers/vulnerability/osv-analyzer.ts`; `tests/providers/exploit-intel-client.test.ts`, `tests/analyzers/osv-analyzer.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                   | Partial; fixed HTTPS FIRST EPSS and CISA KEV origins, redirect rejection, bounded retries/responses, exact feed/catalog version and freshness metadata, alias normalization, and rejection of duplicate CVEs, impossible/future dates, and malformed scores. Risk ordering records severity, direct/development/optional context, EPSS, KEV, reachability, per-source status, and explicit completeness/unknown factors; unavailable feeds cannot silently appear as known zero risk. Provider and analyzer regressions cover outage, stale/future data, aliases, duplicates, KEV priority, and unavailable-factor explanations. Remaining: production feed outage behavior, broader source provenance review and risk calibration remain external acceptance.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                              |
| 10 / #59      | VEX, actual reachability context and evidence-based remediation                                                     | `src/core/vex.ts`, `src/analyzers/reachability/reachability-analyzer.ts`, `src/analyzers/vulnerability/osv-analyzer.ts`; `tests/core/vex.test.ts`, `tests/analyzers/reachability.test.ts`, `tests/analyzers/osv-analyzer.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Partial; OpenVEX/CycloneDX assessments bind to the exact package-instance PURL (including install path) and advisory ID/aliases. Ed25519 signer verification and an explicit authority allowlist, recognized justification, evidence, strict UTC assessment/expiry, and one-year maximum are required before not_affected suppresses a finding; JSON retains suppressed findings for review. CycloneDX duplicate refs/version-PURL mismatches and impossible dates fail closed. OSV remediation paths use BFS exact edges, are marked verified only for complete graphs, and cap output at 64 nodes; one fixed candidate is proposed directly, while multiple candidates require compatibility review. Tests cover forgery, expiry, target mismatch, dynamic unknown reachability, duplicate package instances, fixed candidates and deep paths. Broader cross-ecosystem end-to-end remediation and external trust review remain outstanding.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 10 / #67      | Offline advisory snapshots, refresh, reproducibility and stale-state reporting                                      | `src/providers/intelligence/snapshot-cache.ts`, `src/commands/intelligence.ts`, `src/analyzers/vulnerability/osv-analyzer.ts`; `tests/providers/advisory-snapshot-cache.test.ts`, `tests/providers/exploit-intel-client.test.ts`, `tests/analyzers/osv-analyzer.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                 | Partial; snapshots now have a versioned external manifest/schema with ecosystem coverage, record counts, source versions/timestamps, SHA-256 digest and optional Ed25519 signer; verification can pin both trusted key and signer ID. Freshness uses the oldest captured record, and empty/undeclared ecosystem coverage is incomplete. Offline reads make zero provider calls; untrusted records remain unusable. Tests validate the published schema, signing/wrong-key cases, simultaneous independent refresh processes, interrupted-write orphan handling and offline behavior. Remaining: external bundle compatibility, required-ecosystem expectations and broader provider-outage/tenant-substitution review.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      |
| 10 / #68      | Baselines, trends, SLA tracking and reports                                                                         | `src/core/history/baseline.ts`, `src/core/history/report.ts`, `src/commands/history.ts`, `src/core/history/store.ts`; `tests/core/history-baseline.test.ts`, `tests/core/history-store.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          | Partial; opt-in HMAC-SHA-256 history chains authenticate each entry, sequence, key ID and predecessor. Owner-only key files, verification before reads/writes, explicit legacy migration, rotation, retention anchors, atomic cross-process appends/clear and unknown-on-coverage-mismatch are implemented. Tests cover wrong/missing keys, edit/delete/reorder/replay, concurrent signed writers, crash orphan recovery, migration, rotation, size and retention bounds, and SLA boundaries. Whole-file rollback to an earlier valid signed snapshot cannot be detected without an external monotonic checkpoint; history remains local evidence, not a protected audit log.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               |
| 10 / #90      | Maintainer/ownership changes and release anomaly evidence                                                           | `src/providers/npm/package-health.ts`, `src/core/package-health-analysis.ts`, `src/application/security-scorecard.ts`; `tests/providers/npm-package-health.test.ts`, `tests/commands/package-health.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Partial; opt-in public npm history is joined to exact package/version/registry/install-path identities. When supplied by registry metadata, the latest five publisher and maintainer events include release timestamps and stable hashed identifiers; missing or incomplete event history is unavailable/partial. Publisher change, release burst, deprecation, maintenance, script and repository signals remain review-only and low-confidence as appropriate; private/custom origins and scoped names are withheld without consent. Tests cover exact events, absent/malformed history, stale cache refresh, benign signals, privacy and registry mismatch. Live API compatibility is verified for is-number@7.0.0 and lodash@4.17.21 (observed histories) plus debug@4.3.4 (partial histories). Broad benign-package calibration and independent history/ownership review remain.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| 11 / #60      | Interprocedural TS taint flows for injection, SSRF and unsafe paths                                                 | `src/analyzers/ast/source-analysis.ts`, `src/analyzers/ast/ast-security-analyzer.ts`, `src/analyzers/ast/rules.ts`; `tests/analyzers/ast-security-analyzer.test.ts`, `tests/analyzers/sensitive-data-flow.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                       | Partial; bounded TypeScript flow now follows computed request fields, Promise callbacks, async wrappers and local import/re-export calls. SQL parameter binding and command argument arrays remain distinct; HTML escaping is sink-specific, and Fetch suppresses an SSRF candidate only for an unchanged URL whose host is in a literal non-local allowlist, with a fail-closed guard and `redirect: 'error'`. `path.resolve` alone remains unsafe. Focused regressions cover computed access, cross-file async SQL flow, sanitizer bypass and redirect/host mutations. Dynamic loading, external API models, URL DNS/rebinding policy and race-safe canonical path proof remain incomplete; analysis limits stay bounded.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| 11 / #61      | Framework-aware IDOR/BOLA authorization indicators and honest limits                                                | `src/analyzers/ast/authorization-analysis.ts`, `src/analyzers/ast/source-analysis.ts`; `tests/analyzers/authorization-analysis.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  | Partial; resource predicates and fail-closed ownership checks require both authenticated identity and request/resource identity; role-only and authentication-only checks no longer suppress candidates. A route middleware identifier is trusted only when the bounded project TypeScript checker resolves its exact function and the body contains a recognized resource assertion or fail-closed resource-specific predicate. Opaque, ambiguous or unresolved middleware stays a low-confidence candidate. Shared grants, implicit policy engines, aliased/re-exported middleware edge cases, cross-framework semantics and a measured false-positive corpus remain outstanding.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 11 / #89      | Race, TOCTOU and unsafe async-concurrency analysis                                                                  | `src/analyzers/ast/concurrency-analysis.ts`, `src/analyzers/ast/source-analysis.ts`; `tests/analyzers/concurrency-analysis.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                      | Partial; same-function filesystem TOCTOU and read/check/write heuristics remain bounded. Optimistic version suppression now requires the exact read entity's version in the update predicate; an explicit serializable transaction is recognized. Promise.all side-effect analysis follows unique same-file callback wrappers to depth 16 and retains CWE-400 traces. Cross-file async graphs, Redis/DB lock and pool semantics, broad transaction isolation behavior, cancellation/error-path proofs and corpus calibration remain incomplete.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             |
| 11 / #91      | Sensitive-data flow to logs, responses, storage and network                                                         | `src/analyzers/ast/source-analysis.ts`, `src/analyzers/ast/ast-security-analyzer.ts`, `src/analyzers/ast/rules.ts`; `tests/analyzers/sensitive-data-flow.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Partial; sensitive request destructuring now flows through nested/spread objects to responses and logs. Unknown serializers, including generic `safeSerialize`, do not count as redaction. Existing environment and named sensitive-field heuristics, async aliases and bounded cross-file helpers feed selected log/response/outbound/telemetry/storage sinks; findings omit source names and values. Schema-derived classifications, external serializer contracts, sink-specific application redactors and dynamic reflection remain unmodeled.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| 11 / #95      | Content-aware disguised/encoded/extensionless execution chains                                                      | `src/analyzers/malicious-content/analyzer.ts`, `src/core/pre-commit.ts`, `src/core/git/staged-index.ts`, `scripts/stage-a-gate.mjs`; `tests/analyzers/malicious-content.test.ts`, `tests/core/security-doctor-malicious-content.test.ts`, `tests/file-walker.test.ts`, `tests/git/staged-blobs.test.ts`, `tests/core/stage-a-gate.test.ts`                                                                                                                                                                                                                                                                                                                                               | Partial; existing Stage A and repository scans continue to parse manifests, tasks, hooks, workflows and extensionless/disguised import/interpreter references without executing repository code or making network calls. A new regression exceeds the 256-reference content-cache slice and confirms the analyzer still traces an encoded payload. Stage-0 Git blobs remain the source for pre-commit scans. Regex-based shell/runtime coverage, broader archive/toolchain semantics, static-cache precision, adversarial false-positive/negative rates and external Stage A acceptance remain open.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 12 / #62      | Terraform, Kubernetes and Actions findings integrated into policy/reports                                           | `src/analyzers/iac/analyzer.ts`, `src/core/security-doctor.ts`, `src/core/rule-packs.ts`; `tests/analyzers/iac.test.ts`, `tests/core/rule-packs.test.ts`; `docs/IAC-ANALYSIS.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Partial; bounded YAML/HCL parsing, alias/malformed-input handling, AWS public storage/network/IAM checks, Kubernetes workload-path scoping, write permissions, immutable action/image references and untrusted shell interpolation are implemented. Multi-document Kubernetes contexts are isolated and unrelated nested fields cannot satisfy pod security. Literal local Terraform modules are verified against the shared snapshot; missing, escaping, remote or dynamic sources produce incomplete coverage. Selected Google Cloud Storage/Compute and Azure Storage/Network Security resources plus AWS modern ingress-rule resources now receive resource-scoped public-access checks. A signed literal rule-pack regression covers `.tf` and `.yaml` through Security Doctor; semantic IaC rule expressions, broader provider/schema evaluation, suppressions tied to trusted IaC policy, and complete template/model evaluation remain gaps. The 47-test IaC/Docker/rule-pack group and final Node 22/24 verification passed; full evidence and remaining acceptance are recorded below.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| 12 / #63      | Stage-aware Dockerfile parsing, secrets, unsafe execution and provenance                                            | `src/analyzers/docker/analyzer.ts`; `tests/analyzers/dockerfile-analyzer.test.ts`; `docs/DOCKER-SCANNING.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                             | Partial; indexed named/numeric stage references inherit known `USER` and `HEALTHCHECK` state; later instructions override it, while `scratch` defaults to UID 0/no health check. External image metadata and username-to-UID mapping remain unknown and produce low-confidence findings/partial coverage. Bounded continuations, heredocs, JSON/shell remote `ADD`, secret-like multi-assignment `ENV`, unresolved build arguments, unsupported instructions, invalid stage references and `ONBUILD` uncertainty have regression coverage. Matched source text remains redacted. Full Docker grammar, remote image config/provenance resolution and external acceptance remain open.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        |
| 13 / #65      | Signed/tamper-evident reports and reproducible attestations                                                         | `src/core/report-signature.ts`, `src/core/sbom/attestation.ts`, `src/core/npm-package-attestation.ts`, `src/core/evidence-trust-store.ts`, `src/commands/npm-attestation.ts`, `.github/workflows/publish.yml`; `tests/core/report-signature.test.ts`, `tests/core/sbom-attestation.test.ts`, `tests/core/npm-package-attestation.test.ts`, `tests/core/evidence-trust-store.test.ts`, `tests/commands/report.test.ts`, `tests/commands/sbom-verify.test.ts`                                                                                                                                                                                                                              | Partial; signed reports bind findings/coverage, expected project/key identity, scanner digest, captured source, lock graph and policy; SBOM signatures bind the canonical document/source. Versioned external Ed25519 trust stores enforce project, maximum age, validity windows, rotation and immediate revocation; direct-key options remain for migration. Exact bounded Toolip tarballs are SHA-512/PURL-attested with source repo/commit and runtime digest; verification requires exact issuer/certificate identity and expected subject, and the protected workflow verifies, preserves and publishes the same `.tgz` with npm provenance. The integrated Batch 13 evidence/provenance/Stage A focused group passed 165 tests across 17 files; typecheck, compiler quality, lint, changed-file formatting and workflow policy pass. Evidence trust-store files must resolve outside the verified project and are read through a bounded handle. Remote OIDC/npm trusted-publisher behavior, published-package verification, independent review and release acceptance remain open. Complexity is `O(T+U+A)` with 32/128/16 MiB tarball/unpacked/bundle caps plus `O(S+K)` trust-store parsing capped at 1 MiB/100 keys. Sigstore worker uses 64 MiB V8 old-generation/20 seconds, not total RSS; see `docs/COMPLEXITY-AUDIT.md`.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |
| 13 / #66      | Signed rule packs and capability-isolated analyzer SDK                                                              | `src/core/rule-packs.ts`, `src/core/analyzer-plugin.ts`, `src/core/plugin-trust-store.ts`, `src/core/security-doctor.ts`, `src/application/security-scorecard.ts`, `src/commands/doctor.ts`, `src/commands/scan.ts`; `tests/core/rule-packs.test.ts`, `tests/core/analyzer-plugin.test.ts`, `tests/core/plugin-trust-store.test.ts`, `tests/commands/program.test.ts`; `docs/SIGNED-RULE-PACKS.md`, `docs/SIGNED-ANALYZER-PLUGINS.md`                                                                                                                                                                                                                                                    | Partial; signed declarative packs remain bounded/inert; executable plugins are opt-in signed bounded no-import WASM API v1, with exact module digest, signer key ID and expiry checks. An external strict Ed25519 key trust store supports activation, expiration, rotation and revocation; the explicit PEM path remains as a migration mode. There are no WASI/host imports, and input/output/memory, deadline/cancellation and result paths are bounded with redacted findings and incomplete coverage on failure. Adversarial tests exercise unsigned/tampered modules, wrong/untrusted/revoked/expired signers, imports, unbounded and shared memory, memory64, memory above the signed limit, invalid ABI exports, loops, cancellation, traps, oversized output, symlinked trust stores and out-of-snapshot paths; the focused plugin/trust-store/CLI group passes 23 tests across 3 files. This is a capability restriction, not an OS CPU/memory sandbox; independent security review and Node 22/24 × Linux/macOS/Windows verification remain external acceptance.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| 13 / #77      | npm artifact signatures, provenance attestations and dependency-confusion policy                                    | `src/core/dependencies/inventory.ts`, `src/core/dependencies/graph-digest.ts`, `src/providers/npm/provenance.ts`, `src/core/dependency-scan.ts`, `src/core/sbom/generate.ts`, `src/core/stage-a-npm-provenance.ts`, `scripts/stage-a-gate.mjs`, `scripts/stage-a-npm-provenance.mjs`, `scripts/stage-a-canonical-json.mjs`, `.github/workflows/stage-a.yml`, `.github/workflows/ci.yml`, `.github/workflows/pr-quality.yml`, `.github/workflows/codeql.yml`; `tests/providers/npm-provenance.test.ts`, `tests/core/stage-a-npm-provenance.test.ts`, `tests/core/stage-a-artifact.test.ts`, `tests/dependency-scan.test.ts`, `tests/core/sbom.test.ts`, `tests/core/stage-a-gate.test.ts` | Partial; Stage A binds npm package name/version/origin to the exact lock entry, hashes and scans bounded archive bytes before scripts, then requires scripts-disabled install plus `npm audit signatures`. Normal `scan` and SBOM support an external operator policy binding each npm package to a Fulcio issuer, exact certificate identity and GitHub source repository. The verifier downloads the exact lock-resolved public registry tarball, streams SHA-512 over its bytes, and requires equality with both lock integrity and the signed PURL subject; mismatch is untrusted and artifact integrity stays separately `mismatch`. It caps packument/attestation bodies at 8 MiB each and tarballs at 32 MiB, with timeouts, cancellation, private-scope consent, killable Sigstore verification and explicit unknown/withheld/untrusted/invalid states. The provider suite passes 12 tests. The integrated provenance/evidence/Stage A focused group passed 165 tests across 17 files, including exact Stage A archive digest reuse, version-specific trust rules, fail-closed policy handling, SPDX verified-artifact status, trust-store containment and stale Stage A policy-rotation regressions. Stage A applies the protected repository variable's issuer, exact certificate identity and source-repository rules to its pre-scanned archive hashes before PR dependency installation; a missing or incomplete policy blocks the gate and records redacted diagnostics. Each Stage B verifier now compares the current canonical policy digest to the approval artifact, rejecting missing, malformed or rotated policies before project code runs. Non-npm issuer/source verification, configuring the repository variable, live workflow execution, full batch gates and external review remain pending. Per identity, work is `O(P + T + A)` for packument `P`, tarball `T`, and attestation `A`; peak space is `O(P + A + C)` where streamed chunk/queue `C ≤ 32 MiB`, plus parsed objects. Up to three public registry requests are sequential; scan concurrency is constrained by the shared budget and SBOM concurrency is 8.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 14 / #79      | Python lockfiles, workspaces, exact identities and advisories                                                       | `src/core/dependencies/ecosystem-inventory.ts`, `src/core/dependencies/python-target.ts`, `src/analyzers/vulnerability/osv-analyzer.ts`, `src/core/sbom/generate.ts`; `tests/core/ecosystem-inventory.test.ts`, `tests/core/python-target.test.ts`, `tests/analyzers/osv-analyzer.test.ts`, `tests/core/sbom.test.ts`; `docs/PYTHON-DEPENDENCY-INVENTORY.md`                                                                                                                                                                                                                                                                                                                             | Partial; uv/Poetry/Pipenv exact lock records and pip-tools hashed requirements on public PyPI produce canonical exact identities; bounded project-relative requirement/constraint includes and cycle handling are tested; constraint-only pins never become installed identities. Custom or extra index provenance propagates through the full include closure and public OSV queries are withheld. Unhashed pins remain declared-only, and hash/extras/marker variants retain separate identities and root edges. Poetry/PEP 440-style ranges attach edges only to a unique matching captured lock version; unsupported syntax and ambiguous candidates remain unresolved. Declared uv workspace members and exclusions discover bounded captured `pyproject.toml` files; each member must match one editable `uv.lock` identity before its exact dependency edges are added. Arbitrary undeclared workspace discovery, the full Python target matrix and source-hash verification against installed artifacts remain outstanding Batch 14 adds bounded `--python-target` JSON profiles and evaluates supported PEP 508 markers against implementation/version/platform and selected extras, removes false marker variants, carries target IDs into edges/SBOM, and resolves Pipenv root `[packages]`/`[dev-packages]` against exact lock entries using bounded PEP 440 comparison. Public PyPI provenance requires HTTPS `pypi.org` with TLS verification; private/custom indexes are hashed and withheld. Declared hashes remain `declared-not-verified`, and wheel bytes are unverified. The focused target/ecosystem/OSV/SBOM group passes 100 tests across 5 files, including target-scoped OSV querying, unsupported Poetry/uv group fail-closed handling, non-registry Pipenv source withholding, and target visibility in CycloneDX and SPDX; typecheck, quality and lint pass. Pipenv transitive edges, installed wheel proof, broader real-platform matrices and full batch gates remain incomplete. Current Pipenv follow-up indexes lock sources once instead of rebuilding them per package, caps source records at 128 and lock/root package records at 10,000, and yields during lock processing for cancellation. Focused Python ecosystem/target/OSV/SBOM tests pass 127/127 across 4 files; typecheck, compiler quality, and lint pass. Linux Node 22/24 full verification and Node 24 release check pass for this follow-up: 1,183 unit tests passed and 3 skipped (125 files), 1,181 coverage tests passed and 3 skipped (124 files), with 85.45% statement, 79.76% branch, 92.54% function, and 87.63% line coverage; builds and package checks pass. |
| 14 / #80      | Go modules, go.sum provenance and workspaces                                                                        | `src/core/dependencies/ecosystem-inventory.ts`, `src/core/dependencies/go-target.ts`, `src/core/dependencies/go-module-graph.ts`, `src/analyzers/vulnerability/osv-analyzer.ts`, `src/core/sbom/generate.ts`, `src/commands/scan.ts`, `src/commands/sbom.ts`; `tests/core/ecosystem-inventory.test.ts`, `tests/core/go-target.test.ts`, `tests/analyzers/osv-analyzer.test.ts`; `docs/GO-DEPENDENCY-INVENTORY.md`                                                                                                                                                                                                                                                                        | Partial; default offline inventory marks `go.mod` requirements unknown and withholds them from OSV; explicit `--allow-go-tool-execution` resolves MVS from captured metadata using isolated caches, official proxy/sumdb, strict output/deadline limits, exact Go graph edges and checksum comparison, and is integrated into scan/SBOM. Synthetic runner tests verify higher MVS selection and offline isolation. A Go 1.27.3 toolchain downloaded from go.dev and checked against its published SHA-256 verified standalone and `go.work` runs: MVS selected `golang.org/x/text` v0.22.0 over declared v0.16.0 and a workspace replacement resolved to v0.22.0 with checksum-database validation and complete graph coverage. A second checksum-verified local Linux Go 1.27.3 run validated real `go list` file selection for Linux/amd64, Windows/amd64 and darwin/arm64 fixture targets. Those runs exposed and fixed module/workspace flag handling, missing JSON checksum fields, Go pseudo-nodes and unselected graph versions. Vendored bytes, independent checksum-database proof for offline inventories, and native Windows/macOS runs remain incomplete                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                        | Batch 14 adds bounded `--go-target` profiles and selects GOOS/GOARCH filename suffixes, `//go:build`, legacy `// +build`, cgo/custom/release and declared architecture-feature tags; runtime graphs exclude `*_test.go`. Vendor selections are reconciled against exact `go.mod` lower bounds, explicit excludes, replacements and duplicate module paths; invalid/traversal-like vendor module paths are rejected; manifest package directories use an index instead of repeated vendor-file scans. Matching `go.sum` hashes are `declared-not-verified`; missing/conflicting checksums and mismatches remain unknown. The focused target/ecosystem/OSV/SBOM group passes 100 tests across 5 files; typecheck, quality and lint pass. Local Go 1.27.3 and `go list` cross-target fixtures select the same Linux, Windows and Darwin files and expected target-specific import edges; missing checksums and vendor-content integrity remain explicit unknowns. Vendor archive bytes, independent checksum-database proof for offline inventories, native Windows/macOS runs and full batch gates remain incomplete. |
| 15 / #81      | Cargo lock/workspace identity and advisories                                                                        | `src/core/dependencies/ecosystem-inventory.ts`, `src/core/dependencies/inventory.ts`, `src/analyzers/vulnerability/osv-analyzer.ts`; ecosystem, OSV, SBOM and Cargo artifact tests; `docs/RUST-CARGO.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 | Cargo.lock v3/v4 identities, workspace feature unification and selected-target cfg edges are compared with generated Cargo metadata references. Registry artifact bytes are checked in the trusted Stage A path against lock checksums and the operator-owned SHA-256 policy; default inventory stays offline. A new deterministic Cargo lock-chain scale fixture imports 1k/10k/50k registry packages, verifies graph cardinality and records incomplete feature coverage truthfully. Linux Node 24 focused/full local verification and platform/artifact checks remain to be rerun after this continuation.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                               | Native Windows/macOS, independent Cargo metadata/artifact review and release acceptance remain external.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| 15 / #82      | Maven/Gradle resolved graph and advisories                                                                          | `src/core/dependencies/ecosystem-inventory.ts`, `src/core/sbom/generate.ts`; `tests/core/ecosystem-inventory.test.ts`, `tests/core/sbom.test.ts`, `tests/analyzers/osv-analyzer.test.ts`; `docs/JAVA-DEPENDENCY-GRAPHS.md`; `tests/fixtures/java/`                                                                                                                                                                                                                                                                                                                                                                                                                                       | Partial; real Maven 3.9.9 / maven-dependency-plugin 3.8.1 JSON captures now cover parent-property and imported-BOM versions; the parser handles Maven's string booleans and empty classifier. Gradle 8.14.3-generated graph and nested lockfile fixtures cover multi-module edges and a forced 3.14.0-to-3.16.0 selection; lock-only inputs retain exact identities but remain incomplete without edges. Gradle lock reading is bounded to 128 files / 32 MiB; exported graphs remain bounded to 100,000 nodes / 512 levels. Malformed coordinates, scopes and Gradle flags remain incomplete; classifier/type PURLs, OSV exact-version queries and CycloneDX fixture output have focused coverage (111 tests across 3 files pass). A captured Maven conflict-without-omission-marker case now marks all same-artifact versions unknown and withholds them from OSV; broader conflict cases, provenance binding to the scanned revision, broader real export matrices, cross-platform runs, provider review and external acceptance remain; #82 is Partial.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| 15 / #83      | Composer/Laravel exact dependencies and advisory support                                                            | `src/core/dependencies/ecosystem-inventory.ts`, `src/core/profile-project.ts`, `src/analyzers/vulnerability/osv-analyzer.ts`, `src/core/sbom/generate.ts`, `docs/PHP-COMPOSER.md`; `tests/core/ecosystem-inventory.test.ts`, `tests/core/sbom.test.ts`, `tests/analyzers/osv-analyzer.test.ts`, `tests/profile-project.test.ts`                                                                                                                                                                                                                                                                                                                                                          | Partial; Composer package aliases (including inline root constraints) satisfy graph ranges without replacing branch-version identities; branch versions remain unknown and are withheld from OSV release queries. `config.platform` is validated against lock `platform-overrides`, with mismatches making registry identities unknown. Composer package license metadata is validated and exported to CycloneDX/SPDX, with unsupported expressions represented conservatively. Lock package, alias, requirements and path repository counts are bounded; lock parsing yields to the event loop and propagates cancellation into SBOM generation. Existing path-repository provenance and no-script/plugin static inspection remain. Focused ecosystem/SBOM/OSV group passes 120 tests across 3 files; typecheck, compiler quality and lint pass. Full Node 22/24 verification and release check are pending for this checkpoint; Composer-native exports, broad provider/OS matrix, framework-specific rules and independent CodeRabbit/security review remain outstanding.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                |
| 16 / #69      | Changed-line incremental analysis with accurate PR context                                                          | `src/core/diff/pr-scan.ts`, `src/commands/pr-scan.ts`, `src/core/pre-commit.ts`; `tests/core/pr-scan.test.ts`, `tests/git/staged-blobs.test.ts`, `tests/commands/program.test.ts`; `docs/PR-SECURITY-DIFF.md`                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Partial; exact commit/blob comparison, safe revisions, NUL change metadata, rename identity, changed-line ranges, redacted JSON/SARIF, staged-index behavior and bounded exact base/head dependency inventory deltas are tested. An explicit online OSV mode queries only changed exact instances under query/response limits; scoped npm names remain withheld without consent, and provider or privacy gaps stay incomplete. License, provenance, maintainer-health and reachability impacts still require a full scan. Changed source/execution entrypoints, Docker, IaC and workflow paths carry explicit incomplete reason codes when specialized analysis does not run. Bounded JSON inline-review records are now emitted only for introduced findings on changed lines; fixed messages omit source/evidence and are capped at 500. The local command does not post remote comments. Its optional GitHub event mode reads a bounded strict-JSON payload, binds the expected base repository and the exact base/head SHAs, and emits only minimal PR context without network writes; missing or unsupported event data fails closed.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| 16 / #70      | GitHub Actions integration and valid SARIF upload                                                                   | `action.yml`, `src/core/sarif.ts`, `src/commands/policy.ts`, `docs/GITHUB-ACTION.md`; `tests/core/sarif.test.ts`, `tests/core/github-action.test.ts`, `tests/fixtures/sarif-schema-2.1.0.json`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                           | Partial; the pinned composite action writes redacted SARIF and offers an immutable Code Scanning uploader behind explicit opt-in; PR upload requires positive matching base/head repository IDs and a false fork flag for `pull_request` and `pull_request_target`; non-PR upload is allowlisted to push, schedule, workflow_dispatch and release, so `workflow_run`, `merge_group` and unknown events fail closed. Caller-granted `security-events: write` is still required. Complete/incomplete reports validate against the official OASIS SARIF 2.1.0 schema and fingerprints remain stable; live GitHub ingest and actual fork-token permissions remain externally unverified                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         |
| 16 / #84      | Scoped GitHub App and scheduled checks                                                                              | `src/core/github/app-webhook.ts`, `src/core/github/app-api.ts`, `src/core/github/delivery-journal.ts`, `src/commands/github-app.ts`, `src/cli/program.ts`; `tests/core/github-app-webhook.test.ts`, `tests/core/github-delivery-journal.test.ts`, `tests/core/github-app-api.test.ts`, `tests/commands/github-app.test.ts`, `tests/commands/program.test.ts`; `docs/GITHUB-APP.md`                                                                                                                                                                                                                                                                                                       | Partial; read-only signed webhooks, timing-safe HMAC validation, repository/installation allowlisting, a bounded atomic cross-process replay journal, durable suspension state, cancellation of queued and active work on suspension, scan concurrency/deadlines, local schedules, and shared scorecard integration are implemented. A scan that ignores its AbortSignal now still releases the queue slot at the configured deadline and reports incomplete; an adversarial never-settling scanner regression verifies queued work proceeds; exact clean local HEAD is required and stale/dirty roots fail incomplete; installation tokens are scoped to one repository and checks:write; App JWT signing rejects RSA keys below 2048 bits with a weak-key regression; API repository paths reject dot segments before any network request, and check-run summaries must match the webhook revision. Remote commit provisioning and live App permission verification remain external limitations.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                          |
| 16 / #85      | Verified remediation PRs with policy, audit and rollback                                                            | `src/core/github/upgrade-pr.ts`, `src/commands/upgrade-pr.ts`, `docs/UPGRADE-PRS.md`; `tests/core/upgrade-pr.test.ts`                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Partial; baseline and candidate use scripts-disabled frozen installs and the shared complete scorecard; exact direct lock resolution, advisory fixed-version checks, non-downgradable repository policy comparison, test-mutation detection, expected-file diff checks, allowlisted subprocess environment, unsafe package-manager configuration rejection, disabled Git hooks, human-review PR evidence and rollback steps are locally covered. On ambiguous `gh pr create` failure, remote cleanup now requires a successful GitHub query proving no PR references the branch; lookup errors preserve the branch. Live GitHub behavior, full pnpm/Yarn install matrix and Windows command execution remain unverified                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| 16 / #96      | Independently trusted Stage A before all untrusted execution; exact base/head/merge blobs; fail-closed fork-safe CI | `scripts/stage-a-gate.mjs`, `scripts/write-stage-a-artifact.mjs`, `scripts/verify-stage-a-artifact.mjs`, `scripts/stage-a-canonical-json.mjs`, `.github/workflows/stage-a.yml`, `.github/workflows/ci.yml`, `.github/workflows/pr-quality.yml`, `.github/workflows/codeql.yml`, `.github/CODEOWNERS`; `tests/core/stage-a-gate.test.ts`, `tests/core/stage-a-artifact.test.ts`, `tests/regressions/release-isolation.test.ts`                                                                                                                                                                                                                                                            | Partial; the protected-base scanner self-contains its bounded YAML parser under a combined SHA-256 pin, verifies exact base/head/merge Git objects, and scans npm lifecycle artifacts before any PR dependency installation, verifies exact embedded npm package name/version against the lock entry (including alias identity), emits fail-closed coverage and trusted SARIF, and Stage B rechecks the live open PR base/head/merge identity before execution, rejecting stale force-push/base-update runs. Synthetic sentinel/adversarial tests cover non-execution and workflow ordering. Digest-bound, expiring trusted-base exceptions now match source and dependency-artifact findings/reasons only after a current maintainer approval; required artifact coverage remains enforced. Changes to the Stage A scanner, artifact writer/verifiers, Node/workflow verifiers, CODEOWNERS, and gated workflow files require current maintainer review before Stage B; CODEOWNERS assigns the covered paths to `@wbizmo`. Stage B also rehashes the current protected npm issuer/source policy and requires equality with the policy digest recorded in Stage A, so an operator policy change invalidates an older approval. The owner must still require Stage A, code-owner review and independent approval in server-side rulesets; non-npm artifact provenance, first-deployment rule installation, and remote workflow behavior remain unverified.                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    |

## Batch 07 implementation checkpoint — 2026-11-09

All three Batch 07 issues remain **Partial**. The following records the implementation in this local checkpoint; it does not claim external acceptance or release readiness.

| Issue | Implemented behavior and regression proof                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                    | Complexity and measured evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                         | Verified limits and remaining acceptance                                                                                                                                                                                                                                                              |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| #54   | MCP denies unknown tool names, requires `read-git` for policy checks, re-resolves canonical workspace paths on calls, and keeps organization trust inputs at server startup outside approved roots. Oversized, cyclic, or over-deep serialized output returns explicit `incomplete`/`outputTruncated`; the existing cancellation path covers queued calls and SBOM serialization. Regressions: `tests/mcp-output.test.ts`, `tests/mcp-sdk-resilience.test.ts`, `tests/mcp-stdio-smoke.test.ts` (repository README instructions cannot add a PR tool or change the tool list), `tests/mcp-workspace-boundary.test.ts`, `tests/core/sbom.test.ts`.                                                                                                                                                                                                             | Workspace resolution is `O(path length)` plus filesystem canonicalization. Per-call scan remains `O(F+B)` for files `F` and source bytes `B`; output traversal is `O(min(N_out, 1,000,000)+O)` time for output nodes `N_out` and bytes `O`. Retained output is capped at 16 MiB plus 100,000 fragments and depth 32. Tool concurrency is bounded by existing limits; AST analysis independently allows one active worker and one queued request.                                                                                                                                         | Stdio is local process transport, not remote-client authentication. There are no remote/write/vault/PR tools to verify future approval flows. Remote authentication, provider-independent permission contracts, and supported-platform race testing remain external or future acceptance.             |
| #56   | Corrupt V8 cache entries are evicted and recomputed; cache hit/miss/eviction, entry and serialized-byte metrics flow to scorecard, benchmark and soak records. Snapshot capture/verification preserve named cancellation. AST workers are process-wide bounded to one active plus one queued request; queued abort removes the request. Incremental AST invalidation no longer duplicates the full findings map. Regressions: `tests/application/task-scheduler.test.ts`, `tests/application/project-snapshot.test.ts`, `tests/analyzers/ast-project-analysis-worker.test.ts`, `tests/application/security-scorecard.test.ts`, `tests/security-doctor-fixtures.test.ts`.                                                                                                                                                                                     | Cache get/set counters are `O(1)`; retained V8 payload remains capped at 64 MiB aggregate and 4 MiB per entry (excluding map/key overhead). AST planning/analysis remains worst-case `O(B+N+V+E)` time and worker live space for source bytes `B`, AST nodes `N`, files `V` and import edges `E`; the gate retains at most one active and one queued captured input set. Map reuse removes one additional `O(F)` allocation/copy. One 50k Linux Node 24 sample: cold 18.29 s / 857 MiB RSS, warm 4.36 s / 1,075 MiB, incremental 4.87 s / 1,275 MiB, concurrent pair 9.39 s / 1,098 MiB. | Incremental RSS remains above 1 GiB; worker V8 limits are not total-process RSS limits. These are one-run synthetic measurements, not a bound or causal comparison. Full RSS reduction, repeated p50/p95, cancellation audit across all analyzers, multi-platform and 1M-file acceptance remain open. |
| #57   | Signed organization envelopes use duplicate-key-rejecting YAML/JSON parsing, strict envelope/policy schemas, Ed25519 canonical-payload verification, out-of-band key ID/issuer, canonical timestamps and a 180-day maximum lifetime. Self-asserted local trust cannot authorize suppressions; trusted identity is included in the decision hash; local severity flags cannot weaken a signed minimum; missing required, forged, expired or repository-contained trust input yields a non-pass configuration result. CLI, MCP and SARIF expose matching decision provenance; the Action forwards protected-workflow-configured inputs. Regressions: `tests/core/policy-as-code.test.ts`, `tests/commands/policy.test.ts`, `tests/mcp-stdio-smoke.test.ts` (CLI/MCP decision and hash parity), `tests/core/sarif.test.ts`, `tests/core/github-action.test.ts`. | Envelope read/parse/verification is `O(P)` time and `O(P)` bounded memory for `P <= 1 MiB`; policy has at most 5,000 rule overrides and 1,000 suppressions. Evaluation is `O(F*Q + F + R)` worst case for findings `F`, suppressions `Q` and rules `R` because path-scoped suppressions may scan entries for a matching rule; retained state is `O(F+Q+R)`.                                                                                                                                                                                                                              | Central profile distribution, signer rotation/revocation service, durable approval audit records, protected Action trust-root configuration, and independent policy/security review are not provided by repository code. Host administrators must protect workflow configuration and keys.            |

### Batch 07 verification and raw performance evidence

Linux Node 22.23.4 `npm ci --ignore-scripts` and `npm run verify` passed. Node 22 and Node 24 each passed 971 tests with 1 skipped; each coverage run passed 969 with 1 skipped at 84.33% statements, 78.76% branches, 92.57% functions and 86.44% lines. Node 24.22.1 `npm run release:check` passed its scripts-disabled install, complete verify/coverage, build, built-package verification, and packed `toolip@2.2.1` artifact verification (590.3 kB, 492 files); the local tarball was deleted and nothing was published. `npm audit` and `npm run audit:runtime` found zero vulnerabilities; `npm run audit:signatures` verified 299 registry signatures and 101 attestations. Gitleaks 8.30.1 found no leaks in the 6.44 MB worktree, 128-commit / 4.39 MB history, or 85.15 KB staged diff. Focused Stage A gate/artifact/release-isolation tests passed 60; the full Node 22/24 suites passed 971 tests and include the Batch 07 MCP, policy, cache, snapshot, and worker regressions. Typecheck, compiler quality, Biome lint, repository formatting, `npm run format:changed` (218 changed files), 7-workflow policy, 355-package lockfile integrity, and `git diff --check` passed. These are local Linux results; they do not establish macOS/Windows, remote CI/CodeQL, protected Stage A bootstrap/ruleset enforcement, independent review, or release acceptance.

Relevant raw 50k JSONL evidence is preserved at `docs/benchmarks/toolip-v3.2.1-batch07-50k-worker-pool-linux-node24.jsonl` and `docs/benchmarks/toolip-v3.2.1-batch07-50k-post-cache-copy-removal-linux-node24.jsonl`; the two samples are not repeated-run distributions. Their fixtures reported complete coverage and zero provider requests. The cache-copy sample's incremental RSS was 1,265 MiB; the current worker-pool sample's incremental RSS is 1,275 MiB. The concurrent pair is 1,098 MiB in the current sample versus 1,285 MiB in the earlier two-worker sample. These measurements do not establish release verification.

On 2026-11-07, AST cache invalidation gained a dedicated regression proving that a helper edit changes the digests of its importer and re-exporting barrel while an unrelated file keeps its key. The digest pass is documented as `O(S + V log V + E log E)` time and `O(S + V + E)` additional space, including syntax-tree edge extraction and deterministic sorts. AST and Security Doctor focused suites passed 26 tests; typecheck and Biome passed. This targeted result does not substitute for the final combined quality and coverage runs.

On 2026-11-07, Go workspace replacements are now carried into package identity resolution: a matching module is marked unknown before advisory queries rather than retaining declared-pin confidence. The ecosystem-inventory suite passed 24 tests; typecheck and Biome passed. Added Go inventory documentation distinguishes `go.sum` checksum bytes from verified checksum-database provenance and records the bounded source-graph complexity. Full cross-platform and combined verification remain pending.

On 2026-11-07, the authorization heuristic now recognizes awaited custom resource-access checks only when they receive both the authenticated identity and a request-controlled object ID, and the denied branch exits before lookup. An authentication-only guard remains a finding. The 11-test authorization suite, typecheck and Biome passed. Resolving the helper's implementation and framework-specific ownership remains out of scope for this heuristic.

On 2026-11-07, malicious-content discovery added supported shebangs independent
of extensions, bounded content signatures for otherwise unreferenced executable
text, narrow credential-store-plus-network and payload-plus-persistence
signals, and explicit incomplete coverage for binary files with unfamiliar
extensions. Source signal and path-neutral reference extraction now uses a
bounded exact-content-hash LRU, while path edges remain reconstructed for each
snapshot. Findings contain signal labels and traces but no matching source
text. Regression tests cover positive chains, benign controls, and binary
coverage; the focused malicious-content, Security Doctor, Stage A, artifact,
and workflow-isolation suites pass 72 tests after cache invalidation coverage
was added. General magic-byte analysis and dependency-slice cache reuse remain
open acceptance gaps.

## Worktree-wide validation evidence

Last full local `npm run verify`: 517 tests passed, one skipped; 88.65% statement,
77.27% branch and 90.74% line coverage. That run predates the newest Stage A
workflow split and must be repeated after the combined implementation is
complete. The focused Stage A suites now pass 42 tests across scanner, artifact and
release-isolation fixtures after adding root-level editor-task schema checks,
dynamic-target incompleteness, unsupported non-npm provenance blocking, redacted
SARIF diagnostics, mutable workflow-action rejection and permission-expansion
coverage. Full `npm run release:check`, dependency audits, signature audit and
Gitleaks passed earlier in this work session; they are not final acceptance for
the complete 37-issue scope. On 2026-11-07, `npm run typecheck` passed and the
focused upgrade workflow suite passed 17 tests, including incomplete scan,
new policy regression, dirty input, fixed advisory target, post-test lockfile
mutation, host credential isolation, unsafe package-manager configuration and
Git-hook suppression cases. The MCP stdio suite passed 4 tests; focused Stage A
scanner/artifact/isolation suites passed 42 tests; resolver suites passed 24
tests; Go/Python/Cargo/Java/PHP inventory with OSV and SBOM integration passed
38 tests. On 2026-11-07, a further focused integration run passed 77 tests
across Composer/Python/Go/Cargo/Java inventories, OSV, SBOM, PHP/Laravel
profiling, npm/pnpm/Yarn reachability and AST alias/sensitive-flow analysis;
typecheck and Biome passed for the touched paths. On 2026-11-07, the new
deps.dev TTL/LRU cache suite passed 20 tests across cache, license and package
health behavior; the new signed WASM analyzer integration passed 27 focused
tests across plugin, Doctor, scorecard and CLI paths, including import/memory
denial, secret-safe output, timeout, cancellation and artifact-path checks.
The Linux Node 24.22.1 1k/10k/50k full offline scorecard benchmark completed
with complete coverage at every size; the synthetic 50k repository run scanned
50,003 files and read 2.70 MB (16.55 s cold, 1.78 s warm). The one-million-file
release benchmark was not run. No remote push, PR, merge, issue closure, release
or publication has occurred. On 2026-11-07, the bounded cross-file TypeScript
taint graph was integrated into `AstSecurityAnalyzer`; 33 focused AST,
sensitive-data, authorization and concurrency tests passed, including local
parameter/return flow, imported/re-exported helpers, snapshot provenance,
parameterized SQL safe controls, secret-redacted findings and flow-budget
failure. `npm run typecheck` and Biome passed for the changed analyzer/tests;
full-worktree verification remains pending. The 2026-11-07 Security Doctor
integration test also confirms cross-file alias/re-export taint is active in
the shared scan path and that changing a helper invalidates cached results; 20
focused Doctor, scorecard, and command tests passed, with typecheck and Biome
green.

On 2026-11-07, the malicious-content graph gained tracked Husky hook and GitHub Actions run entrypoints, shell source edges, deterministic bounded reference traversal, and coverage reporting when file/byte/entrypoint/work budgets are exceeded. Snapshot discovery now includes tracked paths ignored by local patterns; regression coverage proves a tracked ignored disguised payload is found through the shared Security Doctor path. Six focused suites passed 41 tests; typecheck and Biome passed. At that point the AST cache conservatively invalidated project-wide after a source edit. The later per-file SCC dependency digests replace that broad invalidation: tests now verify a helper edit invalidates only its transitive importers while unrelated AST and data files remain cached. Scheduler cancellation tests also confirm late task resolution remains cancelled and is not cached. Full combined verification remains pending.

On 2026-11-07, the bounded AST taint path added `TLP-AST-009` for request-derived paths reaching imported Node filesystem APIs; named/namespace imports and local aliases are recognized while shadowed helpers are excluded. Four focused AST/SAST suites passed 34 tests, with typecheck and Biome green. The finding remains a review candidate because sound path-containment sanitizer analysis is not complete.

On 2026-11-07, the sensitive-data source model added heuristic sensitive field names (including password, token, email, phone and government-identifier keys) alongside credential-like environment values. Regression coverage verifies log/telemetry detection, redaction, and that no field names or values appear in findings. Five focused AST/SAST/Doctor suites passed 39 tests; typecheck and Biome passed. Schema-driven personal-data classifications remain incomplete.

On 2026-11-07, authorization heuristics stopped treating an unused boolean access result as a guard; boolean ownership helpers are accepted only when the denied branch exits before the lookup. Concurrency analysis now reports low-confidence CWE-400 candidates for unbounded Promise.all mapped side effects while exempting independent reads and statically capped slices. Three focused SAST suites passed 32 tests; typecheck and Biome passed.

On 2026-11-07, the BOLA heuristic now follows bounded authenticated identity aliases into ownership and tenant predicates, including shorthand object properties. Duplicate/shadowed and reassigned aliases remain ambiguous and keep the candidate visible. New positive and negative regressions passed with the focused authorization and AST suites (37 tests); typecheck, Biome and `git diff --check` passed. Cross-file policy and shared-resource semantics remain explicitly unresolved.

On 2026-11-07, the IaC analyzer now binds Kubernetes security fields to the
actual workload spec/container paths and keeps multi-document context separate,
so annotations or neighboring manifests cannot satisfy `runAsNonRoot`. Docker
container actions require an immutable SHA-256 digest, while repository actions
require a full commit SHA. The focused IaC suite passed 17 tests and typecheck
passed; full integration verification remains pending.

On 2026-11-07, Stage A now fetches GitHub's verification status for the exact
head commit and records a redacted review warning when the signature cannot be
verified; a missing, malformed, or unavailable verification record blocks
approval. Focused Stage A and workflow-order tests are pending rerun after the
scanner digest is synchronized.

On 2026-11-07, Stage B workflow-run verification was hardened against stale pull requests: it performs a bounded authenticated read of the current open PR and requires the base ref/SHA, head SHA and merge SHA to match the approved artifact. Stage A now requires GitHub’s exact-head commit-verification response SHA and rejects contradictory verified/reason pairs. Focused Stage A/artifact/release-isolation suites passed 45 tests; workflow policy, typecheck and formatting checks passed.

On 2026-11-07, `toolip sbom` gained optional DSSE/in-toto sidecar signing and `toolip sbom verify` checks the canonical SBOM subject digest, Ed25519 signature, expected key/project identity and age. Scan snapshot Git/lock/config digests are bound when available. Focused signed-evidence, SBOM, command-tree and artifact tests passed 28 tests; typecheck passed.

On 2026-11-07, GitHub App webhook deduplication moved from process memory into an owner-only, bounded local journal protected by the shared cross-process lock and atomic replacement. It hashes delivery IDs, expires records, persists installation suspend/unsuspend state, and fails ingress with 503 if durable state cannot be committed. Suspensions abort active scans and remove queued work; a pending suspension remains fail-closed if persistence fails. Focused journal and GitHub App integration suites passed 22 tests; typecheck and Biome passed.

On 2026-11-07, Python requirements source trust now propagates from parent files through bounded `-r`/`-c` includes. A custom index cannot be bypassed by placing hash-pinned identities in a child file; those packages remain resolution-unknown and are withheld from public OSV queries. Python inventory and OSV integration suites passed 40 tests.

On 2026-11-07, the AST cache changed from a whole-project source digest to deterministic per-file digests over resolved transitive imports. Strongly connected imports share a component digest; a changed helper invalidates its importer chain while unrelated source and data files remain cache hits. `security-doctor-fixtures`, AST analyzer, and sensitive-flow suites passed 33 tests; typecheck and Biome passed.

On 2026-11-07, the Batch 11 and Stage A execution-reference scanners now follow Bun, Python, Ruby, Perl, PHP, PowerShell, POSIX shell and Windows `cmd /c`/`/k` launchers to bounded `.py`, `.rb`, `.pl`, `.php`, `.ps1`, `.cmd` and `.bat` targets. Synthetic shared-analyzer and exact-Git-tree regressions cover Ruby `load` and a Windows command-to-PHP-to-disguised-payload chain. Stage A's scanner digest pin was refreshed. The shared malicious-content/Security Doctor suites passed 17 tests; Stage A and workflow-isolation suites passed 41 tests; typecheck, Biome, workflow policy, and lockfile verification passed. These are focused checks, not full-scope completion.

On 2026-11-07, real Go 1.27.3 standalone and workspace runs exposed module-flag incompatibility in workspace mode, omitted checksum fields in `go list -m -json`, Go-version pseudo-nodes, and stale MVS graph edges. The isolated resolver now selects flags by module/workspace mode, uses its freshly authenticated `go.sum`/`go.work.sum` values when JSON omits them, ignores Go/toolchain pseudo-nodes, and maps edges only to the selected MVS graph. Real public-proxy tests verified a v0.22.0 selection over a v0.16.0 requirement plus a remote workspace replacement, with no incomplete graph warnings. The production `toolip sbom --allow-go-tool-execution` command emitted the selected v0.22.0 PURL from a synthetic project. Python locked-range matching now links common PEP 440/Poetry constraints to a unique exact package record without turning the range into a version. The ecosystem suite passes 28 tests, with typecheck and Biome green; cross-platform checks and full combined validation remain pending.

On 2026-11-07, Terraform module coverage now resolves literal local source paths within the immutable snapshot and scans captured module files through the shared analyzer. Remote, dynamic, missing and escaping module sources produce explicit skipped coverage without exposing the source value or executing module code. Two regressions were added; the IaC suite passes 19 tests, with typecheck and Biome green. Full cross-platform and combined validation remain pending.

On 2026-11-07, Docker final-stage checks now use the effective last `USER` and `HEALTHCHECK` instructions. A later root switch can no longer be hidden by an earlier non-root instruction, `HEALTHCHECK NONE` is recognized as disabling the check, and unresolved final-stage user variables produce partial coverage rather than a false-safe conclusion. Two adversarial Dockerfile regressions were added; focused tests, typecheck and formatting are being rerun. Full-worktree verification remains pending.

On 2026-11-07, Python inventory now follows only explicitly declared uv workspace member patterns and exclusions from the root manifest, discovers captured members under bounded, symlink-free traversal, and joins member requirements to a unique editable lock identity plus unique compatible exact package versions. A regression verifies member-root edges and complete coverage; the ecosystem suite passes 29 tests, with typecheck and Biome green. Arbitrary undeclared Python workspace discovery and the full target matrix remain open.

On 2026-11-07, Docker final-stage checks now use the effective last `USER` and `HEALTHCHECK` instructions. A later root switch can no longer be hidden by an earlier non-root instruction, `HEALTHCHECK NONE` is recognized as disabling the check, and unresolved final-stage user variables produce partial coverage rather than a false-safe conclusion. Two adversarial Dockerfile regressions pass in the focused 11-test suite, with typecheck and Biome green. Full-worktree verification remains pending.

On 2026-11-07, Dockerfile findings stopped retaining matched instruction text. This prevents unrecognized credential formats and opaque values in `RUN` instructions from leaking through evidence; a synthetic download-and-execute fixture verifies the value is absent while preserving the file and line location. The focused Docker analyzer suite passes 12 tests and typecheck passes; full-worktree verification remains pending.

On 2026-11-07, verified WASM analyzer module bytes moved out of the public plugin object into private weak-map storage. This closes the gap where callers could mutate a verified `Uint8Array` and execute different code under the original signed digest. The plugin regression suite now asserts the execution bytes are not exposed. Focused plugin tests and typecheck remain to be rerun; no cross-platform claim is made.

On 2026-11-07, upgrade-PR cleanup now checks for any PR using a pushed branch before deleting it after a failed `gh pr create`. An ambiguous or malformed GitHub response preserves the branch rather than risking a broken PR. A local Git/bare-remote integration fixture covers confirmed-absent, existing-PR and unavailable-query outcomes; the focused upgrade suite passes 18 tests and typecheck passes. Live GitHub API behavior remains unverified.

The uv workspace glob matcher was also changed to bounded dynamic programming: with pattern length `P` and directory-path length `D`, each match is `O(P·D)` time and `O(D)` temporary space, under a 16-million-cell aggregate cap. A pathological wildcard regression completes and remains explicitly unresolved. The focused ecosystem suite now passes 30 tests, with typecheck and Biome green.

On 2026-11-07, the AST taint rules now resolve `node-serialize` `unserialize` through named/default/namespace imports, CommonJS requires, destructuring and local aliases, while honoring lexical shadowing. Tainted request payloads at that sink produce a high-confidence finding; `JSON.parse` and shadowed names are negative controls. The AST and sensitive-flow suites passed 33 tests; typecheck, Biome and `git diff --check` passed. Path-containment sanitizer proof and broader serialization APIs remain open.

On 2026-11-07, local-state reads now consume at most the configured byte limit in bounded chunks, verify that the opened and named regular file remains the same and unchanged through completion, and reject growth beyond the cap. Permission repair is performed before the timestamp baseline is recorded because POSIX `chmod` changes `ctime`; the opened inode and named path are then revalidated. History accepts only integral retention limits from 1 to 5,000, defaults to 500, and caps persisted bytes and entry count. Vault reads/writes cap the encrypted file at 64 MiB, plaintext at 47 MiB and secret records at 100,000 before commit. Focused local-state/history/vault tests pass (17 passed, 2 skipped; FIFO creation is blocked by this sandbox), as do typecheck, formatting and `git diff --check`. Authenticated history tamper-evidence and cross-platform verification remain incomplete.

The current Linux Node 24.22.1 worktree run of `npm run verify` passed: 863 tests passed and one skipped; coverage was 83.65% statements, 77.41% branches, 91.96% functions and 85.76% lines; `npm audit` found zero vulnerabilities; workflow/lockfile policy, typecheck, quality, build and packed-package verification passed. The full suite confirmed the staged `.toolipignore` regression fixture still scans staged security inputs, while explicit full scans honor `.toolipignore`; the specific four-invocation Doctor CLI coverage test now has a 20-second ceiling. This is a local verification checkpoint only, not completion of the 37-issue scope or Node 22/macOS/Windows validation.

On 2026-11-07, Terraform analysis added bounded checks for Google Cloud Storage public IAM members, Google Compute public ingress, Azure Storage accounts that permit anonymous blob-access configuration, Azure Network Security Rules, plus AWS's modern ingress-rule resource types. Safe private principals/CIDRs and Google egress are negative controls; Azure's permission-to-enable-public-blob-access remains medium severity because actual container ACLs are separate. The focused IaC suite passes 20 tests; typecheck and Biome pass. These provider patterns remain a subset, not a general HCL evaluator, and custom IaC rule packs remain outstanding.

On 2026-11-07, Yarn Berry peer-qualified locators that share one package archive now remain distinct package instances, and Yarn PnP reachability uses static, non-executing `.pnp.data.json`/`RAW_RUNTIME_STATE` parsing cross-checked against exact lock graph bindings and workspace ownership. Missing, malformed, mismatched or escaping state remains unknown; a fixture proves two workspaces map to their separate package versions and an escaping PnP package path is rejected. The result cache also gained a 64 MiB aggregate and 4 MiB per-entry serialized byte cap. The focused reachability, resolver, scheduler, snapshot and Doctor suites pass 38 tests; typecheck and Biome pass. PnP archive-content verification, full protocol/provenance fixtures and supported-platform CI remain outstanding.

On 2026-11-07, MCP SBOM calls now pass their per-request abort signal into generation. CycloneDX and SPDX component and dependency serialization yields to the event loop every 256 records and stops on cancellation, so the request timeout can interrupt large output construction after snapshot capture. New cancellation regressions pass for both SBOM formats; typecheck and Biome pass. A first default-sandbox MCP child-process run failed because the child received closed stdin; the complete subprocess suite passed in the authorized release verification below.

On 2026-11-07, `npm run release:check` completed after `npm ci --ignore-scripts`: all 870 unit/integration tests passed with one skipped; coverage was 83.70% statements, 77.53% branches, 92.01% functions and 85.82% lines; formatting, lint, typecheck, quality, workflow policy, 355-package lockfile integrity and `npm audit` (zero vulnerabilities) passed. Build, package verification, `npm pack --ignore-scripts` and packed-artifact verification passed for the unchanged `toolip@2.2.1` version. This was Linux Node 24.22.1 only. Gitleaks and registry-signature audits are still pending, as are Node 22 and Windows/macOS checks. The one-million-file benchmark remains unrun.

On 2026-11-07, Stage A's trusted-base exception matcher now includes exact dependency-artifact findings and coverage reasons, fixing a dead-end where a benign install hook could not advance even after current maintainer review. A second artifact-identity regression verifies a valid SHA-512 archive is still rejected when its embedded package name or version disagrees with the locked identity, and that scoped aliases are withheld under their real registry name. Exceptions remain tied to the exact head-tree digest and expiry, and the approval writer still requires every artifact to be inspected and the signature audit to match. The Stage A and PR-scan suites passed 52 tests; workflow-policy verification and typecheck passed. Gitleaks 8.30.1 found no leaks in the complete worktree or 151-commit history, and `npm run audit:signatures` verified 299 package signatures plus 101 attestations. PR-scan tests also verify the new line-scoped inline-review records omit a synthetic token; all 11 PR-scan tests and typecheck pass. The full release check predates this latest change and must be rerun after remaining implementation work. Linux Node 24.22.1 only; Node 22/macOS/Windows and the one-million-file release benchmark remain unverified/unrun.

The MCP workspace boundary now freezes both its canonical root list and its public boundary object; all four workspace containment/symlink tests and typecheck pass. An immediate-abort race regression verifies a queued tool operation never starts after cancellation.

The Stage A/release-isolation suites now pass 51 tests after adding exact review requirements for scanner, artifact writer/verifiers, Node/workflow verifier and CODEOWNERS changes. Mutable actions and permission expansions in changed trusted workflows continue to be analyzed instead of being skipped. `npm run verify:workflows` passes with the updated scanner digest.

On 2026-11-07, Composer lock entries using non-semver branch labels now retain their graph edges but carry unknown resolution confidence and an explicit coverage warning, so advisory analysis cannot present `dev-main` as an exact released version. A focused fixture verifies the unknown identity and preserved root edge; full verification remains pending.

On 2026-11-07, Stage A execution-chain discovery now extracts GitHub Actions block-scalar `run` commands, applies step/job/workflow default working directories, resolves exact workspace manifests selected by npm/pnpm/Yarn selectors, resolves package script paths relative to each package, and follows VS Code `folderOpen` task dependencies. Unterminated and non-scalar run commands fail closed; unknown or ambiguous workspace/task targets remain incomplete. Six real-Git-tree regressions pass, including detection through a changed block-form workflow into an unchanged workspace script, dynamic-selector incompleteness and malformed run scalars. The focused Stage A suite passes 42 tests; the updated workflow digest and typecheck pass. Full-suite checks remain pending. The standalone gate now parses complete GitHub Actions YAML with duplicate-key rejection and a bounded alias-expansion budget; its parser is bundled from the pinned `yaml` package and included in the scanner digest, so Stage A runs before any `npm ci`. A synthetic sentinel regression confirms blocked project lifecycle content is not executed. This improves #95/#96 coverage but does not complete their remaining documented heuristic, non-npm artifact-provenance, first-deployment host-side ruleset or remote workflow requirements.

On 2026-11-07, signed report and SBOM canonicalization now share a bounded serializer that preserves own `__proto__` keys, so changing such evidence after signing changes the digest. The EPSS/KEV parser now rejects impossible calendar dates, duplicate CVE records and malformed decimal scores instead of accepting whitespace as zero risk. Focused report-signature, SBOM-attestation and exploit-intelligence suites passed 20 tests; typecheck and Biome passed. These corrections improve Batch 10/#58 and Batch 13/#65 but do not complete either issue's remaining acceptance work.

On 2026-11-07, synchronous TypeScript project graph and finding analysis now runs in a killable worker for the scorecard/Doctor path, bounded by a 1 GiB old-generation cap, a 60-second default deadline, and caller cancellation; the standalone AST analyzer uses AnalyzerRunner's existing worker isolation to avoid nested workers. Worker output is checked against the exact input path set. Inline/worker findings and dependency-digest parity plus cancellation-after-start regressions pass; focused worker/AST/Doctor suites pass 31 tests, and typecheck passes. This addresses an outstanding Batch 07 cancellation gap without making the full 37-issue scope complete.

On 2026-11-07, all shared scanner contexts now freeze each file record and nested stat snapshot, the project-profile record and its mutable arrays/maps, and the summary extension map. Mutation regressions cover both snapshot-derived and direct discovery paths; the project snapshot suite passes 7 tests and typecheck passes.

On 2026-11-07, `runSecurityDoctor` now captures an immutable project snapshot for stable caller-supplied scanner contexts so the shared AST/project-symbol analysis is not silently omitted. It retains exact staged-content providers and pre-cancelled per-file accounting, and falls back to explicit incomplete reads when a discovered file changes before snapshot capture. The snapshot/provenance and staged-hook/cancellation regression suites pass 55 tests; typecheck passes. Signed evidence now uses a bounded shared canonical JSON serializer that preserves `__proto__`, rejects accessor execution and unsupported object shapes, detects array cycles and sorts integer-shaped keys deterministically. MCP capability configuration also rejects getters without invoking them. Focused evidence/MCP tests pass 29 tests, with Biome and typecheck green. Full combined verification is pending.

On 2026-11-07, all four MCP read tools now use asynchronous response serialization with explicit 1 KiB–16 MiB response limits, a 1,000,000-node and 100,000-fragment ceiling, bounded UTF-8 accumulation, and AbortSignal checks while traversing large payloads. Oversized values stop before later properties are inspected; accessor values are never invoked. The focused MCP output suite passed 12 tests before shared-host thread exhaustion; a subsequent focused retry started 12 tests but its worker aborted with `pthread_create: Resource temporarily unavailable`. TypeScript, Biome and direct oversized/accessor/cancellation smoke checks pass. Policy decision hashes now use canonical JSON so key insertion order cannot change the semantic digest; the policy regression is added but its test worker could not start under the same host limit. These changes improve #54 and #57 but leave both issues open pending full integration and required verification.

On 2026-11-07, the current lockfile passes `npm audit` with zero vulnerabilities and `npm audit signatures` with 299 verified package signatures and 101 verified attestations. Gitleaks 8.30.1 scanned the full working tree (5.70 MB) and all 155 commits (3.51 MB) with no findings. The repository-wide Prettier check could not start because Node aborted while creating a thread; this is not a formatting pass. The full test suite and release check remain incomplete.

Follow-up verification on 2026-11-07 used one CPU with bounded Node pools: `npm run typecheck` passed, and the focused reachability, MCP and policy suites passed 32 tests, including the new PnP identity checks. This supersedes the earlier pending status for those focused checks. The complete suite still fails in upgrade-PR, Git-hook, runtime-guard and multiprocess-vault cases when the shared host refuses child processes with `EAGAIN`; Vitest then reports worker teardown errors. This is an environment failure and not a complete suite pass.

Executor recovery follow-up on 2026-11-07: the worktree was rechecked at `/workspace/toolip` on `batches/07-16-combined`, ahead 19 commits, with its pre-existing modified/untracked files intact. The latest readable host census showed `pids.current=32214`, `pids.max=max`, `memory.current=3349708800` of `memory.max=34359738368`, and `MemAvailable=33536664 kB`; `ps` counted 32,101 UID-1000 zombies under PID 1 and 34 under UID 65534, so host memory pressure is not the observed cause and the zombies cannot be reaped by this process. Two live UID-1000 PID-1 orphans were verified from their full command lines as this session's `tests/helpers/local-state-worker.ts` vault-test children using `/tmp/toolip-vault-*` fixtures (PIDs 1532944 and 1532950). They received SIGTERM and are now defunct children of PID 1; no unrelated process was signalled. Despite that cleanup, sandbox launch fails at bubblewrap namespace creation and escalated launch fails in exec-server with `EAGAIN`; a single constrained Node probe logged `pthread_create: Resource temporarily unavailable` even though its trivial script exited 0, and the following typecheck could not start. `environment_status` still says `running`/`connected`, provider diagnostics return `not_found`, and no restart/recreate control is exposed. Workspace persistence is verified by the live Git status; no reset, fresh clone, config change, push, or release action occurred. Recovery remains blocked on provider-side executor/process-quota repair or a restart that reattaches this persistent workspace.

Environment diagnosis on 2026-11-07: the last successful read-only census observed `pids.current` around 32,200 with `pids.max=max`, approximately 32 GB available host memory, and roughly 32,100 zombie processes across the shared host. Their parentage/session ownership could not be verified, so none were killed. The provider still reports this executor as running/connected, while both sandboxed and escalated command creation fail with `EAGAIN`; provider network-diagnostic history is `not_found`. Pinning Node to one allowed CPU with `UV_THREADPOOL_SIZE=1` and `--v8-pool-size=1` temporarily restored typecheck and focused tests, but did not restore full-suite subprocess creation. No environment restart control is exposed in this task's tools and the executor is not in `starting` state. Preserve this worktree and do not claim the environment was repaired; retry the full checks after provider-side process cleanup or a persistent-workspace-preserving executor restart.

On 2026-11-07, Yarn PnP reachability now requires a package location to resolve to an existing directory whose canonical path remains inside the project, then verifies the bounded installed `package.json` name and version against the lock identity. Missing locations, version mismatches and symlink escapes stay unknown; zip-backed locations are explicitly unknown until their contents are verified. The PnP fixture now creates exact unplugged package directories and adds version-mismatch and escaping-symlink regressions. Affected-file Prettier and single-thread Biome lint checks pass; Node thread creation failed before the updated typecheck or PnP test could start, so those results are pending.

Recovery retry on 2026-11-07: the provider still reports `running`/`connected`. A fresh sandboxed `/bin/true` again failed before execution with `failed to fork sandboxed command: Resource temporarily unavailable`. A fresh escalated command initially emitted repeated shell `fork: retry` errors, then succeeded; it confirmed `/workspace/toolip`, branch `batches/07-16-combined`, and HEAD `52433ec`. This intermittent launch is not normal executor recovery. No restart/reattach control is available in the exposed tools, so the existing persistent worktree must remain in place pending provider-side recovery.

Final recovery verification on 2026-11-07 from the clean base checkout: `npm ci --ignore-scripts`, `npm run verify`, and `npm run release:check` all passed on Linux Node 24.22.1. The full suite passed 900 tests with one skipped; coverage was 83.83% statements, 77.82% branches, 92.38% functions and 85.94% lines. Workflow and lockfile policy, build, package checks and isolated packed-artifact verification passed for the unchanged `toolip@2.2.1`; no publication occurred. `npm audit` found zero vulnerabilities; `npm audit signatures` verified 299 package signatures and 101 attestations. Gitleaks 8.30.1 reported zero findings in Git history and staged content; actionlint 1.7.12 and `git diff --check` passed. This supersedes the earlier environment-failure notes for this recovery run. All 37 implementation issues remain **partial**. Stage A's first-deployment bootstrap still requires an independently trusted initial gate or administrator-reviewed bootstrap, then an enforced ruleset and observed checks on the exact PR head. Node 22, macOS and Windows verification and the one-million-file benchmark remain outstanding; the 50k benchmark is not release verification.

On 2026-11-07, Batch 07/#56 bounded DAG concurrency to 1–32 tasks and added invalid-value and above-cap regressions. The focused scheduler suite passed 11 tests and typecheck passed. This narrow correction does not close #56; cold/warm production parity, full cache invalidation review, and cross-platform benchmark evidence remain acceptance items.

On 2026-11-07, Batch 07/#57 policy evaluation now rejects an organization-policy path resolving inside the scanned project before loading it, including when the trust flag is supplied. The dedicated CLI regression and typecheck pass. This preserves repository policy as untrusted; central profile provisioning, signed organization profiles and full CI contract coverage remain incomplete.

On 2026-11-07, the #96 first-deployment guidance was tightened: an administrator-reviewed manual merge is not an acceptable substitute for the required trusted pre-execution gate. The combined PR must remain unmergeable until an independently administered required check or a separately reviewed bootstrap has placed Stage A and all Stage B consumers and trusted verifiers on `main`, and the exact PR commits receive verified Stage A and Stage B results. This is a host-side dependency that this combined PR cannot satisfy by adding its own workflow; no remote bootstrap or required-check configuration has been performed.

On 2026-11-07, the shared `mapConcurrent` primitive and `AnalyzerRunner` now reject non-integer, non-positive and above-32 worker counts instead of flooring, defaulting or fanning out to every item. `AnalyzerRunner` also validates deadlines (1–600,000 ms), grace periods (0–10,000 ms) and worker heaps (16–1,024 MiB). Focused scheduler and runner tests pass; broader concurrency API and static analysis acceptance for #89 remain partial.

On 2026-11-07, the GitHub App webhook HTTP server now caps unauthenticated connections at 128, header parsing at 100 fields, header wait at 10 seconds and complete request receipt at 30 seconds, in addition to its signed-body byte limit. The webhook suites pass. This narrows connection-exhaustion exposure but does not replace reverse-proxy rate limits, durable deployment monitoring, or live GitHub App permission verification for #84.

On 2026-11-07, trusted PEM key loading now reads through a non-following file handle with a hard 16 KiB read cap and verifies file identity, size and timestamps before and after reading, closing a size-growth race between `lstat` and `readFile`. The secure-key-file suite passes; key rotation and external plugin signer governance remain incomplete for #66.

On 2026-11-07, CI, PR Quality and CodeQL now run an explicit failing verifier job for every completed Stage A run whose conclusion is not `success`; previously, the verifier and dependent required jobs could all be skipped, which GitHub treats as successful checks. Workflow-policy and release-isolation regressions require this fail-closed path. This local hardening still needs to be introduced on the protected base and observed in a remote run before the host can rely on it for #96.

On 2026-11-07, scan-budget construction now rejects non-integer or out-of-range whole-scan deadlines, per-request timeouts and provider concurrency above 32 rather than silently clamping invalid configuration. `withBudget` also validates caller-supplied budget objects, limits retries to 0–5 and retry delays to 60 seconds, and rejects invalid jitter sources. Broader provider behavior and concurrency review for #48/#89 remain open.

On 2026-11-07, Stage A now rescans `edited` PR events, and Stage B's authenticated current-PR check recomputes required complexity-disclosure evidence from the live PR body. A delayed approval artifact can no longer preserve stale `complexityEvidence: true` after the author removes the analysis text without changing commits. Remote workflow behavior and initial bootstrap remain outstanding for #96.

On 2026-11-07, upgrade-PR input reads now reject symlinks and use bounded, identity-checked file handles for the target manifest, package-manager configuration and post-test manifest/lockfile hashes. Oversized-manifest and external `.npmrc` symlink regressions prove package tools are not invoked on those invalid inputs. The upgrade-PR suite and full package-manager matrix still require final rerun for #28/#85.

Combined local verification on Linux Node 24.22.1 passed before the final retry-policy validation was added: `npm run verify` and `npm run release:check` each passed 908 tests with one skipped; coverage was 83.92% statements, 78.18% branches, 92.38% functions and 86.02% lines. The release check built and verified the isolated packed artifact for the unchanged `toolip@2.2.1`; its generated tarball was removed afterward and nothing was published. `npm audit` reported zero vulnerabilities; `npm audit signatures` verified 299 signatures and 101 attestations; checksum-verified Gitleaks 8.30.1 found no leaks in the worktree or 100-commit history; actionlint 1.7.12, workflow policy and `git diff --check` passed. After the retry-policy extension, 34 focused scan-budget/Deps.dev tests and typecheck passed; full verification must be rerun on the final snapshot before pushing. These local results do not establish the unrun Node 22/macOS/Windows matrix, remote GitHub Actions/bootstrap behavior, external acceptance reviews or the one-million-file benchmark. All 37 issues remain partial.

Verification checkpoint before the Node 22 worker-loader and package-manager YAML parser fixes: Linux Node 24.22.1 `npm ci --ignore-scripts`, `npm run verify`, and `npm run release:check` completed successfully. The full suite passed 911 tests with one skipped; coverage was 84.19% statements, 78.50% branches, 92.42% functions and 86.28% lines. Build, package checks and isolated packed-artifact verification passed for the unchanged `toolip@2.2.1`; the local tarball was removed and nothing was published. `npm audit` found zero vulnerabilities; `npm audit signatures` verified 299 package signatures and 101 attestations. Gitleaks 8.30.1 reported no findings in the 5.92 MB worktree or 100-commit history; actionlint 1.7.12, seven-workflow policy, 355-package lockfile verification and whitespace checks passed. The 1k/10k/50k Linux benchmark completed with complete scorecard coverage at each size; at 50k it scanned 50,003 files, read 2.70 MB, made zero provider requests, and took 18.56 s cold / 6.74 s warm. The offline snapshot soak passed 40 iterations (p50 1.01 s, p95 1.12 s, peak RSS 606 MB) with complete analysis and coverage. These are local results only; no macOS or Windows run, one-million-file benchmark, GitHub CI, Stage A bootstrap, CodeRabbit or external review has been completed. All 37 implementation issues remain partial.

On 2026-11-07, the AST project-analysis worker now explicitly registers the `tsx` ESM resolver inside source-mode worker threads before importing TypeScript worker code. Without this, Node 22 failed to remap emitted `.js` import specifiers to their `.ts` sources, causing AST analysis to fail closed and cascading into coverage, cache and Security Doctor regressions. The worker, AST, snapshot, coverage, and Doctor regression suites pass on Node 22.23.4 (79 focused tests), and the full Node 22.23.4 verification passed 911 tests with one skipped at 84.19% statement coverage. Node 24.22.1 full verification and release check also passed after the worker fix; this version-specific correction does not complete the full issue scope.

On 2026-11-07, automated upgrade validation now parses pnpm and Yarn YAML configuration with duplicate-key rejection and bounded alias expansion before checking hook, plugin, and registry keys. Quoted `pnpmfile`/`plugins` keys and duplicate malformed Yarn settings are rejected before package-manager execution. The focused upgrade-PR suite passed 22 tests, with typecheck and Biome green. Final full verification is being rerun after this change; #28/#85 remain partial pending provider and rollback acceptance.

Final verification after the worker-loader and package-manager YAML fixes: Linux Node 22.23.4 and 24.22.1 each passed `npm run verify` with 913 tests passed and one skipped; coverage was 84.50% statements, 78.89% branches, 92.26% functions and 86.71% lines. Node 22.23.4 also passed the final build and package checks. Node 24.22.1 passed `npm run release:check`, including `npm ci --ignore-scripts`, complete verification and isolated packed-artifact verification for unchanged `toolip@2.2.1`; the temporary tarball was removed and nothing was published. Runtime and full dependency audits reported zero vulnerabilities; registry signature audit verified 299 package signatures and 101 attestations. Final Gitleaks scans found no leaks in the 5.84 MB worktree or 100-commit history; actionlint, seven-workflow policy, 355-package lockfile policy and `git diff --check` passed. The post-worker-fix 1k/10k/50k benchmark completed with complete coverage; its 50k full scorecard scanned 50,003 files, read 2.70 MB, made zero provider requests, and took 18.69 s cold / 6.93 s warm. These results are local only and do not establish macOS/Windows CI, GitHub workflow execution or branch rules, Stage A bootstrap, CodeRabbit review, independent review, all issue acceptance, or release readiness. All 37 issues remain partial.

On 2026-11-08, #40/#86 dependency-tree summary traversal now marks vertices reachable when enqueuing them, bounding its live queue to O(V) additional entries on high-fan-in graphs instead of retaining duplicate queue entries up to O(E). A deterministic regression exercises 256 direct vertices, 512 shared vertices and 131,072 edges, asserting each of 768 reachable vertices is enqueued once and peak queue occupancy stays within that vertex bound. The four dependency-tree tests, typecheck, Prettier and Biome checks pass. This closes one identified graph-space inefficiency; the retrospective codebase-wide #40/#86 audit, required performance campaigns and remaining acceptance stay open.

On 2026-11-08, ecosystem inventory workspace joins for Python, Cargo and Composer now use prebuilt identity/name indexes instead of rescanning all package records or prior lock entries per workspace; Cargo file membership also uses a set. Resolver marker contexts are parsed once per package and marker lookup is indexed. Go import and vendor ownership use component tries, and Cargo workspace glob matching uses bounded dynamic programming with an explicit incomplete result on work-budget exhaustion. The ecosystem inventory and dependency-tree suites pass 36 tests with typecheck and affected-file lint/format checks. Dense version-range candidate scans, Cargo declaration joins, broader ecosystem scaling and the complete #40 audit remain open.

Recovery synchronization verification on 2026-11-08 after formatting all changed files: Linux Node 22.23.4 and 24.22.1 each passed `npm ci --ignore-scripts` and `npm run verify`; each full suite passed 915 tests with one skipped, and coverage was 84.50% statements, 78.89% branches, 92.26% functions and 86.71% lines. Both runs passed typecheck, compiler-backed quality, Biome, Prettier, workflow/lockfile policy, dependency audit, build and built-package verification. Node 24.22.1 also passed `npm run release:check`, including an isolated packed install and CLI smoke verification for the unchanged published baseline `toolip@2.2.1`; no package was published. Runtime and full dependency audits found zero vulnerabilities; `npm audit signatures` verified 299 registry signatures and 101 attestations. Gitleaks 8.30.1 found no leaks in the 5.89 MB worktree or 101-commit history; actionlint 1.7.12, `npm run format:changed`, and `git diff --check` passed. These local checks do not establish macOS/Windows behavior, CodeQL or other remote CI results, GitHub Stage A bootstrap/branch rules, CodeRabbit or independent review, or issue acceptance. The 1k/10k/50k measurements predate these ecosystem indexing changes and are not release qualification. All 37 issues remain partial.

Local verification on 2026-11-08 at source commit `41a3a9319b19bfb2c2290bafd1bb9fab794ddcd0` (with only benchmark/audit documentation changes afterward) was rerun after the resolver candidate-work budgets. On Linux, Node 22.23.4 and Node 24.22.1 each passed `npm ci --ignore-scripts` and `npm run verify`: the full unit run had 917 passed and 1 skipped; coverage had 915 passed and 1 skipped, at 84.50% statements, 78.89% branches, 92.26% functions and 86.71% lines. Both completed typecheck, compiler-backed quality, Biome, Prettier, workflow policy, 355-package lockfile verification, full dependency audit (zero vulnerabilities), clean build and built-package verification. Node 24.22.1 also passed `npm run release:check`, including repeat verification, packed isolated installation and CLI smoke test for the unchanged `toolip@2.2.1`; the temporary tarball was removed and nothing was published. `npm audit signatures` verified 299 package signatures and 101 attestations; production audit found zero vulnerabilities. Gitleaks 8.30.1 found no leaks in the 5.92 MB worktree or 103 commits, and actionlint 1.7.12 passed all workflow files. `npm run format:changed` passed for 215 changed files and `git diff --check` passed. The new isolated synthetic benchmark is recorded in `docs/BENCHMARKS.md` and its JSONL artifact; it reports complete 50k fixture coverage and zero provider requests but a 1,394 MiB warm process RSS peak, which remains an open memory review item. These are Linux local results only. macOS/Windows, remote GitHub checks and Stage A bootstrap, CodeQL, CodeRabbit, independent review and all issue acceptance remain outstanding. **All 37 issues remain Partial.**

On 2026-11-08, the AST TypeScript compiler host's directory lookup was changed from scanning all `L` known directories per resolver query (`O(L × Q)`) to building a parent-to-child index in expected `O(L)` time/space and returning indexed children. A 512-directory import fixture verifies cross-file resolution and importer digest invalidation. The added isolated Node 24.22.1 fixture measured indexed build/query work at 1.36 ms, 10.84 ms and 27.71 ms for 1k, 10k and 50k directories (1,002, 10,002 and 50,002 index visits). The prior scan reference took 936.55 ms / 1,003,002 candidate visits at 1k and 92.33 s / 100,030,002 visits at 10k; the 50k quadratic reference was skipped. Evidence is in `docs/benchmarks/toolip-v3.2.1-ast-directory-index-linux-node24.jsonl`; its candidate source diff SHA-256 is documented in `docs/BENCHMARKS.md`. Typecheck, Biome lint, `format:changed`, and the AST worker, AST security and sensitive-flow suites passed (36 tests). This does not resolve the observed 1,394 MiB 50k scorecard RSS peak or complete #40/#86; all 37 issues remain Partial.

On 2026-11-08, the AST import-closure digest pass replaced recursive Tarjan traversal with iterative DFS frames. A 20,000-vertex chain regression records exactly 20,000 vertex visits, 19,999 edge visits and a 20,000-frame maximum; a cycle fixture confirms digest determinism under reordered inputs. AST scope construction now rejects nesting deeper than 512 nodes and projects above one million AST nodes, so recursive follow-up visitors fail closed before exhausting the call stack or retaining unbounded scope state. A 600-level nested-source regression verifies the explicit incomplete error, and the existing 500-level taint-work-budget regression remains passing. After these changes, the AST worker, AST security, sensitive-flow and snapshot suites passed 46 tests; typecheck, Biome lint, Prettier, `format:changed` (215 files) and `git diff --check` also passed. Full dual-Node verification has not yet been rerun after the directory-index, SCC and AST budget changes; earlier full results apply to the prior source snapshot only. All 37 issues remain Partial.

The refreshed 2026-11-08 isolated 1k/10k/50k benchmark ran after the directory-index, iterative SCC and AST-depth/node-budget changes. It produced 36 JSONL rows, with complete scorecard coverage and zero provider requests at all sizes. At 50k it scanned 50,003 files, read 2.70 MB, and took 19.95 s cold / 7.07 s warm; sampled warm peaks were 299 MiB heap / 1,188 MiB RSS. This is about 149 MiB below the prior isolated sample but remains a material memory item and one-machine synthetic data, not release qualification. The explicit AST directory index fixture and skip-capped legacy baseline are included in the JSONL. Full dual-Node/release verification still needs rerun on this current source tree. All 37 issues remain Partial.

Final local verification on 2026-11-08 after the AST directory index, iterative SCC traversal and depth/node guards: Linux Node 22.23.4 passed `npm ci --ignore-scripts` and `npm run verify`; Node 24.22.1 passed `npm run release:check` (which repeats the locked install and complete verification). Each unit run passed 921 tests with one skipped; each coverage run passed 919 tests with one skipped at 84.50% statements, 78.89% branches, 92.26% functions and 86.71% lines. Both passed TypeScript typecheck, compiler-backed quality, Biome, repository Prettier, seven-workflow policy, 355-package lockfile verification, full dependency audit (zero findings), clean build and built-package verification. Node 24 also passed isolated packed installation and CLI smoke checks for the unchanged `toolip@2.2.1`; its temporary tarball was deleted, and nothing was published. Final `npm audit signatures` verified 299 signatures and 101 attestations; production audit found zero vulnerabilities. Gitleaks 8.30.1 found no leaks in the 5.97 MB worktree or 103-commit history, actionlint 1.7.12 passed, and `npm run format:changed` passed on 215 changed files. All results are local Linux evidence only. macOS/Windows, remote CI and CodeQL, CodeRabbit/independent review, Stage A host bootstrap and branch rules, and external acceptance remain outstanding. The 50k benchmark is synthetic, shows 1,188 MiB RSS, and is not release verification. **All 37 issues remain Partial.**

On 2026-11-08, the full-project AST pass was added to the existing bounded analysis cache. Its key covers the canonical project root and a streaming digest of sorted eligible source paths and content hashes. Results are stored in 16-path chunks under the existing 64 MiB aggregate / 4 MiB entry limits; reuse requires every chunk and its exact path list to validate, otherwise the AST worker reruns. An adversarial small-entry-budget regression confirms an uncacheable chunk is not treated as a hit and findings remain identical. Snapshot/scorecard/AST focused suites passed 25 tests; TypeScript typecheck and targeted Biome checks passed. The isolated 50k synthetic scorecard reported complete coverage and zero provider calls, cold 18.87 s / warm 2.39 s; warm had 3,125/3,125 AST chunk hits. One warm sample measured 1,116 MiB RSS and 423 MiB heap against the preceding sample's 1,188 MiB RSS and 299 MiB heap; a repeat measured 1,143 MiB RSS and 440 MiB heap. This avoids warm AST reconstruction but the memory reduction is variable and heap retention increases; cold worker RSS remains above 1 GiB. Evidence: `docs/benchmarks/toolip-v3.2.1-ast-cache-memory-50k-linux-node24.jsonl`, `docs/BENCHMARKS.md`, `docs/COMPLEXITY-AUDIT.md`. This is a local partial improvement only, not complete #40/#56/#86 acceptance. All 37 issues remain Partial.

Final local verification after the AST cache change on Linux: Node 22.23.4 passed `npm ci --ignore-scripts` and `npm run verify`; Node 24.22.1 passed `npm run release:check`. Both full unit runs passed 922 tests with one skipped; both coverage runs passed 920 with one skipped at 84.81% statements, 79.13% branches, 92.44% functions and 86.98% lines. Typecheck, compiler-backed quality, Biome lint, Prettier, workflow policy (7 workflows), 355-package lockfile check, full dependency audit (zero findings), build and package checks passed. Node 24's packed install/CLI smoke passed for unchanged `toolip@2.2.1`; the generated tarball was removed and nothing was published. `npm audit signatures` verified 299 signatures and 101 attestations. Gitleaks 8.30.1 found no leaks in the 6.0 MB worktree or 104 commits; actionlint 1.7.12 and `git diff --check` passed. `npm run format:changed` passed for 215 files. A refreshed isolated 36-row 1k/10k/50k benchmark reported complete coverage and zero provider requests; 50k cold/warm took 19.40/2.17 s, with 1,099/1,117 MiB sampled RSS and 3,125/3,125 warm AST chunk hits. Repeat memory samples varied from 1,116 to 1,143 MiB RSS. Artifacts and discussion are in `docs/benchmarks/toolip-v3.2.1-isolated-ast-cache-2026-11-08-linux-node24.jsonl`, `docs/BENCHMARKS.md` and `docs/COMPLEXITY-AUDIT.md`. This is Linux local verification and synthetic performance evidence only; macOS/Windows, remote required CI, protected Stage A bootstrap, CodeQL, CodeRabbit, independent review and the remaining issue acceptance criteria are not satisfied. **All 37 issues remain Partial.**

Follow-up to the 2026-11-08 audit of #56 and #82, after source commit `cc7029e`: AST cache reuse now requires exactly one ordered, unique, lower-case SHA-256 dependency digest for every expected source path; truncated, duplicate-path and malformed-digest chunks fall back to worker analysis. Added corruption, eviction and output-equivalence regressions. Maven dependency-tree parsing now accepts only the standard five-field or classifier six-field coordinate forms, validates scope and recognized annotations, preserves optional/development scope, and derives nesting from validated three-column tree indentation (including space-only branches); malformed layouts/coordinates and missing parents produce incomplete inventory warnings instead of fabricated edges. Maven instance path identity now includes package type and classifier at every depth. Added classifier/scope/nesting, malformed-input, exact PURL/SBOM and OSV regressions. Focused verification on Linux Node 24.22.1: TypeScript typecheck and 77 tests across ecosystem-inventory, SBOM, OSV and project-snapshot suites passed. This evidence covers only these focused paths; complete #56/#82 acceptance, captured real Maven exports, broader Java/BOM/Gradle behavior, cross-platform verification, full final dual-Node verification, remote reviews and all issue acceptance remain open. All 37 issues remain Partial.

Benchmark documentation follow-up for #86: added `docs/BENCHMARK-METHODOLOGY.md` with repeat/variance, environment, clean/dirty provenance and phase-boundary rules, and `docs/BENCHMARK-FIXTURES.md` cataloguing the existing scale, graph, secret-location, AST index/cache and deep-graph fixtures. Historical working-tree benchmark labels and data were preserved. Repeated p50/p95 runs, independent file/byte/graph dimensions, concurrency memory and cross-platform runs remain outstanding; the new documentation does not complete #40/#56/#86.

Local verification of the full source tree at `5b4cc7e8b15572b8c014cf8920b2dea208c61d42` on Linux: Node 22.23.4 `npm run verify` passed (927 unit tests passed, 1 skipped; coverage run 925 passed, 1 skipped; 84.86% statements, 79.23% branches, 92.46% functions, 87.04% lines). Node 24.22.1 passed `npm ci --ignore-scripts`, `npm run verify` and `npm run release:check`; the release check repeated the same full suite/coverage and passed the isolated packed-artifact install/CLI verification for unchanged `toolip@2.2.1`; its temporary tarball was removed and no publication occurred. Typecheck, compiler-backed quality, Biome, Prettier, workflow policy (7 workflows), lockfile integrity (355 packages), full dependency audit (zero findings), build and package verification passed on both Node majors. Registry audit verified 299 package signatures and 101 attestations; production audit reported zero vulnerabilities. Gitleaks 8.30.1 found no leaks in the 6.04 MB worktree, 105 commits or current diff. `npm run format:changed` passed for 215 changed files. Focused parser/cache regression set: 77 tests passed. The exact-commit 36-row 1k/10k/50k benchmark rerun records complete offline scorecards and zero provider calls at all sizes; the 50k cold/warm pass took 20.19 s / 2.26 s with sampled RSS 1,110 / 1,133 MiB and 3,125/3,125 warm AST chunk hits. Its one-sample synthetic evidence is in `docs/benchmarks/toolip-v3.2.1-post-audit-5b4cc7e-linux-node24.jsonl` and is not a memory guarantee or release qualification. All evidence is local Linux only. macOS/Windows CI, live Stage A bootstrap and ruleset enforcement, GitHub Actions/CodeQL results, CodeRabbit and independent review, real Maven export compatibility and all issue-specific external acceptance remain outstanding. **All 37 issues remain Partial.**

AST cache invalidation follow-up on 2026-11-08: independent-file edits now retain unrelated AST chunks, while changed imports invalidate the full weak component and its importers; malformed/truncated/duplicated cache fingerprints and dependency digests are rejected. Planning worker parity, cancellation, single-script project-checker behavior, findings equivalence and cache eviction/budget regressions are included. Linux Node 24.22.1 1k/10k/50k synthetic incremental measurements reused 62/63, 624/625 and 3,124/3,125 AST chunks; at 50k, cold/warm/incremental took 20.51/4.52/4.57 s and the incremental process peak was 1,210 MiB RSS. Two concurrent 50k scorecards completed in 11.73 s at 1,366 MiB RSS. New raw rows and limits are documented in `docs/BENCHMARKS.md` and `docs/COMPLEXITY-AUDIT.md`; these are single Linux fixture runs, not release qualification or a memory bound. Final local checks for this checkpoint: Node 22.23.4 `npm ci --ignore-scripts` and `npm run verify` passed; Node 24.22.1 `npm run release:check` passed, including its clean install, repeated full verification and packed-artifact install/CLI checks. Both unit runs passed 936 tests with one skipped; coverage runs passed 934 with one skipped at 85% statements, 79.21% branches, 92.64% functions and 87.09% lines. Workflow policy (7 workflows), lockfile integrity (355 packages), full dependency audit (zero vulnerabilities), typecheck, compiler quality, lint, formatting, build and package checks passed. `npm audit signatures` verified 299 signatures and 101 attestations; Gitleaks 8.30.1 found no leaks in the 6.17 MB worktree or 108 commits. Linux local evidence only; all 37 issues remain Partial, and the outstanding cross-platform, remote CI/CodeQL, Stage A bootstrap/ruleset, review and issue-specific acceptance criteria are still open.

Performance follow-up for #40/#86 on 2026-11-08: callers without an analysis cache now skip the AST cache-planning worker and analyze the full source set in one bounded worker, eliminating a redundant source transfer on the default uncached path. The synthetic no-cache scorecard benchmark mode records complete 1k/10k/50k Linux Node 24.22.1 runs at 1.03/4.12/17.29 s and 356/584/836 MiB process RSS. This is a one-shot workload sample; the cache-enabled cold runs use a different path and are not a direct before/after comparison. Raw results are in `docs/benchmarks/toolip-v3.2.1-no-cache-scorecard-2026-11-08-linux-node24.jsonl`. Memory, concurrency, broad complexity and p50/p95 acceptance remain open; #40, #56 and #86, like all 37 issues, remain Partial.

Final verification after the uncached AST worker-path change: Linux Node 22.23.4 `npm run verify` passed 936 tests with 1 skipped; coverage passed 934 with 1 skipped at 85.03% statements, 79.24% branches, 92.64% functions and 87.12% lines. Linux Node 24.22.1 `npm run release:check` passed its clean install, full verify/coverage, build/package checks and packed-artifact install/CLI validation for unchanged `toolip@2.2.1`; no artifact was published. Both full checks passed the 7-workflow policy, 355-package lockfile check, and dependency audit with zero vulnerabilities. These are local Linux results; remote CI, CodeQL, Stage A bootstrap/ruleset enforcement, supported-platform evidence and independent review remain open. All 37 issues remain Partial.

Issue #95/#96 editor-task correction on 2026-11-08: both the repository malicious-content analyzer and trusted Stage A scanner now recognize VS Code's actual `task.runOptions.runOn: "folderOpen"` field. The analyzer and gate validate malformed/unsupported run triggers as incomplete or blocked, and Stage A's trusted scanner digest pin was updated to the exact new scanner bytes. Positive chain, benign, dynamic-target and malformed-schema regressions now use the real VS Code shape. A second synthetic regression traces an encoded `eslint.config.js` loader to an unchanged extensionless outbound target in both the repository analyzer and Stage A, without executing the fixture. Focused malicious-content, Security Doctor and Stage A gate suites passed 70 tests; workflow policy verifies the digest against the scanner. This closes these specific parser/fixture gaps only; issue #95/#96 and all 37 issues remain Partial.

Cache-enabled cold AST follow-up for #40/#56/#86 (2026-11-08): when no AST cache chunks exist, the analysis worker now returns findings, weak-component digests and dependency digests together. The first cache-enabled scan therefore skips its separate full-source planning worker and seeds the same path-stable cache chunks from that result. Existing warm/partial cache planning, dependency-aware invalidation and corrupt-entry rejection remain in place. Worker/inline digest parity and full snapshot cache behavior are covered by regressions. A single isolated Linux Node 24.22.1 50k-file sample measured 18.29 s / 899 MiB sampled RSS cold, 4.41 s / 1,047 MiB warm, and 4.54 s / 1,260 MiB incremental; all 50,003 files had complete coverage and the independent edit retained 3,124/3,125 AST chunks. This is not a repeated-run improvement claim or memory bound. Node 22.23.4 `npm run verify` passed 938 tests with 1 skipped; coverage passed 936 with 1 skipped at 85.39% statements, 79.72% branches, 92.69% functions and 87.50% lines. Node 24.22.1 `npm run release:check` passed its clean install, repeated verification, build and packed-artifact install/CLI check. `npm ci --ignore-scripts`, Stage A gate/artifact tests (50), registry signature verification (299 signatures, 101 attestations), Gitleaks worktree/diff scans, and zero-vulnerability dependency audit also passed. Peak memory, concurrent scans, full complexity census and repeated/cross-platform benchmarks remain open. All 37 issues remain Partial.

Issue #95 staged-blob follow-up: `tests/git/staged-blobs.test.ts` now also verifies that a staged encoded `eslint.config.js` change is traced to an unchanged extensionless payload, and that a staged `runOptions.runOn: "folderOpen"` task is traced through unchanged disguised files. In each case the worktree entrypoint is restored to safe content, demonstrating that analysis uses the staged entrypoint and the index versions of reachable targets. Findings redact the simulated URL and credential variable. The combined malicious-content, Security Doctor, staged-blob and Stage A suites pass 96 tests. This adds two tested boundary shapes only; broader #95 content/toolchain coverage and measured false-positive/negative rates remain outstanding. All 37 issues remain Partial.

#86 measurement follow-up: a cold-only cache-enabled benchmark mode isolates one full 50k scan per process. Five Linux Node 24.22.1 repeats all completed with full coverage; median wall time was 18.85 s and median sampled RSS 869 MiB (ranges 18.06–19.07 s and 861–899 MiB). The raw rows are in `docs/benchmarks/toolip-v3.2.1-ast-cold-repeat-2026-11-08-linux-node24.jsonl`. This provides only a five-sample within-host median/range, not p95, a bound or causal comparison. One earlier memory-instrumented run returned incomplete coverage because the planner client rejected its optional `memory` message as a plan; this sampler-only issue is fixed and covered by a focused regression.

Follow-up investigation found the incomplete result was specific to the optional AST memory sampler: the planner worker emitted a `memory` message that its client incorrectly treated as a plan, while the analysis client already accepted those messages. The plan client now handles the sampler message, reports plan-stage memory before the result, and has a regression with the opt-in sampler enabled. The full instrumented 50k cold/warm/incremental run then completed. Warm cache handling also reuses the findings map on all-hit scans and avoids a validated-but-unused dependency digest map. Five complete cache-cycle samples measured medians 18.09 s / 866 MiB cold, 4.35 s / 1,006 MiB warm, and 4.65 s / 1,199 MiB incremental; all had complete coverage and the independent edit reused 3,124/3,125 AST chunks. These ranges overlap old single-run points and do not prove causal speedup or a bound. Raw data: `docs/benchmarks/toolip-v3.2.1-ast-cache-cycle-repeat-2026-11-08-linux-node24.jsonl`. The broader #40/#56/#86 work remains partial.

Final local verification after the AST sampler and cache-map corrections: Linux Node 22.23.4 `npm run verify` and Node 24.22.1 `npm run release:check` both passed. Each full suite passed 941 tests with 1 skipped; coverage passed 939 with 1 skipped at 84.20% statements, 78.33% branches, 92.41% functions and 86.32% lines. Build and built-package checks passed; Node 24 also verified isolated packed install and CLI operation for unchanged `toolip@2.2.1`. Explicit `npm ci --ignore-scripts`, `npm audit signatures` (299 signatures, 101 attestations), zero-vulnerability dependency audit, seven-workflow policy, 355-package lockfile checks, formatting, lint and Gitleaks staged/worktree/history scans passed. No package was published. This does not establish remote GitHub CI/CodeQL, macOS/Windows behavior, Stage A bootstrap/ruleset enforcement or independent review. All 37 issues remain Partial.

pnpm alias correction for #64 (2026-11-08): scoped `npm:` importer aliases now resolve the exact target package locator and retain the alias name/requirement on the root edge; a lockfile regression covers `alias -> @scope/real@2.4.1`. Resolver, inventory, dependency-scan, reachability and SBOM suites passed 42 tests. On Linux Node 24.22.1, `npm run verify` and `npm run release:check` passed on this exact change: both full unit runs passed 942 tests with 1 skipped, both coverage runs passed 940 with 1 skipped at 84.20% statements, 78.33% branches, 92.41% functions and 86.32% lines; build and packed-artifact verification passed for unchanged `toolip@2.2.1`. `npm audit` found zero vulnerabilities; `npm audit signatures` verified 299 signatures and 101 attestations; Gitleaks 8.30.1 worktree scan found no leaks. The alias/protocol matrix and all other #64 acceptance remain incomplete; all 37 issues remain Partial. No benchmark was rerun for this resolver change.

pnpm snapshot correction for #64 (2026-11-08): inspection of a lockfile generated with pnpm 12.18.0 found that v9 package metadata is shared under peerless `packages` locators while installed peer-qualified variants and their dependency edges live under `snapshots`. The resolver now retains each snapshot locator as a distinct package instance, joins metadata using indexed exact/suffix/name-version keys, and takes dependencies from that snapshot. Peer declarations remain metadata; resolved peer bindings come from the snapshot graph. A generated-shape fixture checks separate React 18/19 `react-dom` identities, workspace owner edges and their scheduler edges. Malformed package/snapshot records fail closed, and an empty pnpm v9 snapshots map cannot promote unreferenced package metadata. Five focused resolver, inventory, dependency-scan, reachability and SBOM suites pass 45 tests; TypeScript typecheck passes. This is focused Linux evidence, not the full package-manager matrix; #64 and all 37 issues remain Partial. No benchmark was repeated.

Final Linux Node 24.22.1 verification for the combined pnpm alias/snapshot corrections: `npm run verify` passed 945 tests with 1 skipped; coverage passed 943 with 1 skipped at 84.20% statements, 78.33% branches, 92.41% functions and 86.32% lines. `npm run release:check` passed on the same tree after clean `npm ci --ignore-scripts`, repeating verify and coverage and validating the packed `toolip@2.2.1` artifact; nothing was published. Formatting, workflow policy (7 workflows), lockfile integrity (355 packages), TypeScript/type quality, build/package checks, and zero-vulnerability dependency audit passed. `npm audit signatures` verified 299 signatures and 101 attestations; Gitleaks 8.30.1 found no worktree leaks. This is Linux-only evidence; remote CI/CodeQL, macOS/Windows, Stage A bootstrap/ruleset enforcement and independent review remain open. All 37 issues remain Partial.

GitHub App timeout correction for #84 (2026-11-08): the scan scheduler previously only signaled cancellation and waited indefinitely for a scanner promise that ignored the signal, holding a concurrency slot and blocking queued scans. It now races scan completion against abort and returns an incomplete fallback so timeout/suspension/shutdown settles the queue task; the callback still receives the signal for cooperative cleanup. An adversarial never-settling scan regression confirms timeout reporting and that the next queued delivery starts. Webhook and delivery-journal focused suites pass 16 tests. Issue #84 remains Partial pending real adapter behavior, reverse-proxy deployment limits, live App permission verification, cross-platform checks and independent review.

Combined pnpm and GitHub App checkpoint verification (Linux Node 24.22.1): `npm run verify` passed 946 tests with 1 skipped; coverage passed 944 with 1 skipped at 84.20% statements, 78.33% branches, 92.41% functions and 86.32% lines. `npm run release:check` passed on this same source tree with clean `npm ci --ignore-scripts`, a repeated full verify/coverage run, build, and packed `toolip@2.2.1` artifact verification; nothing was published. Focused dependency resolver/inventory/scan/reachability/SBOM tests passed 45; GitHub App webhook/delivery-journal tests passed 16. Workflow policy (7 workflows), lockfile integrity (355 packages), formatting, lint, typecheck, compiler quality and zero-vulnerability npm audit passed. `npm audit signatures` verified 299 signatures and 101 attestations; Gitleaks 8.30.1 worktree and staged-diff scans found no leaks. Local Linux results only; all 37 issues remain Partial.

GitHub App signing-key hardening for #84 (2026-11-09): the API client now requires an RSA private key with a modulus of at least 2048 bits before signing App JWTs. A generated 1024-bit RSA fixture is rejected; the API, webhook and delivery-journal focused suites pass 22 tests. This closes a local credential-strength gap only; #84 remains Partial pending provider verification, deployment controls, OS matrix and independent review.

GitHub App private-key hardening verification (Linux Node 24.22.1): after requiring at least 2048-bit RSA keys, `npm run verify` passed 947 tests with 1 skipped; coverage passed 945 with 1 skipped at 84.20% statements, 78.33% branches, 92.41% functions and 86.32% lines. `npm run release:check` passed on the same tree with clean scripts-disabled install, repeated full verify/coverage, build and packed-artifact validation for unchanged `toolip@2.2.1`. Focused GitHub App API/webhook/delivery-journal tests passed 22. The weak-key fixture and all 37 issue statuses remain Partial; no release artifact was published.

GitHub App API path validation for #84 (2026-11-09): the API client now rejects `.` and `..` repository path segments before requesting an installation token, matching webhook allowlist validation and preventing URL path normalization surprises. A no-network adversarial test passes; the focused API/webhook/replay suites pass 23 tests. Issue #84 remains Partial.

Final #84 API boundary verification (Linux Node 24.22.1): repository path validation now rejects dot segments before token requests, alongside the RSA key minimum. Full `npm run verify` passed 948 tests with 1 skipped; coverage passed 946 with 1 skipped at 84.20% statements, 78.33% branches, 92.41% functions and 86.32% lines. `npm run release:check` passed on this tree with clean scripts-disabled install, repeated verification and packed `toolip@2.2.1` validation. Focused API/webhook/delivery-journal suites passed 23 tests. No package was published; #84 and all 37 issues remain Partial.

GitHub App check revision binding for #84 (2026-11-09): before requesting an installation token, the API client now rejects a summary whose exact revision differs from the signed webhook work revision. A no-network adversarial test confirms no token/API call is made on mismatch. Focused API/webhook/delivery-journal suites pass 24 tests. Issue #84 remains Partial.

Final check-run revision-binding verification for #84 (Linux Node 24.22.1): `npm run verify` passed 949 tests with 1 skipped; coverage passed 947 with 1 skipped at 84.20% statements, 78.33% branches, 92.41% functions and 86.32% lines. `npm run release:check` passed on this same tree with clean `npm ci --ignore-scripts`, repeated full verification, build and packed-artifact verification. Focused GitHub App API/webhook/delivery-journal suites passed 24 tests. No package was published; issue #84 and all 37 issues remain Partial.

Malformed npm lock graph handling for #64: the npm lockfile reader now rejects a non-object `packages` map and filters malformed package records or dependency maps into an explicitly incomplete graph with `npm-lockfile-package-entry-invalid`. It builds its validated package map with a null prototype so an untrusted `__proto__` install key cannot mutate the parser's lookup object; package records with no resolvable identity now warn and mark the graph incomplete. Regressions cover a scalar packages map, malformed dependency-map type, malformed explicit package name, null package entry, prototype-like path, and unreferenced versionless package while preserving valid workspace links. Missing optional peers marked in `peerDependenciesMeta` no longer count as unresolved installed packages; required missing peers remain incomplete. Inventory and package-manager resolver suites pass 21 tests; TypeScript typecheck passes. The broader npm protocol/workspace matrix remains open; issue #64 and all 37 issues remain Partial.

Verification for the follow-up (Linux Node 24.22.1): lint, formatting, workflow policy (7 workflows), lockfile integrity (355 packages), zero-vulnerability npm audit, typecheck, quality and the full unit suite passed (953 tests, 1 skipped). The first integrated verification was interrupted by an environment restart, and its subsequent coverage stage hit a stale Vitest lock held by a defunct process. After confirming that PID was a zombie and removing only its stale lock file, the coverage run passed (951 tests, 1 skipped; 84.20% statements, 78.33% branches, 92.41% functions, 86.32% lines); clean/build/package verification also passed. This equivalent local verification does not constitute a successful single-command `npm run verify` for this commit. No release check or benchmark was run.

Final #64 follow-up verification (Linux Node 24.22.1): after rejecting non-string explicit npm package names, a clean `npm run verify` passed 953 tests with 1 skipped; coverage passed 951 with 1 skipped (84.20% statements, 78.33% branches, 92.41% functions, 86.32% lines). The inventory/resolver suites passed 19 tests. Workflow/lockfile policy, zero-vulnerability npm audit, type/quality, build and package checks passed. No release check or benchmark was run; #64 and all 37 issues remain Partial.

Versionless npm lock entry follow-up for #64: unreferenced package records without versions now produce `npm-lockfile-version-unresolved`; workspace link records remain accepted only when their target is present in the lock data. The focused inventory/resolver suites pass 20 tests, with TypeScript typecheck green. Full verification is being run for this follow-up; #64 remains Partial.

Python marker validation for #79: bounded PEP 508 marker parsing now checks quoted values, known environment variables, comparison/`in` operators, boolean precedence and parenthesis depth in root requirements and Python lock dependency/context records. Invalid marker syntax produces explicit incomplete warnings, and malformed root markers are withheld from resolved edges. Existing uv marker/extra variant fixtures and malformed root and uv-lock context regressions pass in the ecosystem inventory suite; typecheck and lint pass. Environment evaluation across a supported Python/OS target matrix remains outstanding, so #79 and all 37 issues remain Partial.

Dependency graph trust follow-up for #64/#81: npm `peerDependenciesMeta.optional` now allows an absent optional peer without inventing an installed identity, while an absent required peer remains an unresolved edge. Generic ecosystem package deduplication now detects duplicate exact identities with conflicting integrity values or dependency edges, drops the trusted integrity claim and marks that identity unknown. A Cargo lock regression covers conflicting crate checksums. The focused npm inventory, package-manager resolver, Python/Go/Cargo ecosystem and OSV suites pass 77 tests, with typecheck and lint green. Issues #64/#81 and all 37 remain Partial.

Additional #79/#81 trust-boundary regression: the bounded PEP 508 marker parser no longer accepts `=` as a comparison operator or missing PEP 508 whitespace around comparisons/boolean operators, and invalid root markers are verified to be withheld from graph edges. Duplicate ecosystem identities now also conflict when their normalized resolution confidence/context disagrees, not only when checksums or dependency edges differ; a Cargo fixture covers conflicting exact-identity dependency edges. Nine focused dependency, OSV, GitHub App, signed WASM and rule-pack suites passed 117 tests before the final whitespace-grammar regression; the ecosystem inventory suite now passes 39 tests, with typecheck, lint and formatting green. #79/#81 and all 37 issues remain Partial pending final group verification.

GitHub App check revision binding follow-up for #84: check-run creation now requires the scanner summary to explicitly include the scanned revision when webhook work contains a requested SHA. Missing and mismatched revisions fail before any token request; the API suite confirms both rejection paths make no network calls. The GitHub App guide now documents this requirement. Webhook/API focused tests pass 21; typecheck and lint pass. Live App permission/deployment verification remains outstanding; #84 and all 37 issues remain Partial.

Signed WASM plugin validation isolation for #66: module compilation, import enumeration and ABI export inspection now execute in a terminable worker with a 10-second deadline and 32 MiB V8 old-generation limit, after bounded file read, signature/digest checks and linear section validation. The signed plugin guide and complexity audit distinguish this event-loop isolation from an OS sandbox and record the temporary module-byte copy. Existing plugin tests exercise valid, imported, unbounded-memory, looping, cancellation, oversized-output and out-of-snapshot modules; focused WASM/rule-pack/CLI tests pass 18 with typecheck and lint green. Cross-platform execution and process-wide memory accounting remain open; #66 and all 37 issues remain Partial.

Go checksum parsing follow-up for #80: malformed nonblank `go.sum` records and invalid h1 hashes now add `go-checksum-format-invalid` instead of being silently ignored; valid `/go.mod` checksums are syntax-checked but not misused as module archive integrity. A regression confirms malformed source sums leave the graph incomplete and report missing verified archive checksum. The ecosystem and OSV focused suites pass 58 tests; typecheck, lint and formatting pass. Go checksum database status and full workspace/MVS acceptance remain partial.

Final local verification for the current combined worktree (Linux): Node 22.23.4 and Node 24.22.1 `npm run verify` each passed 959 tests with 1 skipped; coverage each passed 957 with 1 skipped (84.20% statements, 78.33% branches, 92.41% functions, 86.32% lines). Node 24.22.1 `npm run release:check` passed its clean scripts-disabled install, repeated verification, build, package smoke tests and packed `toolip@2.2.1` install/CLI checks; nothing was published. Separate clean `npm ci --ignore-scripts` passed. Workflow policy verified 7 workflows; lockfile integrity verified 355 packages; npm audit found zero vulnerabilities; registry audit verified 299 package signatures and 101 attestations. Focused dependency/GitHub App/WASM tests passed 117 tests before the final PEP 508 whitespace and Go checksum corrections; final ecosystem/OSV focused tests passed 58, and Stage A/artifact/release-isolation/staged-blob/malicious-content suites passed 102 tests. Typecheck, lint, formatting and quality checks passed. Gitleaks 8.30.1 found no leaks in 127 commits (4.36 MB history), the 6.33 MB worktree or the final staged diff (49 KB). Existing raw benchmark evidence remains preserved; no new 50k campaign was run because these fixes do not change the AST benchmark path. All 37 issues remain Partial; bootstrap/ruleset enforcement, remote CI/CodeQL, supported-platform evidence, independent review and outstanding issue-specific acceptance remain open.

### Batch 08 checkpoint (2026-11-09)

The combined Batch 08 scope is #28, #36, #37, #38, #43 and #64. All six
issues remain **Partial**.

- **#28:** Frozen-install setup now rejects unsupported manager releases and a
  `packageManager` declaration that does not exactly match the detected lock
  manager/version. The private install environment filters project/worktree
  paths, symlink escapes, unresolved/non-directory entries and writable
  executable directories; manager commands use that environment while git and
  `gh` retain their authenticated host environment. Yarn Classic and Berry,
  pnpm and npm integration fixtures check that install hooks stay inert and
  test executables remain available. Provider-specific rollback, cancellation
  and supported-platform acceptance remain.
- **#36:** Reachability no longer treats an import string as proof that an
  unresolved Yarn archive contains the referenced package. Unverified archive
  identities remain unknown with an explicit warning. Exact runtime identity,
  archive-content and supported-platform acceptance remain.
- **#37:** PURLs for PyPI, Cargo, Maven and Composer use `packageurl-js`; npm
  scoped/escaped PURLs are independently parsed and round-tripped. The package
  is now a production dependency and the packed artifact installs and runs its
  CLI successfully. Existing CycloneDX/SPDX schema and timestamp checks remain.
  Full ecosystem/workspace lockfile conformance and independent review remain.
- **#38:** `scan --licenses` and `score --licenses` expose license analysis;
  scorecards reuse dependency-health identities, warnings and snapshot bytes,
  honor offline/public-scope settings, and mark unknown or incomplete metadata
  as partial. Provider bounds, cache, retry and cancellation remain covered by
  focused tests. Remote deps.dev behavior, live throttling and full provider
  acceptance remain.
- **#43:** This checkpoint adds the license flags but does not change the
  resolver's installed-version classification. The existing no-lock npm path
  remains unknown rather than treating manifest ranges as resolved versions;
  full ecosystem/protocol and workspace acceptance remains open.
- **#64:** pnpm/Yarn lock entries with non-HTTPS, credentialed, nonstandard-port
  or otherwise rejected source URLs now produce an incomplete graph and do not
  expose raw URL credentials in warnings. npm/pnpm/Yarn lock and workspace
  joins remain covered by the existing resolver tests; full golden-format,
  peer-context and registry-provenance acceptance remains open.

The Batch 08 focused group passed 109 tests with one environment-dependent
skip across upgrade PRs, lockfile resolvers, SBOM, license analysis, scorecard,
reachability, OSV and dependency scan. `npm run typecheck`, `npm run quality`,
Biome lint, changed-file formatting, and `git diff --check` passed. After the
Node 24 packed-artifact test exposed that `packageurl-js` was only a development
dependency, it was moved into production dependencies and the package lock was
updated; the packed install/CLI smoke test then passed.

Final local Linux verification on the corrected tree: Node 22.23.4
`npm run verify` passed 980 tests with 2 skipped; coverage passed 978 with 2
skipped at 84.27% statements, 78.72% branches, 92.43% functions and 86.47%
lines. Node 24.22.1 `npm run release:check` passed its clean scripts-disabled
install, full verification and coverage, build, and packed `toolip@2.2.1`
install/CLI validation (593.9 kB, 492 files); no package was published. Both
verifications passed 980 unit tests with 2 skipped and 978 coverage tests with
2 skipped at the same percentages. Workflow policy verified 7 workflows;
lockfile integrity verified 355 packages; full and runtime npm audits found 0
vulnerabilities; signature audit verified 299 registry signatures and 101
attestations. Actionlint 1.7.12 passed. Gitleaks 8.30.1 found no leaks in 129
commits / 4.47 MB of history and passed both working-tree and staged-diff
scans. No new benchmark campaign was run; existing raw evidence is preserved.
These local results do not complete the issue acceptance lists.

### Batch 09 implementation checkpoint (2026-11-09)

Batch 09 work covers #39, #40 and #86. The checkpoint is **locally verified**; all 37 issue rows remain **Partial**, and no issue is being declared accepted or closed. The linked issue rows describe the code changes and outstanding acceptance separately.

For #39, source-position assignment tracking and a snapshot-backed module index cover named, namespace and default ESM imports, named/star/default re-exports, TypeScript `import = require`, static CommonJS exports, mutable exported aliases and shadowing. Local writes are indexed after lexical scopes are populated, preventing an unrelated same-named closure local from changing the exported binding. Resolver limits remain 256 depth, 8,000,000 work units and 1,000,000 cached exports; exhaustion fails AST coverage closed. The expanded 29-case corpus has 15 positive and 14 negative cases with 0 false positives and 0 false negatives on those fixtures. Focused AST, worker, authorization, concurrency and sensitive-flow suites passed 73 tests; typecheck passed.

For #40, the resolver index costs `O(N + T + I + X + L + W log W)` time and `O(I + X + L + W)` additional space; memoized export resolution is bounded at 8M operations and 1M entries. Existing indexed discovery, secret-location and graph traversal improvements remain documented. The whole-repository hot-path census, cross-feature retention and cache/concurrency accounting remain open.

For #86, the harness now records independent byte, symbol, rule, seeded-file, scan-concurrency and graph-fanout inputs, output accuracy, coverage, CPU, sampled heap/RSS, provider requests and fixture hashes. One frozen cold full-scorecard sample at each 1k/10k/50k size reported complete coverage, all eight planted findings and zero provider requests. Wall times were 1.14/5.03/20.79 s; sampled RSS peaks were 394/633/967 MiB. The 50k case opened 50,003 files and read 25,600,244 bytes. Raw results and source/fixture provenance are recorded in `docs/BENCHMARKS.md` and `docs/benchmarks/toolip-v3.2.1-batch09-module-index-frozen-scale-2026-11-09-linux-node24.jsonl`. The earlier five-run 50k campaign was preserved and not repeated. This new sweep is one sample per size, not p50/p95 or a memory bound. Time-to-first-finding is unavailable through the aggregate scorecard API.

Final local verification on Linux:

- Node 22.23.4: `npm ci --ignore-scripts` and `npm run verify` passed; unit suite 989 passed / 2 skipped; coverage 987 passed / 2 skipped, 84.27% statements, 78.72% branches, 92.43% functions and 86.47% lines. Build and `verify:package` passed.
- Node 24.22.1: `npm run release:check` passed, including its clean scripts-disabled install, complete verification/coverage, build, packed `toolip@2.2.1` install and CLI smoke. The tarball was only a local verification artifact; nothing was published.
- Full and production npm audits reported zero vulnerabilities. Signature audit verified 299 registry signatures and 101 attestations. Workflow policy verified 7 workflows; lockfile integrity verified 355 packages; actionlint 1.7.12 passed.
- Gitleaks 8.30.1 reported no leaks in the working tree (6.67 MB), 130-commit history (4.51 MB), or unstaged diff (98.68 KB). The staged-diff scan is recorded after staging.
- TypeScript typecheck, compiler-backed quality, Biome lint, repository and changed-file formatting, `git diff --check`, and the 73-test focused suite passed. Node 22 coverage instrumentation required 30-second ceilings on the two multi-project re-export tests; their assertions passed.

Remaining #39 limits include unresolved dynamic/external modules, broader wrapper/framework semantics, full source-to-sink coverage and independent security review. #40 still needs the complete source-derived hot-path inventory and cross-feature memory audit. #86 still lacks repeated post-change p50/p95, independent combinations of every workload dimension, crash/soak and cross-platform evidence. These issues remain Partial. The observed synthetic figures are not full release verification; no 100k/250k or final-release-scale campaign was run. Repository-hosted CI/CodeQL, Stage A trust bootstrap on protected `main`, cross-platform CI, independent review and the external acceptance criteria remain outstanding.

### Batch 10 implementation checkpoint (2026-11-09)

Batch 10 covers #58, #59, #67, #68 and #90. Every issue remains **Partial**;
this checkpoint is not acceptance or issue closure.

| Issue | Implemented behavior and regression evidence                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Complexity and live bounds                                                                                                                                                                                                                                                                                 | Limitations and remaining acceptance                                                                                                                                                                                                                |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| #58   | EPSS/KEV use fixed HTTPS origins, reject redirects and bound retries, responses, timestamps and duplicate/malformed records. Risk explanations preserve feed status and unknown factors. Regressions in `tests/providers/exploit-intel-client.test.ts` and `tests/analyzers/osv-analyzer.test.ts`; included in the 96-test focused Batch 10 run.                                                                                                                                                                                                        | For `K ≤ 200` CVEs and `D` source records, normalized joins are linear in `K + D` plus `O(K log K)` sorting; indexes use `O(K + D)` additional space. EPSS batches 20 with at most two workers; a concurrent KEV request yields at most three active requests and 4 MiB per response.                      | Live provider outage behavior, source provenance review and risk calibration remain. Unavailable feeds are explicit unknowns, not zero-valued evidence.                                                                                             |
| #59   | VEX suppression applies only to findings matched and validated in the current call; preexisting `vexAssessment` metadata cannot suppress. Signed `not_affected` requires trusted signer and authority, exact package/advisory identity, justification, evidence and bounded expiry. OSV fix candidates must match exact ecosystem/package; multiple candidates are not selected automatically. Regressions in `tests/core/vex.test.ts`, `tests/analyzers/osv-analyzer.test.ts` and `tests/analyzers/reachability.test.ts`; included in the focused run. | For `A` assessments, `F` findings and `L` aliases, VEX application is `O(A + F·L)` time and `O(A + F)` extra space; sorting is `O(A log A)`. OSV path indexing is `O(V + E)` time/space and emits at most 64 nodes per finding (`O(64F)` output). CLI VEX input is capped at 16 MiB and 50,000 statements. | Cross-ecosystem remediation, independently governed trust roots and complete runtime reachability remain. Missing or dynamic paths stay unknown.                                                                                                    |
| #67   | Advisory snapshots include a versioned manifest/schema with ecosystems, source versions/timestamps, counts, digest and optional Ed25519 signer. Verification can pin key and signer ID; freshness uses oldest captured records; empty coverage is incomplete. Multi-process refresh merges under lock and orphan temp files do not replace committed state. Regressions in `tests/providers/advisory-snapshot-cache.test.ts` and `tests/providers/exploit-intel-client.test.ts`; included in the focused run.                                           | For `R ≤ 200,000` records, `D` source entries and `B ≤ 64 MiB`, manifest construction is `O(R + D)`, flush sorts in `O(R log R)` and canonicalizes in `O(B)`; extra peak space is `O(B + R + D)`.                                                                                                          | External bundle compatibility, project-required ecosystem policy and broader provider-outage/tenant-substitution review remain. Declared coverage cannot prove what a consumer requires.                                                            |
| #68   | Opt-in HMAC-SHA-256 chains bind entries, sequence, key ID and predecessor; owner-only key files, verification before reads/writes, migration, rotation, retention anchors, atomic cross-process updates and unknown-on-coverage-mismatch are implemented. Regressions in `tests/core/history-store.test.ts`, `tests/core/history-baseline.test.ts` and `tests/core/secure-key-file.test.ts`; included in the focused run.                                                                                                                               | For `H ≤ 5,000` entries and `Bₕ ≤ 32 MiB`, read/verify/append/rotation are `O(Bₕ + H)` time and peak extra space; a new HMAC adds work proportional to entry bytes.                                                                                                                                        | Rollback to an earlier valid whole-file snapshot needs an external monotonic checkpoint. This is local evidence, not a protected audit log; external checkpointing remains open.                                                                    |
| #90   | Public npm release history joins exact package/version/registry/install path. Up to five publisher and maintainer events include release timestamps and SHA-256 pseudonyms; missing history is partial/unavailable. Signals remain review-only; private/custom origins are withheld unless permitted. Regressions in `tests/providers/npm-package-health.test.ts` and `tests/commands/package-health.test.ts`; included in the focused run.                                                                                                             | For `V ≤ 10,000` release versions and `B ≤ 8 MiB`, ordering is `O(V log V)` time and parsing/sorting use `O(B + V)` peak space. Instances are capped at 1,000 with concurrency `C ≤ 6`; mapping `I` instances and `F` findings is `O(I + F)`.                                                              | Three public live package histories were validated on 2026-11-15; broad benign-package precision calibration, cross-platform checks and independent ownership review remain. Hashed identities are pseudonyms, not proof of ownership or anonymity. |

Focused command: `npm exec vitest -- run tests/providers/advisory-snapshot-cache.test.ts tests/providers/exploit-intel-client.test.ts tests/analyzers/osv-analyzer.test.ts tests/providers/npm-package-health.test.ts tests/core/history-store.test.ts tests/core/history-baseline.test.ts tests/core/secure-key-file.test.ts tests/core/vex.test.ts tests/commands/package-health.test.ts tests/commands/program.test.ts` — 10 files, **96 passed**.

Final local Linux verification on this implementation:

- Node 22.23.4: `npm ci --ignore-scripts` and `npm run verify` passed; unit tests **1,011 passed / 2 skipped**, coverage **1,009 passed / 2 skipped** (84.27% statements, 78.72% branches, 92.43% functions, 86.47% lines), build and built-package verification passed.
- Node 24.22.1: `npm run verify` passed with the same counts and thresholds. `npm run release:check` passed its clean `npm ci --ignore-scripts`, repeated verification, build and packed `toolip@2.2.1` verification (618.1 kB, 492 files). The local tarball was removed; nothing was published.
- Full and production npm audits found zero vulnerabilities. Registry signature audit verified 299 package signatures and 101 attestations. Workflow policy verified 7 workflows; lockfile integrity verified 355 packages. Typecheck, compiler-backed quality, Biome lint and repository/changed-file formatting passed.
- Gitleaks 8.30.1 found no leaks in the current worktree (6.86 MB), 132-commit history (4.77 MB), or this batch's commit. Its pre-commit staged-diff scan also passed (124.49 KB).
- Existing raw benchmark evidence remains unchanged; no repeated 50k campaign was run. No new p50/p95, cross-platform or release-scale measurements are claimed.
- GitHub-hosted CI/CodeQL, macOS/Windows verification, independent review and protected-`main` Stage A bootstrap remain external. No workflow was manually dispatched. All issue references remain `Refs #N`.

### Batch 11 implementation checkpoint — 2026-11-09

Batch 11 covers #60, #61, #89, #91 and #95. All five issues and all other issue rows remain **Partial**; this checkpoint is not acceptance or issue closure.

- **#60 taint analysis:** Computed request fields, Promise callbacks, async wrappers and cross-file helper calls now preserve bounded taint. SQL parameter binding and default argument-array process execution remain distinct. Direct HTML-context encoders are recognized only at HTML sinks. A Fetch URL is considered host-allowlisted only for an unchanged URL guarded by a fail-closed literal public-host list and `redirect: 'error'`; dynamic lists, local/IP hosts and reassigned URLs stay findings. `path.resolve` remains insufficient proof of canonical containment or symlink/race safety. Dynamic loads and external API semantics remain incomplete.
- **#61 authorization:** Role-only and authentication-only checks no longer hide request-controlled object lookups. Resource assertions require both authenticated identity and the requested object. Project-local middleware references are resolved to the exact function declaration through the bounded TypeScript checker; only a body with a recognized resource assertion or fail-closed resource-specific predicate suppresses the low-confidence candidate. Shared-resource grants, implicit policy engines, uncommon framework shapes and imported wrapper ambiguities remain open.
- **#89 concurrency:** CWE-400 detection follows unique same-file callback wrappers with memoized analysis and a depth limit of 16; unresolved external callbacks and depth/cycle limits remain low-confidence candidates. Versioned updates are exempted only when the update predicate compares the read entity's version. Explicit `Serializable` transaction callbacks are recognized. Promise fan-out is suppressed only for a direct, non-aliased call through a unique `const` from an imported `p-limit` factory configured with a literal concurrency from 1 to 32; generic wrapper names, shadowed factories, dynamic/over-cap pools and mutable limiter references remain candidates. Package alias resolution, lock/Redis semantics and cross-file async graphs remain unsupported.
- **#91 sensitive data:** Request destructuring reaches selected response/log sinks; generic or unknown serializers do not establish redaction. Findings omit sensitive field names and values. Schema-derived classes and application-specific serializer/redactor contracts remain unmodeled.
- **#95 malicious content:** A 261-reference fixture verifies that payload tracing continues when the content cache's 256-reference slice is exceeded. Existing Stage A and pre-commit tests continue to prove exact stage-0 blob reads and static, non-executing analysis. Broader shell/runtime syntax, archive/toolchain behavior and measured false-positive/negative rates remain incomplete.

Focused command: `npx vitest run tests/analyzers/ast-security-analyzer.test.ts tests/analyzers/authorization-analysis.test.ts tests/analyzers/concurrency-analysis.test.ts tests/analyzers/sensitive-data-flow.test.ts tests/analyzers/malicious-content.test.ts tests/core/stage-a-gate.test.ts tests/git/staged-blobs.test.ts` — 7 files, **162 passed** after the bounded-pool hardening. TypeScript typecheck, compiler quality, Biome lint, Prettier, `format:changed`, changelog validation, `git diff --check` and actionlint 1.7.12 passed.

Final local Linux verification on the Batch 11 source tree:

- Node 22.23.4: `npm ci --ignore-scripts` and `npm run verify` passed. Unit suite: **1,028 passed / 2 skipped**. Coverage: **1,026 passed / 2 skipped**, 85.19% statements, 79.25% branches, 92.43% functions and 87.37% lines. Build and built-package verification passed.
- Node 24.22.1: `npm run release:check` passed its clean scripts-disabled install, full verify/coverage, build, built-package verification and packed `toolip@2.2.1` verification (**625.8 kB, 492 files**). The local tarball was removed; nothing was published.
- Full and production npm audits found zero vulnerabilities. Signature audit verified **299 registry signatures and 101 attestations**. Workflow policy verified 7 workflows; lockfile integrity verified 355 packages; actionlint 1.7.12 passed.
- Gitleaks 8.30.1 found no leaks in the current worktree (**6.95 MB**), 133-commit history (**4.82 MB**) or staged diff (**56.18 KB**).
- No benchmark was repeated. Existing raw evidence remains unchanged; focused tests and historic benchmark samples are not release-scale performance acceptance.

Remote CI/CodeQL, protected-`main` Stage A bootstrap/ruleset enforcement, macOS/Windows and independent acceptance remain external. No workflow was manually dispatched. The existing draft PR remains the only review vehicle; no issue is closed and no publication, tag or release is created.

### Batch 12 implementation checkpoint — 2026-11-12

Batch 12 covers #62 and #63. Both remain **Partial**; this checkpoint records
repository-controlled implementation and local verification, not external
acceptance or release readiness. All 37 issue rows remain Partial.

- **#62 IaC:** Existing bounded Terraform HCL, Kubernetes YAML, and GitHub
  Actions checks remain integrated into Security Doctor. A new Ed25519-signed
  literal rule-pack regression scans Terraform and YAML through the shared
  Doctor path with redacted findings. This proves literal-pack integration,
  not semantic HCL/YAML rule expressions. Provider/schema completeness,
  remote/dynamic module semantics, trusted IaC suppression policy and template
  rendering remain open.
- **#63 Docker:** The analyzer builds named/numeric stage references and
  propagates known `USER`/`HEALTHCHECK` state. It models `scratch`, explicit
  overrides, JSON/shell remote `ADD`, bounded continuations/heredocs, secret
  multi-assignment `ENV`, and fail-closed unknown syntax/metadata. Unknown
  external image configuration, username-to-UID mapping and `ONBUILD`
  effects stay low-confidence/partial. The full Docker grammar and remote image
  config/provenance are not claimed.

The focused IaC/Docker/rule-pack group passed **47 tests**; the shared Doctor
integration fix passed in the 51-test focused rerun. Stage A gate/artifact and
release-isolation suites passed **60 tests**.

Final local Linux verification on this exact source tree:

- Node 22.23.4: clean `npm ci --ignore-scripts` and `npm run verify` passed;
  unit tests **1,039 passed / 2 skipped**; coverage tests **1,037 passed / 2
  skipped** at 85.28% statements, 79.35% branches, 92.43% functions and
  87.46% lines; build and package verification passed.
- Node 24.22.1: `npm run release:check` passed, including clean
  `npm ci --ignore-scripts`, full verify/coverage, build and packed
  `toolip@2.2.1` verification (**632.1 kB, 492 files**). The local tarball was
  removed; nothing was published.
- Full and runtime npm audits found zero vulnerabilities. Signature audit
  verified **299 registry signatures and 101 attestations**. Workflow policy
  verified 7 workflows; lockfile integrity verified 355 packages; actionlint
  1.7.12 passed.
- Gitleaks 8.30.1 found no leaks in the worktree, 133-commit history or staged
  diff (the staged scan was rerun after the final ledger update).
- No benchmark campaign was run. Existing raw performance evidence remains
  unchanged and does not constitute release-scale acceptance.

GitHub-hosted CI/CodeQL, protected-`main` Stage A bootstrap/ruleset enforcement,
macOS/Windows evidence, independent review, and the issue-specific external
acceptance criteria remain open. No workflows were manually dispatched; no
issue was closed; no tag, release or publication was created.

### Batch 13 implementation checkpoint — 2026-11-12

Batch 13 covers #65, #66 and #77. All three and all other issue rows remain
**Partial**; this records repository-controlled behavior and local verification,
not live OIDC/npm trusted-publisher, cross-platform, independent-review or
release acceptance.

- **#65 signed evidence and release artifacts:** report/SBOM signatures bind
  canonical coverage and source/dependency/rule-pack evidence, project and key
  identity, and scanner artifact digest. External versioned trust stores
  enforce project, key validity, revocation/rotation and maximum age. The
  release workflow signs and verifies the exact packed tarball and uses that
  same path for publication; GitHub OIDC and npm trusted publishing were not
  exercised.
- **#66 executable plugins:** plugins remain opt-in, signed, no-import WASM
  API v1 with strict manifest/capability checks, external key rotation and
  revocation, memory/input/output/deadline caps and worker termination. Tests
  reject imports, unbounded/shared/memory64 and above-policy memory, invalid
  ABI exports, loops, traps, cancellation and out-of-snapshot results. This
  limits capabilities but does not provide an OS sandbox; independent review
  and Node 22/24 across Linux/macOS/Windows remain outstanding.
- **#77 npm provenance:** Stage A applies the protected repository issuer,
  certificate identity and source-repository policy to the exact SHA-512
  archive digests it already scanned, before installing PR dependencies.
  Missing/incomplete policy blocks approval and writes only redacted reason
  codes. Stage B recomputes the current canonical policy digest and rejects a
  stale approval after policy changes. Non-npm publisher verification remains
  explicitly unknown/incomplete; repository-variable setup and remote workflow
  behavior were not verified.

The focused provenance/evidence/Stage A group passed **165 tests across 17
files**; the signed plugin/trust-store/CLI group passed **23 across 3 files**;
the Stage A artifact/gate and release-isolation group passed **62 across 3
files**. The full suites include those regressions.

Final local Linux verification for the SARIF guard checkpoint before the
following GitHub event adapter:

- Node 22.23.4: clean `npm ci --ignore-scripts` and `npm run verify` passed;
  unit tests **1,115 passed / 2 skipped**, coverage tests **1,113 passed / 2
  skipped** at 85.31% statements, 79.36% branches, 92.45% functions and
  87.49% lines; typecheck, compiler quality, build and package verification
  passed.
- Node 24.22.1: clean `npm ci --ignore-scripts` and `npm run verify` passed
  with the same test and coverage results. `npm run release:check` passed its
  clean install, repeated full verification, build and isolated packed
  `toolip@2.2.1` verification (696.8 kB, 519 files). The temporary tarball was
  removed; nothing was published.
- Full and production npm audits found zero vulnerabilities. Registry
  signature audit verified **299 package signatures and 102 attestations**.
  Workflow policy verified 7 workflows; lockfile integrity verified 355
  packages; actionlint 1.7.12 passed. The updated Stage A source digest
  `e7377ec9d3ecbed7dba7430f6e584efe9012e922f34abc04e319973be325dd2b` matches
  the protected workflow pin.
- `npm run audit:runtime` found zero vulnerabilities. Gitleaks 8.30.1 found no
  leaks in the 7.76 MB worktree or 136-commit / 5.36 MB Git history. The
  staged diff (~47.42 KB) also passed with no leaks.
- Go 1.27.3 was downloaded to an isolated temporary directory and matched the
  SHA-256 published by `go.dev`. `go list` on Linux selected the expected
  Linux/amd64, Windows/amd64 and darwin/arm64 files; Toolip selected matching
  target-specific vendored import edges. Missing checksums and vendored content
  authentication remained unknown. These are cross-target fixture checks, not
  native Windows/macOS runs.
- No benchmark was repeated; the changes do not modify the benchmarked AST
  path. Existing benchmark samples remain synthetic evidence, not release
  verification.

GitHub-hosted CI/CodeQL, protected-`main` Stage A bootstrap and ruleset
enforcement, macOS/Windows, live OIDC/npm publishing, non-npm provenance,
independent security review and remaining issue-specific acceptance are open.
No workflow was manually dispatched; all 37 issues remain Partial.

### Batch 16 SARIF upload security correction — 2026-11-12

The Action and upload-job docs now require positive, matching base/head
repository IDs plus an explicit false fork flag for `pull_request` and
`pull_request_target`. Non-PR upload is allowlisted to push, schedule,
workflow_dispatch and release; `workflow_run`, `merge_group` and unknown events
fail closed. The repository-ID checks avoid loose equality coercion treating
missing fork metadata as `false`. The regression checks the ID, fork and event
conditions and their parity in the documentation. Actionlint 1.7.12 also parsed
the complete expression in a temporary workflow fixture.

Final local Linux verification on this source tree:

- Node 22.23.4: clean `npm ci --ignore-scripts` and `npm run verify` passed;
  unit tests **1,115 passed / 2 skipped**, coverage tests **1,113 passed / 2
  skipped** at 85.31% statements, 79.36% branches, 92.45% functions and
  87.49% lines; build and package verification passed.
- Node 24.22.1: clean `npm ci --ignore-scripts` and `npm run verify` passed
  with the same unit and coverage results. `npm run release:check` passed its
  independent clean install, repeated full verification, build and packed
  `toolip@2.2.1` verification (696.8 kB, 519 files). Its local tarball was
  removed; nothing was published.
- Full and production npm audits found zero vulnerabilities. Registry
  signature audit verified **299 package signatures and 102 attestations**.
  Workflow policy verified 7 workflows; lockfile integrity verified 355
  packages. Gitleaks 8.30.1 found no leaks in the 7.76 MB worktree.
- No benchmark was repeated; existing measurements remain synthetic evidence
  and do not establish release verification.

This closes a local Action-condition gap only. All 37 issues remain Partial;
GitHub-hosted SARIF ingest, actual fork token behavior, protected Stage A
bootstrap/rulesets, independent review and other issue-specific live acceptance
remain outstanding. No benchmark was repeated.

### Batch 16 GitHub pull request event adapter — 2026-11-12

`toolip pr-scan --github-event <file> --github-repository <owner/repo>`
validates a bounded, strict-JSON GitHub pull request event, checks that the
base repository matches the expected repository, and scans its exact base/head
commit SHAs. The reader rejects duplicate keys, unsupported/closed actions,
oversized and symlinked files, malformed commit IDs and mismatched repository
identity. JSON output includes only repository, PR number and head repository
context; the adapter makes no API requests and does not post comments.

Additional #69 hardening checks both old and new names for deletes/renames when
marking source, editor-task, policy, workflow, Docker and IaC impacts incomplete.
Dependency edits identify the still-uncomputed license, reachability, provenance,
maintainer and policy dimensions separately. Finding reconciliation now hashes
normalized lines once per blob and includes redacted evidence fingerprints plus
same-key occurrence ordinals, avoiding the former O(N × B_f) full-file
normalization per finding and preventing same-context findings from collapsing;
that path is O(B_f + N) time. The PR-scan core/CLI group passes 22 tests across
2 files, including copied/deleted/renamed inputs, committed-vs-worktree bytes,
transitive dependency changes and repeated findings on a long line.
Typecheck, compiler quality, lint, formatting, workflow policy, changelog and
whitespace checks pass on the current local source. Gitleaks 8.30.1 reports no
leaks in the current worktree.

The current Stage A scanner digest is
`bf85314e4fc8b0c8e27dc2e7a598fe8fb794c20f1934d697086b9521147b051f`; all three
`.github/workflows/stage-a.yml` pins match it, and the standalone scanner check
passes. The prior Node 22/24 full verification and Node 24 release check passed
before these subsequent #69 path/fingerprint changes, so they are not final
evidence for the current worktree. The full dual-Node gates, packed-artifact
check and security scans will be repeated after Batch 16 implementation is
complete. All 37 issues remain Partial; the adapter does not create remote
comment/check integration or establish hosted GitHub acceptance.

Additional Batch 16 #70 SARIF hardening — 2026-11-12: artifact URIs now accept
only bounded repository-relative paths, percent-encode path segments and omit
absolute, traversing, scheme-bearing, control-character, credential-bearing or
overlong paths. Invalid paths and malformed rule IDs make the SARIF invocation
unsuccessful instead of producing a clean-looking report. Stable partial
fingerprints distinguish repeated same-rule occurrences while remaining stable
when lines move. The official SARIF 2.1.0 schema test covers safe paths, invalid
identities and incomplete invocation status. The #69 and #70 focused suites
pass 28 tests across 4 files; typecheck, compiler quality, lint and formatting
pass. GitHub-hosted Code Scanning ingestion and fork-permission behavior still
require external workflow acceptance. All 37 issues remain Partial; final
Node 22/24 and release/security gates are pending completion of Batch 16.

Additional Batch 16 #70 workflow-expression hardening — 2026-11-12: the
Code Scanning upload gate now compares `toJSON(head.repo.fork)` to the literal
`false`, so GitHub Actions loose equality cannot coerce missing `null` metadata
to false. Repository IDs must still be present and equal, the uploader remains
explicit opt-in, and only the four allowlisted non-PR events may upload. The
GitHub Action policy test asserts the strict serialized boolean condition. No
remote workflow was dispatched; actual fork token behavior and hosted ingest
remain external acceptance.

Batch 16 bootstrap read-only status — 2026-11-12: PR #104 still targets
`main` at `cf94e2103e7d2ced05a0acf68251bcc8fd7ab125`; the remote PR remains OPEN
and DRAFT at `a83dcfaf0cfa85b61861e423c99f788600a988ac`. GitHub's default-branch
workflow listing does not include `Stage A Trusted Pre-execution Gate`, so this
PR cannot bootstrap its own trusted `pull_request_target` scanner or its
`workflow_run` consumers. A read-only request for `main` required status checks
returned HTTP 403 (`Resource not accessible by integration`), so current
ruleset/branch-protection requirements could not be verified. Repository
administrators must establish the protected Stage A trust root, independent
CODEOWNERS approval and required checks on `main` before relying on the gate.
No remote workflow was dispatched and no check was bypassed.

Additional Batch 16 #84 checkout-race hardening — 2026-11-12: the App scanner
now rechecks exact `HEAD` and a clean worktree/index immediately after immutable
snapshot capture. A checkout revision change, tracked edit or untracked file
appearing during capture returns `incomplete` before scorecard execution or
check publication. The scanner also compares the complete bounded regular-file
set and SHA-256 content against blobs from the exact immutable commit tree, so
a temporary edit restored before the post-snapshot status check is rejected.
Symlinks, submodules, Git LFS pointers, non-top-level roots, unavailable objects
and file/byte budget overflow stay incomplete. Executable binary blobs also
stay incomplete because the binary payload is not analyzed. The tree comparison
takes O(F+B) time and O(F+B) additional peak space for F files and at most 64
MiB of unique Git blob bytes, alongside the resident project snapshot; tree
metadata is capped at 16 MiB and 20,000 entries. Repeated scheduled scans of
one repository coalesce while queued or active using an O(R) set for at most
100 allowlisted repos. After scorecard work, HEAD, status and snapshot identity
are checked again to reject persistent mutation during the live Git audit. The
GitHub App webhook/API focused suites pass 26 tests, including exact-tree
identity, restored transient edits, analysis-time mutation, binary/LFS unknowns
and scheduled deduplication. Live App
registration, installation permissions and remote checkout provisioning remain
external; #84 and all 37 issues remain Partial.

Additional #85 manager integration evidence — 2026-11-12: with the host's pnpm
11.25.0 and Yarn Classic 1.22.22 exposed in an isolated temporary PATH wrapper,
`npm test -- tests/core/upgrade-pr.test.ts` passed 27 tests, including a real
Yarn Berry 4.5.0 run selected by the fixture's `packageManager` pin. The group
covered scripts-disabled frozen installs and project test execution for npm,
pnpm, Yarn Classic and Yarn Berry; synthetic root/dependency lifecycle markers
stayed absent and the development test executable resolved from each installed
dependency. Windows/macOS process behavior, online audit integrations and any
remote PR creation were not exercised by this focused run. It is not a full
release gate, and #85 plus all 37 issues remain Partial.

Integrated Batch 16 regression group — 2026-11-12: Stage A scanner/artifact/
provenance, exact PR-event scanning, SARIF, Action fork conditions, GitHub App
snapshot/race/API behavior, upgrade-PR worktrees, and release-isolation suites
passed 146 tests across 11 files, including the real Yarn Berry fixture.
`TOOLIP_STAGE_A_SHA256` is pinned to
`bf85314e4fc8b0c8e27dc2e7a598fe8fb794c20f1934d697086b9521147b051f`; the
standalone digest verifier and seven-workflow policy check pass. This is a
focused local group, not the required Node 22/24 `verify`, Node 24
`release:check`, security scan, packed-package acceptance, hosted workflow or
external review evidence. All 37 issues remain Partial.

Batch 16 #96 Cargo archive work — 2026-11-12: Stage A now parses bounded
Cargo.lock v3/v4 Git blobs, accepts only official crates.io registry identities
with SHA-256 checksums, and fetches exact `.crate` archives from
`static.crates.io` without redirects. It checks the archive digest against both
the lock checksum and an exact administrator-owned
`TOOLIP_STAGE_A_CARGO_SHA256_POLICY` (`name@version` → SHA-256) before Stage A
can approve Cargo artifacts. The digest map and canonical policy digest flow
through a version 7 approval artifact; Stage B rechecks the current policy so
rotation invalidates stale approvals. The archive scanner verifies the
embedded Cargo package name/version, strict tar root/paths/header checksums,
duplicate entries and terminators, rejects symlinks, hardlinks and unsupported
PAX/extension entries, bounds compressed/unpacked bytes and files, scans text
in memory, and marks binaries, build scripts and proc macros incomplete for
review. It does not extract or execute crate content. Explicit Cargo workspace
members are indexed and bound to tracked manifests; globbed workspaces, local
path dependencies, git sources and missing locks remain unknown. Lock/manifest
processing is O(L+M+Q), where L is at most 16 MiB of lock/manifest bytes, M is
at most 500 manifests and Q at most 100,000 explicit member entries. Archive
verification is O(A+U) for downloaded bytes A and decompressed bytes U; Cargo
archives are inspected sequentially, capped at 32 MiB compressed/128 MiB
unpacked each and share existing aggregate byte/file limits. Focused tests for
Cargo archives, Cargo policy/artifact validation and Stage A Git objects pass
61 tests across 3 files. These are focused tests, not final dual-Node or release
verification.

The remaining #96 code gap is non-npm provenance/artifact support for Go,
Python, Composer, Maven and Gradle, plus broader Cargo path/git/workspace and
publisher-attestation coverage. A trusted digest allowlist is an independent
administrator approval of exact archive bytes, not a publisher signature or
proof the code is safe. The external main-branch Stage A bootstrap, required
checks/rulesets, CODEOWNERS enforcement, independent review and live hosted
workflow behavior also remain outstanding. At this earlier checkpoint, all 37
issues remained Partial and the Batch 16 local gates were still pending; later
local verification evidence is recorded below.

Additional Batch 16 #96 build-tool execution guard — 2026-11-12: Stage A now
marks recognized unsupported external build-tool commands incomplete when
they appear in project package scripts, GitHub Actions `run` steps, VS Code
`folderOpen` task commands or statically named subprocess calls in JavaScript,
Python, Rust, Go, Java, PHP, Ruby, shell and PowerShell source. This
prevents Stage B from treating those exact paths as approved before it runs
project code. GitHub Actions shell use of event fields, secrets, tokens and
step/job outputs is blocked, as is a shell reference to an environment value
derived from event, secret or token data; an unused tainted variable remains a
negative control. Python and Rust subprocess fixtures are positive controls; a
Rust example in documentation is a negative control.
Dynamic command construction and indirect launchers are still outside these
heuristics and remain an explicit review limitation. The Stage A gate and Cargo
artifact focused suites pass 54 tests across 2 files on Node 24.22.1; the
trusted scanner digest verifier and seven-workflow policy check pass with
`TOOLIP_STAGE_A_SHA256=c61346931f681c515e381ef7d3f4f60250c918c956935230146499e1d095235a`.
Typecheck, quality typecheck, lint, changed-file formatting, scanner pin,
workflow policy and `git diff --check` pass on Node 24.22.1. Full Node 22/24
verification, Node 24 release checks and final security gates were pending at
that snapshot; their later results are recorded below. All 37 issues remain
Partial.

Follow-on Stage A trust-coverage correction — 2026-11-12, working-tree changes
based on `df9da16`: #96/#77 now classify
`npm-shrinkwrap.json` and Bun lockfiles as unsupported alternate lock graphs,
and classify Ruby Bundler inputs plus Python `pyproject.toml`, setup metadata
and requirement input files as unsupported artifact provenance. Stage A keeps
these explicitly incomplete instead of relying on a root package-lock scan. It
also marks script-driven npm install/add/update/exec and `npx` commands
incomplete; `npm ci` is considered covered only at the verified root without
prefix/workspace selection or shell directory changes. The Stage A regression
test failed before these checks and now passes as part of the 51-test
`tests/core/stage-a-gate.test.ts` suite on Node 24.22.1 (exit 0).

Workflow shell-input analysis now recognizes function-wrapped and quoted
bracket-form GitHub expressions for event data, inputs, secrets, tokens,
step/job outputs and matrix values. Tainted environment values block when a
shell command references them or invokes a recognized child process that
inherits them. Malformed or over-4-KiB expressions block and leave explicit
incomplete coverage. New checks are bounded to 10,000 run steps, 100,000
environment checks and 32 MiB expression inspection per workflow. For workflow
YAML bytes Y, shell bytes Cᵢ and effective environment entries Eᵢ, parsing and
taint analysis are O(Y + Σ(Cᵢ + Eᵢ)); additional peak space is O(Y + max(Cᵢ +
Eᵢ)) plus the 10,000-entry expression cache. Regressions for wrapped,
bracketed, malformed and oversized expressions, inherited tainted variables,
nested npm installs and alternate artifact inputs are included in the same
focused suite.

These changes do not complete #95, #77 or #96. Custom/indirect launchers and
full shell semantics remain heuristic; non-npm publisher provenance and
artifact-byte verification remain unsupported. Authenticated workflow
bootstrap, ruleset enforcement, actual hosted Actions behavior and independent
review remain external. The current local gates and scanner pin are recorded
below; all 37 issues remain Partial.

Follow-on Stage A trust-boundary regression — 2026-11-12, working-tree changes
based on `df9da16`: A targeted regression first
reproduced approval of `npm --workspace packages/app install`; Stage A now
parses npm options before and after subcommands, blocks unverified resolution
commands and wrapper-prefixed `npx`, and accepts only the verified root install
`npm ci --ignore-scripts` with the fixed public registry and null user/global
npm config. A
second test reproduced approval when `.npmrc` redirected Stage B's install to
an unverified registry; any repository `.npmrc` now withholds Stage A approval
as `unsupported-npm-registry-configuration`. The previous bypass regressions
failed before their fixes. Common shell aliases, function definitions, PATH
replacement and variable/command-substitution executable positions now leave
an explicit `dynamic-command-resolution` incomplete result in package scripts,
workflow steps and automatic editor tasks. Workflow steps using local actions
now also produce `local-action-execution-unverified`, even if their local
composite manifest is not among the selected blobs. Inline and effective
workflow `NPM_CONFIG_*` overrides are rejected unless they match the fixed
public registry and inert config files (or use a bounded cache path). The alias,
variable position, local-action and environment-override regressions failed
before their fixes. Workflow and automatic editor task environments also
block PATH, PATHEXT and shell executable-lookup overrides; these regressions
failed before the fix. Shebang and extension-recognized shell wrappers now
receive package-manager, unsupported-toolchain and dynamic-command checks; the
nested installer regression failed before the fix. Static subprocess calls
that launch npm or npx, including shell-string process APIs, now remain
incomplete; the JavaScript executable and shell-string regressions failed
before their fixes. The Stage A suite passes 58/58 on Linux Node 24.22.1. The
protected scanner digest is pinned and verifies as
`48d79dc73fef59b9a3824f336bad73138f9d3910b51b70c40fc9388f5f604e30`.

Local verification on 2026-11-12, working tree based on `df9da1631e5110695c9b4fa3edf549be55763566`:

- Node 22.23.5: clean `npm ci --ignore-scripts` and `npm run verify` both exit 0. Unit tests: 125 files, 1,155 passed, 3 skipped. Coverage: 124 files,
  1,153 passed, 3 skipped; 85.45% statements, 79.76% branches, 92.54%
  functions and 87.63% lines. Typecheck, quality typecheck, lint, formatting,
  seven-workflow policy, 355-package lockfile integrity, full npm audit,
  build and package verification pass.
- Node 24.22.1: clean `npm ci --ignore-scripts` and `npm run verify` exit 0
  with the same test and coverage counts. `npm run release:check` exits 0,
  including a second clean install, full verification, build, pack and isolated
  verification of `toolip@2.2.1`.
- `npm run audit:signatures` verifies 299 registry signatures and 102
  attestations; full and production npm audits report zero vulnerabilities.
  Gitleaks reports no leaks in the working tree, diff or 140-commit history.
  Actionlint 1.7.12 with ShellCheck 0.11.0, the scanner digest verifier,
  workflow policy, and `git diff --check` pass.

These are local results only; they do not establish hosted Actions, protected
`main` trust bootstrap, administrator ruleset configuration, macOS/Windows
verification or independent review. Issue-specific requirements listed above
remain incomplete, and all 37 issues remain Partial.

Issue #81 Cargo feature and target-resolution follow-on — 2026-11-12, working
tree based on pushed checkpoint `d7e03a58c68bd5decd993a0992f62d2592852158`:
Cargo workspace inventory now statically activates default, requested,
optional, `dep:`, weak dependency-feature and inherited workspace-dependency
features across captured workspace packages. An explicit `--cargo-target`
selection is wired into scan, OSV inventory and SBOM generation. The bounded
target parser selects matching cfg dependencies for common Linux, Windows,
Android, ARM, WASI and embedded profiles; unsupported target expressions stay
incomplete. Target IDs and resolved workspace features are included in graph
digests and CycloneDX/SPDX output. Cargo.lock dependency source IDs now keep
same-name/same-version Git and registry packages from being cross-linked.
Cargo registry package feature sets remain unverified because Cargo.lock does
not encode them and Toolip does not fetch or execute crate manifests; the
inventory marks this coverage incomplete. A real Cargo 1.99.1 `metadata
--offline` reference fixture, generated from inert local manifests without
build scripts, covers workspace feature unification and Linux/Windows filtered
dependency edges. Rustc target-cfg reference checks also cover ARM Linux,
Android, WASI and embedded `none` triples. Focused ecosystem/OSV/SBOM tests
pass 103/103 across 3 files. Merged normal/target dependency contexts retain
both Cargo metadata edges, and the bounded feature work queue advances with a
linear cursor. Registry feature activation remains unverified, and Cargo
resolver-version semantics, unrecognized cfg properties, native
cross-platform behavior and a broader Cargo-generated target matrix remain
acceptance gaps; #81 is still Partial.

Final local verification for this #81 change group, 2026-11-12:

- Node 22.23.5: clean `npm ci --ignore-scripts` and `npm run verify` exit 0.
  Unit tests pass 1,163 with 3 skipped; coverage tests pass 1,161 with 3
  skipped. Coverage is 85.45% statements, 79.76% branches, 92.54% functions
  and 87.63% lines.
- Node 24.22.1: clean `npm ci --ignore-scripts` and `npm run verify` exit 0
  with the same counts. `npm run release:check` exits 0; the verified
  `toolip@2.2.1` tarball contains 522 files (713.8 kB packed, 3.5 MB unpacked)
  and was removed after local verification.
- Full and production npm audits report zero vulnerabilities. `npm audit
signatures` verifies 299 package signatures and 102 attestations. Gitleaks
  8.30.1 finds no leaks in the 4.63 MB worktree, 60.04 KB staged diff or
  141-commit history. Actionlint 1.7.12, ShellCheck 0.11.0, seven-workflow
  policy and the Stage A scanner digest verifier pass. The source digest is
  `b4b53baff609c3fc4871a398b0242aad54e90867a20d712a8742e19beb2fb586` and is
  pinned in `stage-a.yml`. `git diff --check` passes.

These are local results, not hosted Actions, protected `main` trust-bootstrap,
administrator ruleset or independent-review evidence. No issue is marked
complete; all 37 issues remain Partial.

Issue #82 Maven/Gradle resolver follow-on — 2026-11-12, working tree based on
pushed checkpoint `d8e1338eac65452e0bf1a84a6d1778035abbdec5`:

- Captured real Maven 3.9.9 / `maven-dependency-plugin` 3.8.1 JSON from inert
  parent, API and service projects. The trees exercise a parent-provided
  version property, an imported JUnit BOM, a transitive workspace module and
  test scope. Maven's official string booleans and empty classifiers are now
  normalized instead of turning every valid export incomplete.
- Captured Gradle 8.14.3 module graphs and generated lockfiles. The API
  declaration requests Commons Lang 3.14.0 while a resolution force selects
  and locks 3.16.0; the service module resolves Commons Text and its graph.
  Nested lockfiles retain module identities and exact versions, while a
  lock-only input still has no invented edges and remains incomplete.
- Gradle lock scanning rejects unsafe relative paths and is bounded to 128
  lockfiles, 8 MiB per lockfile and 32 MiB total; exported Java graphs remain
  bounded to 100,000 nodes and 512 levels. Known Gradle configurations map to
  dependency sections, and unsupported scopes/flags remain incomplete.
- Focused ecosystem, SBOM and OSV tests pass 107/107 across 3 files. Regressions
  validate Maven JSON, exact managed versions, module edges, classifier/type
  PURLs, CycloneDX output, OSV queries, malformed flags and nested Gradle locks.
  Fixture provenance and distribution checksums are in
  `tests/fixtures/java/README.md`.

Final local verification for the #82 code group, 2026-11-12:

- Node 22.23.5: clean `npm ci --ignore-scripts` and `npm run verify` exit 0.
  Unit tests: 1,165 passed, 3 skipped across 125 files. Coverage tests: 1,161
  passed, 3 skipped across 124 files; 85.45% statements, 79.76% branches,
  92.54% functions and 87.63% lines.
- Node 24.22.1: clean install and `npm run verify` exit 0 with the same counts.
  `npm run release:check` exits 0; the verified `toolip@2.2.1` tarball contains
  522 files (715.4 kB packed, 3.5 MB unpacked) and was removed after local
  verification.
- Full and production npm audits report zero vulnerabilities. The registry
  signature audit verifies 299 package signatures and 102 attestations. Gitleaks
  8.30.1 finds no leaks in the 4.65 MB worktree, 27.77 KB staged diff or
  142-commit history. Actionlint 1.7.12, ShellCheck 0.11.0, seven-workflow
  policy and 58 Stage A tests pass. The Stage A source digest verifies as
  `6edfb94a321c4cddedf8649da4fd6778f7d19a50edacfd221ce6d598f5b17ab5` and is
  pinned in `stage-a.yml`; formatting and `git diff --check` pass.

These are local Linux results. Maven/Gradle export provenance is not bound by
Toolip to the scanned revision, conflict-omission and wider real export
matrices remain incomplete, and cancellation behavior for large Java inputs,
native platform runs, hosted CI/CodeQL and independent review remain
outstanding. #82 remains Partial; all 37 issues remain Partial.

Issue #82 Maven conflict uncertainty follow-on — 2026-11-12, working tree
based on pushed checkpoint `76987b3b33d1a3f4390f036e053b0c9af4f91c00`:

- Captured Maven 3.9.9 / `maven-dependency-plugin` 3.8.1 verbose JSON for a
  direct `commons-lang3` 3.15.0 dependency and transitive 3.14.0 dependency.
  The exporter includes both without an omitted/conflict marker, despite Maven
  selecting the direct version. The raw JSON is preserved in
  `tests/fixtures/java/maven-conflict-tree.json` (SHA-256
  `8b2e689ec5d62e301d2376c1a239fbf07297b4c68d52dd21b294fbdccfd5ddb7`).
- Toolip groups versions inside each module by artifact, type and classifier.
  When that export contains multiple versions without identifying the evicted
  node, every affected package is marked `resolutionConfidence=unknown`, a
  warning makes graph coverage Partial, and OSV withholds both versions. The
  parser does not guess which version Maven selected.
- Regression coverage checks the captured conflict output, OSV query
  withholding, an exact Maven OSV range/fixed-version result, exact Gradle
  multi-module CycloneDX PURLs, the 128-lockfile budget at its 129-file boundary,
  and static Gradle import against a build script that throws if executed.
  Focused ecosystem/SBOM/OSV suites pass 111/111; Stage A tests pass 58/58.
- Complexity: with `V` exported package records and `E` dependency edges, the
  existing breadth-first graph import is `O(V + E)` expected time and
  `O(V + E)` space. Conflict grouping adds one pass over each module and
  `O(V)` auxiliary references/identity groups, preserving expected
  `O(V + E)` total time. The conservative worst case for hash-table degradation
  is `O(V² + E)` time; Java exports are capped at 100,000 nodes and also have
  file-byte and depth limits. Peak space remains `O(V + E)`. The grouping uses
  a hash index without explicit pairwise package comparisons.

Final local verification for this #82 follow-on, 2026-11-12:

- Node 22.23.5: clean `npm ci --ignore-scripts` and `npm run verify` exit 0.
  Unit tests: 1,171 passed, 3 skipped across 125 files. Coverage tests: 1,169
  passed, 3 skipped across 124 files; 85.45% statements, 79.76% branches,
  92.54% functions and 87.63% lines.
- Node 24.22.1: clean `npm ci --ignore-scripts` and `npm run verify` exit 0
  with the same counts. `npm run release:check` exits 0; the verified
  `toolip@2.2.1` artifact contains 522 files (715.8 kB packed, 3.5 MB
  unpacked). The generated tarball was removed after verification.
- Full and production npm audits report zero vulnerabilities. Registry
  signature verification passes for 299 packages and 102 attestations.
  Actionlint 1.7.12, ShellCheck 0.11.0, seven-workflow policy, Stage A scanner
  digest verification (`d63bdbf46223d9d35d3ea95de1764b12b7e9a90b9db2e74d95d9179befe690e9`),
  and `git diff --check` pass. Gitleaks 8.30.1 reports no leaks in the 4.67 MB
  worktree, 45 KB staged diff or 143-commit history.

These results are local Linux evidence only. Maven/Gradle export provenance
is not bound to the scanned revision; broader conflict/export matrices,
large-input cancellation, hosted CI/CodeQL, cross-platform results and
independent review remain. #82 remains Partial, and all 37 issues remain
Partial.

## Composer #83 implementation checkpoint — 2026-11-12

The recovered Composer implementation now applies lock aliases to root and
transitive constraint matching while keeping branch versions as unknown package
identities; compares `composer.json` `config.platform` with lock
`platform-overrides`; carries validated Composer license metadata into CycloneDX
and SPDX; and bounds package, alias, requirement, and path-repository inputs.
Composer lock parsing yields between bounded batches and propagates cancellation
from SBOM generation. No Composer scripts, plugins, artisan commands, or PHP
build steps are executed. #83 remains **Partial**: Composer-native export
fixtures, broader ecosystem/provider and OS matrices, framework-specific rules,
and independent security review remain external or incomplete criteria.

Focused ecosystem/SBOM/OSV tests passed 120/120 across 3 files; Stage A tests
passed 77/77 across 4 files. Typecheck, compiler quality, lint, formatting,
workflow policy, and the updated protected Stage A scanner digest passed. Full
local verification for this checkpoint:

- Linux Node 22.23.5: clean `npm ci --ignore-scripts` and `npm run verify`
  exited 0. Unit suite: 1,180 passed, 3 skipped across 125 files. Coverage
  suite: 1,178 passed, 3 skipped across 124 files; 85.45% statements, 79.76%
  branches, 92.54% functions, and 87.63% lines. Build and package verification
  passed.
- Linux Node 24.22.1: clean install and `npm run verify` exited 0 with the
  same test and coverage counts. `npm run release:check` exited 0; the current
  `toolip@2.2.1` packed artifact passed isolated verification (522 files,
  720.8 kB packed, 3.5 MB unpacked). The local tarball was deleted and nothing
  was published.
- Full and production npm audits reported zero vulnerabilities. Registry
  signature verification passed for 299 packages and 102 attestations.
  Checksum-verified Gitleaks 8.30.1 reported no leaks in the 8.19 MB worktree
  or 144-commit/5.72 MB history. Actionlint 1.7.12, ShellCheck 0.11.0,
  seven-workflow policy, Stage A digest
  `836fbc7b1d13f0c499f56ac9afc94ecc2beca6457e16facdeb2cd938b4d5a5ac`, and
  whitespace checks passed.

These are local Linux results, not hosted CI or independent acceptance. All
37 implementation issues remain **Partial**; Stage A bootstrap on protected
`main`, macOS/Windows execution, Composer-native integration, and independent
CodeRabbit/security review remain outstanding.

## Pipenv #79 follow-up checkpoint — 2026-11-12

Pipfile lock source metadata is now parsed and indexed once instead of rebuilding
the source list for every package, retaining duplicate names as ambiguous.
Source records are limited to 128; Pipfile lock packages and each root
dependency table are limited to 10,000 records. Package iteration avoids
materializing unbounded `Object.entries` arrays, and lock processing yields at
bounded intervals and propagates cancellation. Budget exhaustion reports
incomplete coverage. The source-index step is expected `O(P + S)` for P package
records and S source records, instead of repeated `O(P·S)` source scans. #79
remains **Partial**: Pipenv transitive edges are absent from its lock format,
wheel bytes and declared hashes are not independently verified, and broad
platform and external review acceptance remain open.

Focused Python ecosystem/target/OSV/SBOM tests passed 127/127 across 4 files;
Stage A suites passed 77/77 across 4 files. Typecheck, compiler quality, lint,
formatting, workflow policy, and the updated Stage A scanner digest passed.
Full local verification for this checkpoint:

- Linux Node 22.23.5: clean `npm ci --ignore-scripts` and `npm run verify`
  passed. Unit suite: 1,183 passed, 3 skipped across 125 files. Coverage
  suite: 1,181 passed, 3 skipped across 124 files; 85.45% statements, 79.76%
  branches, 92.54% functions, and 87.63% lines. Build and package verification
  passed.
- Linux Node 24.22.1: clean install and `npm run verify` exited 0 with the
  same test and coverage counts. `npm run release:check` exited 0; packed
  `toolip@2.2.1` passed isolated verification (522 files, 721.4 kB packed,
  3.5 MB unpacked). The tarball was removed and nothing was published.
- Full and production npm audits reported zero vulnerabilities. Registry
  signatures passed for 299 packages and 102 attestations. Checksum-verified
  Gitleaks 8.30.1 found no leaks in the 8.21 MB worktree or 145-commit history.
  Actionlint 1.7.12, ShellCheck 0.11.0, seven-workflow policy, Stage A digest
  `ff5b5f1723e7dadd2e29830f19713bc5a40b4495e9ea92e1435ff2ab77b3236c`, and
  whitespace checks passed.

These are local Linux results. All 37 issues remain **Partial**; hosted CI,
macOS/Windows runs, protected-main bootstrap, and independent review remain
outstanding.

## P0 execution-chain parser checkpoint — 2026-11-12

**Status: code checkpoint, not completion of #95 or #96.** The ordinary
malicious-content analyzer and the independently trusted Stage A scanner now
accept bounded VS Code tasks.json JSONC (comments and trailing commas),
preserve comment markers inside quoted strings, and fail closed on unterminated
block comments or malformed task structures. This prevents legitimate JSONC
auto-run tasks from being omitted as an unsupported manifest.

Node preload entrypoints using node -r, node --require, node --import,
node --loader, and literal NODE_OPTIONS preload forms are traced to
relative local files before any lifecycle command executes. Synthetic tests
cover automatic task -> encoded local loader and npm lifecycle -> preload
loader, without executing fixtures. The trusted scanner source digest is
repinned at all three Stage A workflow locations; this changes only the
_proposed_ protected workflow on this draft branch.

Outstanding #95/#96 acceptance includes more shell/runtime indirection,
non-npm artifact provenance, large-file and false-positive/false-negative
calibration, cross-platform behavior, independently trusted main bootstrap,
server-enforced branch protections, fork PR dry runs, and reviewer acceptance.
No external protection or release-readiness claim is made here.

## Advisory bundle schema source-control correction — 2026-11-12

The documented #67 offline advisory v1 JSON Schema had not been checked into
the repository because the root toolip-*.json ignore rule covered its filename.
The schema is now committed with a narrow ignore-rule exception and fixture
checks for valid documents, invalid manifest identity, and malformed SHA-256.
The schema validates structure only: actual record counts, freshness, bundle
integrity, signed provenance, and source trust are checked by the runtime.
This resolves the missing-file failure in the source-tree snapshot test, but
does not establish external snapshot interoperability or #67 acceptance.

## Code-completion classification — 2026-11-13

**Authority:** PR #104 at `53fe3f9c`. This section supersedes the previous
10/26/1 mixed code-and-acceptance matrix. It classifies the **code** only.

**22 code implemented, pending verification; 14 require additional code;
1 later-phase implementation (#86) is not code-complete.**

An issue is code-implemented when the described supported functionality
and fail-closed boundaries exist in source, with no remaining material
implementation gap identified in this review. This is a source-backed
engineering classification, **not an independent proof of correctness**.
Discovery of a defect or an uncovered requirement reopens code status.
Unsupported input must remain explicitly unknown, not silently clean.

**An issue's GitHub acceptance status is separate.** All 37 tracked issues
remain open/partially accepted until their exact checklists, full CI,
security review, supported-platform coverage and merge are complete.
Do not replace any `Refs #N` with `Closes #N` solely because code is implemented.

| Batch / issue | Code-completion status                                                    | Implementation evidence or exact code gap                                                                                                                                                                                                                                                                                                                                                                                  | Separate verification or acceptance                                                                                                                                     |
| ------------- | ------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 07 / #54      | CODE IMPLEMENTED — verification pending                                   | MCP read-only authorization, canonical-root containment, budgets and abort handling are implemented.                                                                                                                                                                                                                                                                                                                       | Independent security review and Node/OS CI.                                                                                                                             |
| 07 / #56      | CODE INCOMPLETE — implementation required                                 | Finish shared snapshot/scheduler cancellation and memory-budget remediation under concurrent large scans; prove unchanged/changed dependency-component equivalence.                                                                                                                                                                                                                                                        | Scale/heap metrics, Node/OS CI and review.                                                                                                                              |
| 07 / #57      | CODE IMPLEMENTED — verification pending                                   | Strict versioned policies, trusted organization overrides, suppression expiry, policy CLI and shared decision outputs are implemented.                                                                                                                                                                                                                                                                                     | Organization provisioning integration, CI contract matrix and review.                                                                                                   |
| 08 / #28      | CODE IMPLEMENTED — verification pending                                   | Frozen scripts-disabled upgrade installs, isolated worktree tests, cancellation and rollback are implemented.                                                                                                                                                                                                                                                                                                              | Native pnpm/Yarn runners, Windows and hosted CI.                                                                                                                        |
| 08 / #36      | CODE IMPLEMENTED — verification pending                                   | Supported npm/pnpm/Yarn and static PnP imports bind to exact instances; unsupported dynamic resolution remains explicitly unknown.                                                                                                                                                                                                                                                                                         | Generated PnP fixtures and independent OS verification.                                                                                                                 |
| 08 / #37      | CODE IMPLEMENTED — verification pending                                   | Canonical npm scoped/alias PURLs, distinct installed identities and CycloneDX/SPDX conformance paths are implemented.                                                                                                                                                                                                                                                                                                      | Golden manager fixtures, full matrix and review.                                                                                                                        |
| 08 / #38      | CODE IMPLEMENTED — verification pending                                   | deps.dev calls are bounded, deduplicated and retry-aware; 429, 404, cancellation and unknown results are handled.                                                                                                                                                                                                                                                                                                          | Live provider throttling, cross-platform CI.                                                                                                                            |
| 08 / #43      | CODE IMPLEMENTED — verification pending                                   | Missing/invalid lockfiles and unresolved manifest ranges stay unknown instead of fabricated installed versions.                                                                                                                                                                                                                                                                                                            | Mixed-manager/protocol adversarial fixtures and CI.                                                                                                                     |
| 08 / #64      | CODE IMPLEMENTED — verification pending                                   | npm, pnpm and Yarn preserve exact package instances, aliases, peer contexts, workspace edges and lockfile checksums. Only exact HTTPS npm public-registry hosts receive `lockfile` confidence; missing/custom origins remain `unknown`, and Yarn Berry checksums remain declared/unverified. Real npm/pnpm/Yarn Classic and Yarn Berry 4.5 generated fixtures exercise exact graphs, SBOM PURLs, aliases and reachability. | Supported Node/OS matrix, independent review and external acceptance.                                                                                                   |
| 09 / #39      | CODE IMPLEMENTED — verification pending                                   | TypeScript lexical symbol resolution, bounded aliases/re-exports, shadowing and targeted security-flow rules are implemented.                                                                                                                                                                                                                                                                                              | Broader safe/unsafe calibration and independent review.                                                                                                                 |
| 09 / #40      | CODE INCOMPLETE — implementation required                                 | Finish the repository-wide hot-path inventory, fix any remaining quadratic or unbounded paths, and record source-backed worst-case time and peak space per feature.                                                                                                                                                                                                                                                        | Reproducible 1k/10k/50k measurements and review.                                                                                                                        |
| 09 / #86      | DEFERRED PHASE — code not complete                                        | Implement later-size benchmark harness and 100k/250k post-merge, 500k/1M/2M qualification and 10M stress when roadmap milestones permit.                                                                                                                                                                                                                                                                                   | Deferred benchmark qualification; not code-complete.                                                                                                                    |
| 10 / #58      | CODE IMPLEMENTED — verification pending                                   | Bounded EPSS/KEV provenance, alias normalization, staleness and risk prioritization are implemented.                                                                                                                                                                                                                                                                                                                       | Live-feed outage and risk calibration review.                                                                                                                           |
| 10 / #59      | CODE IMPLEMENTED — verification pending                                   | Exact-instance VEX decisions, signed authority verification, conservative statuses and bounded remediation paths are implemented.                                                                                                                                                                                                                                                                                          | Independent VEX conformance/interoperability.                                                                                                                           |
| 10 / #67      | CODE IMPLEMENTED — verification pending                                   | Offline signed/hashed advisory snapshots, atomic refresh, freshness coverage and published JSON Schema are implemented.                                                                                                                                                                                                                                                                                                    | External bundle/tenant/provider compatibility and CI.                                                                                                                   |
| 10 / #68      | CODE IMPLEMENTED — verification pending                                   | Stable baselines, signed local history, concurrency-safe writes and incomplete-aware trends/SLA are implemented.                                                                                                                                                                                                                                                                                                           | External monotonic audit checkpoint is outside local-history guarantee; review.                                                                                         |
| 10 / #90      | CODE IMPLEMENTED — local verification passed; acceptance pending          | Public npm health, maintainer/release anomaly signals, origin isolation, opt-in privacy and unknown states are implemented.                                                                                                                                                                                                                                                                                                | Broad calibrated benign corpus, cross-platform CI and independent history/ownership review.                                                                             |
| 11 / #60      | CODE INCOMPLETE — implementation required                                 | Extend bounded TS taint models for dynamic/external APIs and enforce URL rebinding/redirect and race-safe canonical filesystem path handling. Computed filesystem namespace calls are now treated as exact sinks for literal methods and conservative sinks for dynamic keys; dynamic module loading, additional external APIs, and race-safe filesystem identity proof remain open.                                       | Focused AST security suite: 45 passed; typecheck and targeted Biome lint passed on Linux Node 24.22.1. Cross-project adversarial corpus and supported OS checks remain. |
| 11 / #61      | CODE INCOMPLETE — implementation required                                 | Model nested tenancy, indirect ownership, shared-resource grants and aliased/re-exported guards across supported frameworks without assuming authorization. Direct and cross-file guards now must reference the same statically visible request-controlled identifier as the guarded lookup; when the lookup identifier is only an unresolved alias, a guard is not accepted as proof.                                     | Multi-framework positive/negative fixtures and accuracy rates.                                                                                                          |
| 11 / #89      | CODE INCOMPLETE — implementation required                                 | Cover cross-file asynchronous races, unresolved awaits, database/Redis lock semantics and broader transaction isolation with bounded proofs. A new low-confidence TLP-RACE-004 flags discarded `$transaction`/`transaction` calls and unobserved `.then/.catch/.finally` chains on recognized database clients; awaited and returned promises are accepted, and custom client names are left unknown.                      | Safe-concurrency versus double-spend/TOCTOU corpus and review.                                                                                                          |
| 11 / #91      | CODE INCOMPLETE — implementation required                                 | Model schema-derived sensitive fields, recognized application redactors, external serializer contracts and additional dynamic/outbound sinks.                                                                                                                                                                                                                                                                              | Redaction-safe adversarial corpus and false-positive calibration.                                                                                                       |
| 11 / #95      | CODE INCOMPLETE — implementation required                                 | Extend execution-chain analysis beyond literal shell assignments to bounded indirect/runtime wrappers, archive extraction-and-execute and overlooked executable formats; retain explicit unknown.                                                                                                                                                                                                                          | Adversarial chains, accuracy metrics and CI.                                                                                                                            |
| 12 / #62      | CODE IMPLEMENTED — verification pending                                   | Supported Terraform, Kubernetes and GitHub Actions static checks with bounded parse/coverage and explicit unknowns are implemented.                                                                                                                                                                                                                                                                                        | Native IaC conformance, malformed/large-file and OS matrix.                                                                                                             |
| 12 / #63      | CODE IMPLEMENTED — verification pending                                   | Stage-aware Dockerfile parser handles bounded continuations, ARG escapes/substitutions, inheritance and unknown external image metadata.                                                                                                                                                                                                                                                                                   | Docker grammar fixtures, redaction and cross-platform CI.                                                                                                               |
| 13 / #65      | CODE IMPLEMENTED — verification pending                                   | Canonical signed report/SBOM evidence, trust stores, verification and bounded artifact attestations are implemented.                                                                                                                                                                                                                                                                                                       | OIDC/publisher interoperability and independent trust review.                                                                                                           |
| 13 / #66      | CODE IMPLEMENTED — verification pending                                   | Signed declarative packs and opt-in no-import signed WASM plugins with bounded resources and fail-closed results are implemented.                                                                                                                                                                                                                                                                                          | Adversarial OS/runtime matrix and independent sandbox review.                                                                                                           |
| 13 / #77      | CODE IMPLEMENTED — verification pending                                   | Pinned npm artifact digest, origin/issuer/source attestation, private-scope privacy and pre-install trust checks are implemented.                                                                                                                                                                                                                                                                                          | Private registry, issuer rotation and real publisher provenance.                                                                                                        |
| 14 / #79      | CODE IMPLEMENTED — verification pending                                   | Exact Python lock identities, marker/extra-specific target variants, PEP 440 root edges and OSV/PURL integration are implemented; Pipenv transitive edges and artifact bytes remain explicitly incomplete/unverified.                                                                                                                                                                                                      | PyPI/provider, supported OS matrix and independent artifact-provenance review.                                                                                          |
| 14 / #80      | CODE IMPLEMENTED — verification pending                                   | Bounded Go module/workspace inventory, opt-in isolated MVS with official proxy/sumdb, replacement/retraction warnings, canonical checksum validation, and explicit unknown status for offline/vendor bytes that cannot be authenticated.                                                                                                                                                                                   | Native Go multi-OS and offline sumdb fixtures; independent checksum/vendor provenance review.                                                                           |
| 15 / #81      | CODE IMPLEMENTED — local verification passed; external acceptance pending | Cargo.lock v3/v4 identities, workspace feature unification and target cfg edges are checked against generated Cargo metadata references. Stage A verifies supported crates.io archive bytes against lock checksums and the protected operator policy. The deterministic Cargo lock-chain fixture benchmarks 1k/10k/50k packages; unavailable registry features remain explicitly unknown.                                  | Native Windows/macOS, independent Cargo metadata/artifact review.                                                                                                       |
| 15 / #82      | CODE IMPLEMENTED — local verification passed; external acceptance pending | Maven export manifests bind to captured bytes and a trusted snapshot revision when available; stable module IDs derive from coordinates/project paths independent of export order; ambiguous roots fail incomplete. Maven parent/BOM/conflict, Gradle lock, multi-module and provenance regressions pass.                                                                                                                  | Native supported-OS CI, additional authoritative exports and independent review.                                                                                        |
| 15 / #83      | CODE IMPLEMENTED — verification pending                                   | Composer lock prod/dev/alias/platform/license parsing, exact Packagist identities, SBOMs and read-only Laravel profile are implemented; framework-specific future rules are separate.                                                                                                                                                                                                                                      | Native Composer fixtures, provider and supported OS.                                                                                                                    |
| 16 / #69      | CODE IMPLEMENTED — verification pending                                   | Exact Git base/head/index PR diffs, changed lines/renames, bounded evidence and incomplete-aware results are implemented.                                                                                                                                                                                                                                                                                                  | Live GitHub privacy/providers and CI.                                                                                                                                   |
| 16 / #70      | CODE IMPLEMENTED — verification pending                                   | SARIF 2.1.0, redacted outputs, pinned GitHub Action and opt-in Code Scanning upload are implemented.                                                                                                                                                                                                                                                                                                                       | Hosted GitHub ingest, fork permissions and CodeQL.                                                                                                                      |
| 16 / #84      | CODE IMPLEMENTED — verification pending                                   | GitHub App webhook auth/replay, allowlists, bounded scheduled work and exact-SHA checks are implemented.                                                                                                                                                                                                                                                                                                                   | Live App installation, permissions and scheduler.                                                                                                                       |
| 16 / #85      | CODE IMPLEMENTED — verification pending                                   | Frozen no-script upgrade PRs, policy/scorecard gates, rollback and guarded remote cleanup are implemented.                                                                                                                                                                                                                                                                                                                 | Live GitHub PR/provider and Windows.                                                                                                                                    |
| 16 / #96      | CODE INCOMPLETE — implementation required                                 | Finish trusted pre-execution bootstrap and non-npm artifact provenance coverage; handle untrusted workflows and unsupported script/manifest chains before Stage B.                                                                                                                                                                                                                                                         | Admin-owned protected-main ruleset, secure fork runs and review.                                                                                                        |

### Code implementation still required

These issues have **known code or required test-fixture implementation gaps**
as specified in the table: #40, #56, #60, #61, #63, #64, #79, #80,
#81, #82, #89, #91, #95 and #96. No testing-only handoff is justified
for these issues yet.

### Deferred rather than code-complete

Issue #86 has a time-dependent qualification schedule: the present
1k/10k/50k harness is implemented, but larger-scale harness support
and 100k/250k after-merge plus final 500k/1M/2M/10M runs remain.
Do not falsely classify #86 as code-complete or a current-batch blocker
before its designated roadmap phase.

### Verification and acceptance are independent axes

- **Local testing:** focused or whole-suite checks may have passed at
  earlier commits. No new Node/OS test result is implied by this
  documentation-only classification update.
- **External acceptance:** platform CI, CodeQL, CodeRabbit, live
  providers, protected-main rulesets and admin-owned Stage A bootstrap
  must be verified separately, without treating Markdown as enforcement.
- **Issue lifecycle:** leave PR #104 OPEN and DRAFT and every linked
  implementation issue open. Preserve all 37 `Refs #N` in PR metadata.
  Do not merge, publish npm, create a tag or release.

### Most recent code evidence

- **#95/#96:** non-executing static shell-literal references and overflow
  fallbacks are in `src/analyzers/malicious-content/analyzer.ts` and
  `scripts/stage-a-gate.mjs`; dynamic wrappers remain incomplete.
- **#37:** scoped npm PURL fixtures cover pnpm, Yarn Classic and Yarn
  Berry in CycloneDX and SPDX (`tests/core/sbom.test.ts`).
- **#67:** signed advisory snapshot JSON Schema is checked in and
  validated (`docs/schemas/toolip-advisory-bundle-v1.schema.json`).

### Further coding progress — 2026-11-13 (pre-acceptance checkpoint)

The following changes were implemented locally after the 22/14/1
classification. **They do not make any of the 14 code-incomplete issues
code-complete**. Reassess each only after its full implementation scope is closed.

- **#63 Dockerfile:** malformed `@sha256:` digests no longer count as
  immutable image pins; unresolved `FROM --platform` is partial; escape
  directives after the opening parser directive block are ignored and
  reported incomplete. Added positive/negative tests (25 Dockerfile tests).
- **#64 pnpm/Yarn:** a missing optional Yarn peer explicitly marked
  `peerDependenciesMeta.optional` no longer produces a fictitious missing
  required edge, while missing required peers remain incomplete.
  The resolver focused suite passed 20 tests.
- **#91 sensitive flow:** `console.table` and `console.dir` are now
  recognized as credential-disclosure logging sinks, with redacted
  source evidence; 10 focused tests passed.
- **#95 and #96 execution-chain security:** non-executing analysis
  follows one or two unambiguous, ordered shell aliases to local files.
  Reassignment and POSIX single-quoted aliases do not produce
  fabricated execution traces. Normal and trusted Stage A tests
  passed 95 across two focused suites. The protected trusted scanner
  digest is updated after the full source changes.

Node 24 unit verification at this source state: **1,207 passed,
3 skipped across 125 suites**. Coverage, build, packed artifact,
Node 22, supported operating systems, CodeQL and CodeRabbit
must be recorded from their actual executions; do not infer passage
from this unit result. All 37 issue checklists and `Refs #N` remain open.

## 2026-11-13 implementation checkpoint (not acceptance)

This checkpoint is the actual source/test delta from the PR #104 baseline
\`e316d34266df45a1a2500b31459885b7178a151b\`. It corrects earlier
false-negative/false-positive behavior, but **it does not promote an issue
to code-complete merely because a focused test passes**. The 14 issue
statuses in the acceptance matrix above remain incomplete until their
entire remaining code gaps have been implemented. All GitHub issues remain
open; this combined PR must remain Draft.

| Issue | Verified source implementation added                                                                                                                                                                                                                                                                                                                                      | Code still required before issue-level code completion                                                                                                        |
| ----- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| #40   | Bounded immutable discovery now enforces unique path identities and prevents forged reused paths without introducing a repeated per-file prefix traversal.                                                                                                                                                                                                                | Finish the codebase-wide worst-case hot-path/time-space inventory, close detected high-growth paths and record independent dimension curves.                  |
| #56   | Snapshot capture now rejects duplicate/forged relative-to-absolute identities; the doctor preserves **partial** coverage under a low scan budget rather than throwing. Corrupt cache, import-component and cancellation fixtures remain.                                                                                                                                  | Finish concurrent scan/worker retained-memory and cancellation audit with equivalence tests under load.                                                       |
| #60   | An SSRF hostname allowlist is no longer proof against DNS rebinding; only public literal IPv4 with redirects rejected can suppress the candidate, excluding special-use IP blocks.                                                                                                                                                                                        | Close dynamic/external API taint and remaining filesystem identity/race cases without unbounded checker work.                                                 |
| #61   | Scoped query ownership no longer accepts an unrelated \`include\` filter, and \`OR\` branches must each constrain access (including recognized shared grants).                                                                                                                                                                                                            | Finish framework guard aliases/re-exports, indirect grants and measured framework corpus false-negative/positive rates.                                       |
| #63   | Dockerfile escaped \`FROM\` variables no longer become trusted digest pins.                                                                                                                                                                                                                                                                                               | Finish Docker ARG escape/continuation semantics and final-stage inheritance/remote-image uncertainty corpus.                                                  |
| #64   | Yarn Berry retains package-level optional/required peer metadata; pnpm continues to rely on exact snapshot peer resolutions rather than inventing manifest edges.                                                                                                                                                                                                         | Complete authoritative registry-origin/hoisting and generated package-manager protocol matrices.                                                              |
| #79   | Pipenv lock metadata's required Python version is matched against the explicit target; mismatches remain \`unknown\` rather than installed proof.                                                                                                                                                                                                                         | Add trusted transitive metadata and independent wheel/source-archive hash verification.                                                                       |
| #80   | Conflicting \`go.sum\` \`/go.mod\` hashes now raise explicit risk even if archive hashes agree.                                                                                                                                                                                                                                                                           | Close vendored-byte and offline checksum-database proof and multi-module replacement/retract cases.                                                           |
| #81   | Conflicting Cargo.lock duplicate source/name/version identities are deduplicated, flagged \`unknown\` and their ambiguous outgoing edges suppressed, while preserving the existing conflict warning.                                                                                                                                                                      | Compare target/feature-unification results against authoritative Cargo metadata and registry artifact bytes.                                                  |
| #82   | JVM export manifests use captured byte hashes and, when available, the trusted snapshot/PR Git revision. Module identities derive from semantic root coordinates, independent of export order; duplicate or missing identities fail incomplete. Maven classifier/parent/BOM, Gradle lock-selection, source-revision, and multi-module fixtures cover the supported paths. | Verify additional authoritative Maven/Gradle exports, supported OS CI, and independent review.                                                                |
| #89   | Transaction isolation suppresses a race only for recognized callback-scoped database clients; unrelated nested CAS calls no longer suppress non-atomic write candidates.                                                                                                                                                                                                  | Finish cross-file async race, Redis/lock model, uncertain await and concurrency-corpus acceptance.                                                            |
| #91   | TypeScript \`@sensitive\`/related field tags flow through the project checker into redacted output findings; locally shadowed helpers and arbitrary object methods are not assumed to redact.                                                                                                                                                                             | Close external serializer/redaction contracts and dynamic outbound-flow coverage.                                                                             |
| #95   | Archive creation/list operations are no longer mistaken for unpack-and-execute; positive bundled \`tar -x\` and POSIX \`tar xvf\` execution chains remain detected without running payloads.                                                                                                                                                                              | Expand bounded indirect/runtime wrappers, disguised formats and false-positive measurement corpus.                                                            |
| #96   | The same archive-chain correction is enforced in the protected Stage A scanner, with fail-closed benign/malicious workflow fixtures and updated three-way trusted-source digest pin.                                                                                                                                                                                      | Complete non-npm artifact-origin/provenance support and trusted bootstrap/ruleset integration; GitHub-owned protections also require maintainer verification. |

### Verified local quality gates for this checkpoint

Node 24.22.3 \`npm run verify\` exited **0** after the fixes above:
**125 unit test files, 1,230 tests passed and 3 skipped**; coverage
**124 test files, 1,228 tests passed and 3 skipped**.
The V8 coverage report measured **85.90% statements, 80.48% branches,
92.62% functions and 88.26% lines**. Typecheck, Biome lint, Prettier
formatting, lock/policy checks, npm audit, build and installed/packed-package
verification passed. This is local Node 24 evidence, **not Node 22 or
Windows/macOS CI**. The initial 2026-11-13 full run exposed an explicit
budget-limit integration regression; it was fixed and the clean full rerun
passed. Another instrumentation-only run required a more realistic timeout
for the 513-file AST correctness fixture.

The code checks tied to these changes live in
\`tests/application/project-snapshot.test.ts\`,
\`tests/git/coverage-gating.test.ts\`,
\`tests/core/ecosystem-inventory.test.ts\`,
\`tests/core/package-manager-resolvers.test.ts\`,
\`tests/analyzers/{ast-security-analyzer,authorization-analysis,concurrency-analysis,dockerfile-analyzer,sensitive-data-flow,malicious-content}.test.ts\`,
and \`tests/core/stage-a-gate.test.ts\`. Cross-platform Node/OS acceptance,
CodeRabbit/CodeQL and all provider-backed acceptance remain separate gates.

No CI, GitHub branch rule, report, npm release or unpublished build is
claimed to be an external validation of this checkpoint.

## 2026-11-13 Dockerfile implementation checkpoint (issue #63)

**Code added, issue still incomplete:** The stage graph now distinguishes
bounded `COPY --from=<prior-stage>` references from an external
image `COPY --from=<registry/image:tag>`. The latter emits the
new `TLP-DOCKER-008` finding unless pinned with an exact
SHA-256 digest. Variable-based, invalid-index and ambiguous or future-stage
references remain **partial coverage**, never proof of a trusted source.
Global `ARG` defaults used in `FROM` may be
externally overridden and can no longer establish verified base-image
pinning, even when their declared default embeds a digest. Previously
checked unpinned defaults remain low-confidence evidence. All reports
retain redacted instruction data; the analyzer does not execute Docker or
resolve external image metadata. The focused 28-case Dockerfile test
suite and TypeScript typecheck passed.

**Remaining code acceptance:** Complete Dockerfile ARG escape/continuation
grammar and unsupported-instruction corpus, final-stage inheritance
adversarial fixtures, platform-specific input cases, and broader
integration/negative fixtures; native Node/OS CI, security review and
package verification remain independent release acceptance gates.
No issue closure, PR promotion, tag or release is authorized by this
checkpoint.

## 2026-11-14 local continuation — Docker escape-aware ARG expansion

Issue #63 remains code-incomplete. ARG expansion now follows the active Docker escape character and leaves escaped references unresolved; `-`, `:-`, `+`, and `:+` fallback modifiers are modeled, while other shell-style modifiers remain unknown. Regression fixtures cover default backslash and custom backtick escapes and set/non-empty fallback behavior. Expansion uses O(B) time and O(B) additional space for B input bytes. Focused Docker tests passed (30/30) and TypeScript typecheck passed on Node 24.22.1/Linux. Broader Docker grammar, final-stage, remote-image, cross-platform and security acceptance remains open.

Follow-up adversarial fixtures cover unsupported pattern/error modifiers, redacted diagnostic evidence, odd/even variable-escape parity under both supported Docker escape characters, custom frontend uncertainty and cumulative expansion-budget exhaustion. Focused Docker and CLI tests pass 39/39. The actual `docker-scan --json` report is checked for secret redaction; a 2,000-line continuation fixture covers the parser's linearized join, and repeated 1 MiB ARG expansion is capped at 8 MiB per Dockerfile. On Linux Node 24.22.1, the latest `npm run release:check` passed: 1,274 tests passed and 3 skipped, coverage tests passed 1,272 with 3 skipped (85.94% statements, 80.64% branches, 92.72% functions, 88.22% lines), workflow/lockfile checks, zero-vulnerability audit, typecheck, quality, lint, formatting, build, and `toolip@2.2.1` packed-artifact verification. `npm audit signatures` verified 299 registry signatures and 102 attestations. This is Linux-only local evidence; the Gitleaks and CodeQL executables were unavailable locally, and hosted security scans plus Node/OS matrix remain pending. Issue #63 stays partial pending independent review, external image/frontend semantics and the supported-platform acceptance corpus.

## 2026-11-14 local continuation — cache serialization preflight for #56

`AnalysisResultCache.setWithDigest()` previously serialized arbitrary task output before applying its entry-size cap, so an oversized result could cause an unbounded transient buffer despite bounded retained cache bytes. The cache now estimates supported values before serialization and skips outputs beyond a 2× per-entry transient estimate; accessor properties and unsupported host/class values are skipped without invoking getters. No digest is returned for skipped values, so incremental dependents conservatively rerun rather than reuse stale output. Tests cover a 1 MiB buffer, 100k-element nested array and object, getter non-invocation, and dependent recomputation when a dependency is too large to cache. The project-snapshot and scheduler suites pass 45 tests. Small configured cache entries continue to store normally. Whole-process concurrent scan memory, large AST construction and external review remain open. Issue #56 is still partial.

The latest full `npm run release:check`, rerun after the AST worker change, passed on Linux with Node 24.22.1: unit tests 1,278 passed / 3 skipped, coverage tests 1,276 passed / 3 skipped (85.15% statements, 80.11% branches, 92.76% functions, 87.75% lines), workflow/lockfile checks, zero-vulnerability audit, typecheck, quality, lint, formatting, build and packed `toolip@2.2.1` verification. The protected Stage A scanner pin was recalculated to `eacc8610ab763dfe13c09965d5b2763089489d319e12446bb826ce1fd68b7595` and verified locally. `npm audit signatures` verified 299 registry signatures and 102 attestations at the previous checkpoint. Hosted checks, independent review and the supported Node/OS matrix remain pending.

## 2026-11-14 local continuation — lazy-load TypeScript in AST worker client

The AST worker client no longer eagerly imports `source-analysis.ts` into the main thread. Worker-backed scans load the TypeScript compiler only in the worker; the inline analyzer path dynamically imports it when invoked. AST worker, snapshot and Security Doctor integration tests pass (32 tests). The 1k/10k/50k scorecard benchmark is saved in `docs/benchmarks/toolip-v3.2.1-pr104-ast-worker-lazy-import-2026-11-14-linux-node24.jsonl` with SHA-256 `d3870a5ad38fe6df36d41fea4409f237fef5c27d0f3bb8fa005a18b7e13f3074`. Every generated scorecard completed with full coverage; 50k cold was 20.34 s / 859.5 MiB RSS, warm was 4.60 s / 944.8 MiB, one-file incremental was 4.96 s / 1,104.7 MiB, and a concurrent pair was 9.60 s / 1,013.0 MiB. The matching baseline concurrent pair measured 1,038.4 MiB, so this one sample does not establish a material improvement. Whole-process peak remains above 1 GiB for incremental scans, and cross-platform/repeated measurements and independent review remain open. The latest full release check passed after this AST-worker change and after adding the benchmark artifact; independent and cross-platform acceptance remain open.

## 2026-11-14 local continuation — Yarn Berry alias graph regression for #64

Added a Yarn Berry v8 lock fixture regression with two aliased React versions. It asserts exact target package names and versions, alias edge metadata and absent registry/tarball fields; the resolver does not manufacture registry provenance when the lockfile does not record it. `tests/core/package-manager-resolvers.test.ts` passes 38 tests. The fixture is parser-level rather than a newly generated lockfile because Corepack Yarn could not connect to its registry from this environment. The subsequent full `npm run release:check` passed: 1,279 unit tests passed / 3 skipped, 1,277 coverage tests passed / 3 skipped (85.15% statements, 80.11% branches, 92.76% functions, 87.75% lines), plus workflow, audit, typecheck, quality, build and package verification. Issue #64 remains partial pending the complete manager-generated registry/protocol matrix, cross-platform runs and independent review.

## 2026-11-14 local continuation — Docker stage-name grammar for #63

The stage alias parser accepted only letters, digits and underscores, rejecting valid dotted and hyphenated Docker stage names. It now accepts those names and resolves them case-insensitively through both `FROM <stage>` inheritance and `COPY --from=<stage>`. A two-stage regression verifies inherited non-root user/health-check metadata and internal COPY provenance; the Docker analyzer/CLI focused suites pass 40 tests. The trusted Stage A digest was recalculated to `757284878af1e5b52cd99ae676fe789570c9f1d70d569d28c61e12b0d68ddf24`. Issue #63 remains partial for broader Docker grammar, remote-image semantics, cross-platform coverage and independent review.

The resumed full `npm run release:check` passed on Linux with Node 24.22.1: 1,280 unit tests passed / 3 skipped, 1,278 coverage tests passed / 3 skipped (85.15% statements, 80.11% branches, 92.76% functions, 87.75% lines), workflow and lockfile checks, zero-vulnerability audit, typecheck, quality, lint, formatting, build and packed `toolip@2.2.1` verification. This is local Linux evidence; cross-platform and independent review remain outstanding.

## 2026-11-14 local continuation — reduce snapshot adapter peak allocations for #56

`dependencyFileSourceFromSnapshot()` previously materialized an intermediate tuple array while building its path/content map, then allocated a second full path array from the map keys. The adapter now fills the same map and returned path list in one pass. Time remains O(F); retained additional space remains O(F) for the map and path list, while peak temporary allocation falls from O(F) tuple/key arrays to O(1) loop temporaries beyond those required outputs. Snapshot/dependency integration tests passed (26 tests), as did TypeScript typecheck, Prettier and `git diff --check` on Linux Node 24.22.1. This is a targeted allocation reduction, not evidence that whole-process or concurrent 50k-file peak memory is solved; #56 remains partial pending measured concurrent heap/RSS, full invalidation equivalence, cross-platform and independent review.

### 2026-11-14 snapshot hashing and shared-adapter follow-up — #56

Snapshot capture now sorts discovered paths before reads, builds previous/reusable maps with direct loops, counts reused bytes during map construction, and streams lock/config digest arrays and snapshot-ID file tuples instead of creating full intermediate tuple arrays and one complete JSON string. The dependency-file view is memoized for each immutable snapshot, so concurrent analyzers reuse the same path list and content index. A regression reconstructs the prior JSON digest inputs to check digest equivalence and deterministic results with reversed discovered-file order; snapshot, scorecard and scheduler suites pass **61/61, zero skipped**, and `npm run typecheck` passes on Linux Node 24.22.1. The same 54-row 1k/10k/50k benchmark was rerun; its raw data and limits are documented in `docs/BENCHMARKS.md` and `docs/COMPLEXITY-AUDIT.md`. The 50k incremental run still sampled 599 MiB heap / 1,246 MiB RSS, while the concurrent pair sampled 1,035 MiB RSS. This is an allocation reduction with fresh evidence, not an issue-completion checkpoint: whole-process memory budgeting, cancellation-under-load and full cache invalidation/equivalence acceptance remain open. No push was made.

The protected Stage A scanner digest includes the complete `src/**/*.ts` set, so this source change required repinning the three workflow references to `ff63ef61652c6b2fa3dbfb1efd2437481b711ad649cfc2900d23813caef79395`. The local digest verifier and workflow policy check pass with the updated pin.

The subsequent full `npm run release:check` passed on Linux Node 24.22.1: unit tests 1,280 passed / 3 skipped; coverage tests 1,278 passed / 3 skipped (85.16% statements, 80.11% branches, 92.74% functions, 87.77% lines); workflow/lockfile checks, zero-vulnerability audit, typecheck, quality, lint, formatting, build and packed `toolip@2.2.1` verification passed. `npm run audit:signatures` verified 299 registry signatures and 102 attestations. Gitleaks, CodeQL and actionlint executables are unavailable in this runtime, and hosted CI/security review plus Node 22/macOS/Windows acceptance remain outstanding.

After the #95/#96 source change below, the protected Stage A digest was recalculated to `fb01b0634b0f5243d2e8937b240f6fe45149b6fed4b0cfdff10101f846c7f323`; all three workflow pins use this latest value.

## 2026-11-14 local continuation — static shell `-c` path aliases for #95/#96

The content-aware execution-chain analyzer and protected Stage A scanner now trace an exact earlier literal local target passed through `sh -c`, `bash -c` or `zsh -c`. The bounded alias resolver still rejects reassigned, single-quoted, interpolated and ambiguous values; no shell or payload is executed. Dynamic shell `-c` targets, shell `eval` command text and variable-selected `exec` targets produce an explicit unresolved/incomplete result. Repository-analyzer and Stage A regressions assert both the positive entrypoint-to-disguised-payload trace and fail-closed unknown cases. Focused malicious-content and Stage A suites passed 105 tests; typecheck, formatting and `git diff --check` passed on Linux Node 24.22.1. The complexity audit records the added `O(B)` scan / `O(R)` target space and depth-16 alias limit. These patterns do not resolve general runtime command construction; #95/#96 remain incomplete for unsupported archives/provenance, bootstrap and external rule enforcement.

The full local `npm run release:check` passed after the added `eval`/dynamic-`exec` unknown-state cases: 1,286 unit tests passed / 3 skipped; coverage tests 1,284 passed / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); workflow/lockfile checks, zero-vulnerability dependency audit, typecheck, quality, lint, formatting, build and packed `toolip@2.2.1` verification passed. `npm run audit:signatures` verified 299 registry signatures and 102 attestations. The Stage A scanner digest verifier passed at `fb01b0634b0f5243d2e8937b240f6fe45149b6fed4b0cfdff10101f846c7f323`. Gitleaks, CodeQL and actionlint are unavailable locally; hosted CI and Node 22/macOS/Windows checks remain unverified.

## 2026-11-14 local continuation — strict Fetch redirect sanitizer for #60

`redirectsBlocked()` previously accepted any object containing one `redirect: 'error'` property. A later duplicate property or spread can override that value, incorrectly allowing a tainted URL flow to be suppressed. The guard now requires exactly one direct redirect property and rejects all spreads and computed keys. Tests cover `{ redirect: 'error', ...options }` and `{ redirect: 'error', redirect: 'follow' }`; both remain SSRF findings while a single literal error policy against a public IPv4 allowlist remains suppressed. The focused AST security suite passes 41 tests; typecheck, formatting and diff check passed on Linux Node 24.22.1. Stage A pins must be recalculated because its digest includes all `src/**/*.ts`. This is one sanitizer correction; URL rebinding, dynamic API models, DNS verification, file identity races, cross-project calibration and external review remain open for #60.

The Stage A digest after this correction is `2b27f7843050577e94ffac73670f888e2c2ed47847babc82bef55db8bfb2f6c8`; all three workflow references use it.

The follow-up URL mutation correction recalculated the source pin to `5b3e77ad88706ba84e3d8c669efb51084d8ad5949f6c1b5b1bd6d9d6256e2a2c`; all three workflow references use this latest digest.

The alias-aware URL mutation follow-up recalculated the Stage A source digest to `83b1e2d82214baa465ecb476e26684b03c380d6d95a71ae677c239c7d61a1aea`; all three workflow references use this value.

The reachability alias-index change recalculated the Stage A source digest to `5788da801536e41917d7898331f559166fed89b86a34fbb1936ad3c48e814b83`; all three workflow references use this value.

After indexing Yarn installed-instance validation, the Stage A source digest is `608c6c202e4e183a86a691b4e39ae794bd1ef1bacd8fee96c100a29a82fa330b`; all three workflow references use this value.

After the #61 authorization predicate tightening, the Stage A source digest is `0fa676c161d8bd4c891a2dd0bf5013fdfa6cc2e2a17e6151f39cafcd1b572381`; all three workflow references use this value.

The full local `npm run release:check` passed after the redirect-override and direct/aliased-helper URL mutation regressions: 1,289 unit tests passed / 3 skipped; coverage tests 1,287 passed / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); workflow/lockfile checks, zero-vulnerability dependency audit, typecheck, quality, lint, formatting, build and packed `toolip@2.2.1` verification passed. `npm run audit:signatures` verified 299 registry signatures and 102 attestations. The Stage A digest verifier passed at `83b1e2d82214baa465ecb476e26684b03c380d6d95a71ae677c239c7d61a1aea`. Gitleaks, CodeQL and actionlint remain unavailable locally; hosted CI and Node 22/macOS/Windows acceptance remain unverified.

## 2026-11-14 local continuation — reachability alias join for #40

Reachability request-name alias deduplication used a repeated array `.some()` over all accumulated installed identities. Replaced that membership scan with a per-request-name `Set<string>` while preserving ordered result arrays. For `V` installed identities and `Eₐ` alias edges, the join is now expected `O(V + Eₐ)` time and `O(V + Eₐ)` additional space (hash-table operations are expected-time); previously it could take `O(Eₐ·V)`. Yarn `node_modules` discovery also compared each package manifest against every locked instance for the install name. It now builds exact name/version sets once, reducing that join from worst-case `O(D·Vᵧ)` to expected `O(D + Vᵧ)` time and `O(Vᵧ)` additional space for visited directories `D` and expected Yarn identities `Vᵧ`; discovery remains capped at 100,000 entries. The existing Yarn fixtures cover exact locked-instance identity and aliases. After both changes, `tests/analyzers/reachability.test.ts` passed 9 tests, typecheck, changed-file formatting across 288 PR files, targeted Biome lint, workflow policy, Stage A digest verification at `608c6c202e4e183a86a691b4e39ae794bd1ef1bacd8fee96c100a29a82fa330b`, and `git diff --check` passed on Linux Node 24. This is only two hot-path corrections: #40's full source audit, operation-count/scale evidence, complete release checks and review remain open.

Full Linux Node 24.22.1 `npm run release:check` then passed on this changeset: 1,289 unit tests passed / 3 skipped; coverage passed 1,287 / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, format, workflow and lockfile checks; zero-vulnerability npm audit; typecheck, compiler quality, build and packed `toolip@2.2.1` verification. `npm run audit:signatures` verified 299 signatures and 102 attestations. Gitleaks is not installed locally. These results do not establish hosted CI, CodeQL, macOS/Windows, independent review, or full #40 acceptance.

## 2026-11-14 local continuation — authorization query semantics for #61

Reproduced a false negative where `where.tenant.select.id = req.user.tenantId` was treated as ownership. The same broad identity-text check also accepted negative object predicates such as `tenantId: { not: req.user.tenantId }`, request-selected identity properties such as `req.user[req.params.field]`, and role claims such as `req.user.role`. Tightened identity recognition to direct identifier/property/literal-element expressions with recognized identity-claim names and nested relation handling to positive ownership filters; selected fields, negative relations, dynamic identity keys and role claims no longer suppress a candidate. Relation recursion is capped at depth 32, and a 40-level relation fixture remains a candidate. Existing direct tenant and `sharedWith.some` fixtures remain green. Added adversarial cases to `tests/analyzers/authorization-analysis.test.ts`; all 17 authorization tests and `npm run typecheck` passed on Linux Node 24. The added per-query work is `O(N)` time and `O(min(N, 32))` recursive stack for expression nodes `N`. #61 remains code-incomplete pending cross-file guard/indirect grant support, framework corpus measurements, and independent review.

Full local Linux Node 24.22.1 `npm run release:check` after the #61 correction passed: 1,290 unit tests passed / 3 skipped; coverage passed 1,288 / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); all changelog/lint/format/workflow/lockfile/dependency-audit/typecheck/compiler-quality/build/packed-package gates passed. Signature audit verified 299 packages and 102 attestations. Gitleaks remains unavailable locally. Hosted CI, CodeQL, cross-platform tests and independent authorization review remain outstanding.

## 2026-11-14 local continuation — immutable filesystem path aliases for #60

The CWE-367 check/use heuristic compared call arguments textually, so a `const` alias between a filesystem check and reopen could hide the same path. It now indexes declarations once per function and follows a unique visible `const` alias chain up to 16 hops. Duplicate names, mutable declarations, unresolved aliases and non-visible scopes are not resolved; `path.resolve()` still is not treated as proof of containment or race safety. Regressions cover `access(path)` then `readFile(reopenedPath)` and reject alias resolution before its declaration; all 19 concurrency analyzer tests pass on Linux Node 24.22.1. `docs/COMPLEXITY-AUDIT.md` records `O(D)` alias indexing and expected `O(C × (A + H))` lookup work for `C` calls, `D` declarations, ancestor depth `A` and alias depth `H ≤ 16`. This narrows one static blind spot; file identity races, symlink behavior, external API models and cross-platform corpus remain incomplete for #60.

The protected Stage A scanner digest was recalculated to `ac661f8b4e1316b6340c75dec535baee3ffc37b508c836be01e382f8c9a636c8`; all three pins in `stage-a.yml` use that value.

Full Linux Node 24.22.1 `npm run release:check` passed on the final alias implementation: unit tests 1,293 passed / 3 skipped; coverage tests 1,291 passed / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, formatting, workflow and lockfile checks; zero-vulnerability npm audit; typecheck, compiler quality, build, built-package and packed `toolip@2.2.1` verification (744.5 kB, 522 files). Signature audit verified 299 registry signatures and 102 attestations. The scanner digest and workflow policy checks pass. These are local Linux results; hosted CI, CodeQL, Gitleaks, cross-platform coverage and independent review remain outstanding.

## 2026-11-14 local continuation — filesystem destination check/use paths for #60

Extended the same-function CWE-367 heuristic to treat open, stream, directory, metadata and mutation APIs as uses. For two-path operations (`rename`, `copyFile`, `cp`, `link`, `symlink` and sync variants), it compares both operands against earlier checked paths. Regressions cover open/stream reopens and `access(destination)` followed by both `rename` and `copyFile`. All 21 concurrency tests and typecheck pass on Linux Node 24.22.1. Protected Stage A digest is now `b27e643deaeb0860f8b8249ed7e36e1fb65e095a60a86d2980a1ee8ac5b1c5f1` across the three workflow pins. Full release verification is pending for this follow-up.

Full Linux Node 24.22.1 `npm run release:check` passed on this expanded filesystem model: unit tests 1,295 passed / 3 skipped; coverage tests 1,293 passed / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, formatting, workflow and lockfile checks; zero-vulnerability npm audit; typecheck, compiler quality, build, built-package and packed `toolip@2.2.1` verification (744.8 kB, 522 files). `npm audit signatures` verified 299 registry signatures and 102 attestations. Stage A digest and workflow policy checks pass. Hosted CI, CodeQL, Gitleaks, cross-platform coverage and independent review remain outstanding; #60 remains incomplete.

## 2026-11-14 local continuation — imported HTTP sinks for #60 and import-index cost for #40

The SSRF source/sink pass missed tainted inputs passed to imported request functions because it recognized only global `fetch` and receiver names. It now identifies statically imported named/namespace functions from `node:http`, `node:https` and `undici`, plus named/default request APIs from `axios` and `got`, including import aliases. Regressions cover named, namespace and default imports; `tests/analyzers/ast-security-analyzer.test.ts` passed 44 tests, `tests/analyzers/ast-project-analysis-worker.test.ts` passed 14, and typecheck passed. Runtime-created clients, dynamic `require()` bindings and project wrappers remain outside this model.

Standalone source analysis also rescanned all top-level statements for each imported binding lookup. It now memoizes a per-source import index in a `WeakMap`, sharing the builder used by project analysis. For `T` statements, `I` bindings and `C` outbound calls, that path changes from `O(C·T)` to expected `O(T + I + C)` time and `O(I)` additional live map space. The Stage A source digest is `5165848a162e520aa03adbfc2f44dbdde8bb8ef84943a5b01b9b179feb0c183d`; all three workflow pins use this value. Full Linux Node 24.22.1 `npm run release:check` passed on the combined #40/#61/#60 changes: 1,291 unit tests passed / 3 skipped; coverage passed 1,289 / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, format, workflow and lockfile checks, zero-vulnerability dependency audit, typecheck, compiler quality, build and packed `toolip@2.2.1` verification passed. Signature audit verified 299 packages and 102 attestations. Gitleaks is unavailable locally; hosted CI, CodeQL, cross-platform tests and independent review remain outstanding.

## 2026-11-14 local continuation — static CommonJS HTTP bindings for #60/#40

The imported outbound-request model now also resolves top-level immutable `const` bindings initialized by one-argument literal `require()` calls. It recognizes required HTTP namespace objects, destructured named request functions and callable default exports from axios/got. If the module declares a top-level `require`, these bindings are not inferred; dynamic strings, function-local require calls and application wrappers remain unresolved. The security analyzer suite passes 45 tests, including local shadowing, and typecheck passes on Linux Node 24.22.1. The import index remains linear in top-level statements and indexed ESM/CommonJS bindings; `docs/COMPLEXITY-AUDIT.md` records the updated `O(T + I + R + C)` expected time and `O(I + R)` map space. The protected Stage A digest is `141bec78636701171cf358173ba2fec94d25e58738f8749fb2626f02a6e935a8` in all three workflow pins. Full release verification is pending for this follow-up.

Full Linux Node 24.22.1 `npm run release:check` passed: unit tests 1,296 passed / 3 skipped; coverage tests 1,294 passed / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, formatting, workflow and lockfile checks; zero-vulnerability npm audit; typecheck, compiler quality, build, built-package and packed `toolip@2.2.1` verification (745.3 kB, 522 files). Signature audit verified 299 registry signatures and 102 attestations. The Stage A digest and workflow policy checks pass. Gitleaks, CodeQL, hosted CI, cross-platform checks and independent review remain outstanding. This does not close #60.

## 2026-11-14 local continuation — conditional authorization guards for #61

Found a false negative where any earlier `assertOwner` call suppressed a route candidate, even when the call was inside an optional branch and the object lookup ran unconditionally afterward. Explicit ownership calls now suppress only when they are unconditionally executed before the lookup. Cross-file middleware verification applies the same rule. Short-circuit RHS calls, optional calls, conditional branches, loops, switch cases and catch clauses remain unproven; the existing fail-closed boolean guard path remains separate. Added direct-handler and cross-file middleware regressions; all 18 authorization tests and typecheck pass on Linux Node 24.22.1. Complexity is `O(A)` time and `O(1)` extra space per explicit guard, for ancestor depth `A`. Stage A digest is `8a4b8a7c2764492b54b4a26336c31559f98d813544965047042cff2d87836724` across all three pins. Full release verification remains pending; #61 remains incomplete for indirect ownership, framework coverage, calibration and independent review.

## 2026-11-14 local continuation — caught authorization assertions for #61

A follow-up adversarial case found that an explicit assertion inside `try` could be caught and ignored before the object lookup. Calls inside `try` are now also treated as unproven; the 19-test authorization suite and typecheck pass. Added `try` ancestry does not alter the per-call `O(A)` time or `O(1)` extra space. Stage A digest is `5a612c839dba89a7acbbd1d222dd35ee62937cc7cad0a1507db383279b9ca364` across all three workflow pins; full release verification is pending for this catch-path correction.

Full Linux Node 24.22.1 `npm run release:check` passed after the caught-assertion correction: unit tests 1,298 passed / 3 skipped; coverage tests 1,296 passed / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, formatting, workflow and lockfile checks; zero-vulnerability npm audit; typecheck, compiler quality, build, built-package and packed `toolip@2.2.1` verification (745.8 kB, 522 files). Signature audit verified 299 registry signatures and 102 attestations. Gitleaks, CodeQL, hosted CI, cross-platform checks and independent review remain outstanding; #61 remains incomplete.

## 2026-11-14 local continuation — Yarn Classic local alias identities for #64

A Yarn 1.22.22 lockfile generated offline from two checked-in local packages showed that `file:` aliases were reported complete using the alias names as installed package names, despite each package manifest declaring the same real package name at distinct versions. The resolver now reads unique safe local file manifests under the project root, verifies exact lock/manifest version and package identity, preserves the install alias separately, and uses local manifest dependency sections to build graph edges. Reads share the existing 10,000-manifest, 1 MiB per-file and 32 MiB aggregate workspace budget. Out-of-root/unsafe paths, missing manifests and version mismatches stay incomplete. Added a real generated Yarn Classic fixture and negative path/version cases; all 40 resolver tests pass. Stage A digest is `16abf17f4fe42679db35c0b9307f2942d275e952665c7878a9281740dc4cf1ff` across all three pins. Full release verification is pending; npm/pnpm/Berry matrix and authoritative artifact provenance remain open for #64.

Full Linux Node 24.22.1 `npm run release:check` passed on the local alias resolver change: unit tests 1,300 passed / 3 skipped; coverage tests 1,298 passed / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, formatting, workflow and lockfile checks; zero-vulnerability npm audit; typecheck, compiler quality, build, built-package and packed `toolip@2.2.1` verification (746.6 kB, 522 files). Signature audit verified 299 registry signatures and 102 attestations. Stage A digest and workflow policy checks pass. This is Linux local evidence only; full manager/platform fixtures and independent review remain open for #64.

## 2026-11-14 local continuation — Docker HEALTHCHECK option values for #63

Dockerfile analysis now validates `HEALTHCHECK` duration options and positive retry counts before treating a final-stage health check as active. Malformed values such as `--retries=soon`, negative durations and empty options leave health-check state unknown and coverage partial; zero start-period and compound durations remain accepted. Added positive and adversarial regressions. The Dockerfile analyzer suite passes 39 tests; Prettier and `git diff --check` pass on Linux Node 24.22.1. Since Stage A hashes all `src/**/*.ts`, all three protected workflow pins now use `760b7839d61f6e58b92a65189d35e533dc023aca9af14e4afa2a10672a4a5709`; full combined release verification remains pending. #63 remains partial for parser escape/continuation semantics, remote-image uncertainty and external acceptance.

Full Linux Node 24.22.1 `npm run release:check` passed after this change: 1,301 unit tests passed / 3 skipped; coverage passed 1,299 / 3 skipped (85.22% statements, 80.06% branches, 92.74% functions, 87.83% lines); changelog, lint, formatting, workflow policy, lockfile integrity, zero-vulnerability npm audit, typecheck, compiler quality, build and packed `toolip@2.2.1` verification passed (747.2 kB, 522 files). Registry signature audit verified 299 signatures and 102 attestations. Stage A digest and workflow checks passed. This local result does not supply external Docker grammar, cross-platform, hosted CI or independent review acceptance, so #63 remains partial.

## 2026-11-14 local continuation — Go workspace parser failures for #80

The offline `go.work` reader now reports malformed `use` members, unclosed
`use` blocks, invalid `go`/`toolchain` directives, unknown directives and a
100,000-line budget as explicit incomplete coverage. It scans incrementally
without materializing a full line array. Valid members still resolve subject
to the existing project-boundary check; this path does not execute Go. Added
malformed member/directive, unclosed-block and line-budget regressions. The
focused ecosystem inventory suite passes 80 tests; typecheck, Prettier and
`git diff --check` pass on Linux Node 24.22.1. `docs/COMPLEXITY-AUDIT.md`
records the `O(L)` parse and line cap. Stage A digest
`65eda637b7266acae848cdb0f61d7fa47d503a225cf3a6a58bfff66e15323854` is pinned
at all three workflow references. Full release verification passed after this
parser change: 1,302 unit tests and 1,300 coverage tests passed, 3 skipped in
each; coverage was 85.22% statements, 80.06% branches, 92.74% functions and
87.83% lines. The 747.9 kB, 522-file packed package verified, npm audit found
zero vulnerabilities, and signature audit verified 299 signatures and 102
attestations. #80 remains partial for vendored-byte provenance, offline sumdb
proof and full replacement/exclude/retract semantics.

## 2026-11-14 local completion work — Dockerfile #63

Closed the remaining identified parser gaps for #63: malformed global/stage
`ARG` syntax now marks expansion semantics unknown, and `HEALTHCHECK` options
accept Docker's `--option=value` form with validated durations and retries.
Differential validation against local Docker 29.9.2 `docker build --check`
caught the earlier acceptance of separated option values: Docker accepted
`--retries=3` and rejected `--retries 3`; Toolip now matches. This parsed only
synthetic input and did not build a project. The focused Docker analyzer/CLI
suites pass 42 tests, including redaction, cancellation, malformed input,
continuations, ARG expansion and stage inheritance; typecheck passes on Linux
Node 24.22.1. `docs/DOCKER-SCANNING.md` records the option grammar; complexity
remains `O(B + X)` under the existing input and expansion budgets.

Full `npm run release:check` passed on Linux Node 22.23.5 and Node 24.22.1.
Each run passed changelog, lint, formatting, seven-workflow policy, lockfile,
full npm audit, typecheck, compiler quality, all 1,303 unit tests (3 skipped),
all 1,301 coverage tests (3 skipped; 85.22% statements, 80.06% branches,
92.74% functions, 87.83% lines), build, and packed `toolip@2.2.1` verification
(747.9 kB, 522 files). Registry signature audit verified 299 signatures and
102 attestations; Stage A digest and workflow checks pass. Docker's parser
differential also passed. Gitleaks and CodeQL executables are unavailable in
this runtime; hosted checks, supported OS matrix and independent review remain
required before #63 acceptance. The issue remains open.

## 2026-11-14 local completion work — Go inventory #80

Go MVS checksum ingestion now requires canonical base64 encoding for a
32-byte `h1` digest. A decodable but non-canonical checksum emitted by the
isolated tool is rejected, leaves the module version unknown, and reports the
checksum database as unverified. Regression coverage also verifies that a Go
module retraction is surfaced as a risk warning. Strict offline scans continue
to avoid command/network execution; vendor identities and bytes that cannot be
authenticated remain explicitly unavailable or incomplete rather than trusted.

The focused ecosystem inventory suite passes 81 tests; typecheck passes. Full
Linux Node 24.22.1 `npm run release:check` passed: 1,304 unit tests and 1,302
coverage tests passed, 3 skipped in each; coverage was 85.22% statements,
80.06% branches, 92.74% functions and 87.83% lines. The 747.9 kB, 522-file
packed `toolip@2.2.1` artifact verified, npm audit found zero vulnerabilities,
and signature audit verified 299 registry signatures and 102 attestations.
Stage A digest `64bd5a4dde4e2387e8e572da8ca60683732a1e3a46eaa5b0f578b2a9e5d08556`
passes with all three workflow pins. Native Go Windows/macOS CI, independent
checksum/vendor provenance review and the remaining external issue acceptance
are still pending; #80 remains open.

## 2026-11-14 local implementation checkpoint — Python inventory #79

Pipenv lock extras now remain in normalized package context and identity paths,
so lock variants with different extras do not collapse. Malformed extra
contexts are withheld as unknown. Any PyPI package whose hash is only declared
in a lock now adds `python-artifact-integrity-unverified` and keeps inventory
coverage incomplete until artifact bytes are independently checked. Pipenv
lockfiles still expose exact package identities and root edges while reporting
their missing transitive graph as incomplete; no missing edges are treated as
clean. Existing Python marker/target evaluation, PEP 440 matching, OSV and
CycloneDX/SPDX paths remain in use.

Focused Python inventory/target, OSV and SBOM suites pass 137 tests; typecheck
passes. Full Linux Node 24.22.1 `npm run release:check` passed: 1,305 unit
tests and 1,303 coverage tests passed, 3 skipped in each; coverage was 85.22%
statements, 80.06% branches, 92.74% functions and 87.83% lines. Build and the
748.3 kB, 522-file packed `toolip@2.2.1` artifact verified, npm audit found
zero vulnerabilities, and signature audit verified 299 registry signatures
and 102 attestations. Stage A digest
`bd493474b763316c61c26362d8756b3fdec688bf604c130276f6e3cdabdbb785` passes
with all three workflow pins. Supported OS/Node matrix and independent
PyPI/artifact provenance review remain external acceptance gates; #79 stays
open.

## 2026-11-14 local implementation checkpoint — npm/pnpm/Yarn resolver #64

Registry source confidence is now independent from exact graph topology.
Only lock entries with an exact HTTPS origin on `registry.npmjs.org` or
`registry.yarnpkg.com` receive `lockfile` confidence. Missing, custom,
malformed, and lookalike origins retain sanitized package identity and receive
`unknown`; OSV and public metadata queries are withheld for those identities,
while exact edges remain available to reachability. Yarn Berry checksums are
retained as declared but unverified artifact evidence. Upgrade test fixtures
now carry exact public origins where they assert trusted upgrade targets.

The manager-generated fixture matrix now includes Yarn 4.5.0 registry output
from a local deterministic test registry, alongside npm v2/v3, pnpm v8/v9,
Yarn Classic and Yarn Berry workspace formats. Regression coverage checks
aliases, two React/ReactDOM versions, peer contexts, workspace and hoisting
edges, SBOM PURL multiplicity, pnpm virtual-store reachability, custom/missing
origin privacy boundaries, and Yarn Berry checksum state. The focused
resolver/downstream suites passed 162 tests with 2 skipped; typecheck passed.
Full Linux Node 24.22.1 `npm run release:check` passed: 1,311 unit tests and
1,309 coverage tests passed, 3 skipped in each; coverage was 85.22% statements,
80.06% branches, 92.74% functions and 87.83% lines. The 749.0 kB, 522-file
packed `toolip@2.2.1` artifact verified, npm audit found zero vulnerabilities,
and workflow policy passed with Stage A digest
`74a1609e71916f31cf09021df959376a902efe107fb354bbd37e92e04fab7cdc`.
Supported Node/OS matrix and independent review remain outstanding; #64 stays
open and PR #104 remains draft.

### #28 local manager matrix — 2026-11-14

The real upgrade-worktree fixture suite was rerun with pnpm 11.25.0 and Corepack Yarn enabled, including Yarn Classic 1.22.22 and the fixture-pinned Yarn Berry 4.5.0. All **27** `tests/core/upgrade-pr.test.ts` tests passed with **zero skips**. The fixture installs devDependency-provided test executables in isolated Git worktrees, checks that lifecycle scripts remain disabled, and exercises manager-specific frozen installs, rollback and cancellation. This records local Linux Node 24 behavior only; supported Node 22, macOS/Windows and hosted CI remain external acceptance gates. Issue #28 remains open pending those gates and review.

### #40 local current-worktree verification — 2026-11-14

`npm run verify` passed on Linux Node 24.22.1 after the issue #40 bounds and lockfile fixes: 1,338 unit tests passed / 4 skipped across 128 files; coverage passed with 1,336 tests / 3 skipped across 127 files at 85.25% statements, 80.12% branches, 92.74% functions and 87.84% lines; typecheck, compiler quality, workflow policy, lockfile integrity, npm audit, build and built-package verification passed. The complete 54-row 1k/10k/50k benchmark is documented in `docs/BENCHMARKS.md` and `docs/benchmarks/toolip-v3.2.1-issue40-final-2026-11-14-linux-node24.jsonl`.

This remains a **partial issue implementation**, not a completion checkpoint: 50k incremental process RSS sampled 1,267 MiB; ecosystem parser buffers, cross-feature snapshot retention and concurrent whole-process peak-space remain open. The retrospective audit also includes Batch 17/18 code not yet delivered. The post-merge 100k/250k #110 and final #55 scale campaigns remain deferred to their release phases. No issue was closed and no push was made.

### #37 local SBOM conformance checkpoint — 2026-11-14

The scoped npm Package-URL canonical-form and round-trip tests, CycloneDX 1.5 validation, SPDX 2.3 schema validation, exact lockfile identities and package-manager SBOM fixtures were rerun with `tests/core/sbom.test.ts` and `tests/core/package-manager-resolvers.test.ts`: **71 passed, zero failed, zero skipped** on Linux Node 24.22.1. The complete local `npm run verify` gate also passed on this worktree. macOS/Windows, Node 22, hosted CI and independent review remain external acceptance gates; issue #37 remains open until those gates pass.

### #36 local reachability checkpoint — 2026-11-14

`tests/analyzers/reachability.test.ts` and `tests/core/package-manager-resolvers.test.ts` passed **55/55 with zero skips** on Linux Node 24.22.1, including exact-instance resolution across npm/pnpm/Yarn, duplicate versions, aliases, and statically parsed Yarn PnP mappings. The full `npm run verify` gate passed on the same worktree. Dynamic/runtime-generated imports remain explicitly unknown; the local tests do not establish Node 22/macOS/Windows or independent review, so the issue remains open for those gates.

### #38 local deps.dev/license checkpoint — 2026-11-14

`tests/license-analysis.test.ts` and `tests/providers/depsdev-client.test.ts` passed **20/20 with zero skips** on Linux Node 24.22.1. Coverage includes bounded concurrency, duplicate-request coalescing, 429/Retry-After and retry exhaustion, 404, timeout despite an uncooperative provider, cancellation, bounded response handling and explicit unknown results. Live upstream throttling is not needed for the deterministic regression contract; cross-platform hosted CI and independent review remain open. The issue remains open pending those gates.

### #39 expanded local AST corpus — 2026-11-14

The hand-labeled AST corpus now contains 29 synthetic cases (15 positive, 14 negative), adding ESM namespace and CommonJS alias resolution, filesystem and document-write sinks, safe local `exec`/shadowed `require`, argument-array `spawn`, fixed imported-axios URLs, and comment/string decoys. It asserts exact source locations, redacted evidence, and zero false positives/negatives on this fixture set. The AST corpus, analyzer, and project-worker suites passed **60/60 with zero skips** on Linux Node 24.22.1. The full local verification gate had passed before this test-only corpus expansion; typecheck/style checks for the current test/doc edits remain to be rerun. This remains a fixed synthetic calibration, not a production false-positive estimate.

### #43 exact-installed-identity checkpoint — 2026-11-14

Manifest-only, missing/invalid lockfile, alias/workspace/Git, mixed-manager, exact npm/pnpm/Yarn resolution, scan-budget, and OSV paths were rerun in five focused suites: **188 passed, zero failed, zero skipped** on Linux Node 24.22.1. The complete local `npm run verify` gate also passed on this worktree. Manifest ranges remain unresolved rather than becoming installed identities; unsupported or corrupt graphs and unavailable providers remain explicit. Node 22/macOS/Windows CI and independent review remain external acceptance gates; issue #43 remains open pending those gates.

### #54 local MCP trust-boundary checkpoint — 2026-11-14

The MCP output and stdio suites plus file-walker and scan-budget suites passed **49/49 with zero skips** on Linux Node 24.22.1. They exercise the exposed read-only tool inventory, canonical-root containment, path traversal/symlink boundaries, bounded responses, pre-aborted/concurrent calls, cancellation and partial/failed scan state. No write, network, PR-creation or vault-read tool is exposed. The full local `npm run verify` gate passed earlier on this worktree. Independent security review and hosted Node/OS CI remain open; issue #54 remains open pending those gates.

### #82 Java multi-module identity follow-up — 2026-11-15

Review found imported Java module IDs included the module's array index, so reordering an equivalent Maven/Gradle export changed package workspace identities. IDs now derive from the explicit project path plus semantic module coordinate when available, or the module coordinate alone; duplicate identities are rejected as ambiguous, missing module identities remain unknown, and the root count is bounded at 100,000. Added reorder-equivalence, duplicate-root, and equal-coordinate/distinct-project-path Gradle regressions. `docs/JAVA-DEPENDENCY-GRAPHS.md` now documents stable identity and the precise export source-hash trust boundary: hashes are matched to captured manifest bytes, an available trusted snapshot revision must match, and self-reported hashes are not signatures. The Java inventory, SBOM and OSV suites passed 138 tests; typecheck and formatting passed. Full Linux Node 24.22.1 `npm run verify` passed: 1,342 unit tests / 4 skipped; coverage 1,340 / 3 skipped (85.41% statements, 80.13% branches, 92.85% functions, 88.02% lines); workflow, lockfile, audit, build and package verification passed. Hosted OS matrix, more authoritative export captures and independent review remain external.

## 2026-11-15 worker heap ceiling and measured concurrent scans — #56

The AST analysis and planning workers now each set a 512 MiB V8 old-generation ceiling (previously 1,024 MiB); active worker and queue limits remain one each. This narrows per-worker V8 heap growth but does not cap total process RSS or guarantee a process-wide memory budget. On Linux Node 24, isolated 50k-file measurements completed with full coverage: cold scorecard 18.818 s, 292.3 MiB peak heap and 860.3 MiB peak RSS; concurrent pair 9.547 s, 459.2 MiB peak heap and 1,035.9 MiB peak RSS. Raw data: `docs/benchmarks/toolip-v3.2.1-issue56-worker512-2026-11-15-linux-node24.jsonl` (SHA-256 `5fed77ab8302a0e801cf350b50bebea91424622a219e48d9496fd4d77da960c2`). The concurrent RSS remains high and does not establish a bound; #56 remains partial pending process-wide memory remediation, broader cancellation-under-load evidence, supported-platform runs and independent review. After this worker-cap change, `npm run verify` passed on Linux Node 24: 1,342 tests passed / 4 skipped; coverage 1,340 passed / 3 skipped (85.41% statements, 80.13% branches, 92.85% functions, 88.02% lines); workflow policy, 355-package lockfile integrity, zero-vulnerability audit, typecheck, quality, build and packed-package verification passed. The 17 Biome `useTemplate` notices are informational; lint completed successfully.

## 2026-11-15 local continuation — computed filesystem API sinks for #60

The bounded taint pass recognized `fs.readFile(path)` but missed equivalent computed access. It now recognizes literal computed methods such as `fs['readFile'](taintedPath)` and conservatively treats dynamic computed methods on a known Node filesystem namespace (for example `fs[method](taintedPath)`) as potential filesystem sinks. This does not suppress candidates based on `path.resolve()` and does not claim canonical-path or symlink-race proof. Regressions cover both forms, while existing shadowing cases still pass. `npx vitest run tests/analyzers/ast-security-analyzer.test.ts` passed 45 tests; TypeScript typecheck, targeted Biome lint and `git diff --check` passed on Linux Node 24.22.1. Computed namespace and HTTP-client methods are also recognized as static or conservative outbound-request sinks. Statically imported `node-fetch`, `cross-fetch`, `ky` and `superagent` request forms are covered alongside the existing clients. At this #60 checkpoint all three protected Stage A pins used digest `0a45b5ed4c4497228532d0f9ed41e2944e3eca42e4b8a2f779390a8ef16c8698`; following #91/#95 source changes, the current shared digest is `869566b7d65d555ccbb9163eede73306239989fa9077551110efa1a259f07bc5`. Runtime `require()` aliases, dynamically constructed clients, cross-project adversarial corpus and race-safe filesystem identity limitations remain; #60 is not complete and this focused change is not an issue checkpoint.

## 2026-11-15 local continuation — URL query parameter exposure for #91

Sensitive-flow sink classification now treats `URL.searchParams.set/append`, values written to a locally declared `new URLSearchParams()` instance, and sensitive object values passed to the built-in `URLSearchParams` constructor as outbound-request exposure candidates. Regressions cover both forms and assert that findings do not expose the environment variable name. `npx vitest run tests/analyzers/sensitive-data-flow.test.ts` passed 13 tests; typecheck and targeted lint passed on Linux Node 24.22.1. At this checkpoint, all three Stage A workflow pins used scanner digest `538ed93d3608206c65ef8b40d576d8de77b2c310458aadb4330ba777cab9a861`; the subsequent #95 source change refreshed all three to `869566b7d65d555ccbb9163eede73306239989fa9077551110efa1a259f07bc5`. Schema-derived models beyond current `@sensitive` annotations, external serializers, configurable redactor contracts and dynamic/reflection sinks remain incomplete for #91.

## 2026-11-15 local continuation — multiline archive execution evidence for #95

Archive execution detection now recognizes POSIX 7-Zip `e` extraction and PowerShell `Expand-Archive`, and checks command sequences separated by a newline as well as `&&`, `;`, and `||`. The malicious-content finding now retains behavior signals detected directly in entrypoint command strings instead of dropping them when the entrypoint is `package.json` or workflow/task configuration. A non-executing regression covers multiline `7z e` followed by an extensionless shell target and asserts an explicit unknown chain plus the archive-execution signal. `tests/analyzers/malicious-content.test.ts` passed 37 tests; typecheck and targeted lint passed on Linux Node 24.22.1. Archive-derived execution traces remain explicitly unknown because the extracted contents are not available to the static analyzer. At this #95 checkpoint all three trusted Stage A pins used digest `869566b7d65d555ccbb9163eede73306239989fa9077551110efa1a259f07bc5`; the subsequent #89 change refreshed the shared pins to `1e2be774a63e6f9ef7213b6775339e34342e33117ff49db7ffd61cd039bbeb75`. Dynamic/runtime archive chains, broader executable formats, cross-project adversarial accuracy and independent review remain open; #95 is not complete.

## 2026-11-15 local continuation — discarded database transactions for #89

Added low-confidence `TLP-RACE-004` for discarded `$transaction()` and `transaction()` calls, including unobserved `.then/.catch/.finally` chains, on recognized database client names (`db`, `prisma`, `sequelize`, `knex`, `database`, `connection`, `manager`, `dataSource`, and `client`). Awaited and directly returned transaction promises are accepted; generic names such as `utility.transaction()` are not classified as database clients. The finding redacts query/value details and records the limitation that custom clients and promise ownership are not modeled. `tests/analyzers/concurrency-analysis.test.ts` passed 22 tests; typecheck and targeted Biome checks passed on Linux Node 24.22.1. Cross-file async flows, Redis semantics, other lock APIs, transaction isolation and broad safe/concurrent accuracy remain open; #89 is not complete.

## 2026-11-15 local continuation — match authorization guard to requested resource for #61

The route analyzer previously accepted any earlier resource-specific guard that received a request identifier, which allowed `assertOwner(user, req.params.otherId)` to hide a lookup of `req.params.id`. It now extracts the request-controlled object path from the lookup and requires direct and resolved middleware guards to check that same expression. If the lookup uses an alias whose source cannot be proven, the guard does not suppress the candidate. A regression covers mismatched explicit and boolean guards. `tests/analyzers/authorization-analysis.test.ts` passed 20 tests; typecheck and targeted Biome checks passed on Linux Node 24.22.1. Nested/shared ownership cases, cross-module alias proof, framework coverage and corpus accuracy remain open; #61 is not complete.

The same #61 follow-up no longer treats generic `@Authorize(...)` as proof of per-object ownership; the resource-specific `@AuthorizeResource` marker remains a recognized policy contract. A Nest controller regression verifies role-only `@Authorize('admin')` still yields a low-confidence object-lookup candidate. The authorization suite now passes 21 tests on Linux Node 24.22.1; typecheck and targeted lint pass.

## 2026-11-15 trusted Stage A bootstrap audit — #96

Read-only GitHub API inspection of `wbizmo/toolip` confirms the active `Maximum Practical Default Branch Security` ruleset requires pull requests, two approving reviews, CODEOWNERS review, signed commits, linear history and resolved review threads. The ruleset currently has no required status checks. `GET /repos/wbizmo/toolip/contents/.github/workflows/stage-a.yml?ref=main` returns 404, so the Stage A workflow in draft PR #104 is not yet an independently trusted default-branch bootstrap or required check. The ruleset's review requirements and the missing trusted workflow remain separate owner/reviewer acceptance gaps. No server settings were changed. #96 remains incomplete; Stage A cannot be considered independently enforced until the owner bootstraps a trusted check and validates it on an approved protected branch.

The #95 analyzer now has a 1k/10k/50k isolated Linux Node 24 synthetic scale run: 20.09/119.49/366.75 ms, 32 KB/320 KB/1.6 MB scanned, one complete three-file trace at each size, and 230/221/287 MiB sampled RSS. Evidence: `docs/benchmarks/toolip-v3.2.1-issue95-malicious-content-2026-11-15-linux-node24.jsonl`; methodology and source-derived bounds are recorded in `docs/BENCHMARKS.md` and `docs/COMPLEXITY-AUDIT.md`. This is one run per size. It does not close runtime-chain coverage, supported-platform validation, false-positive calibration or independent review.

## 2026-11-15 local continuation — process-wide isolated-worker budget for #56

`AnalyzerRunner` now uses a process-wide FIFO pool for isolated analyzers, so
independent concurrent scan runners share a maximum of two executing worker
threads and a bounded queue of 256 waiters with deadlines applied while waiting. The slot is retained until worker
termination and queued requests can be cancelled. At the default worker heap
setting, the aggregate configured old-generation ceiling is 1 GiB per Node
process. Regressions use shared memory to prove the cap across two runner
instances and that cancelled queued work never starts. Both runner suites
passed 22 tests; typecheck and targeted Biome checks passed on Linux Node
24.22.1. This does not cap total process RSS or cover in-process analyzers,
other processes, or queued input memory. #56 remains code incomplete pending
the full snapshot/cache/cancellation audit, stress measurements and
cross-platform verification.

## 2026-11-15 local continuation — computed outbound sinks for #91

Sensitive-data sink analysis now recognizes literal and dynamic computed
method calls on known loggers, response objects, outbound clients, telemetry
receivers and URLSearchParams instances. New regressions cover `client['post'](...)`, `client[method](...)`, and
computed URL query mutation flows. The sensitive-flow and AST suites passed 59 tests;
typecheck and targeted lint passed on Linux Node 24.22.1. This remains a
bounded heuristic over known receiver families; dynamic module/client
resolution, external serializer and redactor contracts, and corpus calibration
remain incomplete. #91 remains code incomplete.

## 2026-11-15 local continuation — computed transaction method names for #89

The discarded transaction check now recognizes literal and
no-substitution-template computed method names on recognized database client
roots. A regression flags `$transaction` and `transaction` computed literal
calls, including an unobserved `.catch()` chain, and leaves an arbitrary
computed key unclassified. The concurrency suite passed 23 tests; typecheck
and targeted Biome checks passed on Linux Node 24.22.1. Cross-file async
ownership, Redis semantics, lock behavior, transaction isolation and broad
accuracy review remain incomplete; #89 remains code incomplete.

## 2026-11-15 local continuation — statically imported outbound clients for #91

Sensitive-flow analysis recognizes outbound clients imported from supported
HTTP packages through default, namespace and named imports, and direct
literal `require()` aliases. The receiver identity is lexical and a shadowing
parameter/local binding cancels the imported-client classification. Regressions
cover a default `node-fetch` import, a required axios alias, computed method
calls and shadowing. The sensitive-flow and AST suites passed 60 tests;
typecheck and targeted Biome checks passed on Linux Node 24.22.1. Dynamic
module names, re-exported/custom clients and external serializer/redactor
contracts remain open; #91 remains code incomplete.

## 2026-11-15 local continuation — external HTTP API aliases for #60/#91

The sensitive-flow sink model now recognizes a fixed allowlist of outbound
HTTP packages through static imports and literal CommonJS `require()` calls.
Named imports are restricted to request-function exports; shadowing local
bindings stop recognition. Regressions cover `node-fetch`, axios `require()`,
computed request methods, an unrelated imported `Agent` and a local parameter
with the same name as an imported client. The sensitive-flow and AST suites
passed 60 tests; typecheck and targeted Biome checks passed on Linux Node
24.22.1. Dynamic module loading, re-exported/custom wrappers, redirect and
filesystem identity guarantees remain incomplete; #60 and #91 remain code
incomplete.

## 2026-11-15 local continuation — preflight snapshot discovery count for #56

`createProjectSnapshot()` checks a caller-supplied discovery list against the
configured file cap before cloning or iterating it. A proxy fixture rejects
iteration if it begins before the count check. Snapshot and scorecard suites
passed 35 tests; typecheck and targeted Biome checks passed on Linux Node
24.22.1. This removes one oversized-list allocation path but leaves broader
cache cancellation, concurrent scan retention and process RSS acceptance open;
#56 remains code incomplete.

## 2026-11-15 local continuation — Next.js route params for #61

Authorization analysis now treats the second parameter of exported Next.js
HTTP method handlers as untrusted route context, including destructured and
awaited `params` values while leaving unrelated context fields untrusted. Regressions flag object lookups from both
`context.params.id` and `const { id } = await params`. The authorization suite
passed 22 tests; typecheck and targeted Biome checks passed on Linux Node
24.22.1. This adds request-source coverage only; nested/shared ownership
policy, indirect guard semantics and broad framework accuracy remain
incomplete, so #61 remains code incomplete.

## 2026-11-15 local continuation — more archive execution formats for #95

Static archive-chain detection now covers `bsdtar`, `7za`/`7zz`, RAR `x`/`e`,
and Java `jar x*` followed by `java -jar`. Inert regressions assert the
archive-execution behavior label and preserve `completeness: unknown`; no
archive is unpacked. The malicious-content and Stage A suites passed 107
tests; typecheck and targeted Biome checks passed on Linux Node 24.22.1.
Dynamic/runtime wrappers, other archive formats and cross-project accuracy
remain incomplete; #95 remains code incomplete.

## 2026-11-15 local continuation — CommonJS HTTP client aliases for #60

Outbound-request taint analysis now recognizes statically required HTTP
client namespaces and destructured methods, for example `const client =
require('axios'); client.get(taintedUrl)` and `const { get } = require('axios')`.
A unique immutable alias such as `const getUrl = client.get` is also traced;
reassigned namespace or function aliases lose their static identity. Dynamic
`require(moduleName)` and `import(moduleName)` expressions used directly as
request receivers, stored in a local binding, or destructured for known request
methods remain SSRF candidates without exposing the module expression in
finding evidence. Immutable namespace aliases are followed; shadowed
`require`, static local modules outside the package allowlist and mutable
client bindings are not trusted as HTTP clients. The AST security analyzer
suite passed 49 tests and typecheck passed. Re-exported/custom wrappers,
external API semantics, DNS behavior and race-safe filesystem identity remain
incomplete; #60 is not complete.

## 2026-11-15 local continuation — aliased child-process APIs for #95

Static dynamic-execution recognition now covers fixed `child_process` module
imports through aliased named ESM imports, default and namespace imports,
CommonJS destructuring, namespace aliases, and direct `require(...).method()`
calls, including `execFile`, `spawn`, and `fork` variants. The analyzer still
treats these chains as unresolved review candidates; it never executes fixture
source. Nine inert configuration fixtures cover the import forms and assert
`TLP-MAL-002` with unknown completeness. The malicious-content and Stage A
suites passed 130 tests; typecheck passed, and targeted Biome check passed with
three pre-existing informational suggestions. The protected Stage A scanner
also classifies these imported or locally aliased child-process calls as
incomplete, including literal dynamic imports, local method aliases, computed
namespace calls and nonliteral `import()`/`require()` targets, so they cannot
receive a clean pre-execution approval. All three trusted Stage A pins use
digest
`e30ad056689a1b04849de0961e81fd5b571e784d5f0c134a24532b76314763ce`.
The full #95 adversarial matrix, false-positive calibration and external gates
remain open; this is not an issue checkpoint.

The archive-chain recognizers in the local analyzer and trusted Stage A were
then aligned for `bsdtar`, `7za`/`7zz`, RAR, `jar`, PowerShell, Python archive
module commands and Python `ZipFile`/`TarFile` extraction followed by common
process APIs. A target analyzer result now also preserves
`completeness: unknown` when the archive signal is found in a referenced
script. Inert
fixtures cover command-line formats and the Python library form; the combined
malicious-content and Stage A suites passed 131 tests, and typecheck passed.
The new fixed synthetic calibration corpus had zero false positives across
four benign fixtures and zero false negatives across three flagged fixtures;
this small corpus is not a production accuracy estimate. Stage A pins remain
at the digest above. Broader executable formats, representative corpus
accuracy, full release verification and external acceptance remain open.

## 2026-11-15 local continuation — cap repeated SSRF host proofs for #40

AST security analysis now shares a 250,000-node proof budget per source file
across repeated URL host-allowlist and mutation checks. Static host lists cap
at 256 entries and candidate expressions at 4,096 source units. Budget
exhaustion leaves tainted outbound requests as SSRF candidates, so partial
analysis does not suppress findings. Regressions cover 400 calls and a 257-host
allowlist. The AST security suite passed 47 tests; typecheck and targeted Biome checks passed
on Linux Node 24.22.1. This closes one repeated-traversal path, not the
repository-wide #40 hot-path inventory or whole-process measurements; #40
remains code incomplete.

## 2026-11-15 local continuation — realpath check-then-use for #60/#89

`realpath` and `realpathSync` now count as filesystem checks in the
check-then-use heuristic. A regression confirms `realpath(path)` followed by
`readFile(path)` remains a race candidate because the path is reopened after
validation. The concurrency suite passed 24 tests; typecheck and targeted
Biome checks passed on Linux Node 24.22.1. This does not prove safe canonical
containment or remove the replacement window, so #60 and #89 remain code
incomplete.

A follow-up regression also verifies that a const assigned from
`await realpath(path)` and later passed to `readFile()` resolves to the same
checked input. Canonical-path alias tracing is bounded to 16 links. The
concurrency suite passed 25 tests; typecheck and targeted Biome checks passed
on Linux Node 24.22.1. This remains detection of a TOCTOU candidate, not a
race-free filesystem identity guarantee.

## 2026-11-15 local continuation — bound isolated worker input payloads for #56

The process-wide worker pool now accounts for estimated structured-clone
payloads as well as worker count. Before spawning a worker, the runner walks
snapshot file metadata without serializing the snapshot and estimates content,
path and record overhead. It rejects a single estimate above 320 MiB, caps
active estimated clone inputs at 640 MiB and queued estimates at 512 MiB, in
addition to the two-worker limit. A process-wide 1,024 MiB aggregate
old-generation ceiling also applies when separate runners request different
per-worker heap limits. Regressions confirm oversized contexts never spawn a
worker and two runners that each request a 1,024 MiB worker heap execute one at
a time. The analyzer-runner enforcement suite passed 16 tests; typecheck and
targeted Biome passed. These estimates and V8 ceilings do not cap analyzer
native allocations, parent snapshot retention or total process RSS. #56 remains
incomplete pending whole-process measurement and cancellation-under-load
evidence. The scanner digest is now
`2d080fd019c6839c7aa4659945a0d87d975788e7375a33e7175505b917a7050b` at all
three protected workflow pins.

## 2026-11-15 local continuation — stream tracked Git path decoding for #40

`walkProjectFiles()` now consumes the NUL-delimited tracked-path buffer one
entry at a time rather than materializing a listing string and `split()` array
before retaining the paths. The listing remains bounded at 64 MiB and time is
`O(L)` for listing bytes; the extra decoded working space is one path string
instead of a full second listing and split array. A fixture verifies newline
and Unicode filenames. `tests/file-walker.test.ts` passed 10 tests; typecheck
and targeted Biome passed. Workflow policy and Stage A gate suites passed 82
tests, and all protected Stage A pins verify at
`8cebd790fbd0500437ec8250359f3886dec411953436eb396819591c5512afe3`. This
addresses one discovery allocation;
the full #40 hot-path inventory and whole-process measurements remain open.

## 2026-11-15 local continuation — rename and whitespace entrypoint coverage for #95/#96

Two Stage A integration fixtures now derive changed paths from actual base and
head Git commits. One renames an inert text file into `eslint.config.js`; the
other changes only whitespace in that config. Both still trace the unchanged
extensionless payload and block before Stage B. The Stage A suite passed 84
tests; combined with the 49 malicious-content tests, the focused #95/#96 set
passes 133 tests. These fixtures never execute their contents. Broad accuracy
calibration, non-npm provenance and protected-main bootstrap remain open.

## 2026-11-15 local continuation — Cargo optional feature work for #40/#81

Cargo feature resolution previously scanned all feature definitions for each
optional dependency and activated unrequested optional aliases. It now indexes
declarations by module and alias once, and activates an optional dependency
only when an active feature reaches it. A 1,200-optional-dependency fixture
asserts unrequested aliases remain absent from active features and graph
edges. The ecosystem inventory, SBOM and OSV suites passed 140 tests on Linux
Node 24.22.1; typecheck and targeted Biome checks passed. The per-module
index removes the `O(D × F)` optional-feature scan for `D` dependency
declarations and `F` feature entries. Authoritative Cargo target/feature
qualification, artifact checksum verification, cross-platform CI and
independent review remain for #81; the repository-wide complexity inventory
remains open for #40. All three Stage A workflow pins were refreshed to the
scanner digest `5d8268aec2131ddf1f1327fe30465bbb141939e002e110b824d2a51cc4dbfb53`.
An isolated 1k/10k/50k optional-feature benchmark measured 33.93/119.91/451.86
ms and sampled 56.4/63.9/142.2 MiB heap peaks; its raw record SHA-256 is
`bcaea8f58bb73c1e661cdafcaa5ccd8e188f1c4ef55d03780c1fd3e13b8eb062`.
The exact manifest-to-lock root-edge matching curve measured 189.09/884.05/
3,009.26 ms at 1k/10k/50k dependencies; raw record SHA-256 is
`aa4b30e9947b1a649d6545ff2f0967b4015035a52c480092fa7aec85167d8ec8`.
After the benchmark harness and all docs were formatted, `npm run verify`
passed on Linux Node 24.22.1: 1,390 unit tests passed / 4 skipped; 1,388
coverage tests passed / 3 skipped (85.55% statements, 79.62% branches,
93.16% functions, 88.17% lines); changelog, lint, format, workflow, lockfile,
audit, typecheck, quality, build and built-package verification passed. The
17 Biome template-literal notices are informational. This remains partial
implementation evidence for #40/#81, not full issue acceptance.

## 2026-11-15 local continuation — response header/cookie sinks for #91

The sensitive-flow pass now treats `res.setHeader`, response `header` and
`append`, and cookie setters as response sinks, in addition to body methods.
Regressions verify authorization headers, custom token headers, and response
cookies are detected without exposing environment variable or header names.
The sensitive-flow and AST security suites passed 63 tests; typecheck and
targeted Biome checks passed on Linux Node 24.22.1. Schema-derived models,
external serializers, configurable sanitizer contracts, dynamic/reflection
sinks, accuracy calibration and independent review remain incomplete for #91.
All three Stage A workflow pins now use scanner digest
`88d0d9d42dfc01466fb69e878c4f1926d4fe4702563008d9efb7db2de897ad5c`.

## 2026-11-15 local continuation — Redis check-then-set race for #89

The same-function concurrency pass now reports a Redis `get`/`exists` result
checked before a `set`/delete against the same static key. A supported Redis
`SET NX` option is treated as an atomic guard; dynamic keys and unknown client
names are not matched. A 256-key regression verifies the indexed pass retains
all distinct candidates without exposing keys or values. Supported
callback-scoped serializable transactions now also include Sequelize options;
read and write calls must both use the callback transaction handle. The
concurrency suite passed 27 tests; typecheck and targeted Biome checks passed
on Linux Node 24.22.1. Distributed lock lease expiry/renewal, cross-file async
ownership, other lock APIs, transaction isolation and broader accuracy review
remain open for #89. The current Stage A scanner digest is
`d61a28534d2bd10efe75ccb5fdb940fbfb76ef41ad10cf041ca53a52cccb01df` at all
three workflow pins.

## 2026-11-15 local continuation — CPIO extraction chains for #95

The non-executing archive-chain recognizers in the local analyzer and trusted
Stage A scanner now recognize CPIO extraction (`-i` option bundles and
`--extract`) followed by a local launch, including Windows batch `call`
targets. They exclude CPIO creation (`-o`) and table-of-contents mode (`-t`)
so archive building and listing do not become execution signals. Inert
analyzer and real-Git Stage A fixtures cover extraction and launch, while
analyzer regressions cover harmless modes. The malicious-content and Stage A
suites passed 139 tests, including CPIO extraction, Windows batch `call`, and
PowerShell `Start-Process` launch forms. Typecheck, targeted formatting,
workflow policy and scanner digest checks passed. Other archive formats, dynamic chains,
representative accuracy calibration, and external acceptance remain
incomplete; #95 remains code incomplete.

## 2026-11-15 local continuation — immutable authorization guard aliases for #61

Route authorization analysis now resolves a unique, visible `const` alias
chain of up to 16 links when the final alias points to a recognized explicit
resource guard. Statically renamed named imports also resolve when no local
binding shadows them. Mutable declarations and globally ambiguous aliases
remain unresolved, preserving the low-confidence finding. Regressions cover
const aliases, imported renames and a mutable imported-name shadow. The
authorization suite passed 24 tests. Re-exported guards, indirect grant
semantics and broad accuracy measurements remain incomplete; #61 is still
code incomplete.

## 2026-11-15 local continuation — immutable Redis receiver aliases for #89

Redis same-function check-then-set detection now follows up to 16 unique
same-scope `const` receiver aliases such as `const cache = redis`. Mutable,
duplicate, out-of-scope, forward and cyclic aliases remain unrecognized, and
the check/write still requires an exact static key match. Regression coverage
confirms the immutable alias remains a race candidate while a mutable alias
does not suppress or create a finding. The concurrency and authorization
suites passed 52 tests together; typecheck and targeted Biome checks passed.
Cross-file async ownership, distributed lock semantics, framework accuracy
and external review remain open; #89 remains code incomplete.

Discarded database transaction warnings now also follow up to 16 unique,
visible, immutable `const` receiver aliases within the same function. Mutable,
ambiguous, forward, cyclic and out-of-scope aliases remain unresolved. A
regression covers a two-hop alias and a reassigned `let` alias. The concurrency
suite passed 29 tests; typecheck and targeted lint passed. Full verification
also passes: unit tests passed **1,405 / 4 skipped** across 128 files; coverage
passed **1,403 / 3 skipped** across 127 files at 85.55% statements, 79.62%
branches, 93.16% functions and 88.14% lines. Cross-file async ownership, lock
semantics, transaction isolation and broad accuracy remain open, so #89 is not
complete. All three Stage A workflow pins use scanner digest
`aac8b285228d748ff47df7b000ecdf28aee27a3e8303c95720f30de9ecffbe31`.

The combined #60/#95/#61/#89 changes then passed `npm run verify` on Linux Node
24.22.1. The dynamic HTTP receiver and database alias regressions passed the
full gate: unit tests passed **1,405 / 4 skipped** across 128 files; coverage
passed **1,403 / 3 skipped** across 127 files at 85.55% statements, 79.62% branches,
93.16% functions and 88.14% lines. Changelog, lint, formatting, workflow
policy, lockfile integrity, npm audit (zero vulnerabilities), typecheck,
compiler quality, build, and built-package verification passed. This local
gate does not provide hosted CI, supported-platform coverage, independent
review or external issue acceptance.

## 2026-11-15 local continuation — sensitive schema tag vocabulary for #91

The AST project checker now treats explicit JSDoc tags `@personalData`, `@phi`
and `@protectedHealthInformation` as sensitive schema declarations, alongside
the existing `@sensitive`, `@confidential`, `@pii` and `@toolipSensitive`
markers. Unmarked fields remain unclassified unless their names match the
existing sensitive-name heuristic. Tests cover three positive tags and an
unmarked negative field, and assert that field names do not appear in finding
evidence. The focused sensitive-flow suite passed 17 tests and typecheck passed;
the latest full verification, including nested membership, dynamic HTTP client
aliases, 7zr, Node archive-library chains and the #37 matrix, passed: unit
tests passed **1,417 / 4 skipped** across 128 files; coverage passed
**1,415 / 3 skipped**
across 127 files at 85.55% statements, 79.62% branches,
93.16% functions and 88.14% lines. Workflow
policy, digest, lockfile, npm audit, typecheck, compiler quality, build and
package verification passed. All three Stage A pins use scanner digest
`9f34c901d3cfeae2364cd4eddddbca6709adc8e1e9ef8a4b085ddf4ae0d7e1df`. Schema
inference without explicit tags, application serializer/redactor contracts
and broad accuracy calibration remain incomplete; #91 remains code incomplete.

## 2026-11-15 local continuation — nested tenant membership predicates for #61

Authorization analysis now follows selected relation keys through nested
tenant memberships, access grants, groups, teams and shared-resource filters.
A nested predicate suppresses a candidate only if it reaches an authenticated
identity; the paired request-controlled `req.query.userId` fixture remains a
candidate. The focused authorization suite passed 26 tests; typecheck,
targeted Biome, and the latest full gate passed (1,417 unit tests passed,
4 skipped; 1,415 coverage tests passed, 3 skipped). Cross-file policy
engines, implicit grants, framework differences and measured corpus accuracy
remain incomplete; #61 is still code incomplete.

## 2026-11-15 local continuation — aliased dynamic HTTP clients for #60

Outbound-request analysis now tracks dynamic `require(moduleName)` and awaited
`import(moduleName)` results stored in local namespace bindings, plus
destructured known request methods. The existing fixed-point alias pass follows
up to 16 immutable aliases; mutation disables static client trust. Shadowed
`require` and static local modules outside the HTTP package allowlist are
negative controls. Dynamic module expressions stay redacted in findings. The
AST analyzer suite passed 49 tests and the latest full gate passed with 1,417
unit tests (4 skipped) and 1,415 coverage tests (3 skipped); all three Stage A
pins use digest `b598ec60659a6876095640f63619c096a78e624dc8379cd0df375f0f41c5a778`.
Runtime module resolution, wrapper summaries, URL/redirect safety, DNS and
race-safe filesystem identity remain incomplete; #60 remains code incomplete.

## 2026-11-15 local continuation — `7zr` archive execution for #95/#96

The local malicious-content analyzer and trusted Stage A mirror now recognize
7-Zip `7zr x`/`7zr e` extraction chains. A benign `7zr a` archive-creation
fixture remains unflagged, and a Stage A Git-object fixture verifies the
extraction chain is blocked before execution. Focused malicious-content and
Stage A suites passed 141 tests together; full verification passed with 1,415
unit tests (4 skipped), 1,413 coverage tests (3 skipped), and 85.55% statement,
79.62% branch, 93.16% function and 88.14% line coverage. All three Stage A pins
use digest `9f34c901d3cfeae2364cd4eddddbca6709adc8e1e9ef8a4b085ddf4ae0d7e1df`.
Archive contents remain uninspected and the chain stays explicitly unknown.

## 2026-11-15 local continuation — Node archive-library execution chains for #95/#96

Archive API analysis now recognizes `new AdmZip(...).extractAllTo(...)` and
Node `tar.x(...)`/`tar.extract(...)` calls followed by common
`child_process`/`Deno.Command` process launch APIs. Additional coverage includes
Python `shutil.unpack_archive`, `unzipper.Extract` and `extractZip` followed by
process launch. Local analyzer and Stage A suites passed 151 tests together,
including benign archive creation. The trusted scanner digest is refreshed in
all three pins to
`cc16d6e89a1c7863d95ef20f8163ee7ca7f1966ce4dde7416306aaeec205370e`. Full
verification passed: 1,423 unit tests (4 skipped), 1,421 coverage tests (3
skipped), 85.62% statements, 79.66% branches, 93.16% functions and 88.21%
lines. No archive is opened or executed; findings remain incomplete/unknown.
Broader archive APIs, runtime wrappers and corpus accuracy remain incomplete
for #95/#96.

## 2026-11-15 local continuation — additional Node archive APIs for #95

The bounded archive-chain rules now recognize the `decompress` package and
`node-stream-zip` extraction calls when followed by a supported process launch.
Matching shared-analyzer and Stage A regressions assert an explicit unknown
chain; a benign archive-library event-listener control remains clean. The two
focused suites pass 156 tests. All three Stage A pins use digest
`1aa16a490db24eca9bd035151cd61eb86d7e0ed90adf79910404ccd4d1ce1079`. Full
verification passed: 1,428 unit tests (4 skipped), 1,426 coverage tests (3
skipped), 85.55% statements, 79.62% branches, 93.16% functions and 88.14%
lines. These patterns do not inspect or execute archive contents; broader
wrappers, adversarial corpus, and accuracy evidence remain incomplete for
#95/#96.

## 2026-11-15 local continuation — memoized nested ownership proofs for #61

Nested tenant and shared-grant proof now memoizes ownership and relation
results per query object node, so mutually recursive checks visit each
node/mode at most once. A 20-level negative membership fixture remains an
authorization candidate, and the focused authorization suite passes 26 tests.
The full gate passed with 1,415 unit tests (4 skipped), 1,413 coverage tests
(3 skipped), 85.55% statements, 79.62% branches, 93.16% functions and 88.14%
lines. The 32-level syntax cap and conservative handling of unsupported
relations remain in force. All three Stage A pins use digest
`b598ec60659a6876095640f63619c096a78e624dc8379cd0df375f0f41c5a778`.

## 2026-11-15 local continuation — npm v2/v3 scoped PURL matrix for #37

The CycloneDX/SPDX scoped-package PURL matrix now exercises npm lockfile v2
and v3 alongside pnpm v9, Yarn Classic and Yarn Berry. Each case resolves the
same exact `@scope/tool@1.2.0` identity and independently round-trips the
canonical `pkg:npm/%40scope/tool@1.2.0` value. `tests/core/sbom.test.ts` passed
27 tests; full verification passed with 1,417 unit tests (4 skipped), 1,415
coverage tests (3 skipped), 85.55% statements, 79.62% branches, 93.16%
functions and 88.14% lines. Broader workspace/lockfile behavior and external
review remain open for #37.

## 2026-11-15 local continuation — sensitive schema decorators and browser sinks for #91

The sensitive-field model now treats explicit TypeScript property decorators
`@Sensitive`, `@SensitiveData`, `@Confidential`, `@PII`, `@PersonalData`,
`@PHI`, `@ProtectedHealthInformation` and `@ToolipSensitive` as opt-in data
classifications alongside the existing JSDoc tags. Outbound sink coverage now
includes sensitive values appended/set on unshadowed built-in `FormData`,
`navigator.sendBeacon`, and `.send()` on a locally created unshadowed
`WebSocket`. Arbitrary objects with a `.send()` method and shadowed `FormData`
constructors remain unclassified. Per-scope constructor receiver indexes are
cached to avoid rescanning declarations per call. Cross-file local serializers
retain sensitive flow through the resolved project graph. Custom redactors are
trusted only when annotated `@toolipRedactsSensitive` or `@redactsSensitive`
and their complete function body returns one literal or null; mislabeled
identity helpers remain findings. The sensitive-flow and AST security suites
pass 71 tests; typecheck, targeted lint and formatting passed. All three Stage
A pins use digest
`4d33391efd75aa89f404fb6c761a3e8143d1076aa2e70f572f33d9972e52f708`. Full
verification passed: 1,433 unit tests (4 skipped), 1,431 coverage tests (3
skipped), 85.55% statements, 79.62% branches, 93.16% functions and 88.14%
lines. Serializer declarations without resolved implementations and broad
false-positive calibration remain incomplete for #91.

## 2026-11-15 local continuation — additional Promise fan-out combinators for #89

Unbounded side-effect fan-out now recognizes `Promise.allSettled`, `Promise.race`
and `Promise.any` alongside `Promise.all`, since each starts the mapped work
without limiting concurrency. The existing static `slice` cap still suppresses
the candidate. The concurrency suite passes 31 tests; typecheck and targeted
lint passed. All Stage A pins use digest
`4d33391efd75aa89f404fb6c761a3e8143d1076aa2e70f572f33d9972e52f708`. Full
verification passed: 1,435 unit tests (4 skipped), 1,433 coverage tests (3
skipped), 85.55% statements, 79.62% branches, 93.16% functions and 88.14%
lines. This remains a bounded same-file candidate, not a proof of runtime
overlap or database isolation; cross-file async races and safe-concurrency
accuracy remain incomplete for #89.

## 2026-11-15 local continuation — low-level Node SSRF sinks for #60

The AST source/sink model now treats named and namespace `net.connect`,
`net.createConnection`, `tls.connect` and `tls.createConnection` calls as
outbound sinks when request-controlled host or port values reach them. Literal
destinations remain clean. The AST security suite passes 50 tests, including
both network APIs and redacted evidence; typecheck and targeted lint passed.
All three Stage A pins use digest
`2d18679a071df58a52b1da5ee785358a9625308d36a446f53a87155090c56dd8`. Full
verification passed: 1,436 unit tests (4 skipped), 1,434 coverage tests (3
skipped), 85.55% statements, 79.62% branches, 93.16% functions and 88.14%
lines. Socket instances created by other wrappers, DNS pinning/rebinding and
cross-project corpus accuracy remain open for #60.

## 2026-11-15 local continuation — WebSocket SSRF constructors for #60

The outbound-request classifier now recognizes constructor calls from the
`ws` and `undici` packages when request-controlled values reach the WebSocket
URL. Literal destinations remain clean. Regressions cover default and named
module exports, redacted evidence, and a literal safe control; the AST security
suite passes 51 tests with typecheck and targeted lint green. All Stage A pins
use digest
`2684dab7aab14db4bc9e0779e29870243b74447cc97a71b1fd0e28c3c2202669`. Full
verification passed: 1,437 unit tests (4 skipped), 1,435 coverage tests (3
skipped), 85.55% statements, 79.62% branches, 93.16% functions and 88.14%
lines. DNS rebinding, broader runtime clients and cross-project corpus accuracy
remain open for #60.

## 2026-11-15 local continuation — rename and formatting controls for #95

The fixed benign/suspicious fixture corpus now includes a harmless script
renamed to `.orc`, a whitespace-only entrypoint formatting change, and
base64-encoded text used as ordinary build data. All ten synthetic fixtures
(seven benign and three suspicious) match their expected classification, for
0 false positives and 0 false negatives on this fixture set only. The
malicious-content suite passes 61 tests. These controlled fixtures do not
estimate production accuracy; broader adversarial corpora and runtime wrapper
coverage remain open for #95.

## 2026-11-15 local continuation — nested npm script references for #95

The local analyzer now follows literal `npm run`/`run-script`, `pnpm run` and
`yarn run` calls to scripts in the same package manifest, then continues into
their local executable references. Regressions cover an automatic lifecycle
script reaching an encoded local payload, harmless nested bundler work, dotted
script names, dynamic script selectors and benign call cycles. The focused
malicious-content suite passes 68 tests; typecheck and targeted Biome checks
pass with two existing informational style notices. Full local verification
passes for this follow-up: 1,444 unit tests (4 skipped), 1,442 coverage tests
(3 skipped), 85.55% statements, 79.62% branches, 93.16% functions and 88.24%
lines; package build verification passes. All three Stage A pins use digest
`6c734e14420f80e30cb1886f31a72bc40c61280e802aa1091120aa0c16e6d53b`. This is a
targeted #95 improvement; runtime command construction, broader adversarial
accuracy and independent review remain incomplete. The updated isolated
1k/10k/50k runs against pushed source `0f29e38` measured 20.43/130.71/350.63
ms, each with one finding and the complete three-file trace; raw measurements
are in `docs/benchmarks/toolip-v3.2.1-issue95-nested-scripts-2026-11-15-linux-node24.jsonl`.

The analyzer now also resolves explicit root-to-workspace script calls for npm
`--workspace`/`--prefix`, pnpm `--filter` and Yarn `workspace` using unique
package names or local manifest paths. Six synthetic regressions cover valid
chains and unresolved dynamic selectors. The focused malicious-content suite
passes 80 tests; typecheck and targeted lint pass. Ambiguous, dynamic and
unsupported selector forms remain unresolved by design. Full verification
passes with 1,457 unit tests (4 skipped), 1,455 coverage tests (3 skipped),
85.71% statements, 79.77% branches, 93.2% functions and 88.37% lines;
packed-package verification passes. All Stage A pins use digest
`bee653aac55052deabaa1f766a0eb82c6e28b78ba3baae9add0b37802979d416`. The
1k/10k/50k scale fixture against source `8c488d1` measured 25.83/85.21/413.80
ms and returned a complete three-file trace each time. It measures the general
graph workload; workspace selector tracing is covered by the focused tests.
Raw data is in
`docs/benchmarks/toolip-v3.2.1-issue95-workspace-scripts-2026-11-15-linux-node24.jsonl`.
The final selector-form rerun against source `2a6322e` measured 22.86/90.88/358.54
ms at 1k/10k/50k files with complete traces; raw data is in
`docs/benchmarks/toolip-v3.2.1-issue95-workspace-selectors-2026-11-15-linux-node24.jsonl`.

## 2026-11-15 local continuation — bounded JSON size preflight for #40

The JSON report writer now measures escaped string size in 64 KiB chunks. The
33 MiB newline stress case rejects before allocating its escaped report in
211.5 ms in a local single sample; the previous implementation exceeded the
5-second coverage-test timeout under the full parallel suite. The report-writer
suite passes five tests, including UTF-8 accounting across a surrogate-pair
chunk boundary. Latest full verification passes with 1,457 unit tests (4
skipped), 1,455 coverage tests (3 skipped), 85.71% statements, 79.77% branches,
93.2% functions and 88.37% lines.

## 2026-11-15 local continuation — npm full packument history for #90

Live registry checks found that npm's slim `application/vnd.npm.install-v1+json`
response omits release timestamps. The provider now requests full
`application/json` packuments while retaining the 8 MiB and 10,000-version
limits. The focused provider suite passes 11 tests. With Node 24's environment
proxy support enabled, live exact-version checks for three public packages
returned available history: `is-number` and `lodash` had observed publisher,
maintainer and release metadata; `debug` had observed release metadata and
partial publisher/maintainer history. Signals remain review-only and low
confidence. This live sample is not benign-package precision calibration.
Full verification passes with 1,458 unit tests (4 skipped), 1,456 coverage
tests (3 skipped), 85.71% statements, 79.77% branches, 93.2% functions and
88.37% lines; packed-package verification passes. All Stage A pins use digest
`92f13097dfa267d683482dff9245bd498f46afc03682cb03efcda79994d38b05`.
Live summary evidence is stored in
`docs/benchmarks/toolip-v3.2.1-package-health-live-2026-11-15-linux-node24.jsonl`
for source commit `0bf5ec9`.

## 2026-11-15 local continuation — npm lifecycle hook chains for #95

The local static analyzer now traces npm `pre<name>` and `post<name>` scripts
when a package script is invoked through a nested script call or VS Code npm
task. Hooks are followed only when the corresponding script is present in the
same manifest. Regressions cover an automatic `prepare` entrypoint that calls
`build`, suspicious `prebuild` payload flow, benign `postbuild` work, benign
pre/post hooks, and an explicit workspace VS Code npm task. The focused
malicious-content suite passes 82 tests. Stage A's three trusted scanner pins
are synchronized to digest
`54ddcb6c15cddab9d0134ffd7d34f120e9c32d4290e4c83c44c923c605722abf`.

Full `npm run verify` passes on Linux Node 24.22.1: 1,460 unit tests (4
skipped), 1,458 coverage tests (3 skipped), 85.77% statements, 79.84% branches,
93.2% functions and 88.43% lines; workflow policy, lockfile integrity, npm
audit, clean build and packed-package verification pass. The isolated general
scale fixture against source `6b127efacda0c5ea0e9712928d5f26de6cebaad1`
measured 24.11/72.62/213.46 ms at 1k/10k/50k files, with one finding and a
complete three-file trace at each size. This fixture measures the general
malicious-content graph path; the hook-specific behavior is validated by the
focused regressions. All 70 benchmark JSONL records are preserved in
`docs/benchmarks/toolip-v3.2.1-issue95-npm-lifecycle-2026-11-15-linux-node24.jsonl`.
Runtime/reflection wrapper coverage, broader benign/adversarial accuracy,
cross-platform validation, and independent review remain outstanding for #95.

## 2026-11-15 local continuation — unresolved runtime wrappers for #95

Traversal now carries dynamic process execution from a referenced wrapper back
to its automatic entrypoint as `TLP-MAL-002` with `completeness: unknown`.
Known API patterns include Node child processes, Python `subprocess`/`os.system`,
and PowerShell `Start-Process`. Literal relative targets in recognized Node
child-process calls are followed into the target file, while retaining unknown
completeness for the runtime launch. Regressions cover JavaScript, Python and
PowerShell dynamic targets and a Node wrapper reaching an encoded `.orc` file.
The focused malicious-content suite passes 84 tests. Typecheck, compiler
quality, lint, formatting, workflow policy, clean build, and packed-package
verification pass. Stage A's three pins match digest
`dbab588869db17309e6152bf1ef251e66920f6b4310b97b131d1d995dadd657c`.

Full-suite verification remains blocked by this container's exhausted process
table: 32,236 orphaned zombies are owned by PID 1 (`tail -f /dev/null`). A
single-thread retry passed the Git-hook suite, but the full suite then failed
in AST-worker and staged-Git tests with `EAGAIN`/Git fork errors. The run was
stopped after those resource failures. No scale measurement was captured for
this latest source. These changes remain local and unpushed pending a fresh
runtime and green full verification; #95 remains incomplete.

## 2026-11-15 fresh-runtime continuation — indirect Node execution for #95

Static target tracing now follows a local alias assigned from a recognized
`child_process` namespace method, such as `const launch = childProcess.spawn`,
to its literal relative target. The bounded scan accepts the existing
`fork`/`spawn`/`execFile` forms and their synchronous variants. Child-process
functions invoked by `Reflect.apply`, `.call`, or `.apply` are now preserved as
unresolved execution (`TLP-MAL-002`, `completeness: unknown`) rather than being
missed as clean. Eight wrapper trace forms, including literal `Reflect.apply`,
`.call`, and `.apply` targets,
and three dynamic indirect-call forms are covered without executing fixture
content. PowerShell `Start-Process` now traces literal relative targets after
normalizing path separators; dynamic targets and root traversal stay unknown
or incomplete. Positive and traversal regressions pass in the analyzer and
Stage A suites.

Typecheck, compiler quality, lint, formatting, workflow policy, clean build,
and packed-package verification pass. The 1k/10k/50k general execution-chain
fixture measured 25.38/109.90/858.89 ms with complete three-file traces; raw
measurements are in
`docs/benchmarks/toolip-v3.2.1-issue95-indirect-runtime-2026-11-15-linux-node24.jsonl`.
The protected Stage A mirror now treats the same reflective, `.call`, and
`.apply` forms as unresolved child-process execution. Its focused suite passes
99 tests, including those new fixtures; Stage A pins match digest
`7c29e8ae99e8091ce938e3060aec9220afc13bcb558f6f9b7124a9b0ecc1e04d`.

On the fresh runtime, the full default-pool unit suite passed serially with
1,463 tests passed and 4 skipped before literal `Reflect.apply`, `.call`, and
`.apply` target tracing was added. A later serial run passed 1,464 tests and
4 skipped but timed out two unrelated AST/snapshot tests; those two pass in a
targeted 71-test rerun. Parallel runs hit existing 5-second worker
contention timeouts in unrelated AST, Git, and Doctor tests; the affected
shared-slot and Doctor fixtures pass in isolation. Before literal `.call` and
`.apply` target tracing was added, an initial full coverage attempt hung; its
retry completed with 1,459 tests passed, 3 skipped and 5
failed under existing 5-second timeouts in unrelated upgrade-PR and Stage A
Cargo-artifact tests. The Cargo fixture also reported cleanup `ENOTEMPTY`.
Latest focused tests pass 86 malicious-content cases and 99 Stage A cases.
Targeted analyzer coverage passes (84.83% statements, 74.37% branches, 95.34%
functions, 89.41% lines). Full
coverage and broader #95 runtime/reflection target tracing, archive,
accuracy, staged-blob, and independent-review acceptance remain open. The
changes are local and unpushed; #95 and Batch 7–16 remain incomplete.

## 2026-11-16 local continuation — PowerShell process targets for #95

The local analyzer and Stage A now trace literal relative `Start-Process`
targets from referenced PowerShell wrappers. Windows separators are normalized
before root containment; variable-selected and escaping paths remain unknown or
incomplete. Positive, dynamic-target, and traversal regressions pass. The
focused malicious-content and Stage A suites pass 86 and 99 tests respectively.
Typecheck, compiler quality, lint, formatting, workflow policy, build, and
packed-package verification pass. Focused malicious-content coverage is 84.83%
statements, 74.37% branches, 95.34% functions, and 89.41% lines. The 1k/10k/
50k general graph fixture measured 39.60/158.98/651.99 ms with a complete
three-file trace; raw measurements are in
`docs/benchmarks/toolip-v3.2.1-issue95-powershell-2026-11-16-linux-node24.jsonl`.
These are one sample per size, not production accuracy or cross-platform
qualification. Stage A pins match digest
`7c29e8ae99e8091ce938e3060aec9220afc13bcb558f6f9b7124a9b0ecc1e04d`.
The full-suite and coverage limitations recorded above predate this change;
this is a targeted #95 slice. Broader runtime/command semantics, accuracy,
archive inspection limits, and the other Batch 7–16 acceptance work remain
open. The changes are local and unpushed.

## 2026-11-16 local continuation — conservative worker clone accounting for #56

`AnalyzerRunner` previously reserved one unit of worker input for each UTF-8
source byte even though the worker receives cloned JavaScript text. The
estimate now reserves 3× recorded file bytes, plus UTF-16 path and fixed record
overhead, before admission to the process-wide worker pool. This remains an
estimate rather than a total RSS guarantee. A 120 MiB source-record regression
confirms that the request fails before any worker starts. Across the focused
snapshot, scheduler, analyzer-runner, MCP and policy files, 102/102 tests pass.
The worker-slot test now observes the monotonic peak counter and holds the two
workers during queue assertions, avoiding a race where a brief concurrent run
could finish before the old active-count poll observed it. Typecheck, compiler
quality, lint, touched-file formatting, workflow policy, build and package
verification pass. The MCP and policy regression suites pass; #54/#57 still
need organization provisioning, independent review and hosted Node/OS CI.
Issue #56 remains incomplete pending measured whole-process memory, broader
cancellation-under-load and cross-platform evidence. Issue #55 remains the
final release gate with integrated audit, artifact and owner-approval steps.
No issue is complete or closed by this continuation; changes remain local and
unpushed.

## 2026-11-19 implementation checkpoint — outbound and lock semantics for #60/#89/#91

The AST request model now treats unshadowed `globalThis.fetch`, `window.fetch`
and `self.fetch` as native request sinks while excluding locally shadowed
platform objects, local `fetch` bindings and arbitrary object `.fetch()`
methods. Sensitive-flow analysis also covers `XMLHttpRequest` request headers
and bodies, including direct constructor expressions, while a shadowed
constructor remains outside the platform model. The concurrency pass reports
discarded Redis `SET NX`/`SETNX` and Redlock acquisition results separately
from discarded database transactions; ordinary cache writes and awaited or
returned acquisitions remain negative controls. Findings omit request, lock
key and lock value evidence. The three focused AST suites pass 115 tests and
TypeScript typecheck passes. Comprehensive verification, coverage, benchmarks,
platform CI and independent review are deliberately deferred. The protected
Stage A source digest is
`b197daa12e7b3f26c718edff089f0cc0901c7d04a2152af52e8743f07834cb91`.
This is an implementation checkpoint with validation pending; PR #104 remains
draft and the issues remain open.

## 2026-11-19 implementation continuation — bounded Go module inventory for #96

Stage A now parses exact direct and indirect Go module identities from bounded
`go.mod`/`go.sum` Git blobs without invoking a Go toolchain or project code.
The inventory accepts canonical 32-byte `h1` module hashes and deterministic
module/version identities. Missing sums, malformed or conflicting hashes,
module replacements, excessive module files and unsupported `go.work` or
vendored resolution remain explicit fail-closed conditions. Three focused
regressions and TypeScript typecheck pass. This checkpoint establishes the
artifact inventory only: Go ZIP retrieval, directory-hash verification and
bounded content inspection must be implemented before these identities can
contribute to Stage A approval. The trusted scanner digest is
`10f049c8d4222e735873513b02f5f8364ab84a9488cac6ecebf48f393550c159` at
all three workflow pins. PR #104 remains draft and #96 remains open.

The follow-up completes the supported public Go artifact path in the trusted
scanner. Stage A downloads each exact escaped module/version from the public
Go proxy under the shared deadline, file, byte and artifact-count budgets;
parses ZIP central and local headers without extraction; rejects encrypted,
unsupported, duplicate, traversal and malformed entries; recomputes Go's
`h1` directory hash from sorted file hashes; and scans UTF-8 content before
Stage B. Binary module content remains explicitly incomplete. Approval
artifacts bind the exact archive SHA-256 and distinguish Go counts from Cargo
counts so Cargo's operator policy is required only for Cargo. The focused
Stage A and approval-artifact suites pass 126 tests, including the restored
fail-closed `.bin` reference fixture; typecheck passes. The current protected
scanner digest is
`c801f3a4bc5042805ac475c5a39af197adb178e0dcfc335e5259ed21e676293b` at
all three pins. Go workspaces, vendoring, replacements and private proxies
remain explicit unsupported/incomplete boundaries rather than receiving
approval.

## 2026-11-19 requested-set code and local-gate reconciliation

The requested implementation set — **#28, #36–#40, #43, #54, #56–#70,
#77, #79–#86, #89–#91 and #95–#96** — is code-complete for the bounded
capabilities supported by this branch. Unsupported dynamic resolution,
unavailable authoritative exports, private registries, runtime-only policy
engines, uninspectable binary artifacts and platform/provider behavior remain
explicit `unknown`/`incomplete`; none is silently reported clean.

The final combined Linux/Node 24 local gate passed at scanner digest
`c801f3a4bc5042805ac475c5a39af197adb178e0dcfc335e5259ed21e676293b`:

- 1,519 unit tests passed / 4 skipped across 128 files;
- coverage passed 1,517 / 3 skipped at 86.13% statements, 79.54% branches,
  93.42% functions and 88.88% lines;
- changelog, zero-warning lint, formatting, workflow policy, 355-package
  lockfile integrity, zero-vulnerability npm audit, typecheck and compiler
  quality passed;
- clean TypeScript build and built-package verification passed.

The run also corrected the gate failures it exposed: known staged binary
assets are excluded before immutable blob reads; bounded malicious traces
retain the suspicious endpoint when report metadata truncates; Java/OSV
fixtures bind exports to captured source-manifest hashes; Maven order checks
are semantic rather than hash-order dependent; and exact Gradle versions are
not confused with dynamic selectors.

This is **code and applicable local-verification completion**, not GitHub
issue closure or release acceptance. Hosted CI/CodeQL, native supported-OS
matrices, live provider/registry/App interoperability, independent security
review, protected-main Stage A bootstrap/ruleset enforcement and the
explicitly post-merge/final large benchmark campaigns remain external or
later-phase acceptance gates. PR #104 stays draft; no issue is closed, no
merge/tag/package/release is performed by this checkpoint.
