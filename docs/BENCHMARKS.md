# Toolip benchmarks

## v3.2.1 performance at a glance

The released version's qualification campaign includes the following measured workloads. The figures retain the original candidate revisions, hardware and methodology documented below; they are not fresh measurements of every distribution artifact.

| Workload          |      Cold p50 / p95 |    Warm p50 / p95 | Incremental p50 / p95 | Peak sampled RSS (cold / warm / incremental) |
| ----------------- | ------------------: | ----------------: | --------------------: | -------------------------------------------: |
| 100k source files |   40.071 / 40.856 s | 13.964 / 14.591 s |     26.122 / 26.651 s |                       1109 / 1600 / 1641 MiB |
| 250k source files | 115.342 / 117.609 s | 42.490 / 43.057 s |     63.647 / 67.184 s |                       1745 / 2025 / 2612 MiB |

Five trials per pass and source size, nearest-rank p95, Linux x64, Node 24.22.1. All 30 measurements reported complete coverage and detected the 100 planted AST findings. See the December 6 campaign below.

The 500k and 1M npm graph measurements use exact resolved instances and edges, not unique package names. At the 1M scale, the shared graph was measured at 121.146 s versus 148.841 s for independent graph work (18.6% less elapsed time on that fixture). The 1M-file full scorecard scanned 1,000,003 eligible files in 870.037 s, with 100/100 planted findings and approximately 3.69 GiB peak sampled RSS. Larger tiers are bounded, sampled stress experiments.

### Distribution acceptance (December 13, 2026)

The [native distribution qualification](https://github.com/wbizmo/homebrew-tap/actions/runs/49104781577) passed five standalone installer jobs and the multi-platform OCI build plus both native image checks. The [Homebrew matrix](https://github.com/wbizmo/homebrew-tap/actions/runs/49097683010) passed all five jobs. These are functional and security qualification results, not throughput benchmarks. The [npm publication](https://github.com/wbizmo/toolip/actions/runs/49107072750) and [OCI promotion](https://github.com/wbizmo/homebrew-tap/actions/runs/49106341906) preserve the qualified release artifacts.

## Scale results — December 12, 2026

Linux x64, Node.js 24.24.0. Exact synthetic workloads, revisions and resource measurements are recorded in the JSONL evidence.

| Workload                          |                     Measured wall time | Result                                                   |
| --------------------------------- | -------------------------------------: | -------------------------------------------------------- |
| 500k npm dependencies, converging |   62.332s shared / 75.229s independent | Complete; 500,001 edges                                  |
| 1M npm dependencies, wide         | 121.146s shared / 148.841s independent | Complete; 1M edges                                       |
| 1M source files, cold scorecard   |                               870.037s | 1,000,003 eligible and scanned; 100/100 planted findings |
| 2M files, bounded stress          |                               211.854s | 4,000 samples; 40/40 planted findings                    |
| 5M files, bounded stress          |                               529.307s | 10,000 samples; 100/100 planted findings                 |
| 10M files, bounded stress         |                               792.568s | 20,000 samples; 200/200 planted findings                 |

The dependency rows time graph operations. The full scorecard includes discovery, snapshot and analysis, excluding fixture preparation and cleanup. Peak sampled RSS was 3,963,342,848 bytes. Bounded stress uses sequential disjoint 100k-file shards, verifies every path and size, reads and hashes a deterministic 0.2% sample, runs local AST/secret/config checks, and removes each shard. Elapsed time includes creation, discovery, sample analysis and cleanup. Peak process RSS at 10M was 693,882,880 bytes. Planted AST cases are deliberately included in the sample. This measures cumulative stress, not a simultaneous multi-million-file tree, full security coverage, Git staging or cross-shard analysis. Full 2M scorecard attempts remained incomplete. The owner approved the bounded 500-cycle soak as the duration-test substitute on December 12; no 24-hour soak is claimed.

### Raw measurements

- [npm-500k-render-20261212.jsonl](benchmarks/batch19-20261212/npm-500k-render-20261212.jsonl)
- [npm-1m-render-20261212.jsonl](benchmarks/batch19-20261212/npm-1m-render-20261212.jsonl)
- [repository-1m-vercel-20261212.jsonl](benchmarks/batch19-20261212/repository-1m-vercel-20261212.jsonl)
- [vercel-bounded-2m-5m-results-20261212.jsonl](benchmarks/batch19-20261212/vercel-bounded-2m-5m-results-20261212.jsonl)
- [vercel-bounded-10m-results-20261212.jsonl](benchmarks/batch19-20261212/vercel-bounded-10m-results-20261212.jsonl)

See [methodology](BENCHMARK-METHODOLOGY.md) and [fixtures](BENCHMARK-FIXTURES.md). Single-run measurements are not percentiles.

## Historical measurements

## PR #104 local baseline (2026-11-14)

This run measured the clean PR #104 head `776cd08b8e067b9122af4320c7e155966a508dbf`
on Linux x64 with Node 24.22.1, an AMD EPYC 9V74 host and four available
logical CPUs. It used deterministic synthetic fixtures and made zero provider
requests. The complete 42-record JSONL output is preserved at
[`docs/benchmarks/toolip-v3.2.1-pr104-baseline-2026-11-14-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-pr104-baseline-2026-11-14-linux-node24.jsonl).

| Fixture                       |                     Size |    Cold |   Warm | Result                          |
| ----------------------------- | -----------------------: | ------: | -----: | ------------------------------- |
| Source walk and bounded reads |         1k files / 54 KB |  236 ms | 149 ms | 1,000 files read                |
| Source walk and bounded reads |       10k files / 540 KB |  1.61 s | 1.48 s | 10,000 files read               |
| Source walk and bounded reads |       50k files / 2.7 MB |  6.68 s | 6.37 s | 50,000 files read               |
| Offline scorecard             |          1k source files |  1.24 s | 640 ms | 1,003/1,003 scanned; complete   |
| Offline scorecard             |         10k source files |  5.40 s | 1.36 s | 10,003/10,003 scanned; complete |
| Offline scorecard             |         50k source files | 19.48 s | 4.42 s | 50,003/50,003 scanned; complete |
| Concurrent pair of scorecards |    50k source files each | 10.28 s |      — | Both complete                   |
| Wide npm graph                |  50k direct dependencies |  793 ms | 540 ms | 50,000 direct                   |
| Converging npm graph          | 50k nodes / 99,997 edges |  1.03 s | 839 ms | 49,998 transitive; depth 50,000 |

The scorecard cold pass peaked at about 902 MiB RSS; the warm 50k pass peaked
at about 1,031 MiB. These are sampled process peaks, not isolated operation
allocations. The run records baseline behavior only; it does not qualify Node
22, macOS, Windows, production repositories, or the later 100k/250k and larger
stress campaigns.

`npm run benchmark:scale -- 1000 10000 50000` creates deterministic temporary
source trees and npm lockfiles. It records cold and warm source discovery plus
bounded reads, an end-to-end offline scorecard over a complete generated Git
repository, wide dependency graphs, converging two-edge-per-node graphs, and
secret-match location processing. Each JSONL row includes platform, Node
version, wall time, user/system CPU time, heap/RSS deltas and sampled peaks,
file/byte counts, cache hits/misses where applicable, and provider request
count. Fixtures are removed after each size.

Secret-location output compares the current one-pass index/cursor implementation
against the previous repeated-prefix-split algorithm from
`cf94e2103e7d2ced05a0acf68251bcc8fd7ab125`. The old algorithm runs through
10,000 source lines; at 50,000 lines it is intentionally skipped because the
reference performs quadratic work. Matching checksums verify both paths
produce the same line and column positions. The graph fixture has two direct
packages and each package links to the next two, creating a large number of
converging paths without an exponential number of graph nodes.

## Recorded local run

The committed JSONL artifact was collected on Linux with Node v24.22.1 in this
working tree. It is a synthetic benchmark, not a full repository scan and not a
cross-platform claim. The process-level sampled heap/RSS peaks can include
garbage retained from earlier fixture passes; use them as observed process
ceilings, not isolated per-operation allocations. Provider requests were zero.

| Fixture                           | Size | Cold wall time | Warm wall time | Files opened / bytes read | Result                     |
| --------------------------------- | ---: | -------------: | -------------: | ------------------------: | -------------------------- |
| Source tree walk and bounded read |   1k |         198 ms |         165 ms |             1,000 / 54 KB | Complete                   |
| Source tree walk and bounded read |  10k |       1,646 ms |       1,623 ms |           10,000 / 540 KB | Complete                   |
| Source tree walk and bounded read |  50k |       7,406 ms |       6,479 ms |           50,000 / 2.7 MB | Complete                   |
| Wide npm graph                    |   1k |          13 ms |           8 ms |                1 lockfile | 1,000 direct               |
| Wide npm graph                    |  10k |          95 ms |          68 ms |                1 lockfile | 10,000 direct              |
| Wide npm graph                    |  50k |         509 ms |         448 ms |                1 lockfile | 50,000 direct              |
| Converging npm graph              |   1k |          19 ms |          13 ms |                1 lockfile | 1,998 edges; depth 1,000   |
| Converging npm graph              |  10k |         147 ms |         150 ms |                1 lockfile | 19,998 edges; depth 10,000 |
| Converging npm graph              |  50k |         862 ms |         805 ms |                1 lockfile | 99,998 edges; depth 50,000 |

At 1,000 lines and 200 matches, the current location pass took 1.16 ms and the
legacy reference took 5.16 ms. At 10,000 lines and 2,000 matches, those passes
took 2.98 ms and 328.16 ms. Both reported identical location checksums. The
50,000-line legacy reference is skipped because its repeated prefix splitting
is quadratic. These measurements describe this machine and fixture; CI
thresholds require stable, documented runner hardware before they are made
gating.

An additional isolated Linux Node 24.22.1 pass is recorded in
[`toolip-v3.2.1-secret-locations-2026-11-14-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-secret-locations-2026-11-14-linux-node24.jsonl).
The optimized location pass measured 1.56 ms for 1,000 lines/200 matches,
8.94 ms for 10,000 lines/2,000 matches, and 38.52 ms for 50,000 lines/10,000
matches. The baseline measured 12.58 ms and 396.57 ms at 1k and 10k; its 50k
run was intentionally skipped. Matching checksums were identical at the two
sizes where both implementations ran. A source regression also exercises
50,000 matches in a 2 MiB input. This is a single local sample, not a timing
threshold or cross-platform result.

The end-to-end scorecard fixture contains the requested TypeScript source
files plus a package manifest, empty lockfile and `.gitignore`. Each measured
pass includes one filesystem discovery, immutable snapshot creation, all
Security Doctor passes, dependency graph analysis, vulnerability analysis in
offline mode, and Git audit. Both cold and warm scorecards must report complete
analysis and coverage with zero findings. This is still a generated fixture,
not a production repository or a cross-platform measurement.

| Full scorecard fixture | Source files | Pass | Wall time | Files opened / bytes read | Cache hits / misses | Sampled heap peak | Sampled RSS peak |
| ---------------------- | -----------: | ---- | --------: | ------------------------: | ------------------: | ----------------: | ---------------: |
| Linux, Node 24.22.1    |        1,000 | cold |    1.03 s |             1,003 / 54 KB |           0 / 1,004 |           108 MiB |          368 MiB |
| Linux, Node 24.22.1    |        1,000 | warm |    397 ms |                     0 / 0 |           1,004 / 0 |           104 MiB |          376 MiB |
| Linux, Node 24.22.1    |       10,000 | cold |    4.20 s |           10,003 / 540 KB |          0 / 10,004 |           206 MiB |          538 MiB |
| Linux, Node 24.22.1    |       10,000 | warm |    1.17 s |                     0 / 0 |          10,004 / 0 |           359 MiB |          590 MiB |
| Linux, Node 24.22.1    |       50,000 | cold |   17.45 s |          50,003 / 2.70 MB |          0 / 50,004 |           689 MiB |        1,103 MiB |
| Linux, Node 24.22.1    |       50,000 | warm |    4.78 s |                     0 / 0 |          50,004 / 0 |           714 MiB |        1,252 MiB |

The complete JSONL run is saved at
[`docs/benchmarks/toolip-v3.2.1-full-repository-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-full-repository-linux-node24.jsonl).
The warm pass reuses all captured files and source findings. Sampled process
peaks include retained state from earlier passes in this process and are
conservative ceilings, not isolated allocations. The measurement is local to
Linux with Node 24.22.1; it makes no claim about Node 22, Windows, macOS or
other machines.

`maxDepth` retains longest-path semantics for acyclic dependency graphs using a
topological dynamic program. A graph containing a cycle uses maximum shortest
root distance instead, so cycle handling remains bounded rather than attempting
the NP-hard longest-simple-path problem. Direct/transitive counts remain based
on the reachable identity set in both cases.

The one-million-file release benchmark is reserved for final release
validation and has not been run.

## Issue #40 bounded-output and lock-graph rerun (2026-11-14)

After adding race-checked bounded input reads, bounded report/CLI JSON output,
bounded watcher discovery, direct lockfile property iteration, incremental
dependency-section parsing, indexed npm install-path resolution and streaming
graph digest serialization, the complete 1k/10k/50k harness passed on Linux
Node 24.22.1. The 54-row raw artifact is
[`toolip-v3.2.1-issue40-rerun-2026-11-14-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue40-rerun-2026-11-14-linux-node24.jsonl).
All scorecards reported complete coverage and zero provider requests.

| Offline scorecard   | Source files | Pass                 | Wall time | Files opened / bytes read | Sampled heap peak | Sampled RSS peak |
| ------------------- | -----------: | -------------------- | --------: | ------------------------: | ----------------: | ---------------: |
| Linux, Node 24.22.1 |        1,000 | cold                 |    1.34 s |             1,003 / 54 KB |            70 MiB |          358 MiB |
| Linux, Node 24.22.1 |        1,000 | warm                 |    676 ms |                     0 / 0 |            74 MiB |          388 MiB |
| Linux, Node 24.22.1 |        1,000 | one-file incremental |    904 ms |                  1 / 58 B |            78 MiB |          403 MiB |
| Linux, Node 24.22.1 |       10,000 | cold                 |    5.77 s |           10,003 / 540 KB |           148 MiB |          592 MiB |
| Linux, Node 24.22.1 |       10,000 | warm                 |    1.42 s |                     0 / 0 |           120 MiB |          651 MiB |
| Linux, Node 24.22.1 |       10,000 | one-file incremental |    1.86 s |                  1 / 58 B |           154 MiB |          676 MiB |
| Linux, Node 24.22.1 |       50,000 | cold                 |   21.86 s |          50,003 / 2.70 MB |           331 MiB |          869 MiB |
| Linux, Node 24.22.1 |       50,000 | warm                 |    4.76 s |                     0 / 0 |           293 MiB |          935 MiB |
| Linux, Node 24.22.1 |       50,000 | one-file incremental |    4.99 s |                  1 / 58 B |           439 MiB |        1,105 MiB |

The 50k concurrent pair completed both scorecards in 10.64 s with complete
coverage; its sampled process peak was 465 MiB heap / 1,001 MiB RSS. The wide
50k npm graph completed in 691 ms cold / 511 ms warm. The converging 50k npm
graph (50,000 vertices and 99,998 edges) completed in 1.13 s cold / 863 ms
warm, with 49,998 transitive packages and depth 50,000. Its sampled process RSS
peaked at 999 / 1,041 MiB. These process peaks include retained runtime and
fixture state; the 50k graph-digest regression protects against the prior
generic one-million-node serialization failure. This is one synthetic Linux
host run, not a cross-platform guarantee or release qualification.

## Post-audit exact-commit rerun (2026-11-08)

After the Maven parser and AST cache validation correction, the 1k/10k/50k
synthetic suite was rerun on clean source commit
`5b4cc7e8b15572b8c014cf8920b2dea208c61d42` with Linux Node 24.22.1. The raw
36-row result is
[`toolip-v3.2.1-post-audit-5b4cc7e-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-post-audit-5b4cc7e-linux-node24.jsonl).
Each size records one cold/warm pair; p50/p95 across repetitions is not
available. RSS is the isolated fixture process peak, including retained state
across the cold and warm scorecard passes.

| Offline scorecard   | Source files |      Cold / warm | Cold / warm sampled RSS | Result                                                      |
| ------------------- | -----------: | ---------------: | ----------------------: | ----------------------------------------------------------- |
| Linux, Node 24.22.1 |        1,000 |  1.51 s / 106 ms |           441 / 418 MiB | Complete; 0 provider calls                                  |
| Linux, Node 24.22.1 |       10,000 |  4.86 s / 488 ms |           610 / 601 MiB | Complete; 0 provider calls                                  |
| Linux, Node 24.22.1 |       50,000 | 20.19 s / 2.26 s |       1,110 / 1,133 MiB | Complete; 0 provider calls; 3,125/3,125 AST chunks hit warm |

At 50k the scan covered 50,003 files and read 2,700,244 bytes. The observed
process RSS remains high and warm RSS is higher than cold in this sample; this
does not establish a memory improvement or bound. These results cover the
exact source commit shown above and are synthetic local measurements, not
release qualification or cross-platform evidence.

## Isolated fixture process run (local resolver work)

An additional run was collected at local commit `41a3a9319b19bfb2c2290bafd1bb9fab794ddcd0`
on Linux with Node v24.22.1. The runner starts a child process for each
independent fixture and size so memory from earlier fixture sizes cannot
accumulate into later ones. Cold and warm passes for a scorecard size share one
child process because the warm pass intentionally measures retained snapshot
and analysis-cache state. Its sampled process peak therefore includes live and
retained state across those two passes; it is not an incremental allocation
measurement. This is a synthetic local benchmark, not release qualification.

| Fixture                           | Size | Cold wall time | Warm wall time | Files opened / bytes read | Result                      |
| --------------------------------- | ---: | -------------: | -------------: | ------------------------: | --------------------------- |
| Source tree walk and bounded read |   1k |         204 ms |         160 ms |    1,000 / 54 KB per pass | Complete                    |
| Source tree walk and bounded read |  10k |         1.37 s |         1.41 s |  10,000 / 540 KB per pass | Complete                    |
| Source tree walk and bounded read |  50k |         6.55 s |         6.05 s | 50,000 / 2.70 MB per pass | Complete                    |
| Wide npm graph                    |   1k |          24 ms |           9 ms |                1 lockfile | 1,000 direct; 1,000 edges   |
| Wide npm graph                    |  10k |         104 ms |          89 ms |                1 lockfile | 10,000 direct; 10,000 edges |
| Wide npm graph                    |  50k |         544 ms |         541 ms |                1 lockfile | 50,000 direct; 50,000 edges |
| Converging npm graph              |   1k |          33 ms |          13 ms |                1 lockfile | 1,998 edges; depth 1,000    |
| Converging npm graph              |  10k |         213 ms |         158 ms |                1 lockfile | 19,998 edges; depth 10,000  |
| Converging npm graph              |  50k |         1.07 s |         900 ms |                1 lockfile | 99,998 edges; depth 50,000  |

The full scorecard reported complete coverage at all three sizes and made zero
provider requests. The 50k cold pass took 19.97 s and opened 50,003 files
(2.70 MB); the warm pass took 7.35 s, reopened zero files and reused 50,003
snapshot entries and 50,004 cache entries. The observed scorecard process peak
at 50k was 362 MiB heap and 1,394 MiB RSS on the warm pass. This memory peak is
material and remains an optimization/audit item; it must not be presented as
bounded per-operation memory or as release verification. At 1k, 10k and 50k,
the cold/warm scorecard times were 1.64/1.23 s, 4.95/2.14 s and 19.97/7.35 s.

The optimized secret-location pass took 1.33 ms, 5.04 ms and 25.06 ms for 1k,
10k and 50k lines. The legacy repeated-prefix-split reference took 3.66 ms at
1k and 336.71 ms at 10k; it was skipped at 50k due to quadratic work. Current
and reference checksums matched where both ran.

The exact 30-row JSONL evidence is saved at
[`docs/benchmarks/toolip-v3.2.1-isolated-combined-41a3a93-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-isolated-combined-41a3a93-linux-node24.jsonl).
Rows identify the source commit, platform, runtime and fixture process scope.
These figures are specific to this machine and generated inputs; they do not
establish macOS/Windows results or acceptance of #40/#86.

## AST source-directory lookup regression

The TypeScript compiler host previously answered every `getDirectories` query
by scanning its complete set of known source directories. With `L` known
directories and `Q` queries, that costs `O(L × Q)` candidate visits. It now
builds a parent-to-child index in expected `O(L)` time and space, then answers
each query with an expected `O(1)` lookup plus the size of the returned child
list. The isolated synthetic benchmark compares both implementations using
independent Node v24.22.1 processes for each fixture size:

| Directories | Indexed time / visits |                   Prior scan time / visits |
| ----------: | --------------------: | -----------------------------------------: |
|          1k |       1.36 ms / 1,002 |                         937 ms / 1,003,002 |
|         10k |     10.84 ms / 10,002 |                      92.33 s / 100,030,002 |
|         50k |     27.71 ms / 50,002 | Skipped; quadratic reference capped at 10k |

Each indexed run returned the same 1k/10k/50k direct-child entries. The
deterministic 512-directory AST regression also verifies cross-file import
resolution and dependency-digest invalidation. These are isolated synthetic
directory-query measurements, not full AST or repository scan performance.
The machine-readable rows are in
[`docs/benchmarks/toolip-v3.2.1-ast-directory-index-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-ast-directory-index-linux-node24.jsonl).
The candidate source was a local worktree based on
`41a3a9319b19bfb2c2290bafd1bb9fab794ddcd0`; the SHA-256 of the binary Git diff
for the source implementation, benchmark runner and regression test is
`81a2cfcb0e69d78e970eb4728fba91ff6c0c795e159e7e6f04585accc7fa76d6`.

## Latest isolated 1k/10k/50k run after AST bounds

After the AST directory index, iterative SCC traversal and explicit AST depth
and node budgets were added, the complete scale harness was rerun. All 36
JSONL records are in
[`docs/benchmarks/toolip-v3.2.1-isolated-ast-bounds-2026-11-08-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-isolated-ast-bounds-2026-11-08-linux-node24.jsonl).
Each fixture and size used its own process; cold and warm scorecard passes
share that fixture process to retain the snapshot and cache intentionally. The
candidate is the local worktree based on `41a3a9319b19bfb2c2290bafd1bb9fab794ddcd0`;
the SHA-256 of its source, benchmark and regression-test diff is
`1e53aa70e152b7fec41a9e201b9dadabf10897f0b82dbb6997e6973810421b53`.

| Full scorecard   | Cold time / RSS peak | Warm time / RSS peak | Coverage and work                                                  |
| ---------------- | -------------------: | -------------------: | ------------------------------------------------------------------ |
| 1k source files  |     1.67 s / 426 MiB |     1.27 s / 490 MiB | Complete; 1,003 files; 54 KB cold reads; zero provider requests    |
| 10k source files |     4.96 s / 614 MiB |     2.14 s / 727 MiB | Complete; 10,003 files; 540 KB cold reads; zero provider requests  |
| 50k source files |  19.95 s / 1,098 MiB |   7.07 s / 1,188 MiB | Complete; 50,003 files; 2.70 MB cold reads; zero provider requests |

This run's 50k warm peak RSS was about 149 MiB (10.7%) below the prior
isolated run's 1,394 MiB peak, but this is a single synthetic sample on one
machine and does not establish a stable improvement threshold. The 1,188 MiB
peak remains material and whole-scan AST/snapshot/cache lifetime analysis is
still open. It is not release qualification. The new AST directory fixture
reports indexed times of 0.99/9.66/30.5 ms with 1,002/10,002/50,002 visits; its
legacy scan used 998.55 ms at 1k and 97.47 s at 10k, then was skipped at 50k.

## High-fan-in graph queue regression

`tests/dependency-tree.test.ts` includes a deterministic graph-summary fixture
with 256 direct nodes, 512 shared reachable nodes, and 131,072 fan-in edges.
The traversal records the number of enqueued vertices and peak live queue
entries; both must remain bounded by the 768 reachable vertices. Marking each
vertex reachable when it is enqueued prevents duplicate queue records before
the first dequeue. The summary pass is expected `O(V + E)` time with `O(V)`
additional queue, visited, indegree, and depth state; the caller-owned
adjacency is `O(V + E)` and is excluded from that additional-space figure.
This is a deterministic resource-bound regression, not a wall-clock benchmark
or a substitute for the phase-gated scale campaigns.

## Snapshot invalidation soak

`npm run soak:analysis` repeatedly changes one tracked source file and runs the
offline Security Scorecard over the same generated repository. Every iteration
must report complete analysis and coverage; after the first pass, the snapshot
must reuse all unchanged inputs while rereading the changed file. The shared
analysis cache is retained across iterations to exercise invalidation, reuse,
and cleanup over time. JSON output includes iteration latency percentiles,
peak RSS, snapshot reads/reuses, and cache hit/miss totals. The runner is
intentionally opt-in and bounded to at most 500 iterations and 2,000 source
files; set `SOAK_ITERATIONS`, `SOAK_FILES`, or `SOAK_MAX_RSS_MB` to adjust the
run within those limits. It performs no provider requests and does not execute
repository scripts. This exercises repeated snapshot and scorecard operation;
it does not replace dedicated Windows/macOS or process-crash testing.

## AST project cache memory investigation

The scorecard rebuilt its TypeScript project on every warm pass even when the
immutable source snapshot was unchanged. `Security Doctor` now caches the
whole-project AST findings and dependency digests in 16-path chunks, keyed by
the root and a digest over every eligible source path and content hash. The
existing analysis cache still enforces its 64 MiB total and 4 MiB per-entry
limits. A project result is reused only when every expected chunk is present
and validates its complete path list; missing, oversized or malformed chunks
fall back to the worker. Cache space is therefore bounded by the existing
cache budget, in addition to the snapshot and result data already retained.

An isolated Linux Node 24.22.1 50k scorecard run is recorded in
[`docs/benchmarks/toolip-v3.2.1-ast-cache-memory-50k-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-ast-cache-memory-50k-linux-node24.jsonl).
The cold pass analyzed all 50,003 files in 18.87 s, read 2.70 MB, and missed
all 3,125 AST chunks. The warm pass opened and read no files, reused all 3,125
AST chunks plus 50,004 per-file cache entries, and took 2.39 s. Both reported
complete coverage and zero findings/provider requests. Against the preceding
isolated 50k sample (7.07 s warm, 1,188 MiB sampled RSS and 299 MiB heap), this
sample's warm pass took 2.39 s with 1,116 MiB RSS and 423 MiB heap. The lower
sampled RSS and faster warm pass came with higher sampled heap; the cache
retains serialized results. A second run measured 1,143 MiB RSS and 440 MiB
heap, so the observed RSS reduction is not stable enough to set a guarantee.
Worker telemetry during the repeated cold pass recorded 1,041 MiB RSS at
project build and 1,047 MiB after per-file analysis. The change avoids
rebuilding that AST project on a cache hit; cold AST construction remains a
major memory cost. These are synthetic single-machine samples, not release
qualification or a complete memory bound. The benchmark diff includes the
AST cache hit/miss counters so a warm pass cannot be mistaken for worker
reuse.

The refreshed full 1k/10k/50k harness is in
[`docs/benchmarks/toolip-v3.2.1-isolated-ast-cache-2026-11-08-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-isolated-ast-cache-2026-11-08-linux-node24.jsonl).
It ran each fixture and size in its own process. Each scorecard reported
complete coverage, zero findings and zero provider requests; the warm pass
hit every AST chunk and per-file cache entry.

| Full scorecard   | Cold time / RSS peak | Warm time / RSS peak |       Warm AST cache |
| ---------------- | -------------------: | -------------------: | -------------------: |
| 1k source files  |     1.51 s / 423 MiB |     113 ms / 398 MiB |       63 / 63 chunks |
| 10k source files |     5.38 s / 612 MiB |     507 ms / 596 MiB |     625 / 625 chunks |
| 50k source files |  19.40 s / 1,099 MiB |   2.17 s / 1,117 MiB | 3,125 / 3,125 chunks |

The 50k sample's warm peak was 71 MiB below the preceding 1,188 MiB sample;
other repeated cache runs measured 1,116 and 1,143 MiB. Peak heap also varied
between 307 and 440 MiB. These samples show warm worker reuse and a variable
RSS reduction, while cache retention increases heap in some runs; they do not
support a hard memory guarantee. The indexed AST directory fixture in this
run measured 0.88/7.24/40.76 ms at 1k/10k/50k, with 1,002/10,002/50,002 index
visits. Its scan reference measured 963 ms at 1k and 92.39 s at 10k, then was
skipped at 50k by the configured quadratic-work cap.

## AST component memory and concurrent scans (2026-11-08)

The AST worker now builds the local import graph and analyzes one weakly
connected module component at a time. Script files, declaration files, ambient
modules, and global augmentations retain a project-wide TypeScript Program so
component splitting does not change their shared symbol environment. The
immutable snapshot remains capped at 50,000 files and 64 MiB; checker memory is
bounded by the largest processed component for eligible module-only inputs.
See [AST security analysis](AST-SECURITY.md) for the limits and fallback.

Linux Node 24.22.1 scorecard measurements use independent generated fixtures
with 1k/10k/50k TypeScript files. Every cold, warm, and incremental result had
complete scorecard and coverage states, zero findings, and zero provider
requests. A concurrent row runs two scorecards at once over the same immutable
snapshot. A separate three-iteration soak changes one file per scan at 1k.
Raw output is
[`toolip-v3.2.1-ast-components-2026-11-08-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-ast-components-2026-11-08-linux-node24.jsonl).

| Source files | Cold / warm / one-file incremental time | Sampled RSS peaks, cold / warm / incremental | Snapshot reads in incremental | Concurrent pair RSS peak |
| -----------: | --------------------------------------: | -------------------------------------------: | ----------------------------: | -----------------------: |
|           1k |                0.94 s / 105 ms / 647 ms |                          369 / 349 / 404 MiB |              1 file, 58 bytes |                  492 MiB |
|          10k |                4.64 s / 531 ms / 1.56 s |                          554 / 543 / 688 MiB |              1 file, 58 bytes |                  842 MiB |
|          50k |               17.05 s / 2.24 s / 5.22 s |                        867 / 907 / 1,136 MiB |              1 file, 58 bytes |                1,282 MiB |

The 50k incremental run reused 50,002 snapshot files and hit 50,003 ordinary
analysis-cache entries, but conservatively rebuilt all 3,125 AST project
chunks because the project cache key covers the whole snapshot. Fine-grained
AST cache invalidation remains a performance opportunity; no stale AST result
was reused. The concurrent 50k pair scanned 50,003 files per run and both
reports remained complete. Compared with the earlier isolated 50k sample
(1,110 MiB cold and 1,133 MiB warm sampled RSS), this run observed lower cold
and warm peaks, but each is a single synthetic sample. Incremental and
concurrent measurements show that peak memory still reaches about 1.1 and 1.3
GiB respectively. These measurements do not establish a stable threshold,
release readiness, or cross-platform behavior.

The benchmark artifact is a dirty-tree measurement based on
`29f4c997d9314555b76011d49c72a298731a0172`. The SHA-256 of the source,
test, and benchmark-harness diff at measurement time is
`b2988d9b872bbd51f399df688d09b1c6588ca8ff0ae8d9fc47c247d78d620b14`.
Sequential runs used
`TOOLIP_BENCHMARK_ISOLATED=true node --import tsx scripts/benchmark-dependency-graph.ts --worker repository-scorecard SIZE`;
concurrent runs used the same command with
`repository-scorecard-concurrent`; the 1k soak used
`SOAK_ITERATIONS=3 SOAK_FILES=1000 npm run soak:analysis`. The raw rows retain
their `working-tree` label; this is not a clean commit run.

## Component-aware AST cache invalidation (2026-11-08)

After the cache invalidation correction, the same synthetic repository
scorecard now retains unaffected AST chunks when one independent source file
changes. The incremental run at each size reported one cache miss and exactly
one AST project-cache miss. It completed with full scan coverage and no
provider requests.

| Source files | Cold / warm / incremental | AST cache hits / chunks on incremental | Incremental sampled RSS peak |
| -----------: | ------------------------: | -------------------------------------: | ---------------------------: |
|        1,000 |      1.43 / 0.61 / 0.94 s |                                62 / 63 |                      451 MiB |
|       10,000 |      4.78 / 1.39 / 1.75 s |                              624 / 625 |                      675 MiB |
|       50,000 |     20.51 / 4.52 / 4.57 s |                          3,124 / 3,125 |                    1,210 MiB |

The measurements use one Linux Node 24.22.1 process per size, one cold, warm
and incremental pass, and process-level sampled memory peaks. The synthetic
fixture edits one independent file; changes to connected imports rerun that
weak component and its importers. Script/global-declaration fallback still
invalidates the project-wide component. The benchmark is one sample per size,
not a release qualification or memory guarantee. See the raw
[`AST cache invalidation JSONL`](benchmarks/toolip-v3.2.1-ast-cache-invalidation-2026-11-08-linux-node24.jsonl)
and [`complexity audit`](COMPLEXITY-AUDIT.md).

## Concurrent 50k scorecards (2026-11-08)

A single Linux Node 24.22.1 process ran two simultaneous offline scorecards on
the same immutable 50k-file snapshot, each with its own analysis cache. Both
scans reported complete coverage and zero provider requests. The pair took
11.73 s, with sampled process peaks of 477 MiB heap and 1,366 MiB RSS. For
comparison, the single cold pass at this size peaked at 932 MiB RSS in its own
process. This one-shot synthetic result shows concurrency increases process
memory materially; it does not establish a general cap or p50/p95 behavior.
The raw row is in
[`concurrent 50k JSONL`](benchmarks/toolip-v3.2.1-concurrent-memory-50k-linux-node24.jsonl).

## Scorecard without an analysis cache (2026-11-08)

The default uncached scorecard path analyzes the complete AST input once in its
bounded worker and skips the separate component-planning worker, avoiding a
second full-source structured clone when no cache can use that plan. Linux
Node 24.22.1 synthetic cold runs reported complete coverage and zero provider
requests at all three sizes.

| Source files | Wall time | Files opened / bytes | Sampled heap / RSS peak |
| -----------: | --------: | -------------------: | ----------------------: |
|        1,000 |    1.03 s |        1,003 / 54 KB |            75 / 356 MiB |
|       10,000 |    4.12 s |      10,003 / 540 KB |           107 / 584 MiB |
|       50,000 |   17.29 s |     50,003 / 2.70 MB |           245 / 835 MiB |

The raw one-pass measurements are in
[`no-cache scorecard JSONL`](benchmarks/toolip-v3.2.1-no-cache-scorecard-2026-11-08-linux-node24.jsonl).
These are single synthetic samples; the earlier cache-enabled cold runs use a
different path and are not an apples-to-apples before/after comparison. The
change removes a redundant plan worker by construction, but broader memory,
concurrency and repeated-run acceptance remains open.

### Cache-enabled cold scan now analyzes once (2026-11-08)

When the AnalysisResultCache contains no AST chunks for the scan, the AST worker
now returns findings plus component and dependency digests in one pass. Security
Doctor uses those results to seed the normal path-stable chunks. Warm and
partially populated caches retain the existing plan-and-reuse path. This avoids
cloning the full source set to a plan worker before sending it to the analysis
worker on a cold cache-enabled scan.

An initial isolated Linux Node 24.22.1 50k-file run reported 18.29 s / 899 MiB
sampled RSS cold, 4.41 s / 1,047 MiB warm, and 4.54 s / 1,260 MiB incremental.
All 50,003 discovered files had complete coverage; the incremental independent
file edit reused 3,124 of 3,125 AST chunks. A subsequent five-process cold-only
repeat measured a median 18.85 s and 869 MiB sampled RSS (wall-time range
18.06–19.07 s, RSS range 861–899 MiB); all five runs had complete coverage.
This establishes a small repeat sample for this fixture, not a causal before /
after comparison, p95, production memory bound or cross-platform result. The
prior cold sample in this benchmark family was 20.51 s / 932 MiB RSS. Warm and
incremental RSS observations also remain high. A separate memory-instrumented
warm/incremental run once returned incomplete coverage after a clean cold pass.
The cause was a test-only protocol bug: the planning worker client treated its
optional `memory` sample as a plan result. The planner client now accepts those
messages, and a focused regression verifies this behavior. The instrumented
full cold/warm/incremental rerun then completed with full coverage. Raw rows:
[`cache-enabled cold worker JSONL`](benchmarks/toolip-v3.2.1-ast-cache-cold-worker-2026-11-08-linux-node24.jsonl).
[`five-run cold-only JSONL`](benchmarks/toolip-v3.2.1-ast-cold-repeat-2026-11-08-linux-node24.jsonl).

### Full 50k cache-cycle repeats after cache-hit allocation reduction

The full cache-enabled cold/warm/incremental fixture was run in five fresh
processes. Median wall time and sampled RSS were 18.09 s / 866 MiB cold,
4.35 s / 1,006 MiB warm, and 4.65 s / 1,199 MiB incremental. The observed
wall-time ranges were 17.54–18.69 s, 4.34–4.41 s and 4.48–4.85 s; RSS ranges
were 821–881 MiB, 950–1,081 MiB and 1,017–1,273 MiB. Every pass reported
complete coverage and zero provider calls. The independent edit reused
3,124/3,125 AST chunks.

On a full cache hit, Security Doctor now reuses the validated findings map
instead of copying all file entries, and no longer builds a second dependency
digest map that had no consumer. These remove two avoidable `O(F)` map
allocations from warm cache reuse; incremental scans still make a findings map
copy when deleting invalidated paths. Total peak space remains `O(B + F + E +
R)` for source bytes, graph paths/edges and findings, with a smaller constant on
the warm path. The prior single-run 50k samples were 4.52 s / 1,047 MiB warm
and 4.57 s / 1,260 MiB incremental. Current five-run ranges overlap those
single points, so this is not a causal speedup claim or a bound. Raw rows:
[`full cache-cycle JSONL`](benchmarks/toolip-v3.2.1-ast-cache-cycle-repeat-2026-11-08-linux-node24.jsonl).

## Batch 07 cache and AST worker bounds (2026-11-09)

After adding corrupt-cache fallback and a process-wide AST worker gate, one
Linux Node 24.22.1 synthetic 50k run completed every full-scorecard pass with
complete coverage and zero provider requests. The result cache held 53,129
entries and 13.34 MiB of serialized payload at cold/warm, with zero evictions;
the reported serialized bytes exclude JavaScript map/key overhead.

| Pass                      | Wall time |  RSS peak |             AST cache | Result cache hits / misses |
| ------------------------- | --------: | --------: | --------------------: | -------------------------: |
| Cold                      |   18.29 s |   857 MiB |             0 / 3,125 |                 0 / 50,003 |
| Warm                      |    4.36 s | 1,075 MiB |             3,125 / 0 |                 53,128 / 0 |
| One-file incremental      |    4.87 s | 1,275 MiB |             3,124 / 1 |                 53,127 / 1 |
| Two concurrent scorecards |    9.39 s | 1,098 MiB | 3,125 misses per scan |        0 / 50,003 per scan |

The process-wide AST gate permits one worker and one queued request; further
queued work fails closed. The concurrent-pair sample peaked at 1,098 MiB RSS,
compared with 1,366 MiB in the earlier single-run two-worker sample. These are
one run each, not a p50/p95 or a causal performance result. The incremental
sample remains above 1 GiB RSS. Removing a separate `O(F)` findings-map copy on
that path has no measurable reduction within the previously observed sample
range. Raw current rows are in
[`Batch 07 worker-pool JSONL`](benchmarks/toolip-v3.2.1-batch07-50k-worker-pool-linux-node24.jsonl);
the preceding cache-map sample is preserved in
[`Batch 07 cache-copy JSONL`](benchmarks/toolip-v3.2.1-batch07-50k-post-cache-copy-removal-linux-node24.jsonl).

## Batch 09 benchmark dimension smoke (2026-11-09)

The harness now accepts independent source-byte targets, exported-symbol counts,
seeded AST rule counts, seeded-file counts, simultaneous scorecard counts and
dependency-graph fanout. A small Linux Node 24.22.1 smoke run used four source
files, a 512-byte target, three symbols per file, eight seeded rule IDs in one
file, and two simultaneous scorecards over one immutable snapshot. Both scans
completed with seven of seven files covered and detected all eight seeded rule
IDs once per scan; provider requests were zero. The concurrent pair took
895.79 ms and sampled 53.7 MiB heap / 357.6 MiB RSS. A separate single cold
scorecard took 486.79 ms. A 20-node dependency graph at fanout four reported 70
edges and the same graph summary on cold and warm passes.

Raw JSONL, including hardware, runtime, fixture hashes, CPU and process memory,
is preserved in
[`Batch 09 harness smoke`](benchmarks/toolip-v3.2.1-batch09-harness-smoke-2026-11-09-linux-node24.jsonl).
The scorecard fixture hash is
`5aa581594382c9fdc9381541a6cb20a9bf8dbb004c2569e78dca750adff7773c`; the
converging lockfile hash is
`d0e5ffb7cfa54b2aa0eaf81603bea22df42bd5763f8ae9d44b3a107e7d3019e5`.
`timeToFirstFindingMs` remains null because the aggregate scorecard API does
not expose incremental result delivery. This smoke verifies the new dimensions
and result checks; it does not replace the larger 1k/10k/50k evidence, provide
p50/p95 or establish a memory bound. No additional 50k campaign was run.

After the source-position alias correction, the concurrent scorecard smoke was
rerun with the same fixture and eight planted rule IDs. It again completed both
scans with 7/7 file coverage and all seeded findings detected; the single
process sample was 1.03 s, 51.9 MiB heap and 344.4 MiB RSS. The updated raw row
is preserved separately in
[`alias-flow harness smoke`](benchmarks/toolip-v3.2.1-batch09-alias-flow-smoke-2026-11-09-linux-node24.jsonl);
the earlier harness-only sample remains intact. These single measurements
show fixture consistency and timing variability, not a performance comparison.

## AST worker lazy-load measurement (2026-11-14)

`project-analysis-worker-client.ts` now imports the TypeScript analyzer only in
the worker or inline-analysis path. This avoids loading a second copy of the
TypeScript compiler in the main thread during ordinary worker-backed scans.
The single local Linux x64 / Node 24.22.1 run used the same benchmark harness
and 1k/10k/50k generated repository sizes, with four logical CPUs and zero
provider requests. The 42-row JSONL, including fixture hashes and cache
counters, is
[`toolip-v3.2.1-pr104-ast-worker-lazy-import-2026-11-14-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-pr104-ast-worker-lazy-import-2026-11-14-linux-node24.jsonl),
SHA-256 `d3870a5ad38fe6df36d41fea4409f237fef5c27d0f3bb8fa005a18b7e13f3074`.

| Source files |      Cold full pass |     Warm full pass | One-file incremental | Concurrent cold pair |
| -----------: | ------------------: | -----------------: | -------------------: | -------------------: |
|        1,000 |  1.18 s / 358.7 MiB | 0.60 s / 385.3 MiB |   1.24 s / 456.5 MiB |   1.33 s / 416.9 MiB |
|       10,000 |  5.18 s / 608.2 MiB | 1.36 s / 653.5 MiB |   1.64 s / 682.6 MiB |   3.18 s / 669.3 MiB |
|       50,000 | 20.34 s / 859.5 MiB | 4.60 s / 944.8 MiB | 4.96 s / 1,104.7 MiB | 9.60 s / 1,013.0 MiB |

Cells show wall time / sampled process RSS peak. Every scorecard reported
complete coverage. At 50k, the warm pass reused all 50,003 snapshot files and
all 3,125 AST chunks; the incremental pass read one changed file and reused
3,124 chunks. The matching PR baseline raw run recorded 1,038.4 MiB peak RSS
for the concurrent pair, so this one sample does not demonstrate a material
concurrent-memory reduction. Peak RSS remains above 1 GiB in the incremental
case. Results are single samples, not p50/p95 or a whole-process memory bound;
cross-Node/OS runs and independent review remain outstanding.

## Frozen Batch 09 resolver scale (2026-11-09)

After adding default ESM import/export resolution and correcting module-local
write indexing to respect lexical scopes, one isolated cold full-scorecard run
was recorded at each in-scope size. The environment was Linux x64, Node
24.22.1, kernel `6.18.57`, on an AMD EPYC 9V74 host. Each generated source
file targeted 512 bytes and three exported symbols; one file contained eight
planted AST rule patterns. All eight were detected at every size, scorecard
and file coverage were complete, and provider requests were zero.

| Source files | Wall time | User / system CPU | Sampled heap peak | Sampled RSS peak | Files opened / bytes read |
| -----------: | --------: | ----------------: | ----------------: | ---------------: | ------------------------: |
|        1,000 |    1.14 s |     1.27 / 0.28 s |          78.7 MiB |        394.3 MiB |           1,003 / 512,244 |
|       10,000 |    5.03 s |     4.25 / 1.71 s |         144.8 MiB |        633.1 MiB |        10,003 / 5,120,244 |
|       50,000 |   20.79 s |    15.09 / 8.06 s |         332.0 MiB |        967.4 MiB |       50,003 / 25,600,244 |

The raw three-row JSONL is
[`toolip-v3.2.1-batch09-module-index-frozen-scale-2026-11-09-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-batch09-module-index-frozen-scale-2026-11-09-linux-node24.jsonl),
SHA-256 `b3dbf3c93933f6f2086edf8dbf5e9d1052a8118e94f7dad06e933a9864bb5106`.
Fixture hashes are recorded per row. Its `gitSha` is `working-tree`; the
binary source/test/runner diff SHA-256 relative to PR head
`3ce12f2948af4378e2dfd9845244f8a3afa976ec` is
`2e68326c471fa713ebc60016962e96a8c31ae9dbb2cc9144c96f17dff8a1209e`.
After collection, follow-up edits only formatted the analyzer, removed an
unused indexing parameter, and replaced test-only non-null assertions with an
explicit checked helper; scanner and benchmark behavior did not change.
This is one cold sample per size. It does not provide p50/p95, compare Node
majors or platforms, establish a memory bound, or qualify a release. Earlier
raw benchmark evidence was preserved unchanged.

## Issue #40 current-worktree rerun (2026-11-14)

After the bounded file reader, bounded report serializer, incremental graph digest, and lockfile traversal changes, the full 54-row benchmark harness was rerun from the current dirty worktree on Linux x64, Node 24.22.1, kernel 6.18.57, AMD EPYC 9V74 (4 logical CPUs assigned). The raw JSONL is [`toolip-v3.2.1-issue40-final-2026-11-14-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue40-final-2026-11-14-linux-node24.jsonl), SHA-256 `b8892f93fb3c2da930f6bda5f98d81118a1452bec5c2d44b1b2c5dc0ea2f08e8`. Each size ran in an isolated fixture process; cold/warm/incremental share the captured project snapshot and cache. All scorecards had complete coverage and zero provider requests.

| Source files | Cold / warm / one-file incremental | Sampled heap peak, cold / warm / incremental | Sampled RSS peak, cold / warm / incremental | Snapshot reads, incremental |
| -----------: | ---------------------------------: | -------------------------------------------: | ------------------------------------------: | --------------------------: |
|        1,000 |           1.21 s / 759 ms / 1.24 s |                             68 / 71 / 84 MiB |                         358 / 391 / 435 MiB |               1 file / 58 B |
|       10,000 |           5.46 s / 1.35 s / 1.71 s |                          148 / 150 / 151 MiB |                         592 / 649 / 674 MiB |               1 file / 58 B |
|       50,000 |          20.11 s / 5.21 s / 5.48 s |                          254 / 444 / 627 MiB |                     829 / 1,058 / 1,267 MiB |               1 file / 58 B |

At 50k, the concurrent cold pair completed in 10.38 s with 418 MiB sampled heap and 1,041 MiB RSS. The 50k wide graph (50,000 vertices, 50,000 edges) completed in 562 ms cold / 595 ms warm. The 50k converging graph (50,000 vertices, 99,997 edges, depth 50,000) completed in 873 ms cold / 835 ms warm, with 49,998 transitive instances. Graph inventory sharing produced identical digests with three separate graphs vs one shared graph; parsing the converging 50k graph took 10.57 s independently vs 7.61 s with shared inventory. These are single samples; retained process state is included in heap/RSS peaks. The substantial incremental and warm RSS remains an unresolved peak-space issue for #40/#56, and this evidence does not establish p50/p95, a hard memory ceiling, cross-platform behavior, or release qualification.

## Issue #56 snapshot streaming rerun (2026-11-14)

After streaming prior-snapshot indexing, lock/config digests and snapshot-ID serialization, and caching the dependency-file view per immutable snapshot, the same 54-row harness was rerun on the same Linux x64 / Node 24.22.1 / kernel 6.18.57 / AMD EPYC 9V74 host. Raw data is [`toolip-v3.2.1-issue56-snapshot-streaming-2026-11-14-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue56-snapshot-streaming-2026-11-14-linux-node24.jsonl), SHA-256 `57e75c7466693e26d91473da135ae06f816045ee66daba41eec90b5dbdaca25f`. All full scorecards reported complete coverage, and no provider requests were made.

| Source files | Cold / warm / one-file incremental | Sampled heap peak, cold / warm / incremental | Sampled RSS peak, cold / warm / incremental | Concurrent cold pair |
| -----------: | ---------------------------------: | -------------------------------------------: | ------------------------------------------: | -------------------: |
|        1,000 |           1.37 s / 589 ms / 1.21 s |                             70 / 75 / 79 MiB |                         369 / 396 / 406 MiB |     1.12 s / 416 MiB |
|       10,000 |           5.46 s / 1.31 s / 1.68 s |                          122 / 123 / 149 MiB |                         597 / 643 / 667 MiB |     2.90 s / 650 MiB |
|       50,000 |          20.80 s / 4.80 s / 4.96 s |                          240 / 412 / 599 MiB |                     840 / 1,046 / 1,246 MiB |  10.34 s / 1,035 MiB |

The raw file also contains 50k wide/converging dependency-graph and shared-inventory runs. These are single measurements and the worktree includes other local changes, so they do not isolate the snapshot refactor's causal effect. Peak RSS remains material; the results do not close #56 or establish p50/p95, a process memory bound, or cross-platform behavior.

## Issue #81 Cargo lock graph scale (2026-11-15)

Added a deterministic Cargo.lock chain fixture to the existing harness. The runner constructs one exact workspace root and `N` registry package records with 64-character lock checksums and one resolved edge per record, parses the inert files through Toolip's ecosystem inventory, and asserts graph cardinality. It does not fetch crates or run Cargo. The fixture and parser report incomplete coverage because registry dependency features are not present in Cargo.lock and are intentionally not guessed.

Raw JSONL is [`toolip-v3.2.1-issue81-cargo-lock-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue81-cargo-lock-2026-11-15-linux-node24.jsonl), SHA-256 `1d9f6cc8b5a90548c24c57e38016304a7e7db6dee0ca37a8bd85c76600daa463`. Runs were isolated Linux x64 / Node 24.22.1 / kernel 6.18.57 / AMD EPYC 9V74 processes.

| Registry packages | Lock bytes | Wall time | Sampled heap peak | Sampled RSS peak | Parsed vertices / edges | Coverage                              |
| ----------------: | ---------: | --------: | ----------------: | ---------------: | ----------------------: | ------------------------------------- |
|             1,000 |    250,067 |  73.54 ms |          62.3 MiB |        219.4 MiB |           1,001 / 1,001 | incomplete; explicit feature unknowns |
|            10,000 |  2,500,067 | 466.42 ms |         145.9 MiB |        348.8 MiB |         10,001 / 10,001 | incomplete; explicit feature unknowns |
|            50,000 | 12,500,067 |    1.78 s |         306.4 MiB |        574.8 MiB |         50,001 / 50,001 | incomplete; explicit feature unknowns |

These are single parser-scale samples, not p50/p95 or cross-platform results. The 50k fixture exercises lock parsing and graph construction, not Cargo's full build resolver, target-specific feature activation, artifact download, or OSV matching.

## Cargo optional-feature resolution hot path (2026-11-15)

The Cargo resolver was also measured with a synthetic manifest containing only unrequested optional dependencies. Each isolated Linux Node 24.22.1 run asserted zero active optional features and zero optional graph edges. Raw JSONL is [`toolip-v3.2.1-cargo-optional-features-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-cargo-optional-features-2026-11-15-linux-node24.jsonl), SHA-256 `bcaea8f58bb73c1e661cdafcaa5ccd8e188f1c4ef55d03780c1fd3e13b8eb062`.

| Optional declarations | Manifest bytes | Wall time | Sampled heap peak | Sampled RSS peak | Coverage / result     |
| --------------------: | -------------: | --------: | ----------------: | ---------------: | --------------------- |
|                 1,000 |         57,085 |  33.93 ms |          56.4 MiB |        214.5 MiB | complete; 0 activated |
|                10,000 |        570,085 | 119.91 ms |          63.9 MiB |        223.1 MiB | complete; 0 activated |
|                50,000 |      2,850,085 | 451.86 ms |         142.2 MiB |        333.1 MiB | complete; 0 activated |

These are one cold measurement per size, not repeated percentiles. The 50x larger manifest took about 13.3x the wall time in this run. This isolates manifest optional-feature handling; it is not a complete Cargo build-resolution or whole-repository #40 benchmark.

## Cargo workspace root-edge matching (2026-11-15)

The wide-root fixture measures exact matching between manifest declarations and Cargo.lock identities. Each isolated run asserts one root edge for every declaration and one package record for every locked instance; registry dependency feature coverage remains explicitly incomplete. Raw JSONL is [`toolip-v3.2.1-cargo-workspace-edges-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-cargo-workspace-edges-2026-11-15-linux-node24.jsonl), SHA-256 `aa4b30e9947b1a649d6545ff2f0967b4015035a52c480092fa7aec85167d8ec8`.

| Root dependencies | Manifest bytes | Lock bytes | Wall time | Sampled heap peak | Sampled RSS peak | Packages / root edges |
| ----------------: | -------------: | ---------: | --------: | ----------------: | ---------------: | --------------------: |
|             1,000 |         68,085 |    286,086 | 189.09 ms |          60.9 MiB |        255.1 MiB |         1,001 / 1,000 |
|            10,000 |        680,085 |  2,860,086 | 884.05 ms |         126.1 MiB |        374.3 MiB |       10,001 / 10,000 |
|            50,000 |      3,400,085 | 14,300,086 |    3.01 s |         351.4 MiB |        642.7 MiB |       50,001 / 50,000 |

These are single cold samples on Linux Node 24.22.1, not percentiles or cross-platform qualification. The 50x larger graph took 15.9x the wall time. The fixture validates Toolip's manifest-to-lock matching path; it does not run Cargo or fetch artifacts.

## Issue #56 bounded AST worker rerun (2026-11-15)

The AST project worker's old-generation V8 ceiling was lowered from 1,024 MiB to 512 MiB while preserving one active worker and one queued request. A 50k cold full scorecard and a concurrent pair both completed with complete file coverage; raw results are [`toolip-v3.2.1-issue56-worker512-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue56-worker512-2026-11-15-linux-node24.jsonl), SHA-256 `5fed77ab8302a0e801cf350b50bebea91424622a219e48d9496fd4d77da960c2`.

| Workload                      | Wall time | Sampled heap peak | Sampled process RSS peak | Coverage                   |
| ----------------------------- | --------: | ----------------: | -----------------------: | -------------------------- |
| 50k cold full scorecard       |   18.82 s |         292.3 MiB |                860.3 MiB | complete; 50,003 / 50,003  |
| 50k concurrent scorecard pair |    9.55 s |         459.2 MiB |              1,035.9 MiB | both complete; 50,003 each |

These single samples do not show an RSS reduction against the prior runs (which were about 840 MiB cold and 1,035 MiB concurrent). The change narrows the worker heap ceiling; process RSS still includes the parent, queued snapshot and native/external memory, so a process-wide hard memory budget remains unresolved. Larger workspace limits, cross-platform behavior and repeated percentiles remain to be measured.

## Issue #95 malicious-content execution-chain scale — 2026-11-15

A synthetic, non-executing fixture with one npm entrypoint, an extensionless wrapper, one disguised `.orc` payload, and inert filler files was measured in isolated Linux Node 24.22.1 processes. Each size produced the same complete three-file trace and one finding; no payload ran and provider requests were zero. This is one sample per size, not a repeated-run variance claim or cross-platform result. Raw JSONL: [`toolip-v3.2.1-issue95-malicious-content-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue95-malicious-content-2026-11-15-linux-node24.jsonl).

| Input files | Source bytes | Wall time | Peak heap |  Peak RSS | Trace / coverage   |
| ----------: | -----------: | --------: | --------: | --------: | ------------------ |
|       1,000 |       32,002 |  20.09 ms |  72.2 MiB | 229.8 MiB | 3 files / complete |
|      10,000 |      320,002 | 119.49 ms |  65.4 MiB | 220.7 MiB | 3 files / complete |
|      50,000 |    1,600,002 | 366.75 ms | 128.5 MiB | 287.1 MiB | 3 files / complete |

### Issue #95 nested package-script graph rerun — 2026-11-15

The same synthetic chain was rerun against commit `0f29e38a2f0dd33b775c23df763e3c115a62d6b9`, which adds bounded nested npm/pnpm/Yarn script-reference traversal. Each isolated Linux Node 24.22.1 process retained one finding and a complete three-file trace. No fixture executed and provider requests were zero. These are single samples, not variance or cross-platform qualification. Raw JSONL: [`toolip-v3.2.1-issue95-nested-scripts-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue95-nested-scripts-2026-11-15-linux-node24.jsonl).

| Input files | Source bytes | Wall time | Peak heap |  Peak RSS | Trace / coverage   |
| ----------: | -----------: | --------: | --------: | --------: | ------------------ |
|       1,000 |       32,002 |  20.43 ms |  56.8 MiB | 190.6 MiB | 3 files / complete |
|      10,000 |      320,002 | 130.71 ms |  66.2 MiB | 220.0 MiB | 3 files / complete |
|      50,000 |    1,600,002 | 350.63 ms | 133.4 MiB | 290.8 MiB | 3 files / complete |

### Issue #95 workspace-graph source rerun — 2026-11-15

The bounded scale fixture was rerun against `8c488d1680fdb95d5b4a903868c4b923d9a051c3`, including the exact-package workspace lookup implementation. The scale fixture itself remains the same root-to-extensionless-to-disguised payload chain; explicit workspace traversal correctness is covered separately by three synthetic analyzer tests. These are single isolated samples, not cross-platform or variance claims. Raw JSONL: [`toolip-v3.2.1-issue95-workspace-scripts-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue95-workspace-scripts-2026-11-15-linux-node24.jsonl).

| Input files | Source bytes | Wall time | Peak heap |  Peak RSS | Trace / coverage   |
| ----------: | -----------: | --------: | --------: | --------: | ------------------ |
|       1,000 |       32,002 |  25.83 ms |  66.0 MiB | 207.0 MiB | 3 files / complete |
|      10,000 |      320,002 |  85.21 ms |  55.6 MiB | 212.8 MiB | 3 files / complete |
|      50,000 |    1,600,002 | 413.80 ms | 131.2 MiB | 289.3 MiB | 3 files / complete |

### Issue #95 selector-form source rerun — 2026-11-15

After adding npm `--prefix` and equals-form selectors, the bounded scale fixture was rerun against `2a6322ed6d22c286e7097f72278696c7b24a4c65`. As above, this measures the general execution graph rather than a workspace-selector-heavy input; focused adversarial tests cover selector correctness. Results are single isolated Linux Node 24.22.1 samples with no payload execution or provider requests. Raw JSONL: [`toolip-v3.2.1-issue95-workspace-selectors-2026-11-15-linux-node24.jsonl`](benchmarks/toolip-v3.2.1-issue95-workspace-selectors-2026-11-15-linux-node24.jsonl).

| Input files | Source bytes | Wall time | Peak heap |  Peak RSS | Trace / coverage   |
| ----------: | -----------: | --------: | --------: | --------: | ------------------ |
|       1,000 |       32,002 |  22.86 ms |  66.0 MiB | 205.4 MiB | 3 files / complete |
|      10,000 |      320,002 |  90.88 ms |  73.9 MiB | 213.6 MiB | 3 files / complete |
|      50,000 |    1,600,002 | 358.54 ms | 135.3 MiB | 292.7 MiB | 3 files / complete |

## Post-merge 100k/250k qualification — 2026-11-21

The explicit post-merge campaign ran from clean implementation commit
`413c19fc187346d16590df069fb99d8e6eb07850` on Linux x64, Node 24.22.1,
kernel 6.18.57 and an AMD EPYC 9V74 host. The 44 raw JSONL rows are preserved
in [`post-merge-100k-250k-2026-11-21-linux-node24.jsonl`](benchmarks/post-merge-100k-250k-2026-11-21-linux-node24.jsonl),
SHA-256 `d275f3f4899b999e30b58f641e92ef78d05ad64e8345ff3b55c31f210d69fb14`.
Providers were disabled and every fixture ran in an isolated process.

| Source files | Scorecard cold / warm / one-file incremental | Peak RSS, cold / warm / incremental | Concurrent cold pair |
| -----------: | -------------------------------------------: | ----------------------------------: | -------------------: |
|      100,000 |                  38.74 s / 12.02 s / 20.89 s |              1.05 / 1.59 / 1.58 GiB |   19.78 s / 1.44 GiB |
|      250,000 |                 113.92 s / 36.59 s / 51.75 s |              1.57 / 2.64 / 2.94 GiB |   61.87 s / 2.15 GiB |

All six scorecard passes and both concurrent pairs reported complete coverage
of exactly 100,003 or 250,003 files. The malicious execution-chain fixtures
also remained complete. Wide and converging npm graphs were complete; the
250k converging fixture contained 250,000 packages and 499,999 edges. Cargo
optional-feature fixtures were complete. Cargo registry chain and wide-root
fixtures deliberately remained incomplete with explicit
`cargo-registry-feature-resolution-unverified` warnings because inert
Cargo.lock/manifest inputs cannot prove registry feature activation; the
runner did not fetch crates or invoke Cargo.

This is one exact-commit observation per pass, not five repetitions or a
p50/p95 claim. It qualifies the harness and these bounded 100k/250k fixtures,
but does not satisfy the later 500k/1M/2M and 10M campaign in #86, establish a
cross-platform performance ceiling, or turn explicit Cargo unknowns into clean
results.

## Batch 09 corrected byte-profile acceptance — 2026-12-02

The corrected 2 KiB AST component-planning campaign passed
[hosted run 46764976603](https://github.com/wbizmo/toolip-playground/actions/runs/46764976603).
The exact historical
[45 JSONL rows](https://github.com/wbizmo/toolip-playground/blob/158fcfcbfe1d638805adef9cebce993cdba5735a/evidence/ast-2k-45-measurements.jsonl)
retain their original working-tree provenance. The correction was merged in
#145. All 45 rows have complete coverage of size + 3 files, zero
skipped/failed inputs, all ten planted findings and zero provider calls.
Five repeats per size/pass; nearest-rank p95 is the maximum of five.

Linux x64, Node 24.22.1, AMD EPYC 9V74, four logical CPUs.
Values below are median/p95 wall seconds and maximum sampled RSS MiB:

- 1k: cold 1.373/1.577/461; warm 0.698/0.766/471; incremental
  1.167/1.246/505.
- 10k: cold 6.664/6.754/662; warm 1.871/1.876/744; incremental
  2.254/2.259/769.
- 50k: cold 29.207/29.233/1123; warm 6.744/6.771/1337; incremental
  7.056/7.160/1545.

Median cold reads were 1,003/10,003/50,003; warm zero and incremental
one. Maximum sampled 50k heap was 388/550/724 MiB, respectively.
Median cold throughput at 50k was 1,712 covered files/s. These are
observations, not guarantees, and the 2 KiB profile must not be
compared as if identical to earlier smaller source fixtures.

The remaining four dimensional profiles and six retention/fuzz platform
cells passed in
[run 46755985142](https://github.com/wbizmo/toolip-playground/actions/runs/46755985142).
Its incomplete byte-profile result remains historical evidence, not
retroactively relabeled. Later qualification belongs to #110 and #55.

## Batch 17 expanded scale campaign — 2026-12-05

The [Render campaign](https://dashboard.render.com/static/srv-dc90h0l9el5s739h10qg/deploys/dep-dc9n7krrjlhs73fjdco0) completed all six workers and thirteen measurements on synthetic fixtures. Benchmark source blob `bb49c8e74b9f1c67b5a4d140334ee0139dc17431`, isolated candidate tree `5a5c9093ce628bbafae84b692af14f50b745ef2e`; the same benchmark blob is merged through #159. Raw records: [JSONL](benchmarks/toolip-batch17-scale-2026-12-05-linux-node24.jsonl). Original output digest reported by the runner: `95d024ba2f6fca91dd1b649db99953194a0a1e1d9ab7097b9abe3e81c03db788`.

Linux x64, Node 24.22.1, two logical CPUs, Intel Xeon Platinum 8375C. One measurement per pass; sampled peak RSS includes retained allocations during warm and incremental passes.

- 250k-file scorecard: cold, warm and incremental wall seconds 112.938,
  40.260 and 62.700; sampled peak RSS 1692, 1914 and 2433 MiB; each pass
  covered all 250003 files and detected all 100 seeded findings.
- 100k files, three symbols and two rules: wall seconds 44.986, 15.459
  and 31.541; sampled peak RSS 1157, 1658 and 1692 MiB; each pass covered
  all 100003 files and detected all 200 seeded findings.
- Concurrent 100k pair: 23.420 seconds, 1448 MiB sampled peak RSS; both
  scorecards complete.

The converging npm inventory measured 250,000 vertices and 749,996 edges: independent 61.608 seconds (1808 MiB RSS), shared 51.288 seconds (1813 MiB RSS), matching graph digests. Graph-only dependency-tree measurements were 5.628 and 5.525 seconds. Cargo optional-feature worker completed; the 100k Cargo workspace worker retained incomplete coverage with 100,001 packages. Zero provider requests. These results do not establish repeated percentiles, cross-platform speed limits, representative polyglot accuracy, or final release acceptance.

## Batch 17 scale campaign — 2026-12-06

The hosted Linux x64 campaign used Node 24.22.1 and two available logical CPUs
on Intel Xeon Platinum 8375C hosts. The repeated campaign measured five trials
per source size and pass on commit `cf4541925ba12b1434323490582d81b3891acaa8`.
The following values are milliseconds (nearest-rank p50/p95), with maximum
sampled RSS in MiB. The p95 is the maximum of five observations, not a
production service-level guarantee.

- 100,000 files, cold: p50 40071 ms, p95 40856 ms; peak sampled RSS 1109 MiB.
- 100,000 files, warm: p50 13964 ms, p95 14591 ms; peak sampled RSS 1600 MiB.
- 100,000 files, incremental: p50 26122 ms, p95 26651 ms; peak sampled RSS 1641 MiB.
- 250,000 files, cold: p50 115342 ms, p95 117609 ms; peak sampled RSS 1745 MiB.
- 250,000 files, warm: p50 42490 ms, p95 43057 ms; peak sampled RSS 2025 MiB.
- 250,000 files, incremental: p50 63647 ms, p95 67184 ms; peak sampled RSS 2612 MiB.

The 30 repeated source measurements reported complete eligible-file coverage
and the 100 planted AST findings. The separate six-row polyglot campaign on
`3714bddc53402ecc12888c8c716f681acba4d9b6` scanned 100,004 and 250,004 files
across TypeScript, JavaScript, Python, Go, Rust, Java and PHP; each pass found
all 200 planted JS/TS rule occurrences, with no unexpected seeded-rule
findings. Source bytes were 44,800,252 and 112,000,252. Cold/warm/incremental
wall seconds were 35.183/11.259/20.953 and 92.988/40.658/46.489, respectively.
The planted rules are JS/TS only; this is not a seven-language vulnerability
accuracy claim. The incremental fixture hash labels the initial fixture, not
the mutated tree. Time to first finding is unavailable from the aggregate API.

Separate graph measurements preserve exact cardinality and coverage:

- npm: 100k and 250k wide and converging graphs completed; converging edges
  299,996 and 749,996. Cold/warm graph-only measurements are separate.
- pnpm: previous 150-second timeout; corrected 100k and 250k graphs completed
  in 7.51 and 20.65 seconds, respectively, with zero warnings.
- Yarn: 100k/250k complete in 2.52/6.13 seconds.
- Poetry: 100k/250k complete in 2.52/5.85 seconds.
- Go: 250k stack overflow corrected; 250k observed instances/edges in 3.43
  seconds, but checksum and transitive vendor evidence remain incomplete.
- Java and Composer: 100k complete in 1.17 and 1.82 seconds; 250k requests
  returned incomplete 100k bounded inventories. No ceiling was silently raised.
- Cargo: optional-feature fixtures completed; workspace fixtures remained
  incomplete at both sizes because registry feature resolution was unverified.

The original graph campaign retained failed and incomplete results. Symlink
containment, pre-aborted snapshot and in-flight Composer cancellation checks
passed. Malformed pnpm duplicate/ambiguous keys were rejected. The corrected
source tree `90e17fb79d103bc36f336b6f26554a13b1fe8f08` was qualified on
[Render](https://dashboard.render.com/static/srv-dc90h0l9el5s739h10qg/deploys/dep-dcabpue8bjmc739ipp1g)
and squash-merged in [#161](https://github.com/wbizmo/toolip/pull/161).
Raw evidence and archived fixture provenance are in [the campaign directory](benchmarks/batch17-20261206/README.md).

These are controlled synthetic workloads, not a universal speed or memory
budget. Remaining release work includes complete graph evidence for bounded or
unsupported paths, independently repeated graph/axis sweeps, full integration
and accuracy qualification, and larger stress tiers under #55.

## Batch 19 supported-scale decision — December 12, 2026

The full repository benchmark tier for v3.2.1 is 1M files. The owner accepted the completed 2M-file bounded stress experiment in place of a full 2M scorecard. The 2M, 5M and 10M results measure exact inventory and file-size verification plus a deterministic 0.2% security sample; they remain separate from whole-repository analysis. See [release gate #55](https://github.com/wbizmo/toolip/issues/55) and [release validation](RELEASE-VALIDATION.md).

### Accepted bounded soak (December 12, 2026)

Vercel candidate `92e881e334a66a22a603f32ba6515fe791c33e35` completed 500
offline cycles over 103 files per cycle with complete analysis and coverage.
p50 1,352.47 ms; p95 1,566.41 ms; peak RSS 543,748,096 bytes; 50,898 snapshot
file reuses; zero provider calls. [Run evidence](https://github.com/wbizmo/toolip/issues/55#issuecomment-7658105060).
The owner accepted this bounded substitute for release qualification; it is
not evidence of 24-hour continuous operation.

### Final AST ordering microbenchmark (December 12, 2026)

Three iterations per size, median wall time, exact candidate tree
`e6143c7f50b116df4e81f0da9a9d83348c64a659`. Ordering outputs were identical.

| Components | Previous synchronous (ms) | Deadline-controlled (ms) |
| ---------: | ------------------------: | -----------------------: |
|      1,000 |                      3.35 |                     5.19 |
|     10,000 |                      8.80 |                    33.90 |
|     50,000 |                     71.16 |                   100.92 |
|    250,000 |                    308.40 |                   323.77 |

These are isolated ordering measurements, not whole-scanner timings.
[Evidence](https://github.com/wbizmo/toolip/pull/181#issuecomment-7659980447).
