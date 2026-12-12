# Release validation ledger

## December 5, 2026 — Batch 17

PR #156 passed genuine protected Stage A, Stage B, the supported six OS and runtime combinations, quality/security, CodeQL and isolated package installation. PR #159 merged after full independent verification and an exact archive audit of the narrow benchmark scanner trust-root transition; its older protected gate failed closed and was not relabelled. The benchmark evidence follow-up exercises the refreshed protected gate.

Thirteen Batch 17 engineering issues are closed with scoped acceptance evidence. The native adoption matrix passed 78 packed first-scan cases, 18 real hook cases and four VS Code host cases; JetBrains binary compatibility passed against IntelliJ and WebStorm build 253. IDE signing, interactive JetBrains release smoke, representative repeated performance evidence and live GitHub App PR review acceptance remain outstanding. No release or new distribution publication is approved by this ledger. Issue #55 controls final immutable signed artifacts, larger scale tiers, separately authorized publication, and the remaining release-security gates.

See [benchmark evidence](BENCHMARKS.md) and the master roadmap in issue #88. The operator-reviewed dependency graph is not publisher provenance.

## December 6, 2026 — graph scale and scanner transition

PR #161 was squash-merged as `bfab5731ef8df0a3010c9ef3302d58fda54d3c26`
under explicit owner authorization after independent exact-tree qualification.
Render full qualification passed 1,676 tests (two skipped), 85.50% statement
coverage, registry signatures, dependency audit and built package verification.
Independent scanner qualification passed 215 focused tests, 352 unchanged
archives, 88 reviewed reasons, 69 reviewed binary files and zero security
findings. Old protected Stage A withheld approval for the trust-root change;
this was not a protected pass. Protected follow-up remains required. Raw
benchmark evidence and residual scope are linked in [benchmarks](BENCHMARKS.md).

## December 12, 2026 — Scale and release preparation

The complete 500k and 1M npm dependency graph results and 1M-file cold repository scorecard are recorded in [benchmarks](BENCHMARKS.md). Separate cumulative 2M, 5M and 10M bounded stress tests verify exact sharded file inventory and deterministic 0.2% security samples. All planted AST findings were detected in their samples. The owner accepted the completed 2M bounded stress run instead of a full 2M scorecard on December 12, 2026. The full repository qualification tier is 1M files; the 2M, 5M and 10M figures remain sampled stress measurements. The 24-hour soak is outstanding. The release branch updates the Node.js security floors to 22.24.0 and 24.24.0. Release artifacts, updated scanner trust and protected merge checks must be verified against the final revision before publication.
