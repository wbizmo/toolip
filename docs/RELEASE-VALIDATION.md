# Release validation ledger

## December 5, 2026 — Batch 17

PR #156 passed genuine protected Stage A, Stage B, the supported six OS and runtime combinations, quality/security, CodeQL and isolated package installation. PR #159 merged after full independent verification and an exact archive audit of the narrow benchmark scanner trust-root transition; its older protected gate failed closed and was not relabelled. The benchmark evidence follow-up exercises the refreshed protected gate.

Thirteen Batch 17 engineering issues are closed with scoped acceptance evidence. The native adoption matrix passed 78 packed first-scan cases, 18 real hook cases and four VS Code host cases; JetBrains binary compatibility passed against IntelliJ and WebStorm build 253. At that checkpoint IDE signing, interactive JetBrains release smoke, representative repeated performance evidence and live GitHub App PR review acceptance remained outstanding; see subsequent entries. No release or new distribution publication is approved by this ledger. Issue #55 controls final immutable signed artifacts, larger scale tiers, separately authorized publication, and the remaining release-security gates.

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

The complete 500k and 1M npm dependency graph results and 1M-file cold repository scorecard are recorded in [benchmarks](BENCHMARKS.md). Separate cumulative 2M, 5M and 10M bounded stress tests verify exact sharded file inventory and deterministic 0.2% security samples. All planted AST findings were detected in their samples. The owner accepted the completed 2M bounded stress run instead of a full 2M scorecard on December 12, 2026. The full repository qualification tier is 1M files; the 2M, 5M and 10M figures remain sampled stress measurements. On December 12 the owner accepted the completed bounded 500-cycle soak instead of the 24-hour duration requirement. No 24-hour test is claimed. The release branch updates the Node.js security floors to 22.24.0 and 24.24.0. Release artifacts, updated scanner trust and protected merge checks must be verified against the final revision before publication.

## December 12, 2026 — Batch 19 accepted

[PR #181](https://github.com/wbizmo/toolip/pull/181) squash-merged as
`a72e67c494c5a2dc37cc6f73c75d7e25888cd581`. Protected Stage A, all six
platform/runtime combinations, quality and security, CodeQL and packed
artifact verification passed. Vercel full candidate qualification passed
including zero audited vulnerabilities, 296 verified registry signatures and
a signed native Linux x64 bundle. Native Windows GnuPG signature probes
passed on Node 22 and 24. All review threads were resolved. Test-only CodeQL
alerts were reviewed without disabling the scanner; the production race alert
was resolved by CodeQL. The exact merged tree matched the qualified tree.

The owner-approved bounded soak completed 500/500 offline invalidation cycles
on 103 files per cycle, complete analysis/coverage, p50 1,352.47 ms, p95
1,566.41 ms, peak RSS 543,748,096 bytes, 50,898 snapshot file reuses and zero
provider calls. [Evidence](https://github.com/wbizmo/toolip/issues/55#issuecomment-7658105060).
This measures repeated work, not 24-hour leak resistance.

The existing hosted Toolip Security App passed scoped live acceptance in
[#146](https://github.com/wbizmo/toolip/issues/146#issuecomment-7632340909)
on December 11. Public onboarding remains a separate Batch 20 gate.

Outstanding before publication: final complexity evidence/sign-off, exact
release artifact verification and administrator confirmation of immutable
releases, protected npm environment and trusted publisher registration.
Homebrew, OCI, editor distribution and public App onboarding retain their
channel-specific qualification gates. No publication is authorized by this ledger.

## December 13, 2026 — v3.2.1 publication

The immutable [GitHub release](https://github.com/wbizmo/toolip/releases/tag/v3.2.1) is anchored to commit `16ff7f20a7b95d41b4ced62b7fb55be2bee2f0b4`. The [release workflow](https://github.com/wbizmo/toolip/actions/runs/49072143207) passed and published nine verified assets. Protected Stage A canary, CI, CodeQL and dependency audit passed before the release freeze.

- [Homebrew qualification](https://github.com/wbizmo/homebrew-tap/actions/runs/49097683010): five jobs passed; formula published in the tap.
- [Standalone and OCI qualification](https://github.com/wbizmo/homebrew-tap/actions/runs/49104781577): all eight jobs passed, including both native OCI architectures and five standalone installers.
- [OCI registry promotion](https://github.com/wbizmo/homebrew-tap/actions/runs/49106341906): exact qualified index `sha256:700afe63c32953b33355650129207d5186068131b09a326fcd69843a7263446c` verified in GHCR, with SBOM and provenance retained. The public GHCR package listing subsequently confirmed version 3.2.1 and the exact index digest. [Public distribution verification](https://github.com/wbizmo/homebrew-tap/actions/runs/49110463838) passed anonymous native GHCR pulls and offline self-tests on both architectures, matched the public npm tarball SHA-256 to the immutable release, and verified its GitHub artifact attestation.
- [npm trusted publication](https://github.com/wbizmo/toolip/actions/runs/49107072750), attempt 2: exact released tarball, verified Sigstore bundle and npm registry publication succeeded. The first attempt failed authentication; the owner configured the trusted publisher and the retry succeeded. [npm provenance log](https://search.sigstore.dev/?logIndex=4375469276).
- GitHub Action: immutable release metadata updated for Marketplace publication by the owner. The public Marketplace listing was independently retrieved and confirmed v3.2.1 as latest under Security and Code quality.

The source freeze ended after successful npm publication. Editor marketplace distribution and public hosted App onboarding are separate scopes; they are not certified by the core release. Existing benchmark figures retain their original workload and measurement scope.
