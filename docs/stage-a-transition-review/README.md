# Proposed Stage A dependency review — NOT APPROVED

This review proposal is intentionally outside the trusted .toolip policy path. It must not be installed or represented as owner acceptance before explicit review. The candidate JSON deliberately omits issuedAt and expiresAt so it cannot pass the policy parser as an active policy.

PR #143 head: 64d4667f309f58492aa1c71bbcf98d6ad0c592eb
Protected base: 8f889fd962f05dd43e2f89a964637f346195166b
Exact lock SHA-256: d7aa3de8094d5032aeffe4b8f468e928e6b3813f6037426e4f76403a8f2bd826
Source: Stage A run 46681079767 (incomplete; not approved).

355/355 locked archives were hash checked. 353 archive digests match the previously reviewed baseline, and two changed: cross-spawn 7.1.0 and glob 14.0.6. There are 95 residual archive-analysis reasons, 94 matching previous exact review entries and one changed digest for unresolved subprocess execution in cross-spawn/index.js. Prior review expired Nov 29. Previous acceptance is not automatically renewed. No independent approval is asserted; no native binary analysis or complete SLSA provenance is asserted. See PR #143 for validation and signature evidence.

Six additional non-archive reasons must be resolved or reviewed separately: execution-reference-coverage-incomplete; reviewed-dependency-policy-invalid; unresolved-child-process-execution:tests/regressions/pack-check.test.ts; unverified-npm-resolution:.github/workflows/stage-a.yml; workflow-permission-expansion-review; workflow-trust-root-change-review.

The existing trusted base policy rejects changed locks and cannot approve this proposal as submitted. The transition needs a separately reviewed trusted-base change and a subsequent successful canary. Do not disable required checks, synthesize maintainer approval, or deploy/publish the CLI from this proposal.
