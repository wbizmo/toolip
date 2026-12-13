# Maintenance compatibility and supported releases

The published Toolip v3.2.1 engine is immutable. Its Node.js support is ^22.24.0 or >=24.24.0 <25. The isolated v2.2.x maintenance qualification branch is not a newly published release and must not be treated as one. Earlier MIT grants remain intact; v3.2.1 is distributed under PolyForm Noncommercial 1.0.0. A separate owner-approved legacy maintenance release would require qualification, verified administrative protection, and an explicit publication decision.

## Regression reconciliation

Baseline: immutable v3.2.1 `16ff7f20a7b95d41b4ced62b7fb55be2bee2f0b4`; maintenance `8cb819a6185619317ace3ac48296ec7c0a06a21b`. The maintenance tree contains 62 test/support files: 14 identical, 37 changed, 11 absent from the newer tree. The isolated overlay run selected 61 test files and failed; it is not evidence of a regression superset. Reconcile semantic security contracts rather than replacing newer tests with older ones.

- Project-defined tests now require explicit authorization; the newer upgrade PR tests exercise authorized worktrees and rejection without authorization.
- OSV now hydrates advisory IDs and requires verified affected records; the old stub-only mapping expectation is not an authorized relaxation.
- Staged blob integrity, Git semantics, analyzer timeout enforcement, config schema and local-state safety have newer focused suites; the full crosswalk remains open.
- A separate deterministic red test reproduced two genuine npm metadata defects: unsupported non-registry specifications reached the provider and mismatched manifest identities were accepted. The development correction restores fixed-origin bounded packument retrieval, exact identity and validated latest version, shared cancellation/retry semantics, and legacy publication-time metadata. The immutable v3.2.1 artifact remains unchanged.

Administrative branch protection and comprehensive regression equivalence remain tracked in #189. Do not publish or claim an unsupported legacy release based on this document.
