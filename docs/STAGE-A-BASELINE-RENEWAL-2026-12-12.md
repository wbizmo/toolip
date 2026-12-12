# December 12, 2026 — exact dependency review renewal

Owner instructed renewal and protected rerun after being informed of expiration. Scope is only the existing 352 SHA-512-pinned registry archives and 88 exact residual reasons; no new uncertainty or finding accepted. This is an operator risk decision, not publisher SLSA provenance or static inspection of opaque binaries.

- Prior trusted base: `d8f78aa4a674b304657547d7d7efb3e1ab77d2ca`.
- Exact Batch 18 head: `43cb2ece10404d06588753de27c9373cc26009ab`, tree `427b3c712ba082f6dab5dbdbdd2be583ddc95e64`.
- Fresh protected scan: https://github.com/wbizmo/toolip/actions/runs/48934569512 (failed closed; not approval).
- All 352 archive digests equal the previous baseline, all 88 residual reasons match exact location and SHA-512; 69 binary files observed; zero changed archives. Root lockfile Git blob unchanged (`3a31200051d62a25d427a0d3c3dda963330ed047`).
- Registry signature audit and full independent candidate verification passed on Render dep-dced5fd9fdbs73en7m30.
- Renewed review window: 2026-12-12T05:09:53.000Z through 2026-12-19T05:09:53.000Z (maximum seven days).

The policy is read only from trusted base. A PR containing this renewal cannot approve its own new policy under the expired base; do not label that run green. No protection changes, new exceptions, workflow edits, source changes, release or publication. Fresh protected checks remain required for Batch 18.
