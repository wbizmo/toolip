# Stage A trust-root transition — December 1, 2026

PR #143 installed the reviewed-dependency policy, patched dependency graph, and merge-identity correction through a one-time owner-requested bootstrap. The preceding protected scan was incomplete; the bootstrap is not evidence of a passing Stage A result.

This documentation-only canary changes no scanner, workflow, policy, dependency graph or executable code. It is intended to establish fresh protected Stage A and Stage B evidence against the new trusted base. All required checks remain mandatory. No release is authorized.

## December 6, 2026 — PolyForm licensing transition

Owner-authorized PR #163 installed the independently qualified license metadata and trusted baseline transition. The exact qualified tree was `bc4ce85d06ae4883212e040fd7b401e555597dc1`; the resulting main commit is `55689f90134cbc54b4a7264d0eba662057be27d7`. Render deployment `dep-dcae77ojo6nc73b2ilr0` passed full verification. Pre-transition Stage A run `47605414480` withheld approval; no protected approval was claimed for that run. This documentation-only canary requests fresh protected Stage A and Stage B evidence against the transitioned base. No scanner, dependency, workflow, or repository protection changes are made. No release or publication is authorized.

## December 6, 2026 — canonical license cleanup

Owner-authorized PR #165 installed the independently qualified single-current-license tree `ba9a750feeb20d8c577e7e29c0565bd1169862a3` on main at `72bd9c9b12c632d3ff856eceb1d6041b963b8a19`. Render deployments `dep-dcaehmm8bjmc739rls90` and `dep-dcaeja5hsj3c738c15ig` passed full verification and exact-source review respectively. The pre-transition protected Stage A run `47609897345` withheld approval and is not represented as passed. This canary requests fresh protected validation against the newly transitioned main. No executable, dependency, workflow or protection changes are introduced by this documentation update. No release or publication authorized.

## December 6, 2026 — canonical-license scanner trust-root correction

PR #166 was squash-merged as `7aaccf6becd3babe40c03da44a0c7e0b12998d79` after independent exact-tree qualification on Render deployment [dep-dcag5crrjlhs739smeq0](https://dashboard.render.com/static/srv-dc90h0l9el5s739smeq0/deploys/dep-dcag5crrjlhs739smeq0). Candidate head `86a8db65d27733a275da1c1e7385038a4d9dafd8`, source tree `1635e084976f3009d51f7d7d4f5523a4d15417e9`, and synthetic merge `0ee1254df8847ab938c95e85e04b8230277ef8c5` were scanned exactly. The candidate had zero scanner findings; its only incomplete disposition was `workflow-trust-root-change-review`. The canonical-license red/green regression, 180 focused scanner tests, typecheck, quality, lint and formatting passed.

Pre-transition protected Stage A runs [47619027686](https://github.com/wbizmo/toolip/actions/runs/47619027686) and [47619163475](https://github.com/wbizmo/toolip/actions/runs/47619163475) failed closed on the old scanner's exact-byte execution-profile mismatches, canonical LICENSE heuristic and workflow trust-root review. These failures are preserved as failures, not approvals. This documentation-only canary now requests fresh protected Stage A and Stage B evidence against the transitioned base. No release or publication is authorized.

## December 8, 2026 — PR #169 npm advisory review anchoring transition

PR #169 added exact changed-root-lockfile anchoring for verified npm OSV advisories and updated the trusted scanner digest. The candidate head was `e1f1f2275a85df6626e415f5b2c055cf5cfc56eb`; the squash merge on main is `c06559092c35fdd45881e812817e726bb1a9139e`.

Independent exact-candidate qualification passed on Render deployment [dep-dcbjgj67bikc73cshc40](https://dashboard.render.com/static/srv-dc90h0l9el5s739h10qg/deploys/dep-dcbjgj67bikc73cshc40): workflow policy, typecheck, quality and 58 focused tests passed; full platform verification passed 1,682 tests with one skipped across 139 files; coverage was 85.5% statements, 78.58% branches, 92.98% functions and 87.99% lines; build and packed-package verification passed. The independently computed trusted scanner digest was `bfcf34dff30b9f23ca7d4e110ea72082a14319ab98461afa1891f559d8a76249`.

Pre-transition protected Stage A run [47935767605](https://github.com/wbizmo/toolip/actions/runs/47935767605) withheld approval with `workflow-trust-root-change-review`; the head commit signature was separately reported unverified. This run remains a withheld failure and is not counted as passing acceptance.

This documentation-only canary requests fresh protected Stage A and Stage B qualification against the transitioned base. It makes no scanner, workflow, policy, dependency or protection changes. Live GitHub-origin #146 acceptance remains a separate requirement.

## December 11, 2026 — PR #173 fixed-advisory remediation transition

Owner-authorized PR #173 was squash-merged as `fbde698918cae025e088e06286f84db0af99265f`. Candidate `14c73faaa2659580594c7be857825953db3f48cf` and resulting main share tree `9f2144cab1fa66930904c853ed20d52dfe75de56`. Independent exact-tree Render qualification [dep-dce3nmo473hc73b4nj2g](https://dashboard.render.com/static/srv-dc90h0l9el5s739h10qg/deploys/dep-dce3nmo473hc73b4nj2g) passed 1,691 regression tests (two skipped), coverage with 1,689 passing (one skipped), lint, typecheck, quality, lockfile and workflow policy, registry audit, build and packed artifact verification. Scanner digest: `45b2d14588ee406da2cfaa028bc25d8c9ca82444b341d1d55fa39409871b9c83`.

Pre-transition Stage A [48843882026](https://github.com/wbizmo/toolip/actions/runs/48843882026) withheld approval solely for `workflow-trust-root-change-review`; this is not a passing protected run. The documentation-only canary requests fresh protected Stage A and B without modifying scanner, workflow, dependencies or protections. Live runtime acceptance remains outstanding under #146. No release is authorized.

## December 13, 2026 — release draft recovery transition

Owner-authorized PR #186 was squash-merged as `4292834b13a07715130d734d62d19f91d19fa4aa`. Its exact tree `79163144b78117a60cbc9cb1aef9273b32b4684f` passed full Linux release qualification on [Vercel](https://vercel.com/williams-ashibuogwu-s-projects/toolip-engineering-validation/CJxuC1pNu19Qvtz1agVDephBJuCX). Independent [head and merge tree checks](https://vercel.com/williams-ashibuogwu-s-projects/toolip-engineering-validation/fEtsyGdFgYxGLwjqcbZApUjXp8Mg) reported no findings and only the trust-root review disposition. Protected Stage A run 49064069566 failed closed under the previous scanner and is not counted as approval. Owner authorization is recorded on PR #186. This documentation-only canary requests fresh protected Stage A and B evidence against the transitioned main; no scanner, dependency, workflow or protection changes. No release until fresh qualification succeeds.
