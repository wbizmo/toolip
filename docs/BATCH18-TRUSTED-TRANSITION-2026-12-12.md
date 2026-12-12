# Batch 18 protected transition validation — December 12, 2026

The independently qualified Batch 18 candidate was squash merged in #176 as `a56bb7256ae30d6d77844d89edf99b56fb2bebc0`. Main exactly matches Render-qualified tree `507813c038f3b4b272f2dae4cde9ff2a9b3d511e`, scanner digest `6e92a2475a79b1a1bd42947a3a79d34090beac408722f440a8d5cce97e581ee8`.

- Independent full verification and exact scanner qualification: https://dashboard.render.com/static/srv-dce63be1egvs73fothlg/deploys/dep-dcedqmk9v7es73ao4e7g (79 focused tests, 145 regression files, 144 coverage files, 85.50% statement coverage, verified tarball and registry signatures; 352 archives, 88 exact reviewed reasons, 69 reviewed binaries; zero independent content or archive findings).
- Owner-authorized trust-root transition under #88 execution authorization; all 19 existing review threads resolved. Old protected Stage A run https://github.com/wbizmo/toolip/actions/runs/48938209920 remains failed solely for `workflow-trust-root-change-review`; no protection changes, no claim that the old gate passed.
- Renewed exact dependency review on main remains time-limited and operator-reviewed, not publisher provenance.
- This documentation-only canary requests real protected Stage A/B, full required native CI, quality and CodeQL on the newly trusted base. Results pending; issues #76, #78, #109 and #114 remain open until acceptance. No npm publication or release.
