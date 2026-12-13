# Releasing Toolip

Toolip releases are verified from the npm tarball that users will install. A successful source-tree build alone is not sufficient.

## Release requirements

Before beginning:

- the release branch must contain the complete user-facing documentation for the version
- `CHANGELOG.md` and `RELEASE_NOTES_vX.Y.Z.md` must describe only verified changes
- `package.json` is the only package-version source of truth
- `package-lock.json` must be synchronized with the package version/dependency graph
- CI must pass on every supported Node major across Linux, macOS, and Windows
- the packed npm artifact verification job must pass
- the target version must not already exist on npm or as a conflicting GitHub release/tag

## Supported runtime

`package.json#engines.node` defines the supported runtime range for v3.2.1:

```text
^22.24.0 || >=24.24.0 <25
```

The floors are the Node.js releases that contain the December 2026 security fixes (22.24.0 and 24.24.0) and are tracked in `security/runtime-floors.json`. `engines` alone does not block installs, so the CLI also refuses to run on unpatched runtimes (see `docs/RUNTIME-AND-DEPENDENCY-SECURITY.md`). CI executes the newest Node.js 22 and 24 releases (`check-latest`) on Ubuntu, macOS, and Windows and runs `scripts/verify-node.mjs` so an unsupported or unpatched runtime fails the job.

## Mandatory verification

Run:

```bash
npm run verify
```

The normal gate includes:

- changelog verification
- compiler-backed static quality checks
- production dependency audit (`npm audit --omit=dev --audit-level=high`)
- complete behavioral tests
- security-critical V8 coverage
- clean production build
- built-package verification

Security-critical coverage floors are:

- 75% statements
- 75% lines
- 65% branches
- 85% functions

`npm run pack:check` runs full verification before the script-disabled npm dry run. The dry-run flag must not propagate into the verification suite, where real lockfile creation and frozen-install fixtures are required. The ordinary `prepack` verification hook remains enabled.

For a release candidate, also run:

```bash
npm run release:check
```

The release guard verifies the exact npm tarball, including:

- all normal quality/security gates
- required package contents
- CLI shebang
- package/version synchronization
- packed `README.md` and `LICENSE`
- isolated tarball installation
- packed `toolip --version`
- packed `toolip self-test`
- packed `toolip --help`

## PR batches are not releases

The [Toolip v3.2.1 implementation schedule](docs/V3.2.1-IMPLEMENTATION.md) has 20 separately reviewed PR batches. A branch push or PR merge to `main` must **never** invoke npm publishing or GitHub release creation. Fully resolved GitHub issues close on merge, not when a PR is opened.

Normal CI (`.github/workflows/ci.yml`, cross-platform build/test/coverage and packed-artifact verification) and the independent `pr-quality.yml` (typecheck, compiler-backed quality, Biome lint, Prettier formatting, workflow and lockfile policy, actionlint, build/tests/coverage, production and full dependency audit with registry signature verification, and Gitleaks) run without npm credentials. CodeQL runs from the single `codeql.yml` workflow on PRs, pushes to `main` and weekly, so PR alerts compare against main's baseline (a separate PR-only CodeQL job made GitHub report "1 configuration not found"). The combined development branch gates CI and PR-quality jobs on Stage A's immutable-object scan; all `npm ci` commands also use `--ignore-scripts`, which does not prevent later repository-controlled commands from running. Protected Stage A/B passed on the merged Batch 19 candidate. Each new candidate requires its own protected result; administrator branch-protection configuration and final release provenance remain separate checks (see SECURITY.md). `audit.yml` re-runs the full dependency audit and signature verification on every push to `main` and weekly, because advisories appear against unchanged code. `scripts/verify-workflows.mjs` fails CI if any workflow other than the two manual release workflows can publish, tag or read release secrets, if any action is not pinned to a full commit SHA, or if write permissions are declared at workflow level. Publish the versioned documentation together with the matching approved release artifact.

## Manual GitHub release

`.github/workflows/github-release.yml` has **only** the `workflow_dispatch` trigger and accepts an exact version plus the confirmation `release toolip`. It must run on `main`, verify matching `package.json`, changelog and release notes, and pass `npm run release:check`. The native matrix builds five portable archives from the signed Node.js 24.24.0 upstream distribution. A read-only assembly job produces the npm tarball, CycloneDX and SPDX SBOMs, and SHA-256 manifest. A separate attestation job signs the assets without repository write permission. The final release job verifies the draft release downloads and only then publishes the release; it does not install dependencies or execute a package build. Enable immutable releases in repository settings before dispatch. Dispatch after the pre-release batches through 19 are approved and merged. The existing Toolip Security App and hosted runtime have passed scoped live acceptance. Batch 20 qualifies public onboarding and Marketplace launch using that runtime, separately from the core release and Toolip Security Policy Action.

Draft creation uses the GitHub CLI with a bounded three-attempt recovery check. A lost creation response can be recovered only if exactly one empty draft matches the approved source SHA, release tag, title and notes. A pre-existing or mismatched draft blocks publication; inspect it before a new run. Concurrent GitHub release runs are serialized. All artifact verification gates remain mandatory.

## Manual npm publication

`.github/workflows/publish.yml` also has **only** `workflow_dispatch`; it is not triggered by PRs or merges. It requires an exact version, `publish toolip` confirmation, `main`, an existing verified GitHub release with tag matching the exact HEAD commit, an unpublished npm version, and the packed package verification guard. The publishing job downloads and independently verifies the exact attested release assets and publishes the matching tarball. The `npm-release` environment should have required reviewers configured by a repository administrator.

`publish.yml` no longer reads `NPM_TOKEN`. It publishes with npm trusted publishing: the job requests a GitHub OIDC identity (`id-token: write`, granted only to that job), npm exchanges it for a short-lived publish credential and attaches provenance. **Prerequisite (owner action, not verifiable from the repository):** register `wbizmo/toolip` + `publish.yml` + environment `npm-release` as a trusted publisher in the npm package settings, enable direct `npm publish` for that connection, and remove any stored `NPM_TOKEN` secret. Until that is configured the workflow fails closed rather than falling back to a token. The v3.2.1 trusted publish succeeded on [attempt 2](https://github.com/wbizmo/toolip/actions/runs/49107072750); see the [release validation ledger](docs/RELEASE-VALIDATION.md) for evidence. A named GitHub environment has **no mandatory review** unless the environment's protection rules are actually configured.

## Final release sequence

1. Complete, review and merge all applicable pre-release batches (00–19 and 18A) with clean quality/security and Node/OS verification. Update master epic #88, and confirm every original implementation issue is closed.
2. In the final release PR, set version to `3.2.1` in `package.json`, synchronize `package-lock.json`, update README and living docs, create the changelog entry and `RELEASE_NOTES_v3.2.1.md`.
3. Validate advisories, the benchmark/fuzzing budgets, packed tarball installation, CLI smoke tests, signatures/provenance, cross-platform CI and `npm run release:check`.
4. Obtain explicit owner approval for public release.
5. Freeze `main` at the approved release commit until npm publication completes. Do not merge or push other changes during this window. Manually dispatch `github-release.yml` on `main` with version `3.2.1` and confirmation `release toolip`. Verify tag `v3.2.1` points to the intended exact commit.
6. Confirm `main` still points to the immutable release tag. If it has advanced, stop and prepare a separately approved new version rather than moving the tag. Separately manually dispatch `publish.yml` on `main` with version `3.2.1` and `publish toolip`. Verify installed package, registry version and provenance after publishing.

## Emergency exceptions

If an urgent compatible v2.2.x security hotfix is needed before v3.2.1, it needs separate explicit release approval, the same guards and a deliberate version/tag. A routine merge does not authorize an emergency publication. Any v2.2.x hotfix prepared from the MIT-licensed release line must retain MIT unless a different license is explicitly approved and all necessary rights are established. Before publication, verify that the packaged LICENSE, package.json license field, lockfile root license and distribution metadata match the separately approved hotfix license.

## v3.2.1 licensing gate

Before approving v3.2.1 release, verify the licensor's legal identity and written ownership or commercial relicensing rights, contributor permissions and third-party notices. The npm manifest, root lockfile entry, license files, portable bundle, editor package metadata, Homebrew and OCI metadata must identify the same approved license. Preserve old MIT grants and the historical notice. Keep the source-available description accurate; do not republish or retag v2.2.1 under different terms. Distribution channels require separate authorization. See [commercial licensing](COMMERCIAL-LICENSING.md).
