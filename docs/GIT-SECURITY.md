# Git Security Behavior

The v3.2.1 source (unreleased until its versioned release is published) scans staged content, manages Git hooks and applies ignore rules as described below. Users of the current stable v2.2.1 release should consult its [versioned documentation](https://github.com/wbizmo/toolip/tree/v2.2.1).

## Pre-commit scans what will be committed

`toolip pre-commit` (and the hook that runs it) scans the **staged blobs** read from Git's object database, not the working-tree files. Staged security inputs are never hidden by `.toolipignore`. The malicious execution-chain pass may read additional bounded blobs from the stage-0 index so a staged entrypoint can be traced into an unchanged tracked target; it filters resulting findings back to a staged path or trace. It does not read worktree content for this resolution.

- Staged paths come from `git diff --cached --raw -z` (NUL-delimited, so spaces, newlines and non-ASCII names are safe). Renames are handled as delete + add, so the new path is scanned.
- Content comes from one `git cat-file --batch` process keyed by object ID. The worktree is never opened, so partial staging, a clean worktree next to a dirty index, files deleted from the worktree after staging, and `git commit <paths>` (which uses a temporary index via `GIT_INDEX_FILE`) all scan the correct bytes.
- An unstaged-only secret does not block a safe commit; a staged secret blocks it even if the working copy was cleaned.
- `--full` is an explicit worktree-wide manual check and is labelled `scope: full`.

**Fail-closed behavior.** The command exits non-zero and does not report "passed" when Git cannot be run, the index listing cannot be parsed, a staged object cannot be read, or the index has unmerged entries (`PRE_COMMIT_UNMERGED_PATHS`).

**Not content-scanned (listed as warnings, not silently passed):** binary blobs, blobs over the per-file budget, symbolic links, and submodules (gitlinks). Treating oversized or binary content as incomplete coverage is tightened further by the analyzer-completion work in Batch 03.

Limits: index enumeration is capped by Git output limits; retained blob reads use the text-file budget (2 MiB per file, 64 MiB total, 20,000 files by default). Exceeding a content budget makes the staged scan incomplete and blocks the commit. Complexity is O(I + B) for I indexed paths and B retained bytes; secret and configuration findings remain scoped to staged paths.

## Hook installation

`toolip hook install` resolves Git's **effective** hooks directory instead of assuming `.git/hooks`:

1. `core.hooksPath` if set (relative values resolve against the work-tree top level), else
2. `git rev-parse --git-path hooks` (which is the shared hooks directory when run from a linked worktree).

Husky v9's generated `.husky/_` directory is redirected to `.husky/pre-commit` only after verifying that Husky's dispatcher (`.husky/_/pre-commit` and its `h` helper) exists and is executable (otherwise the install fails with remediation, `HOOK_HUSKY_DISPATCHER_MISSING`, and changes nothing), and a warning is printed when the hook or directory looks managed by Husky, Lefthook or simple-git-hooks (regeneration can remove the block; prefer adding `toolip pre-commit --path .` to that tool's configuration).

The managed block is idempotent (exactly one, byte-identical on re-run) and is placed **immediately after the shebang**, so an `exit` or `exec` in existing logic cannot silently bypass it. Re-running migrates blocks that older versions appended after an `exit`. Existing content is preserved, the file is replaced atomically, and non-shell hooks (for example Python or Node) are refused rather than rewritten. A corrupt or duplicated block is an error and the file is left untouched.

The hook never downloads anything. It uses the project-local `node_modules/.bin/toolip` (pinned by your lockfile), else a `toolip` on `PATH`, else exits 1 with install instructions.

## Ignore and tracked-file audit

`toolip git-audit` asks Git instead of reading `.gitignore` text:

- Ignore status comes from `git check-ignore --no-index -v` on representative paths (`.env`, `.env.local`, `.env.production`, `server.pem`, `private.key`) and on sensitive files actually present, so precedence, negation (`!.env`), comments, lookalike patterns and nested `.gitignore` files behave exactly as in Git.
- **Tracked** sensitive files (`.env`, PEM, keys) are found with `git ls-files -z` and reported separately, because ignore rules do not protect files already in the index. Template files such as `.env.example`, `.env.sample` and `.env.template` are allowed.
- Policy presence (a `.gitignore` exists), observed ignore status and tracked exposure are reported as separate facts, and findings carry an `Observed with git …` evidence line to separate them from heuristic advice.
- If Git state cannot be observed (not a work tree, or a Git command fails or times out) the status is **unknown** and the finding states the reason: Toolip emits `TOOLIP-GIT-STATUS-UNKNOWN` and does not guess that anything is protected or unprotected.

## Git revisions (`toolip diff`, MCP `toolip_diff`)

Revisions are validated, then resolved to commit object IDs with `git rev-parse --verify --end-of-options`, and only those hexadecimal IDs are passed to `git diff` (with external diff, textconv and renames disabled, bounded output and time). Accepted: branch and tag names, `HEAD` and commit IDs. Rejected: anything starting with `-`, ranges (`a..b`, `a...b`), revision expressions (`HEAD~1`, `HEAD^`, `x:path`, `@{u}`), whitespace, control characters and over-long values. Use a commit ID instead of `HEAD~1`.

Before this change the range was one string, `${base}..${head}`, so a value such as `--output=/path` was parsed by Git as an option and created a file. Invalid or unknown revisions now return a typed error (`GIT_REVISION_INVALID`, `GIT_REVISION_NOT_FOUND`); over MCP these are structured `isError` results that contain no filesystem paths.

Requires Git 2.30 or newer (`git rev-parse --end-of-options`); older Git fails closed.
