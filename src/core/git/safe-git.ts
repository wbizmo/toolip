import { execFile } from 'node:child_process';
import { ToolipError } from '../../errors/toolip-error.js';

export type GitRunOptions = {
  cwd: string;
  /** Wall-clock limit for the subprocess. Default 30 s. */
  timeoutMs?: number;
  /** Maximum captured stdout/stderr bytes. Default 16 MiB. */
  maxBuffer?: number;
  signal?: AbortSignal;
  /** Written to stdin then closed (for `--stdin` style commands). */
  input?: string;
};

export type GitResult = {
  code: number;
  stdout: Buffer;
  stderr: string;
};

const DEFAULT_TIMEOUT_MS = 30_000;
const DEFAULT_MAX_BUFFER = 16 * 1024 * 1024;
const OID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const COMMIT_REF = /^[A-Za-z0-9_][A-Za-z0-9._/@+-]{0,199}\^\{commit\}$/u;
const MATCH_OID = Symbol('oid');
const MATCH_REF = Symbol('commit-ref');
const GIT_READ_PATTERNS = [
  ['rev-parse', '--show-toplevel'],
  ['rev-parse', '--show-prefix'],
  ['rev-parse', '--is-inside-work-tree'],
  ['rev-parse', '--git-path', 'hooks'],
  ['rev-parse', '--git-path', 'index'],
  ['rev-parse', '--verify', 'HEAD^{commit}'],
  ['rev-parse', '--verify', '--quiet', '--end-of-options', MATCH_REF],
  ['config', '--path', '--get', 'core.hooksPath'],
  ['ls-files', '--cached', '--full-name', '-z'],
  ['ls-files', '--stage', '-z', '--'],
  ['ls-files', '-z', '--'],
  ['check-ignore', '--no-index', '-v', '-n', '-z', '--stdin'],
  ['status', '--porcelain=v1', '--untracked-files=all'],
  ['--no-replace-objects', 'cat-file', '--batch'],
  ['--no-replace-objects', 'cat-file', '--batch-check'],
  ['--no-replace-objects', 'ls-tree', '-r', '-z', '--full-tree', MATCH_OID],
  ['--no-replace-objects', '-c', 'protocol.allow=never', 'merge-base', '--all', MATCH_OID, MATCH_OID],
  ['diff', '--cached', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff', '--no-textconv', '--relative', '--'],
  ['diff', '--name-only', '-z', '--no-ext-diff', '--no-textconv', '--no-renames', MATCH_OID, MATCH_OID, '--'],
  ['--no-replace-objects', 'diff', '--raw', '-z', '--abbrev=64', '-M', '--no-ext-diff', '--no-textconv', MATCH_OID, MATCH_OID, '--'],
  ['--no-replace-objects', '-c', 'core.quotepath=false', 'diff', '--unified=0', '--no-ext-diff', '--no-textconv', MATCH_OID, MATCH_OID, '--']
] as const;

// Exact read-only argument grammars, rather than a subcommand allowlist.
// O(A * P + I) time, O(1) extra space; P is fixed, I is bounded stdin.
function safeGitArguments(args: readonly string[], input?: string): boolean {
  if (!Array.isArray(args) || args.length === 0 || args.length > 16 ||
      args.some((argument) => typeof argument !== 'string' || argument.length > 256 || argument.includes('\0'))) return false;
  const matched = GIT_READ_PATTERNS.some((pattern) => pattern.length === args.length && pattern.every((part, index) => {
    const value = args[index] ?? '';
    if (part === MATCH_OID) return OID.test(value);
    if (part === MATCH_REF) return COMMIT_REF.test(value) && !value.includes('..') && !value.includes('//') && !value.includes('@{');
    return part === value;
  }));
  if (!matched) return false;
  if (args.includes('--batch') || args.includes('--batch-check')) {
    // Batch stdin accepts full object IDs only, not arbitrary revision syntax.
    if (typeof input !== 'string' || input.length === 0 || input.length > 16 * 1024 * 1024) return false;
    let start = 0;
    while (start < input.length) {
      const end = input.indexOf('\n', start);
      if (end < 0 || end - start > 64 || !OID.test(input.slice(start, end))) return false;
      start = end + 1;
    }
    return true;
  }
  return input === undefined || (args[0] === 'check-ignore' && typeof input === 'string' && input.length <= 16 * 1024 * 1024);
}

/**
 * Runs git with an argument vector (never a shell), bounded time and output.
 * Resolves with the exit code instead of throwing for ordinary non-zero exits,
 * so callers decide whether that is an error. Spawn failures, timeouts,
 * aborts and buffer overflows reject with a typed ToolipError.
 *
 * Environment is inherited on purpose: inside a hook, Git exports GIT_DIR and
 * GIT_INDEX_FILE (a temporary index for `git commit <paths>`), and reading the
 * real index requires honoring them. Prompts are disabled.
 */
export function runGit(
  args: readonly string[],
  options: GitRunOptions
): Promise<GitResult> {
  if (!safeGitArguments(args, options.input))
    return Promise.reject(
      new ToolipError('The requested Git operation is not allowed.', {
        code: 'GIT_COMMAND_UNSAFE',
        exitCode: 1
      })
    );
  return new Promise((resolve, reject) => {
    const child = execFile(
      'git',
      ['--no-pager', '-c', 'core.fsmonitor=false', '-c', 'protocol.allow=never', ...args],
      {
        cwd: options.cwd,
        encoding: 'buffer',
        timeout: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
        maxBuffer: options.maxBuffer ?? DEFAULT_MAX_BUFFER,
        signal: options.signal,
        windowsHide: true,
        env: {
          ...process.env,
          GIT_TERMINAL_PROMPT: '0',
          GIT_OPTIONAL_LOCKS: '0',
          GIT_NO_LAZY_FETCH: '1'
        }
      },
      (error, stdout, stderr) => {
        if (!error) {
          resolve({ code: 0, stdout, stderr: stderr.toString('utf8') });
          return;
        }

        const failure = error as NodeJS.ErrnoException & {
          killed?: boolean;
          signal?: string | null;
          code?: number | string;
        };

        if (typeof failure.code === 'number') {
          resolve({
            code: failure.code,
            stdout,
            stderr: stderr.toString('utf8')
          });
          return;
        }

        reject(
          new ToolipError(
            failure.code === 'ENOENT'
              ? 'Git is required but was not found on PATH.'
              : failure.code === 'ERR_CHILD_PROCESS_STDIO_MAXBUFFER'
                ? 'Git output exceeded the configured size limit.'
                : failure.name === 'AbortError'
                  ? 'Git command was cancelled.'
                  : failure.killed
                    ? 'Git command timed out.'
                    : `Git command could not be run (${failure.code ?? 'unknown'}).`,
            { code: 'GIT_COMMAND_FAILED', exitCode: 1 }
          )
        );
      }
    );
    child.stdin?.on('error', () => undefined);
    child.stdin?.end(options.input);
  });
}

/** Like runGit but throws a typed error on any non-zero exit. */
export async function runGitChecked(
  args: readonly string[],
  options: GitRunOptions,
  errorCode = 'GIT_COMMAND_FAILED'
): Promise<Buffer> {
  const result = await runGit(args, options);
  if (result.code !== 0) {
    throw new ToolipError(
      `Git ${args[0] ?? ''} failed (exit ${result.code}): ${firstLine(result.stderr)}`,
      { code: errorCode, exitCode: 1 }
    );
  }
  return result.stdout;
}

function firstLine(text: string): string {
  const line = text.split(/\r?\n/u).find((entry) => entry.trim().length > 0);
  return (line ?? 'no diagnostic output').slice(0, 200);
}
