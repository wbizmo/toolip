import { ToolipError } from '../../errors/toolip-error.js';
import {
  defaultTextFileBudget,
  type TextFileBudget,
  type TextFileReadResult
} from '../text-file-reader.js';
import { runGit } from './safe-git.js';

export type StagedEntry = {
  /** Path relative to the scanned root, forward slashes. */
  path: string;
  mode: string;
  /** Object ID of the staged blob (what will actually be committed). */
  oid: string;
};

export type StagedSkip = { path: string; reason: string };

export type StagedSnapshot = {
  entries: StagedEntry[];
  skipped: StagedSkip[];
};

/**
 * Enumerates the complete stage-0 index tree by immutable Git object ID.
 * This is used only when an analysis needs unchanged references reachable from
 * staged entrypoints; it never reads worktree file contents.
 */
export async function listIndexEntries(
  root: string,
  signal?: AbortSignal
): Promise<StagedSnapshot> {
  const result = await runGit(['ls-files', '--stage', '-z', '--'], {
    cwd: root,
    maxBuffer: 64 * 1024 * 1024,
    signal
  });
  if (result.code !== 0)
    throw new ToolipError('Git could not enumerate the project index.', {
      code: 'GIT_INDEX_READ_FAILED',
      exitCode: 1
    });

  const entries: StagedEntry[] = [];
  const skipped: StagedSkip[] = [];
  const unmerged: string[] = [];
  for (const record of result.stdout.toString('utf8').split('\0')) {
    if (!record) continue;
    const separator = record.indexOf('\t');
    const header = separator < 0 ? '' : record.slice(0, separator);
    const filePath =
      separator < 0 ? '' : record.slice(separator + 1);
    const match = /^(\d{6}) ([0-9a-f]{40,64}) ([0-3])$/u.exec(header);
    if (!match || !filePath)
      throw new ToolipError('Git returned a malformed project index.', {
        code: 'GIT_INDEX_READ_FAILED',
        exitCode: 1
      });
    const [, mode, oid, stage] = match as unknown as [
      string,
      string,
      string,
      string
    ];
    if (stage !== '0') {
      unmerged.push(filePath);
      continue;
    }
    if (mode === '160000') {
      skipped.push({ path: filePath, reason: 'submodule (gitlink)' });
      continue;
    }
    if (mode === '120000') {
      skipped.push({ path: filePath, reason: 'symbolic link' });
      continue;
    }
    entries.push({ path: filePath, mode, oid });
  }
  if (unmerged.length > 0)
    throw new ToolipError(
      `The index has unmerged paths (${unmerged.slice(0, 5).join(', ')}${unmerged.length > 5 ? ', …' : ''}). Resolve the conflicts before scanning.`,
      { code: 'PRE_COMMIT_UNMERGED_PATHS', exitCode: 1 }
    );
  return { entries, skipped };
}

/**
 * Enumerates what the index would commit: additions, modifications and type
 * changes against HEAD (deletions need no scan). NUL-delimited raw diff output
 * handles spaces, newlines and non-ASCII names; renames are reported as a
 * delete plus an add so the new path is scanned. Submodules and symlinks are
 * recorded as skipped. Unmerged entries fail closed.
 * Complexity: O(S) for S staged paths in time and space.
 */
export async function listStagedEntries(
  root: string,
  signal?: AbortSignal
): Promise<StagedSnapshot> {
  const result = await runGit(
    [
      'diff',
      '--cached',
      '--raw',
      '-z',
      '--no-abbrev',
      '--no-renames',
      '--no-ext-diff',
      '--no-textconv',
      '--relative',
      '--'
    ],
    { cwd: root, maxBuffer: 64 * 1024 * 1024, signal }
  );

  if (result.code !== 0) {
    throw new ToolipError(
      'Pre-commit staged scanning requires a Git working tree. Use --full only for an explicit repository-wide manual check.',
      { code: 'PRE_COMMIT_GIT_REQUIRED', exitCode: 1 }
    );
  }

  const tokens = new TextDecoder('utf-8', { fatal: true }).decode(result.stdout).split('\0');
  if (tokens.pop() !== '' || tokens.length % 2 !== 0) {
    throw new ToolipError('Malformed staged index listing.', { code: 'GIT_INDEX_READ_FAILED', exitCode: 1 });
  }
  const entries: StagedEntry[] = [];
  const skipped: StagedSkip[] = [];
  const unmerged: string[] = [];

  for (let i = 0; i < tokens.length; i += 2) {
    const header = tokens[i] ?? '';
    const filePath = (tokens[i + 1] ?? '');
    const match = /^:(\d{6}) (\d{6}) ([0-9a-f]+) ([0-9a-f]+) ([A-Z])\d*$/u.exec(
      header
    );

    if (!match || filePath.length === 0) {
      throw new ToolipError(
        'Could not parse the Git index listing; refusing to treat the commit as clean.',
        { code: 'GIT_INDEX_READ_FAILED', exitCode: 1 }
      );
    }

    const [, , newMode, , newOid, status] = match as unknown as [
      string,
      string,
      string,
      string,
      string,
      string
    ];

    if (status === 'D') continue;
    if (status === 'U') {
      unmerged.push(filePath);
      continue;
    }
    if (newMode === '160000') {
      skipped.push({ path: filePath, reason: 'submodule (gitlink)' });
      continue;
    }
    if (newMode === '120000') {
      skipped.push({ path: filePath, reason: 'symbolic link' });
      continue;
    }

    entries.push({ path: filePath, mode: newMode, oid: newOid });
  }

  if (unmerged.length > 0) {
    throw new ToolipError(
      `The index has unmerged paths (${unmerged.slice(0, 5).join(', ')}${unmerged.length > 5 ? ', …' : ''}). Resolve the conflicts before committing.`,
      { code: 'PRE_COMMIT_UNMERGED_PATHS', exitCode: 1 }
    );
  }

  return { entries, skipped };
}

/**
 * Reads immutable index blobs without opening the worktree. First query only
 * object metadata; oversized objects never enter the payload request. Fetch
 * admitted blobs through a bounded second batch with exact header/body checks.
 * O(N+B) time and O(N+B) space for N requested OIDs and B admitted bytes.
 */
export async function readBlobs(
  root: string,
  oids: readonly string[],
  budget: TextFileBudget = defaultTextFileBudget,
  signal?: AbortSignal
): Promise<Map<string, TextFileReadResult>> {
  const fail = (message: string) =>
    new ToolipError(message, {
      code: 'GIT_INDEX_READ_FAILED',
      exitCode: 1
    });
  if (
    oids.length > 250_000 ||
    Object.values(budget).some(
      (value) => !Number.isSafeInteger(value) || value < 0
    ) ||
    budget.maxTotalBytes > 128 * 1024 * 1024
  )
    throw fail('Git index read exceeds the supported input budget.');
  if (signal?.aborted) throw fail('Git index read was cancelled.');
  const unique = [...new Set(oids)];
  const results = new Map<string, TextFileReadResult>();
  if (unique.length === 0) return results;
  if (unique.some((oid) => !/^(?:[0-9a-f]{40}|[0-9a-f]{64})$/u.test(oid)))
    throw fail('Invalid object ID in the Git index listing.');
  const read = async (
    mode: '--batch-check' | '--batch',
    ids: string[],
    maxBuffer: number
  ) => {
    const result = await runGit(['--no-replace-objects', 'cat-file', mode], {
      cwd: root,
      signal,
      timeoutMs: 30_000,
      maxBuffer,
      input: `${ids.join('\n')}\n`
    });
    if (result.code !== 0)
      throw fail('Git could not provide the requested staged blobs.');
    return result.stdout;
  };
  const sizes = new Map<string, number>();
  const metadata = await read('--batch-check', unique, unique.length * 128);
  const lines = metadata.toString('ascii').split('\n');
  if (lines.pop() !== '' || lines.length !== unique.length)
    throw fail('Git returned incomplete staged blob metadata.');
  let total = 0;
  const accepted: string[] = [];
  for (let i = 0; i < unique.length; i++) {
    const oid = unique[i];
    if (oid === undefined) throw fail('Missing requested Git object ID.');
    const match = /^([0-9a-f]{40}|[0-9a-f]{64}) blob (\d+)$/u.exec(
      lines[i] ?? ''
    );
    const size = Number(match?.[2]);
    if (!match || match[1] !== oid || !Number.isSafeInteger(size) || size < 0)
      throw fail('Git returned invalid staged blob metadata.');
    if (size > budget.maxFileBytes)
      results.set(oid, { status: 'oversized', bytes: size });
    else if (
      size > budget.maxTotalBytes - total ||
      accepted.length >= budget.maxFiles
    )
      results.set(oid, { status: 'budget-exceeded', bytes: size });
    else {
      sizes.set(oid, size);
      accepted.push(oid);
      total += size;
    }
  }
  if (accepted.length > 0) {
    const output = await read(
      '--batch',
      accepted,
      total + accepted.length * 128
    );
    let cursor = 0;
    for (const oid of accepted) {
      if (signal?.aborted) throw fail('Git index read was cancelled.');
      const newline = output.indexOf(10, cursor);
      const size = sizes.get(oid);
      if (size === undefined) throw fail('Missing admitted Git blob size.');
      if (
        newline < 0 ||
        newline - cursor > 127 ||
        output.subarray(cursor, newline).toString('ascii') !==
          `${oid} blob ${size}`
      )
        throw fail('Git returned a mismatched staged blob header.');
      const end = newline + 1 + size;
      if (end >= output.length || output[end] !== 10)
        throw fail('Git returned a truncated staged blob.');
      const body = output.subarray(newline + 1, end);
      results.set(
        oid,
        body.subarray(0, 8 * 1024).includes(0)
          ? { status: 'binary', bytes: size }
          : { status: 'ok', content: body.toString('utf8'), bytes: size }
      );
      cursor = end + 1;
    }
    if (cursor !== output.length)
      throw fail('Git returned unexpected trailing blob bytes.');
  }
  return new Map(
    unique.map((oid) => {
      const result = results.get(oid);
      if (!result) throw fail('Missing staged blob result.');
      return [oid, result];
    })
  );
}

/** Used by tests/diagnostics: confirms the directory is inside a work tree. */
export async function isInsideWorkTree(root: string): Promise<boolean> {
  const result = await runGit(['rev-parse', '--is-inside-work-tree'], {
    cwd: root,
    timeoutMs: 10_000,
    maxBuffer: 1024
  });
  return result.code === 0 && result.stdout.toString('utf8').trim() === 'true';
}
