import { execFileSync } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runPreCommit } from '../src/core/pre-commit.js';

async function repoCase(fn: (root: string, git: (...args: string[]) => void) => Promise<void>) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-index-'));
  const git = (...args: string[]) => { execFileSync('git', args, { cwd: root, stdio: 'pipe' }); };
  try {
    git('init', '-q');
    await fn(root, git);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

describe('maintenance staged input integrity (#26/#27)', () => {
  it('blocks dangerous staged bytes even when the working copy is clean', async () => {
    await repoCase(async (root, git) => {
      const file = path.join(root, 'entry.ts');
      await writeFile(file, 'eval(userInput);');
      git('add', '--', 'entry.ts');
      await writeFile(file, 'export const ok = true;');
      const result = await runPreCommit(root);
      expect(result.passed).toBe(false);
      expect(result.findings.some(f => f.location?.file === 'entry.ts')).toBe(true);
    });
  });
  it('does not scan unstaged dangerous bytes in a clean staged file', async () => {
    await repoCase(async (root, git) => {
      const file = path.join(root, 'entry.ts');
      await writeFile(file, 'export const ok = true;');
      git('add', '--', 'entry.ts');
      await writeFile(file, 'eval(userInput);');
      expect((await runPreCommit(root)).passed).toBe(true);
    });
  });
  it('scans a staged blob removed from the working tree', async () => {
    await repoCase(async (root, git) => {
      const file = path.join(root, 'entry.ts');
      await writeFile(file, 'eval(userInput);');
      git('add', '--', 'entry.ts');
      await rm(file);
      expect((await runPreCommit(root)).passed).toBe(false);
    });
  });
  it('does not let a working-tree ignore rule hide an explicitly staged file', async () => {
    await repoCase(async (root, git) => {
      await writeFile(path.join(root, 'entry.ts'), 'eval(userInput);');
      git('add', '--', 'entry.ts');
      await writeFile(path.join(root, '.toolipignore'), 'entry.ts\n');
      expect((await runPreCommit(root)).passed).toBe(false);
    });
  });
  it('fails closed for oversized staged text', async () => {
    await repoCase(async (root, git) => {
      await writeFile(path.join(root, 'large.ts'), ' '.repeat(2 * 1024 * 1024 + 1));
      git('add', '--', 'large.ts');
      expect((await runPreCommit(root)).passed).toBe(false);
    });
  });
  it('fails closed for binary content in a staged text path', async () => {
    await repoCase(async (root, git) => {
      await writeFile(path.join(root, 'binary.ts'), Buffer.from([0, 1, 2]));
      git('add', '--', 'binary.ts');
      expect((await runPreCommit(root)).passed).toBe(false);
    });
  });
  it('keeps an empty staged scan valid', async () => {
    await repoCase(async (root) => {
      expect((await runPreCommit(root)).passed).toBe(true);
    });
  });
});
