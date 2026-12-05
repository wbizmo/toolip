import { afterEach, describe, expect, it } from 'vitest';
import {
  cleanupRepos,
  git as fixtureGit,
  makeRepo
} from '../../helpers/git-repo.js';
import { runGit } from '../../../src/core/git/safe-git.js';

afterEach(() => cleanupRepos());

describe('safe Git command boundary', () => {
  it('retains the exact read-only operations required for PR and staged scans', async () => {
    const cwd = makeRepo();
    const oid = fixtureGit(cwd, 'rev-parse', 'HEAD').trim();
    const blob = fixtureGit(cwd, 'rev-parse', 'HEAD:README.md').trim();
    const cases = [
      { args: ['rev-parse', '--show-toplevel'] },
      { args: ['rev-parse', '--verify', '--quiet', '--end-of-options', 'HEAD^{commit}'] },
      { args: ['--no-replace-objects', 'cat-file', '--batch'], input: blob + '\n' },
      { args: ['--no-replace-objects', 'ls-tree', '-r', '-z', '--full-tree', oid] },
      { args: ['--no-replace-objects', '-c', 'protocol.allow=never', 'merge-base', '--all', oid, oid] },
      { args: ['diff', '--name-only', '-z', '--no-ext-diff', '--no-textconv', '--no-renames', oid, oid, '--'] },
      { args: ['--no-replace-objects', 'diff', '--raw', '-z', '--abbrev=64', '-M', '--no-ext-diff', '--no-textconv', oid, oid, '--'] },
      { args: ['--no-replace-objects', '-c', 'core.quotepath=false', 'diff', '--unified=0', '--no-ext-diff', '--no-textconv', oid, oid, '--'] },
      { args: ['diff', '--cached', '--raw', '-z', '--no-abbrev', '--no-renames', '--no-ext-diff', '--no-textconv', '--relative', '--'] },
      { args: ['status', '--porcelain=v1', '--untracked-files=all'] },
      { args: ['ls-files', '--stage', '-z', '--'] }
    ];
    for (const candidate of cases) {
      const result = await runGit(candidate.args, {
        cwd,
        input: candidate.input,
        timeoutMs: 5_000,
        maxBuffer: 65_536
      }).catch((error: unknown) => {
        const detail = error instanceof Error ? error.message : String(error);
        throw new Error(
          `Safe Git allowlist rejected ${candidate.args.join(' ')}: ${detail}`,
          { cause: error }
        );
      });
      expect(result.code, candidate.args.join(' ')).toBe(0);
    }
    const bad = [
      ['unknown', '--help'],
      ['config', '--add', 'alias.inspect', '!echo unsafe'],
      ['config', '--get', 'core.hooksPath', '--add', 'alias.inspect', '!echo unsafe'],
      ['status', '-c', 'core.fsmonitor=!echo unsafe'],
      ['rev-parse', '--exec-path'],
      ['--no-replace-objects', 'ls-tree', '-r', '-z', '--full-tree', '--help'],
      ['diff', '--name-only', '-z', '--no-ext-diff', '--no-textconv', '--no-renames', '--ext-diff', oid, '--'],
      ['rev-parse', '--verify', '--quiet', '--end-of-options', 'a..b^{commit}']
    ];
    for (const args of bad)
      await expect(runGit(args, { cwd })).rejects.toMatchObject({
        code: 'GIT_COMMAND_UNSAFE'
      });
    await expect(
      runGit(['--no-replace-objects', 'cat-file', '--batch'], {
        cwd,
        input: 'HEAD:README.md\n'
      })
    ).rejects.toMatchObject({ code: 'GIT_COMMAND_UNSAFE' });
  });
});
