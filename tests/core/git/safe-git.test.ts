import { describe, expect, it } from 'vitest';
import { runGit } from '../../../src/core/git/safe-git.js';

describe('safe Git command boundary', () => {
  it('allows bounded read-only repository inspection', async () => {
    await expect(
      runGit(['rev-parse', '--show-toplevel'], {
        cwd: process.cwd(),
        timeoutMs: 5_000,
        maxBuffer: 4_096
      })
    ).resolves.toMatchObject({ code: 0 });
  });

  it.each([
    ['unknown', '--help'],
    ['config', '--add', 'alias.inspect', '!echo unsafe'],
    ['status', '-c', 'core.fsmonitor=!echo unsafe'],
    ['rev-parse', '--exec-path']
  ])('rejects unsafe Git arguments before spawning: %j', async (...args) => {
    await expect(
      runGit(args as string[], { cwd: process.cwd() })
    ).rejects.toMatchObject({ code: 'GIT_COMMAND_UNSAFE' });
  });
});
