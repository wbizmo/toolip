import { mkdir, mkdtemp, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { afterEach, describe, expect, it } from 'vitest';
import {
  loadGitHubAppConfiguration,
  resolveReviewComparisonBase,
  assertReviewLedgerSeparation
} from '../../src/commands/github-app.js';

const roots: string[] = [];

afterEach(async () => {
  await Promise.all(
    roots.splice(0).map((root) => rm(root, { recursive: true, force: true }))
  );
});

async function config(contents: unknown): Promise<string> {
  const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-github-app-'));
  roots.push(root);
  const file = path.join(root, 'app.json');
  await writeFile(file, JSON.stringify(contents));
  return file;
}

describe('GitHub App local configuration', () => {
  it('loads a strict absolute-path repository allowlist', async () => {
    const file = await config({
      version: 1,
      repositories: [
        {
          name: 'Acme/Service',
          installationId: 42,
          repositoryId: 123,
          root: path.resolve('/tmp/service')
        }
      ]
    });
    await expect(loadGitHubAppConfiguration(file)).resolves.toMatchObject({
      version: 1,
      repositories: [
        { name: 'Acme/Service', installationId: 42, repositoryId: 123 }
      ]
    });
  });

  it('rejects unknown keys, relative roots, and duplicate repository identities', async () => {
    await expect(
      loadGitHubAppConfiguration(
        await config({ version: 1, repositories: [], allowAll: true })
      )
    ).rejects.toThrow('supported schema');
    await expect(
      loadGitHubAppConfiguration(
        await config({
          version: 1,
          repositories: [
            {
              name: 'acme/service',
              installationId: 42,
              repositoryId: 123,
              root: 'relative/path'
            }
          ]
        })
      )
    ).rejects.toThrow('supported schema');
    await expect(
      loadGitHubAppConfiguration(
        await config({
          version: 1,
          repositories: [
            {
              name: 'acme/service',
              installationId: 42,
              repositoryId: 123,
              root: '/tmp/one'
            },
            {
              name: 'ACME/SERVICE',
              installationId: 42,
              repositoryId: 123,
              root: '/tmp/two'
            }
          ]
        })
      )
    ).rejects.toThrow('duplicate repositories');
  });

  it('rejects oversized input before parsing', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-github-app-large-')
    );
    roots.push(root);
    const file = path.join(root, 'large.json');
    await writeFile(file, ' '.repeat(256 * 1024 + 1));
    await expect(loadGitHubAppConfiguration(file)).rejects.toThrow(
      'bounded regular file'
    );
  });
});

it('uses the common ancestor, not the advanced base branch tip', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-pr-mergebase-'));
  roots.push(root);
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', root, ...args], { encoding: 'utf8' }).trim();
  git('init', '-q');
  git('config', 'user.name', 'Fixture');
  git('config', 'user.email', 'fixture@example.invalid');
  await writeFile(path.join(root, 'base.ts'), 'export const base=1;');
  git('add', '.');
  git('commit', '-qm', 'ancestor');
  const common = git('rev-parse', 'HEAD');
  git('checkout', '-qb', 'feature');
  await writeFile(path.join(root, 'feature.ts'), 'export const feature=1;');
  git('add', '.');
  git('commit', '-qm', 'feature');
  const head = git('rev-parse', 'HEAD');
  git('checkout', '-qb', 'advanced', common);
  await writeFile(path.join(root, 'base.ts'), 'export const base=2;');
  git('add', '.');
  git('commit', '-qm', 'advanced');
  expect(
    await resolveReviewComparisonBase(
      root,
      git('rev-parse', 'HEAD'),
      head,
      new AbortController().signal
    )
  ).toBe(common);
});
it('allows an unavailable unrelated checkout but refuses a ledger inside it', async () => {
  const root = await realpath(
    await mkdtemp(path.join(os.tmpdir(), 'toolip-review-ledger-'))
  );
  roots.push(root);
  const missing = path.join(root, 'missing-checkout');
  const state = path.join(root, 'state');
  await mkdir(state);
  await expect(
    assertReviewLedgerSeparation(missing, path.join(state, 'reviews'))
  ).resolves.toBeUndefined();
  await expect(
    assertReviewLedgerSeparation(missing, path.join(missing, 'reviews'))
  ).rejects.toThrow('outside target');
});
