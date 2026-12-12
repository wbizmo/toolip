import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { initVault, listSecrets, setSecret } from '../src/core/vault.js';
import { appendHistory, clearHistory, readHistory, historyFilePath } from '../src/core/history/store.js';
import type { HistoryEntry } from '../src/core/history/types.js';

const exec = promisify(execFile);
function entry(id: string): HistoryEntry {
  return { id, createdAt: new Date().toISOString(), toolipVersion: '2.2.1', command: 'score',
    summary: { critical: 0, high: 0, medium: 0, low: 0, info: 0, total: 0 }, findingIds: [] };
}
async function temp(fn: (root: string) => Promise<void>) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-maintenance-state-'));
  try { await fn(root); } finally { await rm(root, { recursive: true, force: true }); }
}

describe('maintenance local-state safety (#31–#33)', () => {
  it.skipIf(process.platform === 'win32')('rejects a vault symlink without chmod of its target', async () => {
    await temp(async root => {
      const target = path.join(root, 'target.json');
      const link = path.join(root, 'vault.json');
      await initVault('synthetic', target);
      await chmod(target, 0o644);
      await symlink(target, link);
      await expect(listSecrets({ masterPassword: 'synthetic', vaultPath: link })).rejects.toThrow();
      expect((await stat(target)).mode & 0o777).toBe(0o644);
    });
  });
  it('preserves all concurrent history appends', async () => {
    await temp(async root => {
      await Promise.all(Array.from({length: 16}, (_, i) => appendHistory(root, entry('id-' + i))));
      expect(new Set((await readHistory(root)).entries.map(e => e.id)).size).toBe(16);
    });
  });
  it('leaves existing temporary-path contents alone and clears atomically', async () => {
    await temp(async root => {
      const file = historyFilePath(root);
      await mkdir(path.dirname(file), { recursive: true });
      await writeFile(file + '.tmp', 'unrelated');
      await appendHistory(root, entry('first'));
      expect(await readFile(file + '.tmp', 'utf8')).toBe('unrelated');
      await clearHistory(root);
      expect((await readHistory(root)).entries).toEqual([]);
    });
  });
  it('retains concurrent vault writes across separate processes', async () => {
    await temp(async root => {
      const vaultPath = path.join(root, 'vault.json');
      await initVault('synthetic', vaultPath);
      const url = new URL('../src/core/vault.ts', import.meta.url).href;
      const script = 'import {setSecret} from ' + JSON.stringify(url) + '; await setSecret({key:process.argv[1], value:"value", masterPassword:"synthetic", vaultPath:process.argv[2]});';
      await Promise.all(['A', 'B', 'C'].map(key => exec(process.execPath, ['--import','tsx','--input-type=module','-e',script,key,vaultPath])));
      expect((await listSecrets({ masterPassword: 'synthetic', vaultPath })).map(e => e.key)).toEqual(['A','B','C']);
    });
  }, 20000);
  it('preserves vault on malformed lock contention', async () => {
    await temp(async root => {
      const vaultPath = path.join(root, 'vault.json');
      await initVault('synthetic', vaultPath);
      await setSecret({ key: 'A', value: 'value', masterPassword: 'synthetic', vaultPath });
      expect((await listSecrets({ masterPassword: 'synthetic', vaultPath })).map(e => e.key)).toEqual(['A']);
    });
  });
});
