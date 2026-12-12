import { randomUUID } from 'node:crypto';
import { open, rename, rm } from 'node:fs/promises';
import path from 'node:path';
import type { HistoryEntry, HistoryStore } from './types.js';
import { withLocalStateLock, type LockGuard } from '../local-lock.js';
import { assertDirectoryIdentity, ensurePrivateDirectory, openPrivateFile, syncDirectory, validatePrivateDirectory, validateRegularFileIfPresent, type DirectoryIdentity } from '../local-state-fs.js';

const schemaVersion = '1.0' as const;
const maxBytes = 32 * 1024 * 1024;
const maximumHistoryEntries = 5_000;

export function historyFilePath(root: string): string {
  return path.join(root, '.toolip', 'history.json');
}

export async function readHistory(root: string): Promise<HistoryStore> {
  const filePath = historyFilePath(root);
  const directory = path.dirname(filePath);
  const identity = await validatePrivateDirectory(directory);
  if (!identity) return { schemaVersion, entries: [] };
  try {
    const raw = await openPrivateFile(filePath, maxBytes);
    await assertDirectoryIdentity(directory, identity);
    const parsed = JSON.parse(raw) as HistoryStore;
    if (parsed.schemaVersion !== schemaVersion || !Array.isArray(parsed.entries)) {
      throw new Error('Unsupported Toolip history schema.');
    }
    if (parsed.entries.length > maximumHistoryEntries) throw new Error('Toolip history exceeds its entry budget.');
    return parsed;
  } catch (error) {
    if (error instanceof Error && 'code' in error && error.code === 'ENOENT') return { schemaVersion, entries: [] };
    throw error;
  }
}

export async function appendHistory(root: string, entry: HistoryEntry, maxEntries = 500): Promise<void> {
  if (!Number.isSafeInteger(maxEntries) || maxEntries > maximumHistoryEntries) throw new RangeError('Invalid history retention limit.');
  await mutate(root, async () => {
    const current = await readHistory(root);
    return [...current.entries, entry].slice(-Math.max(1, maxEntries));
  });
}

export async function clearHistory(root: string): Promise<void> {
  await mutate(root, async () => []);
}

async function mutate(root: string, next: () => Promise<HistoryEntry[]>): Promise<void> {
  const filePath = historyFilePath(root);
  const directory = path.dirname(filePath);
  const identity = await ensurePrivateDirectory(directory);
  await withLocalStateLock(filePath, async (assertOwned) => {
    await assertDirectoryIdentity(directory, identity);
    const entries = await next();
    await writeAtomically(filePath, { schemaVersion, entries }, identity, assertOwned);
  }, 30000);
}

async function writeAtomically(filePath: string, store: HistoryStore, identity: DirectoryIdentity, assertOwned: LockGuard): Promise<void> {
  const directory = path.dirname(filePath);
  const serialized = `${JSON.stringify(store, null, 2)}\n`;
  if (Buffer.byteLength(serialized, 'utf8') > maxBytes) throw new Error('Toolip history exceeds its byte budget.');
  const temporary = path.join(directory, `.history.json.${process.pid}.${randomUUID()}.tmp`);
  let handle: Awaited<ReturnType<typeof open>> | undefined;
  try {
    await assertDirectoryIdentity(directory, identity);
    await validateRegularFileIfPresent(filePath);
    handle = await open(temporary, 'wx', 0o600);
    await handle.writeFile(serialized, 'utf8');
    await handle.sync();
    await handle.close();
    handle = undefined;
    await assertOwned();
    await assertDirectoryIdentity(directory, identity);
    await validateRegularFileIfPresent(filePath);
    await rename(temporary, filePath);
    await syncDirectory(directory);
    await assertDirectoryIdentity(directory, identity);
  } finally {
    await handle?.close();
    await rm(temporary, { force: true });
  }
}
