import { afterEach, describe, expect, it } from 'vitest';
import { readBlobs } from '../../src/core/git/staged-index.js';
import { cleanupRepos, git, makeRepo, write } from '../helpers/git-repo.js';

afterEach(cleanupRepos);

describe('staged batch metadata admission', () => {
  it('retains immutable original blobs despite replace refs and skips oversized payloads', async () => {
    const root = makeRepo();
    write(root, 'original.txt', 'original');
    write(root, 'replacement.txt', 'replacement');
    write(root, 'large.txt', 'x'.repeat(1024 * 1024));
    git(root, 'add', '-A');
    const original = git(root, 'rev-parse', ':original.txt').trim();
    const replacement = git(root, 'rev-parse', ':replacement.txt').trim();
    const large = git(root, 'rev-parse', ':large.txt').trim();
    git(root, 'replace', original, replacement);
    const result = await readBlobs(
      root,
      [large, original, original, replacement],
      {
        maxFiles: 1,
        maxFileBytes: 16,
        maxTotalBytes: 16
      }
    );
    expect([...result.keys()]).toEqual([large, original, replacement]);
    expect(result.get(large)).toEqual({
      status: 'oversized',
      bytes: 1024 * 1024
    });
    expect(result.get(original)).toEqual({
      status: 'ok',
      content: 'original',
      bytes: 8
    });
    expect(result.get(replacement)).toEqual({
      status: 'budget-exceeded',
      bytes: 11
    });
  });
  it('fails closed on nonexistent and malformed object IDs and cancellation', async () => {
    const root = makeRepo();
    const nonexistent = '0'.repeat(40);
    await expect(readBlobs(root, [nonexistent])).rejects.toMatchObject({
      code: 'GIT_INDEX_READ_FAILED'
    });
    await expect(readBlobs(root, ['a'.repeat(41)])).rejects.toMatchObject({
      code: 'GIT_INDEX_READ_FAILED'
    });
    const controller = new AbortController();
    controller.abort();
    await expect(
      readBlobs(root, [nonexistent], undefined, controller.signal)
    ).rejects.toMatchObject({ code: 'GIT_INDEX_READ_FAILED' });
  });
});
