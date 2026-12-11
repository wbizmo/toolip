import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { DependencyConfusionAnalyzer } from '../src/analyzers/dependency-confusion/analyzer.js';

describe('Batch 18 privacy boundaries', () => {
  it('withholds private candidate names unless explicitly authorized and never sends them offline', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-privacy-'));
    try {
      await writeFile(
        path.join(root, 'package.json'),
        JSON.stringify({
          dependencies: { '@internal/private': 'workspace:*' }
        })
      );
      const lookup = vi.fn(async () => true);
      const analyzer = new DependencyConfusionAnalyzer(lookup);
      const defaultResult = await analyzer.analyze({ root });
      expect(lookup).not.toHaveBeenCalled();
      expect(defaultResult.coverage).toMatchObject({ scanned: 0, skipped: 1 });
      const offlineResult = await analyzer.analyze({
        root,
        options: { offline: true, allowPrivateNameLookup: true }
      });
      expect(lookup).not.toHaveBeenCalled();
      expect(offlineResult.coverage).toMatchObject({ scanned: 0, skipped: 1 });
      const authorizedResult = await analyzer.analyze({
        root,
        options: { allowPrivateNameLookup: true }
      });
      expect(lookup).toHaveBeenCalledTimes(1);
      expect(authorizedResult.findings).toHaveLength(1);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
