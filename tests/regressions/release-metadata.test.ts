import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { readAttestationScannerDigest } from '../../scripts/read-release-metadata.mjs';

describe('release attestation summary', () => {
  it.each([
    { scannerArtifactSha256: 'a'.repeat(64) },
    { scannerArtifactSha256: 'not-a-digest' },
    { scannerArtifactSha256: 'a'.repeat(64) + '\n' },
    {}
  ])('accepts only an exact digest', async (summary) => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-summary-'));
    try {
      const file = path.join(root, 'summary.json');
      await writeFile(file, JSON.stringify(summary));
      if (summary.scannerArtifactSha256 === 'a'.repeat(64)) {
        await expect(readAttestationScannerDigest(file)).resolves.toBe(
          'a'.repeat(64)
        );
      } else {
        await expect(readAttestationScannerDigest(file)).rejects.toThrow();
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
