import assert from 'node:assert/strict';
import { verifyReleaseArtifacts } from '../../scripts/verify-release-artifacts.mjs';

const [directory, digest] = process.argv.slice(2);
await assert.rejects(
  verifyReleaseArtifacts(directory, {
    version: '3.2.1',
    source: 'a'.repeat(40),
    tree: 'b'.repeat(40)
  }, digest),
  /Unsafe/
);
