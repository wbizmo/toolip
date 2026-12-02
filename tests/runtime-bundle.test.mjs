import assert from 'node:assert/strict';
import {
  mkdtempSync,
  mkdirSync,
  writeFileSync,
  rmSync,
  readFileSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { createHash } from 'node:crypto';
import { createRuntimeBundle } from '../scripts/build-runtime-bundle.mjs';

test('rejects wrong runtime hash before creating a bundle', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'toolip-runtime-test-'));
  try {
    const runtime = path.join(root, 'runtime');
    writeFileSync(runtime, 'not a verified runtime');
    await assert.rejects(
      createRuntimeBundle({
        root,
        runtime,
        expectedSha256: '0'.repeat(64),
        output: path.join(root, 'output')
      }),
      /runtime digest/i
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
test('rejects symlinked or non-file runtime inputs', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'toolip-runtime-test-'));
  try {
    const runtime = path.join(root, 'runtime');
    mkdirSync(runtime);
    await assert.rejects(
      createRuntimeBundle({
        root,
        runtime,
        expectedSha256: '0'.repeat(64),
        output: path.join(root, 'output')
      }),
      /regular/i
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
test('rejects unsafe output path or preexisting destination', async () => {
  const root = mkdtempSync(path.join(tmpdir(), 'toolip-runtime-test-'));
  try {
    const runtime = path.join(root, 'runtime');
    writeFileSync(runtime, 'fixture');
    const digest = createHash('sha256')
      .update(readFileSync(runtime))
      .digest('hex');
    await assert.rejects(
      createRuntimeBundle({
        root,
        runtime,
        expectedSha256: digest,
        output: root
      }),
      /output|destination/i
    );
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});
