import { test } from 'node:test';
import { createVerifiedDraft } from '../scripts/release-draft.mjs';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  mkdtemp,
  writeFile,
  rm,
  symlink,
  readFile,
  access
} from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import {
  verifyReleaseArtifacts,
  expectedAssetNames,
  writeVerifiedReleaseManifest
} from '../scripts/verify-release-artifacts.mjs';

const identity = {
  version: '3.2.1',
  source: 'a'.repeat(40),
  tree: 'b'.repeat(40)
};
const sha = (value) => createHash('sha256').update(value).digest('hex');

async function fixture(fn) {
  const dir = await mkdtemp(path.join(os.tmpdir(), 'toolip-release-assets-'));
  try {
    const assets = [];
    for (const name of expectedAssetNames(identity.version)) {
      const bytes = Buffer.from('synthetic artifact: ' + name);
      await writeFile(path.join(dir, name), bytes);
      assets.push({ name, bytes: bytes.length, sha256: sha(bytes) });
    }
    const manifest = {
      schema: 'toolip.dev/release-assets/v1',
      ...identity,
      assets
    };
    const writeManifest = async () => {
      const bytes = Buffer.from(JSON.stringify(manifest));
      await writeFile(path.join(dir, 'release-manifest.json'), bytes);
      return sha(bytes);
    };
    await fn({ dir, manifest, writeManifest });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}

test('verifies exact expected distribution set and immutable identity', async () => {
  await fixture(async ({ dir, writeManifest }) => {
    const digest = await writeManifest();
    const verified = await verifyReleaseArtifacts(dir, identity, digest);
    assert.equal(
      verified.assets.length,
      expectedAssetNames(identity.version).length
    );
  });
});
test('rejects an altered manifest even if its contents are internally consistent', async () => {
  await fixture(async ({ dir, manifest, writeManifest }) => {
    const digest = await writeManifest();
    manifest.source = 'c'.repeat(40);
    await writeManifest();
    await assert.rejects(verifyReleaseArtifacts(dir, identity, digest));
  });
});
test('rejects tampered, absent, or unexpected assets', async () => {
  await fixture(async ({ dir, manifest, writeManifest }) => {
    const digest = await writeManifest();
    const first = path.join(dir, manifest.assets[0].name);
    await writeFile(first, 'tampered');
    await assert.rejects(verifyReleaseArtifacts(dir, identity, digest));
    await rm(first);
    await assert.rejects(verifyReleaseArtifacts(dir, identity, digest));
  });
  await fixture(async ({ dir, writeManifest }) => {
    await writeFile(path.join(dir, 'unexpected.zip'), 'unexpected');
    await assert.rejects(
      verifyReleaseArtifacts(dir, identity, await writeManifest())
    );
  });
});
test('rejects duplicate names, wrong source, wrong tree and unsafe filenames', async () => {
  for (const mutate of [
    (m) => {
      m.assets[1] = m.assets[0];
    },
    (m) => {
      m.source = 'c'.repeat(40);
    },
    (m) => {
      m.tree = 'd'.repeat(40);
    },
    (m) => {
      m.assets[0].name = '../escape';
    }
  ]) {
    await fixture(async ({ dir, manifest, writeManifest }) => {
      mutate(manifest);
      await assert.rejects(
        verifyReleaseArtifacts(dir, identity, await writeManifest())
      );
    });
  }
});
test(
  'rejects symlinked assets',
  { skip: process.platform === 'win32' },
  async () => {
    await fixture(async ({ dir, manifest, writeManifest }) => {
      const digest = await writeManifest();
      const file = path.join(dir, manifest.assets[0].name);
      await rm(file);
      await symlink(path.join(dir, manifest.assets[1].name), file);
      await assert.rejects(verifyReleaseArtifacts(dir, identity, digest));
    });
  }
);

test(
  'rejects a FIFO asset without waiting for a writer',
  { skip: process.platform === 'win32', timeout: 5000 },
  async () => {
    await fixture(async ({ dir, manifest, writeManifest }) => {
      const digest = await writeManifest();
      const file = path.join(dir, manifest.assets[0].name);
      await rm(file);
      execFileSync('mkfifo', [file], { shell: false, timeout: 1000 });
      // A separate process is forcibly bounded even if a blocking open regresses.
      const runner = fileURLToPath(
        new URL('./fixtures/release-artifact-fifo.mjs', import.meta.url)
      );
      execFileSync(process.execPath, [runner, dir, digest], {
        shell: false,
        timeout: 3000,
        killSignal: 'SIGKILL'
      });
    });
  }
);

test('failed manifest creation leaves no rejected manifest and preserves an existing one', async () => {
  await fixture(async ({ dir, manifest }) => {
    const unexpected = path.join(dir, 'unexpected.zip');
    const target = path.join(dir, 'release-manifest.json');
    await writeFile(unexpected, 'unexpected');
    await assert.rejects(
      writeVerifiedReleaseManifest(dir, identity, manifest.assets)
    );
    await assert.rejects(access(target), { code: 'ENOENT' });
    await rm(unexpected);
    await writeVerifiedReleaseManifest(dir, identity, manifest.assets);
    const existing = await readFile(target);
    await assert.rejects(
      writeVerifiedReleaseManifest(dir, identity, manifest.assets),
      { code: 'EEXIST' }
    );
    assert.deepEqual(await readFile(target), existing);
  });
});

test(
  'Windows runner verifies the official Node.js signature without building or publishing',
  {
    skip: process.platform !== 'win32' || process.env.GITHUB_ACTIONS !== 'true',
    timeout: 180_000
  },
  () => {
    const builder = fileURLToPath(
      new URL('../scripts/build-release-platform.mjs', import.meta.url)
    );
    const output = execFileSync(
      process.execPath,
      [builder, '--verify-upstream-only'],
      {
        encoding: 'utf8',
        shell: false,
        windowsHide: true,
        timeout: 150_000
      }
    );
    assert.match(output, /Verified official Node.js checksum signature/);
  }
);

const expected = {
  tag_name: 'v3.2.1',
  target_commitish: 'a'.repeat(40),
  name: 'Toolip v3.2.1',
  body: 'notes\n'
};
const draft = {
  ...expected,
  id: 42,
  draft: true,
  prerelease: false,
  assets: []
};
const pause = async () => {};

test('recovers from a creation failure with no draft and retries', async () => {
  let state = [];
  let attempts = 0;
  const result = await createVerifiedDraft({
    expected,
    find: async () => state,
    create: async () => {
      if (++attempts === 1) throw new Error('HTTP 500');
      state = [draft];
    },
    pause
  });
  assert.equal(result.id, 42);
  assert.equal(attempts, 2);
});

test('recovers a draft created before the response was lost without duplicating it', async () => {
  let state = [];
  let attempts = 0;
  const result = await createVerifiedDraft({
    expected,
    find: async () => state,
    create: async () => {
      attempts++;
      state = [draft];
      throw new Error('HTTP 500');
    },
    pause
  });
  assert.equal(result.id, 42);
  assert.equal(attempts, 1);
});

test('rejects mismatched, duplicate or pre-existing releases', async () => {
  for (const bad of [
    [{ ...draft, target_commitish: 'b'.repeat(40) }],
    [{ ...draft, draft: false }],
    [{ ...draft, assets: [{ id: 1 }] }],
    [draft, draft]
  ]) {
    let state = [];
    await assert.rejects(
      createVerifiedDraft({
        expected,
        find: async () => state,
        create: async () => {
          state = bad;
        },
        pause
      })
    );
  }
  await assert.rejects(
    createVerifiedDraft({
      expected,
      find: async () => [draft],
      create: async () => assert.fail('must not create'),
      pause
    })
  );
});

test('bounds repeated failures and does not create again after acknowledged success', async () => {
  for (const fail of [true, false]) {
    let attempts = 0;
    await assert.rejects(
      createVerifiedDraft({
        expected,
        find: async () => [],
        create: async () => {
          attempts++;
          if (fail) throw new Error('HTTP 500');
        },
        pause
      })
    );
    assert.equal(attempts, fail ? 3 : 1);
  }
});
