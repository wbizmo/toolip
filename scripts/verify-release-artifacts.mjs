import { constants } from 'node:fs';
import {
  lstat,
  open,
  readdir,
  link,
  mkdtemp,
  rm,
  writeFile
} from 'node:fs/promises';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const sha256Pattern = /^[a-f0-9]{64}$/u;
const gitPattern = /^[a-f0-9]{40}$/u;
const manifestName = 'release-manifest.json';
const maxManifestBytes = 64 * 1024;
const maxAssetBytes = 2 * 1024 * 1024 * 1024;

export function expectedAssetNames(version) {
  if (!/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/u.test(version))
    throw new Error('Invalid release version.');
  return [
    `toolip-${version}.tgz`,
    ...['darwin-x64', 'darwin-arm64', 'linux-x64', 'linux-arm64'].map(
      (platform) => `toolip-${version}-${platform}.tar.gz`
    ),
    `toolip-${version}-win32-x64.zip`,
    `toolip-${version}.cdx.json`,
    `toolip-${version}.spdx.json`
  ];
}

async function openRegular(file, maxBytes) {
  // Open first; all validation and content reads bind to this descriptor.
  // Nonblocking open prevents FIFO substitution from hanging the verifier.
  const handle = await open(
    file,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0)
  );
  try {
    const actual = await handle.stat();
    if (!actual.isFile() || actual.size > maxBytes)
      throw new Error('Unsafe or oversized release file.');
    await assertStable(handle, actual, file);
    return { handle, actual };
  } catch (error) {
    await handle.close();
    throw error;
  }
}

async function assertStable(handle, actual, file) {
  const after = await handle.stat();
  const entry = await lstat(file);
  if (
    !entry.isFile() ||
    entry.isSymbolicLink() ||
    after.dev !== actual.dev ||
    after.ino !== actual.ino ||
    after.size !== actual.size ||
    after.mtimeMs !== actual.mtimeMs ||
    after.ctimeMs !== actual.ctimeMs ||
    entry.dev !== actual.dev ||
    entry.ino !== actual.ino ||
    entry.size !== actual.size ||
    entry.mtimeMs !== actual.mtimeMs ||
    entry.ctimeMs !== actual.ctimeMs
  )
    throw new Error('Release file changed while verifying.');
}

async function verifyManifestAssets(root, identity, manifest, expectManifest) {
  const { version, source, tree } = identity;
  const expected = expectedAssetNames(version);
  if (
    manifest?.schema !== 'toolip.dev/release-assets/v1' ||
    manifest.version !== version ||
    manifest.source !== source ||
    manifest.tree !== tree ||
    !Array.isArray(manifest.assets) ||
    manifest.assets.length !== expected.length
  )
    throw new Error('Release manifest identity or asset count mismatch.');
  const pending = new Set(expected);
  for (const asset of manifest.assets) {
    if (
      !asset ||
      !pending.delete(asset.name) ||
      !sha256Pattern.test(asset.sha256) ||
      !Number.isSafeInteger(asset.bytes) ||
      asset.bytes <= 0 ||
      asset.bytes > maxAssetBytes
    )
      throw new Error('Invalid release asset record.');
  }
  const entries = await readdir(root);
  const names = new Set(expected);
  const entriesToVerify = expectManifest
    ? entries
    : entries.filter((entry) => entry !== manifestName);
  if (expectManifest) names.add(manifestName);
  if (
    entriesToVerify.length !== names.size ||
    entriesToVerify.some((entry) => !names.has(entry))
  )
    throw new Error('Missing or unexpected release files.');
  for (const asset of manifest.assets) {
    const assetPath = path.join(root, asset.name);
    const { handle: assetHandle, actual: stat } = await openRegular(
      assetPath,
      maxAssetBytes
    );
    try {
      if (stat.size !== asset.bytes)
        throw new Error('Release asset size mismatch.');
      const hash = createHash('sha256');
      let count = 0;
      for await (const chunk of assetHandle.createReadStream({
        autoClose: false,
        start: 0,
        end: asset.bytes - 1
      })) {
        count += chunk.length;
        hash.update(chunk);
      }
      if (count !== asset.bytes || hash.digest('hex') !== asset.sha256)
        throw new Error('Release asset digest mismatch.');
      await assertStable(assetHandle, stat, assetPath);
    } finally {
      await assetHandle.close();
    }
  }
}

/** Verify the asset set before creating the manifest, then publish exclusively. */
export async function writeVerifiedReleaseManifest(
  directory,
  identity,
  assets
) {
  const root = path.resolve(directory);
  if (!(await lstat(root)).isDirectory())
    throw new Error('Unsafe release directory.');
  const manifest = {
    schema: 'toolip.dev/release-assets/v1',
    ...identity,
    assets
  };
  if (!gitPattern.test(identity.source) || !gitPattern.test(identity.tree))
    throw new Error('Authenticated release identity required.');
  await verifyManifestAssets(root, identity, manifest, false);
  const payload = JSON.stringify(manifest, null, 2) + '\n';
  const digest = createHash('sha256').update(payload).digest('hex');
  // Keep staging outside the verified asset set and on the same filesystem.
  // The hard link is exclusive: an existing manifest is never overwritten.
  const staging = await mkdtemp(
    path.join(path.dirname(root), '.toolip-manifest-')
  );
  try {
    const temp = path.join(staging, manifestName);
    await writeFile(temp, payload, { flag: 'wx', mode: 0o600 });
    await link(temp, path.join(root, manifestName));
  } finally {
    await rm(staging, { recursive: true, force: true });
  }
  return digest;
}

export async function verifyReleaseArtifacts(
  directory,
  identity,
  expectedManifestSha256
) {
  const { version, source, tree } = identity;
  expectedAssetNames(version);
  if (
    !gitPattern.test(source) ||
    !gitPattern.test(tree) ||
    !sha256Pattern.test(expectedManifestSha256)
  )
    throw new Error(
      'Authenticated release identity and manifest digest required.'
    );
  const root = path.resolve(directory);
  if (!(await lstat(root)).isDirectory())
    throw new Error('Unsafe release directory.');
  const file = path.join(root, manifestName);
  const { handle, actual } = await openRegular(file, maxManifestBytes);
  let manifest;
  try {
    const bytes = Buffer.alloc(actual.size);
    const { bytesRead } = await handle.read(bytes, 0, bytes.length, 0);
    if (
      bytesRead !== actual.size ||
      createHash('sha256').update(bytes).digest('hex') !==
        expectedManifestSha256
    )
      throw new Error('Release manifest digest mismatch.');
    await assertStable(handle, actual, file);
    manifest = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    );
  } finally {
    await handle.close();
  }
  await verifyManifestAssets(root, identity, manifest, true);
  return manifest;
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  const [directory, version, source, tree, digest, ...extra] =
    process.argv.slice(2);
  if (!directory || !version || !source || !tree || !digest || extra.length)
    throw new Error(
      'Usage: verify-release-artifacts.mjs DIR VERSION SOURCE TREE MANIFEST_SHA256'
    );
  const result = await verifyReleaseArtifacts(
    directory,
    { version, source, tree },
    digest
  );
  console.log(
    `Verified ${result.assets.length} exact release asset digests for ${version}.`
  );
}
