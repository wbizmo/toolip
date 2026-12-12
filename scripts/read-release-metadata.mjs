import { constants } from 'node:fs';
import { open } from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

export async function readAttestationScannerDigest(file) {
  const handle = await open(
    file,
    constants.O_RDONLY |
      (constants.O_NOFOLLOW ?? 0) |
      (constants.O_NONBLOCK ?? 0)
  );
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size > 64 * 1024)
      throw new Error('Invalid attestation summary file');
    const bytes = Buffer.alloc(before.size + 1);
    const { bytesRead } = await handle.read(bytes, 0, bytes.length, 0);
    const after = await handle.stat();
    if (
      bytesRead !== before.size ||
      before.size !== after.size ||
      before.mtimeMs !== after.mtimeMs ||
      before.ctimeMs !== after.ctimeMs
    )
      throw new Error('Attestation summary changed during read');
    const { scannerArtifactSha256 } = JSON.parse(
      bytes.subarray(0, bytesRead).toString('utf8')
    );
    if (
      typeof scannerArtifactSha256 !== 'string' ||
      scannerArtifactSha256.length !== 64 ||
      !/^[a-f0-9]{64}$/u.test(scannerArtifactSha256)
    )
      throw new Error('Invalid scanner artifact digest');
    return scannerArtifactSha256;
  } finally {
    await handle.close();
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  const [command, file, ...extra] = process.argv.slice(2);
  if (command === 'runtime' && !file && extra.length === 0) {
    if (process.versions.node !== '24.24.0')
      throw new Error('Unexpected release runtime');
  } else if (command === 'scanner-digest' && file && extra.length === 0) {
    console.log(await readAttestationScannerDigest(file));
  } else {
    throw new Error('Unexpected release metadata command');
  }
}
