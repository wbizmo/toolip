import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { writeFile, stat, readFile } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import {
  expectedAssetNames,
  verifyReleaseArtifacts
} from './verify-release-artifacts.mjs';

const dir = path.resolve('release-assets');
const { version } = JSON.parse(await readFile('package.json', 'utf8'));
const identity = {
  version,
  source: execFileSync('git', ['rev-parse', 'HEAD'], {
    encoding: 'utf8',
    timeout: 30_000,
    shell: false
  }).trim(),
  tree: execFileSync('git', ['rev-parse', 'HEAD^{tree}'], {
    encoding: 'utf8',
    timeout: 30_000,
    shell: false
  }).trim()
};
const assets = [];
for (const name of expectedAssetNames(version)) {
  const file = path.join(dir, name);
  const h = createHash('sha256');
  for await (const chunk of createReadStream(file)) h.update(chunk);
  assets.push({
    name,
    bytes: (await stat(file)).size,
    sha256: h.digest('hex')
  });
}
const payload =
  JSON.stringify(
    { schema: 'toolip.dev/release-assets/v1', ...identity, assets },
    null,
    2
  ) + '\n';
const digest = createHash('sha256').update(payload).digest('hex');
await writeFile(path.join(dir, 'release-manifest.json'), payload, {
  flag: 'wx'
});
await verifyReleaseArtifacts(dir, identity, digest);
console.log('Release manifest SHA-256: ' + digest);
