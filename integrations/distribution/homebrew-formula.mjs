import { writeFileSync, createReadStream } from 'node:fs';
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const platforms = ['darwin-x64', 'darwin-arm64', 'linux-x64', 'linux-arm64'];
const versionPattern = /^[0-9]+\.[0-9]+\.[0-9]+$/u;
const shaPattern = /^[a-f0-9]{64}$/u;
export function renderFormula(version, assets) {
  if (
    !versionPattern.test(version) ||
    !Array.isArray(assets) ||
    assets.length !== 4
  )
    throw new Error('Expected exact stable version and four platform assets');
  const digests = new Map();
  for (const item of assets) {
    if (
      !platforms.includes(item.platform) ||
      !shaPattern.test(item.sha256) ||
      /^0+$/u.test(item.sha256) ||
      digests.has(item.platform)
    )
      throw new Error('Invalid platform asset');
    digests.set(item.platform, item.sha256);
  }
  if (new Set(digests.values()).size !== 4)
    throw new Error('Platform artifacts must be distinct');
  const block = (platform, indent) => {
    const s = ' '.repeat(indent);
    return (
      s +
      'url "https://github.com/wbizmo/toolip/releases/download/v' +
      version +
      '/toolip-' +
      version +
      '-' +
      platform +
      '.tar.gz"\n' +
      s +
      'sha256 "' +
      digests.get(platform) +
      '"'
    );
  };
  return [
    'class Toolip < Formula',
    '  desc "Local developer security and dependency scanner"',
    '  homepage "https://github.com/wbizmo/toolip"',
    '  version "' + version + '"',
    '  license "PolyForm-Noncommercial-1.0.0"',
    '  on_macos do',
    '    on_intel do',
    block('darwin-x64', 6),
    '    end',
    '    on_arm do',
    block('darwin-arm64', 6),
    '    end',
    '  end',
    '  on_linux do',
    '    on_intel do',
    block('linux-x64', 6),
    '    end',
    '    on_arm do',
    block('linux-arm64', 6),
    '    end',
    '  end',
    '  def install',
    '    libexec.install Dir["*"]',
    '    (bin/"toolip").write_env_script libexec/"toolip", NODE_OPTIONS: "", NODE_PATH: ""',
    '  end',
    '  test do',
    '    assert_match version.to_s, shell_output("#{bin}/toolip --version")',
    '    system bin/"toolip", "self-test"',
    '  end',
    'end',
    ''
  ].join('\n');
}

async function hash(file) {
  const h = createHash('sha256');
  for await (const chunk of createReadStream(file)) h.update(chunk);
  return h.digest('hex');
}
async function main() {
  const [version, releaseCommit, signerWorkflow, output] =
    process.argv.slice(2);
  if (
    !versionPattern.test(version ?? '') ||
    !/^[a-f0-9]{40}$/u.test(releaseCommit ?? '') ||
    !/^wbizmo\/toolip\/\.github\/workflows\/[a-z0-9._-]+\.ya?ml$/u.test(
      signerWorkflow ?? ''
    ) ||
    !output
  )
    throw new Error(
      'Usage: homebrew-formula VERSION APPROVED_COMMIT TRUSTED_SIGNER_WORKFLOW OUTPUT'
    );
  const release = JSON.parse(
    execFileSync(
      'gh',
      ['api', 'repos/wbizmo/toolip/releases/tags/v' + version],
      { encoding: 'utf8', maxBuffer: 1024 * 1024 }
    )
  );
  if (
    release.draft ||
    release.prerelease ||
    release.tag_name !== 'v' + version ||
    release.immutable !== true
  )
    throw new Error('Expected immutable published stable release');
  const tag = JSON.parse(
    execFileSync('gh', ['api', 'repos/wbizmo/toolip/commits/v' + version], {
      encoding: 'utf8',
      maxBuffer: 1024 * 1024
    })
  );
  if (tag.sha !== releaseCommit) throw new Error('Release commit mismatch');
  const assets = [];
  for (const platform of platforms) {
    const name = 'toolip-' + version + '-' + platform + '.tar.gz';
    const asset = release.assets.find(
      (a) => a.name === name && a.state === 'uploaded'
    );
    if (!asset || !/^sha256:[a-f0-9]{64}$/u.test(asset.digest ?? ''))
      throw new Error('Missing released digest: ' + name);
    const file = path.resolve(name);
    const sha256 = await hash(file);
    if (asset.digest !== 'sha256:' + sha256)
      throw new Error('Asset digest mismatch: ' + name);
    execFileSync(
      'gh',
      [
        'attestation',
        'verify',
        file,
        '--repo',
        'wbizmo/toolip',
        '--signer-workflow',
        signerWorkflow,
        '--source-digest',
        releaseCommit,
        '--deny-self-hosted-runners'
      ],
      { stdio: 'inherit', timeout: 120000 }
    );
    assets.push({ platform, sha256 });
  }
  writeFileSync(output, renderFormula(version, assets), { flag: 'wx' });
}
if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  main().catch((error) => {
    console.error(error.message);
    process.exitCode = 1;
  });
