import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import {
  mkdir,
  mkdtemp,
  copyFile,
  rm,
  readFile,
  stat,
  realpath
} from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import { createRuntimeBundle } from './build-runtime-bundle.mjs';

const runtimeVersion = '24.24.0';
const platforms = new Set([
  'linux-x64',
  'linux-arm64',
  'darwin-x64',
  'darwin-arm64',
  'win32-x64'
]);
const platform = process.platform + '-' + process.arch;
const verifyOnly =
  process.argv.length === 3 && process.argv[2] === '--verify-upstream-only';
if (process.argv.length !== 2 && !verifyOnly)
  throw new Error('Unexpected release builder argument.');
if (
  !platforms.has(platform) ||
  (!verifyOnly && process.versions.node !== runtimeVersion)
)
  throw new Error(
    'Expected a supported native builder and exact patched Node.js runtime.'
  );
const pkg = JSON.parse(await readFile('package.json', 'utf8'));
if (!/^\d+\.\d+\.\d+$/u.test(pkg.version)) throw new Error('Invalid version');
const out = path.resolve('release-assets');
if (!verifyOnly) await mkdir(out, { recursive: true });
const work = await mkdtemp(path.join(os.tmpdir(), 'toolip-release-runtime-'));
const command = (file, args, gpgPath = 'gpg') => {
  if (!['git', 'curl', 'gpg', 'tar'].includes(file))
    throw new Error('Unexpected release builder executable');
  execFileSync(file === 'gpg' ? gpgPath : file, args, {
    stdio: 'inherit',
    timeout: verifyOnly ? 60_000 : 300_000,
    shell: false,
    windowsHide: true
  });
};
async function resolveGpg(win) {
  if (!win) return { executable: 'gpg', argumentPath: (file) => file };
  const programFiles = process.env.ProgramFiles ?? 'C:\\Program Files';
  const programFilesX86 =
    process.env['ProgramFiles(x86)'] ?? 'C:\\Program Files (x86)';
  const candidates = [
    {
      executable: path.join(programFilesX86, 'GnuPG', 'bin', 'gpg.exe'),
      msys: false
    },
    {
      executable: path.join(programFiles, 'GnuPG', 'bin', 'gpg.exe'),
      msys: false
    },
    {
      executable: path.join(programFiles, 'Git', 'usr', 'bin', 'gpg.exe'),
      msys: true
    }
  ];
  for (const candidate of candidates) {
    const executable = await realpath(candidate.executable).catch(
      () => undefined
    );
    if (
      !executable ||
      path.win32.normalize(executable).toLowerCase() !==
        path.win32.normalize(candidate.executable).toLowerCase()
    )
      continue;
    if (!(await stat(executable)).isFile()) continue;
    return {
      executable,
      argumentPath: (file) => {
        if (!candidate.msys) return file;
        const match = /^([a-z]):[\\\\/](.*)$/iu.exec(file);
        if (!match)
          throw new Error('Expected absolute Windows drive path for GnuPG');
        return (
          '/' + match[1].toLowerCase() + '/' + match[2].replaceAll('\\', '/')
        );
      }
    };
  }
  throw new Error(
    'GnuPG not found in trusted Windows installation directories'
  );
}

async function hash(file) {
  const h = createHash('sha256');
  for await (const chunk of createReadStream(file)) h.update(chunk);
  return h.digest('hex');
}
try {
  const win = process.platform === 'win32';
  const folder = 'node-v' + runtimeVersion + '-' + (win ? 'win-x64' : platform);
  const archive = folder + (win ? '.zip' : '.tar.xz');
  const keys = path.join(work, 'keys');
  command('git', [
    'clone',
    '--quiet',
    '--no-checkout',
    'https://github.com/nodejs/release-keys.git',
    keys
  ]);
  command('git', [
    '-C',
    keys,
    'checkout',
    '--quiet',
    '--detach',
    '55afc97b126f104b8d265b4501f0b945230a33f0'
  ]);
  const base = 'https://nodejs.org/dist/v' + runtimeVersion + '/';
  const downloads = ['SHASUMS256.txt', 'SHASUMS256.txt.sig'];
  if (!verifyOnly) downloads.push(archive);
  for (const name of downloads) {
    command('curl', [
      '--fail',
      '--silent',
      '--show-error',
      '--proto',
      '=https',
      '--max-time',
      verifyOnly ? '45' : '240',
      '--output',
      path.join(work, name),
      base + name
    ]);
  }
  const gpg = await resolveGpg(win);
  const gpgHome = path.join(work, 'gnupg');
  await mkdir(gpgHome, { mode: 0o700 });
  command('gpg', ['--version'], gpg.executable);
  command(
    'gpg',
    [
      '--batch',
      '--homedir',
      gpg.argumentPath(gpgHome),
      '--no-default-keyring',
      '--keyring',
      gpg.argumentPath(path.join(keys, 'gpg-only-active-keys', 'pubring.kbx')),
      '--verify',
      gpg.argumentPath(path.join(work, 'SHASUMS256.txt.sig')),
      gpg.argumentPath(path.join(work, 'SHASUMS256.txt'))
    ],
    gpg.executable
  );
  if (verifyOnly) {
    console.log('Verified official Node.js checksum signature.');
  } else {
    const matches = (await readFile(path.join(work, 'SHASUMS256.txt'), 'utf8'))
      .split(/\r?\n/u)
      .map((line) => /^([a-f0-9]{64}) {2}([^ ]+)$/u.exec(line))
      .filter((match) => match?.[2] === archive);
    if (
      matches.length !== 1 ||
      (await hash(path.join(work, archive))) !== matches[0][1]
    )
      throw new Error('Official runtime archive checksum mismatch');
    command('tar', ['-xf', path.join(work, archive), '-C', work]);
    const runtime = path.join(work, folder, win ? 'node.exe' : 'bin/node');
    if (!win)
      await copyFile(
        path.join(work, folder, 'LICENSE'),
        path.join(work, folder, 'bin', 'LICENSE')
      );
    const bundle = path.join(work, 'bundle');
    await createRuntimeBundle({
      root: process.cwd(),
      runtime,
      expectedSha256: await hash(runtime),
      output: bundle
    });
    const binary = path.join(bundle, 'runtime', win ? 'node.exe' : 'node');
    const cli = path.join(bundle, 'app', 'dist', 'src', 'index.js');
    for (const arg of ['self-test', '--version']) {
      execFileSync(binary, [cli, arg], {
        stdio: 'inherit',
        timeout: 30_000,
        shell: false,
        windowsHide: true
      });
    }
    const destination = path.join(
      out,
      'toolip-' + pkg.version + '-' + platform + (win ? '.zip' : '.tar.gz')
    );
    if (win) {
      command('tar', [
        '-a',
        '-cf',
        destination,
        '-C',
        bundle,
        'app',
        'runtime',
        'toolip.cmd',
        'manifest.json'
      ]);
    } else {
      // Use entry names without a leading ./, as required by the verified installer.
      command('tar', [
        '-czf',
        destination,
        '-C',
        bundle,
        'app',
        'runtime',
        'toolip',
        'manifest.json'
      ]);
    }
    if ((await stat(destination)).size <= 0)
      throw new Error('Empty release archive');
    console.log(
      'Verified upstream runtime and built ' + path.basename(destination)
    );
  }
} finally {
  await rm(work, { recursive: true, force: true });
}
