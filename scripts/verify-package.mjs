import { access, chmod, mkdtemp, readFile, rm, stat } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

const root = process.cwd();
const manifestPath = path.join(root, 'package.json');
const cliPath = path.join(root, 'dist', 'src', 'index.js');

const manifest = JSON.parse(await readFile(manifestPath, 'utf8'));

if (manifest.name !== 'toolip') {
  throw new Error(
    `Expected package name "toolip", received "${manifest.name}".`
  );
}

await access(cliPath);

const cliSource = await readFile(cliPath, 'utf8');

if (!cliSource.startsWith('#!/usr/bin/env node')) {
  throw new Error('Built CLI is missing the required Node.js shebang.');
}

if (process.platform !== 'win32') {
  const fileStat = await stat(cliPath);

  if ((fileStat.mode & 0o111) === 0) {
    await chmod(cliPath, 0o755);
  }
}

const privateHome = await mkdtemp(
  path.join(os.tmpdir(), 'toolip-package-verify-')
);
const env = {
  PATH: process.env.PATH ?? '',
  HOME: privateHome,
  USERPROFILE: privateHome,
  ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
  ...(process.env.WINDIR ? { WINDIR: process.env.WINDIR } : {}),
  ...(process.env.TEMP ? { TEMP: process.env.TEMP } : {}),
  ...(process.env.TMP ? { TMP: process.env.TMP } : {})
};
const runCli = (args) =>
  execFileSync(process.execPath, [cliPath, ...args], {
    cwd: root,
    env,
    encoding: 'utf8',
    timeout: 30_000,
    maxBuffer: 8 * 1024 * 1024,
    stdio: 'pipe',
    windowsHide: true
  });

try {
  const cliVersion = runCli(['--version']).trim();

  if (cliVersion !== manifest.version) {
    throw new Error(
      `CLI version ${cliVersion} does not match package version ${manifest.version}.`
    );
  }

  runCli(['self-test']);
  runCli(['--help']);

  console.log(
    `Built package verification passed for toolip@${manifest.version}.`
  );
} finally {
  await rm(privateHome, { recursive: true, force: true });
}
