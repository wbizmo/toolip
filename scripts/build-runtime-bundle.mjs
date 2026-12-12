import { createHash } from 'node:crypto';
import { createReadStream } from 'node:fs';
import {
  lstat,
  realpath,
  mkdir,
  mkdtemp,
  readFile,
  writeFile,
  cp,
  copyFile,
  chmod,
  rename,
  rm,
  readdir
} from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import semver from 'semver';

async function sha256(file) {
  const hash = createHash('sha256');
  for await (const bytes of createReadStream(file)) hash.update(bytes);
  return hash.digest('hex');
}
async function requireAbsent(file) {
  try {
    await lstat(file);
  } catch (error) {
    if (error?.code === 'ENOENT') return;
    throw error;
  }
  throw new Error('Bundle output destination must not exist.');
}
async function manifestEntries(root, relative = '') {
  const entries = [];
  for (const item of (
    await readdir(path.join(root, relative), { withFileTypes: true })
  ).sort((a, b) => a.name.localeCompare(b.name, 'en'))) {
    const name = path.join(relative, item.name);
    if (item.isSymbolicLink())
      throw new Error('Unexpected symlink in runtime bundle.');
    if (item.isDirectory())
      entries.push(...(await manifestEntries(root, name)));
    else if (item.isFile())
      entries.push({
        path: name.split(path.sep).join('/'),
        sha256: await sha256(path.join(root, name))
      });
    else throw new Error('Unsupported bundle entry.');
  }
  return entries;
}

/** Package the original Node CLI with an independently authenticated, patched Node executable.
 * Run on a trusted builder for the target architecture. This is a portable runtime bundle,
 * not a single native executable. Do not use candidate artifacts for public release.
 */
export async function createRuntimeBundle({
  root,
  runtime,
  expectedSha256,
  output
}) {
  if (!/^[a-f0-9]{64}$/u.test(expectedSha256))
    throw new Error('Expected authenticated SHA-256 of runtime.');
  const input = path.resolve(runtime);
  const stat = await lstat(input);
  if (!stat.isFile() || stat.isSymbolicLink())
    throw new Error('Runtime must be a regular file, not a symlink.');
  const destination = path.resolve(output);
  await requireAbsent(destination);
  if ((await sha256(input)) !== expectedSha256)
    throw new Error('Runtime digest mismatch.');
  const source = await realpath(root);
  const pkg = JSON.parse(
    await readFile(path.join(source, 'package.json'), 'utf8')
  );
  if (pkg.name !== 'toolip' || !semver.valid(pkg.version))
    throw new Error('Unexpected Toolip package identity.');
  const parent = await realpath(path.dirname(destination));
  const finalPath = path.join(parent, path.basename(destination));
  const tmp = await mkdtemp(path.join(parent, '.toolip-runtime-'));
  try {
    const binary = process.platform === 'win32' ? 'node.exe' : 'node';
    const bin = path.join(tmp, 'runtime');
    const app = path.join(tmp, 'app');
    await mkdir(bin);
    await mkdir(app);
    const embedded = path.join(bin, binary);
    await copyFile(input, embedded);
    if ((await sha256(embedded)) !== expectedSha256)
      throw new Error('Runtime digest changed while copying.');
    if (process.platform !== 'win32') await chmod(embedded, 0o755);
    const node = await realpath(process.execPath);
    const nodeRoot = path.dirname(node);
    const npmCli = path.resolve(
      nodeRoot,
      process.platform === 'win32'
        ? 'node_modules/npm/bin/npm-cli.js'
        : '../lib/node_modules/npm/bin/npm-cli.js'
    );
    if ((await realpath(npmCli)) !== npmCli || !(await lstat(npmCli)).isFile())
      throw new Error('Official Node runtime npm CLI not found.');
    const privateHome = path.join(tmp, 'build-home');
    await mkdir(privateHome);
    const emptyUser = path.join(privateHome, 'user.npmrc');
    const emptyGlobal = path.join(privateHome, 'global.npmrc');
    await writeFile(emptyUser, '', { flag: 'wx', mode: 0o600 });
    await writeFile(emptyGlobal, '', { flag: 'wx', mode: 0o600 });
    const env = {
      PATH: nodeRoot,
      HOME: privateHome,
      USERPROFILE: privateHome,
      ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
      ...(process.env.WINDIR ? { WINDIR: process.env.WINDIR } : {}),
      TEMP: privateHome,
      TMP: privateHome
    };
    const version = execFileSync(
      embedded,
      [
        '-p',
        'JSON.stringify({node:process.versions.node,platform:process.platform,arch:process.arch})'
      ],
      {
        encoding: 'utf8',
        timeout: 10000,
        env,
        shell: false,
        windowsHide: true
      }
    ).trim();
    const identity = JSON.parse(version);
    if (
      identity.platform !== process.platform ||
      identity.arch !== process.arch ||
      !semver.satisfies(identity.node, pkg.engines.node)
    )
      throw new Error(
        'Bundled runtime platform or patched runtime version mismatch.'
      );
    for (const file of [
      'package.json',
      'package-lock.json',
      'README.md',
      'LICENSE',
      'COMMERCIAL-LICENSING.md'
    ])
      await copyFile(path.join(source, file), path.join(app, file));
    await mkdir(path.join(app, 'docs', 'legal'), { recursive: true });
    await copyFile(
      path.join(source, 'docs', 'legal', 'HISTORICAL-MIT.md'),
      path.join(app, 'docs', 'legal', 'HISTORICAL-MIT.md')
    );
    await cp(path.join(source, 'dist', 'src'), path.join(app, 'dist', 'src'), {
      recursive: true,
      dereference: false,
      errorOnExist: true
    });
    // Reproduce the runtime dependency graph in this isolated trusted build directory.
    // The builder itself must have a patched Node/npm and registry access.
    execFileSync(
      node,
      [
        npmCli,
        'ci',
        '--omit=dev',
        '--ignore-scripts',
        '--no-audit',
        '--no-fund',
        '--bin-links=false',
        '--registry=https://registry.npmjs.org/',
        '--userconfig',
        emptyUser,
        '--globalconfig',
        emptyGlobal,
        '--cache',
        path.join(privateHome, 'npm-cache')
      ],
      {
        cwd: app,
        stdio: 'inherit',
        timeout: 180000,
        env,
        shell: false,
        windowsHide: true
      }
    );
    const launch = process.platform === 'win32' ? 'toolip.cmd' : 'toolip';
    const sourceText =
      process.platform === 'win32'
        ? '@echo off\r\n"%~dp0runtime\\node.exe" "%~dp0app\\dist\\src\\index.js" %*\r\n'
        : '#!/bin/sh\nset -eu\nbase=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)\nexec "$base/runtime/node" "$base/app/dist/src/index.js" "$@"\n';
    await writeFile(path.join(tmp, launch), sourceText, {
      flag: 'wx',
      mode: 0o755
    });
    // Require an externally supplied official runtime license alongside the binary.
    const license = path.join(path.dirname(input), 'LICENSE');
    const licenseStat = await lstat(license);
    if (!licenseStat.isFile() || licenseStat.isSymbolicLink())
      throw new Error('Missing official runtime license.');
    await copyFile(license, path.join(bin, 'LICENSE'));
    const actual = execFileSync(
      embedded,
      [path.join(app, 'dist', 'src', 'index.js'), '--version'],
      { encoding: 'utf8', timeout: 15000, env, shell: false, windowsHide: true }
    ).trim();
    if (actual !== pkg.version) throw new Error('Bundle CLI version mismatch.');
    await rm(privateHome, { recursive: true, force: true });
    const entries = await manifestEntries(tmp);
    const manifest = {
      schema: 'toolip.dev/runtime-bundle/v1',
      version: pkg.version,
      runtime: identity,
      runtimeSha256: expectedSha256,
      files: entries
    };
    await writeFile(
      path.join(tmp, 'manifest.json'),
      JSON.stringify(manifest, null, 2) + '\n',
      { flag: 'wx' }
    );
    await requireAbsent(finalPath);
    await rename(tmp, finalPath);
    return manifest;
  } catch (error) {
    await rm(tmp, { recursive: true, force: true });
    throw error;
  }
}

if (
  process.argv[1] &&
  import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href
) {
  const [runtime, expectedSha256, output, ...extra] = process.argv.slice(2);
  if (!runtime || !expectedSha256 || !output || extra.length)
    throw new Error(
      'Usage: node scripts/build-runtime-bundle.mjs <verified-node-binary> <authenticated-sha256> <new-output-directory>'
    );
  const manifest = await createRuntimeBundle({
    root: process.cwd(),
    runtime,
    expectedSha256,
    output
  });
  console.log(
    'Created candidate Toolip ' + manifest.version + ' runtime bundle.'
  );
}
