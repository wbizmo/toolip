import {
  mkdir,
  mkdtemp,
  open,
  readdir,
  realpath,
  rm,
  stat,
  writeFile
} from 'node:fs/promises';
import { constants } from 'node:fs';
import { gunzipSync } from 'node:zlib';
import { entries } from 'tar';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';

const tarball = process.argv[2];

if (!tarball) {
  throw new Error('Usage: node scripts/verify-tarball.mjs <tarball>');
}

const root = process.cwd();
const maxArchiveBytes = 64 * 1024 * 1024;
const maxExpandedBytes = 128 * 1024 * 1024;
const maxPackedFiles = 10_000;

// Read from an opened handle, with a hard byte limit. No symlink traversal
// at the final component, and reject size/identity changes during the read.
async function boundedBytes(file, maximum) {
  const handle = await open(
    file,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)
  );
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size > maximum)
      throw new Error('Packed verification file exceeds its budget');
    const bytes = Buffer.alloc(before.size + 1);
    let offset = 0;
    while (offset < bytes.length) {
      const { bytesRead } = await handle.read(
        bytes,
        offset,
        bytes.length - offset,
        offset
      );
      if (!bytesRead) break;
      offset += bytesRead;
    }
    const after = await handle.stat();
    if (
      offset !== before.size ||
      before.size !== after.size ||
      before.mtimeMs !== after.mtimeMs ||
      before.ctimeMs !== after.ctimeMs
    )
      throw new Error('Packed verification input changed during read');
    return bytes.subarray(0, offset);
  } finally {
    await handle.close();
  }
}

const manifest = JSON.parse(
  (await boundedBytes(path.join(root, 'package.json'), 1024 * 1024)).toString(
    'utf8'
  )
);
if (
  manifest.name !== 'toolip' ||
  typeof manifest.version !== 'string' ||
  manifest.bin?.toolip !== 'dist/src/index.js'
)
  throw new Error('Unexpected source package identity');
const archive = await boundedBytes(
  path.resolve(root, tarball),
  maxArchiveBytes
);
const expanded = gunzipSync(archive, { maxOutputLength: maxExpandedBytes });
const canonicalRoot = await realpath(root);
const listing = new Set();
const caseFolded = new Set();
for await (const entry of entries(expanded, {
  strict: true,
  platform: 'posix',
  maxMetaEntrySize: 64 * 1024
})) {
  const name = entry.path;
  if (
    !name.startsWith('package/') ||
    name.length > 512 ||
    name.includes('\\') ||
    name.includes(':') ||
    [...name].some(
      (character) =>
        character.charCodeAt(0) < 32 || character.charCodeAt(0) === 127
    ) ||
    name.split('/').some((part) => !part || part === '.' || part === '..')
  )
    throw new Error('Unsafe packed path');
  if (
    entry.type !== 'File' ||
    entry.linkpath ||
    !Number.isSafeInteger(entry.size) ||
    entry.size < 0 ||
    entry.size > maxArchiveBytes
  )
    throw new Error('Unsupported packed entry');
  const folded = name.toLowerCase();
  if (listing.has(name) || caseFolded.has(folded))
    throw new Error('Duplicate packed path');
  if (listing.size >= maxPackedFiles)
    throw new Error('Packed file count exceeds budget');
  const relative = name.slice('package/'.length);
  if (
    ![
      'package.json',
      'README.md',
      'LICENSE',
      'LICENSE.md',
      'LICENSE-MIT',
      'COMMERCIAL-LICENSING.md'
    ].includes(relative) &&
    !relative.startsWith('dist/src/')
  )
    throw new Error('Unexpected packed path');
  const source = path.resolve(canonicalRoot, relative);
  const actual = await realpath(source);
  if (actual !== source) throw new Error('Packed source path is not canonical');
  const expected = await boundedBytes(source, maxArchiveBytes);
  const received = Buffer.from(await entry.bytes());
  if (!received.equals(expected))
    throw new Error(
      `Packed file content differs from the built source: ${name}`
    );
  listing.add(name);
  caseFolded.add(folded);
}

const requiredFiles = [
  'package/package.json',
  'package/README.md',
  'package/LICENSE',
  'package/LICENSE.md',
  'package/LICENSE-MIT',
  'package/COMMERCIAL-LICENSING.md',
  'package/dist/src/index.js',
  'package/dist/src/commands/npm-attestation.js',
  'package/dist/src/core/npm-package-attestation.js',
  // Worker entry for isolated analyzers (deadline-enforced AST analysis).
  'package/dist/src/application/analyzer-worker.js'
];

for (const requiredFile of requiredFiles) {
  if (!listing.has(requiredFile)) {
    throw new Error(
      `Release blocked: ${requiredFile} is missing from ${tarball}.`
    );
  }
}

// Verify completeness as well as integrity: an archive cannot omit a built
// module just because none of the smoke commands happens to import it.
const directories = ['dist/src'];
let visited = 0;
while (directories.length) {
  const directory = directories.pop();
  const children = await readdir(path.join(canonicalRoot, directory), {
    withFileTypes: true
  });
  for (const child of children) {
    if (++visited > maxPackedFiles * 2)
      throw new Error('Built file inventory exceeds budget');
    const relative = path.posix.join(directory, child.name);
    if (child.isDirectory()) directories.push(relative);
    else if (!child.isFile() || !listing.has(`package/${relative}`))
      throw new Error(`Missing or unsupported built file: ${relative}`);
  }
}
const prefix = await mkdtemp(path.join(os.tmpdir(), 'toolip-packed-install-'));

try {
  // Copy the verified bytes into the private install directory so a
  // replacement of the original tarball cannot change the install input.
  const packedPath = path.join(prefix, 'candidate.tgz');
  await writeFile(packedPath, archive, { flag: 'wx', mode: 0o600 });
  const emptyUser = path.join(prefix, 'user.npmrc');
  const emptyGlobal = path.join(prefix, 'global.npmrc');
  await writeFile(emptyUser, '', { flag: 'wx', mode: 0o600 });
  await writeFile(emptyGlobal, '', { flag: 'wx', mode: 0o600 });
  const node = await realpath(process.execPath);
  const nodeRoot = path.dirname(node);
  const npmCli = path.resolve(
    nodeRoot,
    process.platform === 'win32'
      ? 'node_modules/npm/bin/npm-cli.js'
      : '../lib/node_modules/npm/bin/npm-cli.js'
  );
  if ((await realpath(npmCli)) !== npmCli || !(await stat(npmCli)).isFile())
    throw new Error('Official Node runtime npm CLI not found');
  const env = {
    PATH: nodeRoot,
    HOME: prefix,
    USERPROFILE: prefix,
    ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
    ...(process.env.WINDIR ? { WINDIR: process.env.WINDIR } : {}),
    ...(process.env.TEMP ? { TEMP: process.env.TEMP } : {}),
    ...(process.env.TMP ? { TMP: process.env.TMP } : {})
  };
  execFileSync(
    node,
    [
      npmCli,
      'install',
      '--ignore-scripts',
      '--no-audit',
      '--no-fund',
      '--no-package-lock',
      '--no-save',
      '--registry=https://registry.npmjs.org/',
      '--userconfig',
      emptyUser,
      '--globalconfig',
      emptyGlobal,
      '--cache',
      path.join(prefix, 'npm-cache'),
      packedPath
    ],
    {
      cwd: prefix,
      env,
      timeout: 180_000,
      maxBuffer: 8 * 1024 * 1024,
      stdio: 'pipe'
    }
  );
  const binary = path.join(
    prefix,
    'node_modules',
    'toolip',
    'dist',
    'src',
    'index.js'
  );
  if ((await realpath(binary)) !== binary)
    throw new Error('Installed CLI entry is not canonical');
  const cli = (args) =>
    execFileSync(node, [binary, ...args], {
      cwd: prefix,
      env,
      encoding: 'utf8',
      timeout: 30_000,
      maxBuffer: 8 * 1024 * 1024,
      stdio: 'pipe'
    });
  const version = cli(['--version']).trim();

  if (version !== manifest.version) {
    throw new Error(
      `Packed CLI version ${version} does not match package version ${manifest.version}.`
    );
  }

  cli(['self-test']);
  cli(['--help']);
  cli(['npm-attestation', '--help']);
  cli(['npm-attestation', 'verify', '--help']);

  // The AST analyzer runs in a worker thread; prove the packed artifact can
  // start it and reports a complete analysis (issue #34, #35).
  const fixture = path.join(prefix, 'ast-fixture');
  await mkdir(fixture, { recursive: true });
  await writeFile(
    path.join(fixture, 'package.json'),
    JSON.stringify({ name: 'fixture', version: '1.0.0' })
  );
  await writeFile(path.join(fixture, 'ok.ts'), 'export const value = 1;\n');
  const astOutput = JSON.parse(cli(['ast-scan', '--path', fixture, '--json']));
  if (
    astOutput.analysis?.state !== 'complete' ||
    astOutput.analysis?.scanned !== 1
  ) {
    throw new Error(
      `Packed ast-scan did not complete in its worker: ${JSON.stringify(astOutput.analysis)}`
    );
  }

  // Use the verified Node entry directly, including on Windows.
  {
    const { Client } =
      await import('@modelcontextprotocol/sdk/client/index.js');
    const { StdioClientTransport } =
      await import('@modelcontextprotocol/sdk/client/stdio.js');
    const client = new Client({ name: 'toolip-pack-smoke', version: '0.0.0' });
    try {
      await client.connect(
        new StdioClientTransport({
          command: node,
          args: [binary, 'mcp', '--allow-root', prefix],
          env,
          cwd: prefix,
          stderr: 'pipe'
        }),
        { timeout: 30_000 }
      );
      const { tools } = await client.listTools(undefined, { timeout: 30_000 });
      const names = tools.map((tool) => tool.name).sort();
      if (
        names.join(',') !==
        'toolip_diff,toolip_doctor,toolip_policy_check,toolip_sbom'
      ) {
        throw new Error(`Unexpected packed MCP tools: ${names.join(', ')}`);
      }
    } finally {
      await client.close();
    }
  }

  console.log(
    `Packed artifact verification passed for toolip@${manifest.version}.`
  );
} finally {
  await rm(prefix, {
    recursive: true,
    force: true
  });
}
