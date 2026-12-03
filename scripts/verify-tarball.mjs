import {
  access,
  mkdir,
  mkdtemp,
  readFile,
  rm,
  writeFile
} from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import crossSpawn from 'cross-spawn';
import os from 'node:os';
import path from 'node:path';

// On Windows, npm and installed npm binaries are .cmd shims. Native
// execFileSync cannot launch them; cross-spawn resolves and escapes shims
// without enabling a general-purpose shell for arbitrary arguments.
function runExecutable(command, args, options) {
  const result = crossSpawn.sync(command, args, options);
  if (result.error) throw result.error;
  if (result.status !== 0) {
    const diagnostic = String(result.stderr ?? '').slice(-4000);
    throw new Error(
      `Packed artifact command failed (${result.status ?? result.signal}): ${command}\n${diagnostic}`
    );
  }
  return result.stdout;
}

const tarball = process.argv[2];

if (!tarball) {
  throw new Error('Usage: node scripts/verify-tarball.mjs <tarball>');
}

const root = process.cwd();
const manifest = JSON.parse(
  await readFile(path.join(root, 'package.json'), 'utf8')
);

const listing = execFileSync('tar', ['-tf', tarball], {
  cwd: root,
  encoding: 'utf8'
})
  .split('\n')
  .filter(Boolean);

const requiredFiles = [
  'package/package.json',
  'package/README.md',
  'package/LICENSE',
  'package/dist/src/index.js',
  'package/dist/src/commands/npm-attestation.js',
  'package/dist/src/core/npm-package-attestation.js',
  // Worker entry for isolated analyzers (deadline-enforced AST analysis).
  'package/dist/src/application/analyzer-worker.js'
];

for (const requiredFile of requiredFiles) {
  if (!listing.includes(requiredFile)) {
    throw new Error(
      `Release blocked: ${requiredFile} is missing from ${tarball}.`
    );
  }
}

const prefix = await mkdtemp(path.join(os.tmpdir(), 'toolip-packed-install-'));

try {
  // Use the npm CLI beside the trusted Node executable on native Windows.
  // Git Bash can expose an extensionless shell shim that native spawn cannot use.
  const npmCli = path.join(
    path.dirname(process.execPath),
    'node_modules',
    'npm',
    'bin',
    'npm-cli.js'
  );
  const installArgs = [
    'install',
    '--global',
    '--ignore-scripts',
    '--prefix',
    prefix,
    path.resolve(root, tarball)
  ];
  if (process.platform === 'win32') {
    await access(npmCli);
    execFileSync(process.execPath, [npmCli, ...installArgs], {
      cwd: root,
      stdio: 'pipe'
    });
  } else {
    execFileSync('npm', installArgs, { cwd: root, stdio: 'pipe' });
  }

  const binary =
    process.platform === 'win32'
      ? path.join(prefix, 'toolip.cmd')
      : path.join(prefix, 'bin', 'toolip');

  const version = runExecutable(binary, ['--version'], {
    cwd: root,
    encoding: 'utf8'
  }).trim();

  if (version !== manifest.version) {
    throw new Error(
      `Packed CLI version ${version} does not match package version ${manifest.version}.`
    );
  }

  runExecutable(binary, ['self-test'], {
    cwd: root,
    stdio: 'pipe'
  });

  runExecutable(binary, ['--help'], {
    cwd: root,
    stdio: 'pipe'
  });
  runExecutable(binary, ['npm-attestation', '--help'], {
    cwd: root,
    stdio: 'pipe'
  });
  runExecutable(binary, ['npm-attestation', 'verify', '--help'], {
    cwd: root,
    stdio: 'pipe'
  });

  // The AST analyzer runs in a worker thread; prove the packed artifact can
  // start it and reports a complete analysis (issue #34, #35).
  const fixture = path.join(prefix, 'ast-fixture');
  await mkdir(fixture, { recursive: true });
  await writeFile(
    path.join(fixture, 'package.json'),
    JSON.stringify({ name: 'fixture', version: '1.0.0' })
  );
  await writeFile(path.join(fixture, 'ok.ts'), 'export const value = 1;\n');
  const astOutput = JSON.parse(
    runExecutable(binary, ['ast-scan', '--path', fixture, '--json'], {
      cwd: root,
      encoding: 'utf8'
    })
  );
  if (
    astOutput.analysis?.state !== 'complete' ||
    astOutput.analysis?.scanned !== 1
  ) {
    throw new Error(
      `Packed ast-scan did not complete in its worker: ${JSON.stringify(astOutput.analysis)}`
    );
  }

  // Run MCP from the installed package on every platform. The Windows
  // stdio transport launches Node directly instead of spawning a .cmd shim.
  {
    const { Client } =
      await import('@modelcontextprotocol/sdk/client/index.js');
    const { StdioClientTransport } =
      await import('@modelcontextprotocol/sdk/client/stdio.js');
    const client = new Client({ name: 'toolip-pack-smoke', version: '0.0.0' });
    try {
      await client.connect(
        new StdioClientTransport({
          command: process.platform === 'win32' ? process.execPath : binary,
          args: [
            ...(process.platform === 'win32'
              ? [
                  path.join(
                    prefix,
                    'node_modules',
                    'toolip',
                    'dist',
                    'src',
                    'index.js'
                  )
                ]
              : []),
            'mcp',
            '--allow-root',
            prefix
          ],
          stderr: 'pipe'
        })
      );
      const { tools } = await client.listTools();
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
