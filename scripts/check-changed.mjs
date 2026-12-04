#!/usr/bin/env node
/**
 * Formatting gate for Git changes. Resolve only plain revisions, disable
 * external diff helpers, and check files with the locked Prettier API.
 * O(F * I + B) time for F changed paths, I ignore-rule input bytes, and B
 * source bytes (excluding formatter/parser complexity); O(F+largest file+I) space.
 */
import { execFileSync } from 'node:child_process';
import { constants } from 'node:fs';
import { open, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import * as prettier from 'prettier';

const FORMATTED = /\.(?:[cm]?[jt]sx?|json|ya?ml|md)$/u;
const HISTORICAL =
  /^(?:CHANGELOG\.md|RELEASE_NOTES_[^/]+\.md|package-lock\.json)$/u;
const MAX_FILE_BYTES = 8 * 1024 * 1024;
const OID = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;

function resolveRevision(revision) {
  if (
    !/^[A-Za-z0-9_][A-Za-z0-9._/@+-]{0,199}$/u.test(revision) ||
    revision.includes('..') ||
    revision.includes('//') ||
    revision.endsWith('/') ||
    revision.endsWith('.') ||
    revision.endsWith('.lock')
  ) {
    throw new Error('Invalid formatting comparison revision');
  }
  const operand = `${revision}^{commit}`;
  const oid = execFileSync(
    'git',
    ['rev-parse', '--verify', '--end-of-options', operand],
    {
      encoding: 'utf8',
      timeout: 10_000,
      maxBuffer: 1024
    }
  ).trim();
  if (!OID.test(oid)) throw new Error('Invalid resolved revision');
  return oid;
}

const base = resolveRevision(
  process.argv[2] ?? process.env.BASE_SHA ?? 'origin/main'
);
const head = resolveRevision(process.argv[3] ?? process.env.HEAD_SHA ?? 'HEAD');
const mergeBase = execFileSync('git', ['merge-base', '--', base, head], {
  encoding: 'utf8',
  timeout: 30_000,
  maxBuffer: 1024
}).trim();
if (!OID.test(mergeBase)) throw new Error('Invalid merge base');
const changed = execFileSync(
  'git',
  [
    'diff',
    '--name-only',
    '-z',
    '--diff-filter=ACMR',
    '--no-ext-diff',
    '--no-textconv',
    '--end-of-options',
    mergeBase,
    head,
    '--'
  ],
  {
    encoding: 'utf8',
    timeout: 30_000,
    maxBuffer: 16 * 1024 * 1024
  }
)
  .split('\0')
  .filter(Boolean)
  .filter((file) => FORMATTED.test(file) && !HISTORICAL.test(file));
const root = await realpath(process.cwd());
const config = JSON.parse(
  await readFile(path.join(root, '.prettierrc.json'), 'utf8')
);
// Only the repository's declarative formatting options are accepted. Never
// load a project-provided JavaScript config or an arbitrary plugin here.
const options = {
  singleQuote: config.singleQuote === true,
  trailingComma: ['none', 'es5', 'all'].includes(config.trailingComma)
    ? config.trailingComma
    : 'none',
  printWidth:
    Number.isInteger(config.printWidth) &&
    config.printWidth >= 40 &&
    config.printWidth <= 240
      ? config.printWidth
      : 80,
  proseWrap: ['always', 'never', 'preserve'].includes(config.proseWrap)
    ? config.proseWrap
    : 'preserve'
};
let failed = false;
let checked = 0;
for (const file of changed) {
  const candidate = path.resolve(root, file);
  const actual = await realpath(candidate).catch((error) => {
    if (error.code === 'ENOENT') return undefined;
    throw error;
  });
  if (!actual) continue;
  const relative = path.relative(root, actual);
  if (
    relative === '..' ||
    relative.startsWith(`..${path.sep}`) ||
    path.isAbsolute(relative)
  )
    throw new Error('Formatting path escapes repository');
  const info = await prettier.getFileInfo(actual, {
    ignorePath: [
      path.join(root, '.gitignore'),
      path.join(root, '.prettierignore')
    ],
    resolveConfig: false
  });
  if (info.ignored || !info.inferredParser) continue;
  const handle = await open(
    actual,
    constants.O_RDONLY | (constants.O_NOFOLLOW ?? 0)
  );
  let content;
  try {
    const before = await handle.stat();
    if (!before.isFile() || before.size > MAX_FILE_BYTES)
      throw new Error('Formatting file exceeds the supported boundary');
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
      before.ctimeMs !== after.ctimeMs ||
      (await realpath(candidate)) !== actual
    )
      throw new Error('Formatting input changed during inspection');
    content = new TextDecoder('utf-8', { fatal: true }).decode(
      bytes.subarray(0, offset)
    );
  } finally {
    await handle.close();
  }
  checked++;
  if (
    !(await prettier.check(content, {
      ...options,
      filepath: actual,
      parser: info.inferredParser
    }))
  ) {
    console.error('Formatting check failed:', JSON.stringify(file));
    failed = true;
  }
}
console.log(
  `Checked formatting of ${checked} changed file(s) against ${mergeBase.slice(0, 12)}.`
);
if (failed) process.exitCode = 1;
