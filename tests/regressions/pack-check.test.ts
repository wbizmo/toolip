import { spawnSync } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync
} from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';

describe('package dry-run verification', () => {
  it('runs verification outside npm dry-run mode and creates a real fixture lockfile', () => {
    const root = mkdtempSync(path.join(os.tmpdir(), 'toolip-pack-check-'));
    try {
      const manifest = JSON.parse(readFileSync('package.json', 'utf8')) as {
        scripts: { 'pack:check': string };
      };
      mkdirSync(path.join(root, 'fixture-cli'));
      writeFileSync(
        path.join(root, 'fixture-cli/package.json'),
        JSON.stringify({ name: 'fixture-cli', version: '1.0.0' })
      );
      writeFileSync(
        path.join(root, 'package.json'),
        JSON.stringify({
          name: 'toolip-pack-regression-fixture',
          version: '1.0.0',
          private: true,
          devDependencies: { 'fixture-cli': 'file:./fixture-cli' },
          scripts: {
            verify:
              'npm install --package-lock-only --ignore-scripts --offline --no-audit --no-fund && npm ci --ignore-scripts --offline --no-audit --no-fund',
            prepack: 'npm run verify',
            'pack:check': manifest.scripts['pack:check']
          }
        })
      );
      const npmCli =
        process.env.npm_execpath ??
        (process.platform === 'win32'
          ? path.join(
              path.dirname(process.execPath),
              'node_modules/npm/bin/npm-cli.js'
            )
          : undefined);
      const command = npmCli ? process.execPath : 'npm';
      const args = npmCli
        ? [npmCli, 'run', 'pack:check']
        : ['run', 'pack:check'];
      const result = spawnSync(command, args, {
        cwd: root,
        encoding: 'utf8',
        timeout: 30_000
      });
      expect(result.error).toBeUndefined();
      expect(result.status, result.stderr).toBe(0);
      expect(existsSync(path.join(root, 'package-lock.json'))).toBe(true);
      expect(existsSync(path.join(root, 'node_modules/fixture-cli'))).toBe(true);
      expect(
        existsSync(path.join(root, 'toolip-pack-regression-fixture-1.0.0.tgz'))
      ).toBe(false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }, 40_000);
});
