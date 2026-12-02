import { readFile, mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { Command } from 'commander';
import { registerSelfTestCommand } from '../src/commands/self-test.js';
import path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { TOOLIP_AUTHOR, TOOLIP_VERSION } from '../src/config/version.js';
import { ToolipError } from '../src/errors/toolip-error.js';

describe('version config', () => {
  it('uses package.json as its source of truth', async () => {
    const raw = await readFile(
      path.join(process.cwd(), 'package.json'),
      'utf8'
    );

    const manifest = JSON.parse(raw) as {
      version: string;
    };

    expect(TOOLIP_VERSION).toBe(manifest.version);
    expect(TOOLIP_AUTHOR.name).toBe('Ashibuogwu Williams');
    expect(TOOLIP_AUTHOR.handle).toBe('wbizmo');
  });
});

describe('ToolipError', () => {
  it('stores code and exit code', () => {
    const error = new ToolipError('Broken', {
      code: 'BROKEN',
      exitCode: 2
    });

    expect(error.message).toBe('Broken');
    expect(error.code).toBe('BROKEN');
    expect(error.exitCode).toBe(2);
  });
});

describe('installed CLI self-test', () => {
  it('checks its own package identity without requiring a project manifest in cwd', async () => {
    const directory = await mkdtemp(path.join(tmpdir(), 'toolip-self-test-'));
    const cwd = process.cwd();
    const exitCode = process.exitCode;
    const log = vi.spyOn(console, 'log').mockImplementation(() => {});
    try {
      process.chdir(directory);
      process.exitCode = 0;
      const program = new Command();
      registerSelfTestCommand(program);
      await program.parseAsync(['self-test'], { from: 'user' });
      expect(process.exitCode).toBe(0);
      expect(log.mock.calls.flat().join(' ')).toContain('Toolip is healthy.');
    } finally {
      process.chdir(cwd);
      process.exitCode = exitCode;
      log.mockRestore();
      await rm(directory, { recursive: true, force: true });
    }
  });
});
