import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { runSecurityDoctor } from '../src/core/security-doctor.js';

describe('maintenance credential file coverage (#30)', () => {
  it.each(['.npmrc', '.pypirc', '.netrc', 'settings.toml', 'settings.ini', 'config.properties', 'deploy.sh', 'main.go', 'app.py', 'app.php', 'secrets.tfvars'])('examines %s', async name => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-credential-'));
    try {
      const value = 'ghp_' + '9876543210'.repeat(4);
      await writeFile(path.join(root, name), value);
      const result = await runSecurityDoctor(root);
      expect(result.findings.some(f => f.location?.file === name && f.category === 'secrets')).toBe(true);
      expect(JSON.stringify(result.findings)).not.toContain(value);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
  it('recognizes non-prefixed registry credentials, but not environment placeholders', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-credential-'));
    try {
      const credential = 'synthetic-' + 'z'.repeat(24);
      await writeFile(path.join(root, '.npmrc'), '//registry.npmjs.org/:_authToken=' + credential + '\n//registry.example/:_authToken=${NPM_TOKEN}\n');
      const result = await runSecurityDoctor(root);
      const matches = result.findings.filter(f => f.ruleId === 'TOOLIP-SECRET-NPM-AUTH');
      expect(matches).toHaveLength(1);
      expect(JSON.stringify(matches)).not.toContain(credential);
    } finally { await rm(root, { recursive: true, force: true }); }
  });
});
