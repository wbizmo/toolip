import { readFile, mkdtemp, writeFile, rm } from 'node:fs/promises';
import { execFileSync } from 'node:child_process';
import os from 'node:os';
import path from 'node:path';
import { parseDocument } from 'yaml';
import { describe, expect, it } from 'vitest';

describe('GitHub Action integration contract', () => {
  it('preserves the full report and exports a separate location-aware upload with explicit omissions', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-github-sarif-'));
    try {
      const original = path.join(root, 'full.sarif');
      const output = path.join(root, 'upload.sarif');
      const report = {
        version: '2.1.0',
        runs: [
          {
            results: [
              {
                ruleId: 'LOCATED',
                locations: [
                  {
                    physicalLocation: { artifactLocation: { uri: 'src/a.ts' } }
                  }
                ]
              },
              { ruleId: 'LOCATIONLESS' }
            ],
            invocations: [
              { executionSuccessful: true },
              { executionSuccessful: false }
            ]
          }
        ]
      };
      await writeFile(original, JSON.stringify(report));
      const log = execFileSync(
        process.execPath,
        [path.resolve('scripts/prepare-github-sarif.mjs'), original, output],
        { encoding: 'utf8' }
      );
      expect(log).toContain('"omitted":1');
      expect(JSON.parse(await readFile(original, 'utf8'))).toEqual(report);
      const candidate = JSON.parse(await readFile(output, 'utf8'));
      expect(candidate.runs[0].results).toEqual([report.runs[0]?.results[0]]);
      expect(candidate.runs[0].invocations[1]).toMatchObject({
        executionSuccessful: false,
        properties: { githubLocationlessResultsOmitted: 1 }
      });
      expect(candidate.runs[0].invocations[0]).toMatchObject({
        executionSuccessful: true,
        properties: { githubLocationlessResultsOmitted: 1 }
      });
      expect(() =>
        execFileSync(
          process.execPath,
          [
            path.resolve('scripts/prepare-github-sarif.mjs'),
            original,
            original
          ],
          { stdio: 'pipe' }
        )
      ).toThrow();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('uses a pinned composite runtime and emits SARIF without project lifecycle execution', async () => {
    const text = await readFile(path.resolve('action.yml'), 'utf8');
    const document = parseDocument(text);
    expect(document.errors).toEqual([]);
    const action = document.toJS() as {
      inputs?: Record<string, { required?: boolean; default?: string }>;
      runs?: {
        using?: string;
        steps?: Array<{
          uses?: string;
          run?: string;
          if?: string;
          with?: Record<string, string>;
        }>;
      };
    };
    expect(action.runs?.using).toBe('composite');
    const setup = action.runs?.steps?.find((step) => step.uses);
    expect(setup?.uses).toMatch(/^actions\/setup-node@[a-f0-9]{40}$/u);
    const commands = action.runs?.steps
      ?.flatMap((step) => step.run ?? [])
      .join('\n');
    expect(commands).toContain('npm ci --ignore-scripts');
    expect(commands).toContain('npm audit signatures --ignore-scripts');
    expect(commands).toContain('policy check');
    expect(commands).toContain('--sarif');
    expect(commands).toContain('--organization-policy-public-key');
    expect(commands).toContain('--require-organization-policy');
    expect(action.inputs?.['organization-policy-file']?.default).toBe('');
    expect(action.inputs?.['organization-policy-key-id']?.default).toBe('');
    expect(action.inputs?.['organization-policy-issuer']?.default).toBe('');
    expect(commands).not.toMatch(
      /\b(?:npm|pnpm|yarn)\s+(?:install|ci)(?![^\n]*--ignore-scripts)/u
    );
    const upload = action.runs?.steps?.find((step) =>
      step.uses?.startsWith('github/codeql-action/upload-sarif@')
    );
    expect(upload?.uses).toMatch(
      /^github\/codeql-action\/upload-sarif@[a-f0-9]{40}$/u
    );
    expect(upload?.if).toContain("inputs.upload-sarif == 'true'");
    expect(upload?.if).toContain("github.event_name == 'pull_request_target'");
    expect(upload?.if).toContain('github.event.pull_request.head.repo.id > 0');
    expect(upload?.if).toContain('github.event.pull_request.base.repo.id > 0');
    expect(upload?.if).toContain(
      'github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id'
    );
    expect(upload?.if).toContain(
      "toJSON(github.event.pull_request.head.repo.fork) == 'false'"
    );
    expect(upload?.if).not.toContain(
      'github.event.pull_request.head.repo.fork == false'
    );
    expect(upload?.if).toContain(
      'contains(fromJSON(\'["push","schedule","workflow_dispatch","release"]\'), github.event_name)'
    );
    expect(upload?.if).not.toContain('!github.event.pull_request');
    expect(upload?.if).not.toContain("github.event_name != 'pull_request'");
    expect(upload?.with?.sarif_file).toBe(
      '$' + '{{ steps.github-sarif.outputs.path }}'
    );
    expect(commands).toContain('scripts/prepare-github-sarif.mjs');
    expect(upload?.if).toContain("steps.github-sarif.outcome == 'success'");
    expect(text).not.toContain('npm_config_globalconfig: /dev/null');

    const docs = await readFile(path.resolve('docs/GITHUB-ACTION.md'), 'utf8');
    expect(docs).toContain(
      'github.event.pull_request.head.repo.id == github.event.pull_request.base.repo.id'
    );
    expect(docs).toContain(
      'contains(fromJSON(\'["push","schedule","workflow_dispatch","release"]\'), github.event_name)'
    );
  });
});
