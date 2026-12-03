import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  scanText,
  workflowRunCommands
} from '../../scripts/stage-a-gate.mjs';

const workflowPath = '.github/workflows/stage-a.yml';
const workflow = readFileSync(workflowPath, 'utf8');

function npmCoverageReasons(source: string, sourcePath = workflowPath) {
  const reasons: string[] = [];
  scanText(sourcePath, source, reasons);
  return reasons.filter((reason) =>
    reason.startsWith('unverified-npm-resolution:')
  );
}

describe('protected Stage A npm configuration coverage', () => {
  it('recognizes both exact scripts-disabled temporary configuration steps', () => {
    expect(npmCoverageReasons(workflow)).toEqual([]);
    expect(
      workflowRunCommands(workflow, workflowPath).filter(
        (command) => command.verifiedProtectedNpmInstall
      )
    ).toHaveLength(2);
  });

  it('does not trust the same commands in a different workflow', () => {
    expect(npmCoverageReasons(workflow, '.github/workflows/other.yml')).not.toEqual([]);
  });

  it.each([
    ['npm_config_registry: https://registry.npmjs.org/', 'npm_config_registry: https://invalid.example/'],
    ['npm ci --ignore-scripts --no-audit', 'npm ci --no-audit'],
    [': > "$RUNNER_TEMP/toolip-empty-global.npmrc"', ': >> "$RUNNER_TEMP/toolip-empty-global.npmrc"'],
    ['shell: bash', 'shell: sh'],
    ['CI: \'true\'', 'CI: \'true\'\n          PATH: /tmp'],
    ['npm ci --ignore-scripts --no-audit', 'npm ci --ignore-scripts --no-audit --registry=https://invalid.example/']
  ])('rejects a modified protected install (%s)', (before, after) => {
    expect(workflow).toContain(before);
    expect(npmCoverageReasons(workflow.replace(before, after))).not.toEqual([]);
  });
});
