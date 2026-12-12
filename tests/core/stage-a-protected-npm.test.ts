import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  isDigestOnlyStageAUpdate,
  isVersionOnlyJetBrainsReleaseInput,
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
    expect(
      npmCoverageReasons(workflow, '.github/workflows/other.yml')
    ).not.toEqual([]);
  });

  it.each([
    [
      'npm_config_registry: https://registry.npmjs.org/',
      'npm_config_registry: https://invalid.example/'
    ],
    ['npm ci --ignore-scripts --no-audit', 'npm ci --no-audit'],
    [
      ': > "$RUNNER_TEMP/toolip-empty-global.npmrc"',
      ': >> "$RUNNER_TEMP/toolip-empty-global.npmrc"'
    ],
    ['shell: bash', 'shell: sh'],
    ["CI: 'true'", "CI: 'true'\n          PATH: /tmp"],
    [
      'npm ci --ignore-scripts --no-audit',
      'npm ci --ignore-scripts --no-audit --registry=https://invalid.example/'
    ]
  ])('rejects a modified protected install (%s)', (before, after) => {
    expect(workflow).toContain(before);
    expect(npmCoverageReasons(workflow.replace(before, after))).not.toEqual([]);
  });
  it('recognizes a private temporary npm global config in the release check', () => {
    const releaseCheck = readFileSync('scripts/release-check.sh', 'utf8');
    expect(
      npmCoverageReasons(releaseCheck, 'scripts/release-check.sh')
    ).toEqual([]);
    const duplicateConfig = releaseCheck.replace(
      '--globalconfig="$EMPTY_GLOBAL_CONFIG"',
      '--globalconfig=/dev/null'
    );
    expect(
      npmCoverageReasons(duplicateConfig, 'scripts/release-check.sh')
    ).not.toEqual([]);
  });

  it('trusts the scanner Git fixture harness only at the exact reviewed blob', () => {
    const sourcePath = 'tests/core/stage-a-gate.test.ts';
    const source = readFileSync(sourcePath, 'utf8');
    const reasons: string[] = [];
    scanText(sourcePath, source, reasons);
    expect(reasons).not.toContain(
      'unresolved-child-process-execution:' + sourcePath
    );

    const tampered =
      source +
      [
        "import { execFileSync } from 'node:child_process';",
        "execFileSync('echo', ['untrusted']);"
      ].join('\n');
    const tamperedReasons: string[] = [];
    scanText(sourcePath, tampered, tamperedReasons);
    expect(tamperedReasons).toContain(
      'unresolved-child-process-execution:' + sourcePath
    );
  });

  it('trusts only the exact reviewed packed-tarball verifier profile', () => {
    const sourcePath = 'scripts/verify-tarball.mjs';
    const source = readFileSync(sourcePath, 'utf8');
    const reasons: string[] = [];
    scanText(sourcePath, source, reasons);
    expect(reasons).not.toContain(
      'unresolved-child-process-execution:' + sourcePath
    );

    const tampered = source.replace('timeout: 180_000,', 'timeout: 181_000,');
    expect(tampered).not.toBe(source);
    const tamperedReasons: string[] = [];
    scanText(sourcePath, tampered, tamperedReasons);
    expect(tamperedReasons).toContain(
      'unresolved-child-process-execution:' + sourcePath
    );
  });
});

describe('exact reviewed release and regression process boundaries', () => {
  it.each([
    'scripts/build-release-platform.mjs',
    'scripts/build-runtime-bundle.mjs',
    'scripts/soak-analysis.ts',
    'tests/regressions/node-floor-script.test.ts',
    'tests/regressions/release-isolation.test.ts',
    'tests/regressions/runtime-guard-e2e.test.ts',
    'tests/release-artifacts.test.mjs'
  ])('requires the exact reviewed executable bytes for %s', (sourcePath) => {
    const source = readFileSync(sourcePath, 'utf8');
    const reason = 'unresolved-child-process-execution:' + sourcePath;
    const exact: string[] = [];
    scanText(sourcePath, source, exact);
    expect(exact).not.toContain(reason);
    const altered: string[] = [];
    scanText(sourcePath, source + '\n// changed reviewed bytes\n', altered);
    expect(altered).toContain(reason);
  });
});

describe('JetBrains release metadata identity', () => {
  const oldManifest = JSON.stringify({ name: 'toolip', version: '2.2.1' });
  const newManifest = JSON.stringify({ name: 'toolip', version: '3.2.1' });
  const before = 'plugins { java }\nversion = "2.2.1"\n';
  const after = 'plugins { java }\nversion = "3.2.1"\n';

  it('accepts only the exact root-version update without a dependency change', () => {
    expect(
      isVersionOnlyJetBrainsReleaseInput(
        before,
        after,
        oldManifest,
        newManifest
      )
    ).toBe(true);
  });

  it.each([
    after + 'repositories { mavenLocal() }\n',
    after + 'version = "3.2.1"\n',
    after.replace('plugins { java }', 'plugins { id("other") }'),
    after.replace('3.2.1', '3.2.2'),
    ''
  ])('rejects a changed or ambiguous build input', (input) => {
    expect(
      isVersionOnlyJetBrainsReleaseInput(
        before,
        input,
        oldManifest,
        newManifest
      )
    ).toBe(false);
  });
});

describe('reviewed manual release workflow identities', () => {
  it.each(['github-release.yml', 'publish.yml'])(
    'models the exact reviewed %s but rejects changed commands',
    (file) => {
      const sourcePath = '.github/workflows/' + file;
      const source = readFileSync(sourcePath, 'utf8');
      const reasons: string[] = [];
      expect(scanText(sourcePath, source, reasons)).toEqual([]);
      expect(reasons).not.toContain('unverified-npm-resolution:' + sourcePath);
      const changed: string[] = [];
      scanText(
        sourcePath,
        source.replace('npm ci --ignore-scripts', 'npm install'),
        changed
      );
      expect(changed).toContain('unverified-npm-resolution:' + sourcePath);
      const copied: string[] = [];
      scanText('.github/workflows/copied.yml', source, copied);
      expect(copied).toContain(
        'unverified-npm-resolution:.github/workflows/copied.yml'
      );
    }
  );
});

describe('protected scanner digest-only transition', () => {
  const original = readFileSync('.github/workflows/stage-a.yml', 'utf8');
  const next = 'f'.repeat(64);
  const updated = original.replace(
    /(TOOLIP_STAGE_A_SHA256: )[a-f0-9]{64}/gu,
    '$1' + next
  );

  it('recognizes only three exact verified digest replacements', () => {
    expect(isDigestOnlyStageAUpdate(original, updated, next)).toBe(true);
  });

  it.each([
    updated.replace('contents: read', 'contents: write'),
    updated.replace('check-latest: false', 'check-latest: true'),
    updated.replace(next, 'e'.repeat(64)),
    updated + '\n# changed workflow'
  ])('rejects unreviewed workflow changes and mismatched pins', (candidate) => {
    expect(isDigestOnlyStageAUpdate(original, candidate, next)).toBe(false);
  });

  it('rejects a pin that differs from the independently computed identity', () => {
    expect(isDigestOnlyStageAUpdate(original, updated, 'e'.repeat(64))).toBe(
      false
    );
  });
});
