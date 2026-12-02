import { generateKeyPairSync } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { signReportEvidence } from '../../src/core/report-signature.js';
import {
  createStatusBadge,
  renderStatusBadge
} from '../../src/core/status-badge.js';
import type { ToolipReport } from '../../src/core/report.js';

const keys = generateKeyPairSync('ed25519');
const privateKeyPem = keys.privateKey
  .export({ format: 'pem', type: 'pkcs8' })
  .toString();
const publicKeyPem = keys.publicKey
  .export({ format: 'pem', type: 'spki' })
  .toString();
const issuedAt = '2026-12-02T10:00:00.000Z';
const expected = {
  publicKeyPem,
  trustedKeyId: 'badge-key',
  expectedProjectId: 'example/project',
  expectedScannerArtifactSha256: 'a'.repeat(64),
  expectedSourceTreeSha256: 'b'.repeat(64),
  expectedCommit: 'c'.repeat(40),
  expectedPolicySha256: 'd'.repeat(64),
  now: Date.parse(issuedAt) + 60000,
  maxAgeMs: 3600000
};
const base: ToolipReport = {
  tool: 'toolip',
  version: '2.2.1',
  command: 'policy check',
  generatedAt: issuedAt,
  root: '/private/source',
  summary: {
    totalFindings: 0,
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0
  },
  findings: [],
  analysis: {
    state: 'complete',
    reasons: [],
    coverage: {
      state: 'complete',
      eligible: 1,
      scanned: 1,
      skipped: 0,
      failed: 0
    }
  },
  policyEvidence: {
    schema: 'toolip.dev/policy-evidence/v1',
    decision: 'pass',
    policySha256: 'd'.repeat(64),
    scope: 'captured-project',
    organizationTrusted: true,
    ruleSets: ['all'],
    suppressed: 0
  }
};
function signed(report: ToolipReport = base) {
  return signReportEvidence(report, {
    privateKeyPem,
    keyId: 'badge-key',
    projectId: 'example/project',
    issuedAt,
    scannerArtifactSha256: 'a'.repeat(64),
    subject: { gitRevision: 'c'.repeat(40), sourceTreeDigest: 'b'.repeat(64) }
  });
}
describe('offline trusted scan status badges', () => {
  it('reports a scoped policy pass only for matching signed evidence', () => {
    const badge = createStatusBadge(signed(), expected);
    expect(badge.state).toBe('policy-passing');
    expect(badge.commit).toBe(expected.expectedCommit);
    expect(renderStatusBadge(badge)).toContain('policy passing (scoped)');
    expect(renderStatusBadge(badge)).not.toContain('/private/source');
  });
  it('never marks unsigned, altered or wrong subject evidence as passing', () => {
    for (const report of [
      base,
      { ...signed(), summary: { ...base.summary, high: 1 } }
    ])
      expect(createStatusBadge(report, expected).state).not.toBe(
        'policy-passing'
      );
    for (const change of [
      { expectedCommit: 'e'.repeat(40) },
      { expectedPolicySha256: 'e'.repeat(64) },
      { expectedSourceTreeSha256: 'e'.repeat(64) },
      { expectedScannerArtifactSha256: 'e'.repeat(64) }
    ])
      expect(
        createStatusBadge(signed(), { ...expected, ...change }).state
      ).toBe('unverified');
  });
  it('marks expired signatures stale', () => {
    expect(
      createStatusBadge(signed(), {
        ...expected,
        now: expected.now + expected.maxAgeMs
      }).state
    ).toBe('stale');
  });
  it('rejects partial scans, omissions, unsigned authority and reviewed exceptions as passes', () => {
    const reports: ToolipReport[] = [
      { ...base, analysis: { state: 'partial', reasons: ['partial'] } },
      {
        ...base,
        analysis: {
          ...(base.analysis ??
            (() => {
              throw new Error('Missing analysis fixture');
            })()),
          coverage: {
            state: 'complete',
            eligible: 2,
            scanned: 1,
            skipped: 1,
            failed: 0
          }
        }
      },
      {
        ...base,
        policyEvidence: {
          ...(base.policyEvidence ??
            (() => {
              throw new Error('Missing policy fixture');
            })()),
          suppressed: 1
        }
      },
      {
        ...base,
        policyEvidence: {
          ...(base.policyEvidence ??
            (() => {
              throw new Error('Missing policy fixture');
            })()),
          organizationTrusted: false
        }
      },
      {
        ...base,
        policyEvidence: {
          ...(base.policyEvidence ??
            (() => {
              throw new Error('Missing policy fixture');
            })()),
          ruleSets: ['secrets']
        }
      }
    ];
    for (const report of reports)
      expect(createStatusBadge(signed(report), expected).state).not.toBe(
        'policy-passing'
      );
  });
  it('distinguishes findings from incomplete and failed evidence', () => {
    expect(
      createStatusBadge(
        signed({
          ...base,
          policyEvidence: {
            ...(base.policyEvidence ??
              (() => {
                throw new Error('Missing policy fixture');
              })()),
            decision: 'fail'
          }
        }),
        expected
      ).state
    ).toBe('findings');
    expect(
      createStatusBadge(
        signed({
          ...base,
          policyEvidence: {
            ...(base.policyEvidence ??
              (() => {
                throw new Error('Missing policy fixture');
              })()),
            decision: 'incomplete'
          }
        }),
        expected
      ).state
    ).toBe('incomplete');
    expect(
      createStatusBadge(
        signed({
          ...base,
          policyEvidence: {
            ...(base.policyEvidence ??
              (() => {
                throw new Error('Missing policy fixture');
              })()),
            decision: 'error'
          }
        }),
        expected
      ).state
    ).toBe('failed');
  });
  it('never interpolates untrusted SVG or secret evidence', () => {
    const report = signed({ ...base, root: '<script>private</script>' });
    const badge = createStatusBadge(report, expected);
    expect(renderStatusBadge(badge)).not.toMatch(/<script>|private|href=/u);
  });
});
