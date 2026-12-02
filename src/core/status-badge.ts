import type { ToolipReport } from './report.js';
import { verifyReportEvidence } from './report-signature.js';

type BadgeState =
  | 'policy-passing'
  | 'findings'
  | 'incomplete'
  | 'stale'
  | 'unverified'
  | 'failed';
type Badge = {
  schema: 'toolip.dev/status-badge/v1';
  state: BadgeState;
  scope?: 'captured-project';
  commit?: string;
  policySha256?: string;
  scannerArtifactSha256?: string;
  issuedAt?: string;
  expiresAt?: string;
};
type BadgeTrust = {
  publicKeyPem: string;
  trustedKeyId: string;
  expectedProjectId: string;
  expectedScannerArtifactSha256: string;
  expectedSourceTreeSha256: string;
  expectedCommit: string;
  expectedPolicySha256: string;
  now: number;
  maxAgeMs: number;
};
const digest = /^[a-f0-9]{64}$/u;
const commitPattern = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;

/** Evaluates a signed, independently pinned policy decision, never a raw scan count. */
export function createStatusBadge(
  report: ToolipReport,
  trust: BadgeTrust
): Badge {
  const result = (state: BadgeState, metadata: Partial<Badge> = {}): Badge => ({
    schema: 'toolip.dev/status-badge/v1',
    state,
    ...metadata
  });
  try {
    if (
      !commitPattern.test(trust.expectedCommit) ||
      !digest.test(trust.expectedPolicySha256) ||
      !digest.test(trust.expectedScannerArtifactSha256) ||
      !digest.test(trust.expectedSourceTreeSha256) ||
      !Number.isSafeInteger(trust.now) ||
      !Number.isSafeInteger(trust.maxAgeMs) ||
      trust.maxAgeMs < 0 ||
      trust.maxAgeMs > 90 * 86400000
    )
      return result('unverified');
    const verification = verifyReportEvidence(report, trust);
    if (verification.status === 'expired') return result('stale');
    if (verification.status !== 'verified') return result('unverified');
    const signed = report.evidenceSignature;
    const policy = report.policyEvidence;
    if (
      !signed ||
      !policy ||
      report.command !== 'policy check' ||
      signed.subject.gitRevision !== trust.expectedCommit ||
      policy.policySha256 !== trust.expectedPolicySha256 ||
      policy.schema !== 'toolip.dev/policy-evidence/v1' ||
      policy.scope !== 'captured-project' ||
      policy.organizationTrusted !== true ||
      signed.subject.rulePacks?.some((pack) => pack.trust !== 'signature')
    )
      return result('unverified');
    const issued = Date.parse(signed.issuedAt);
    if (
      !Number.isFinite(issued) ||
      issued > trust.now ||
      new Date(issued).toISOString() !== signed.issuedAt
    )
      return result('unverified');
    const metadata: Partial<Badge> = {
      scope: 'captured-project',
      commit: trust.expectedCommit,
      policySha256: trust.expectedPolicySha256,
      scannerArtifactSha256: trust.expectedScannerArtifactSha256,
      issuedAt: signed.issuedAt,
      expiresAt: new Date(issued + trust.maxAgeMs).toISOString()
    };
    if (
      policy.decision === 'error' ||
      policy.decision === 'misconfigured' ||
      report.analysis?.state === 'failed'
    )
      return result('failed', metadata);
    const coverage = report.analysis?.coverage;
    if (
      policy.decision === 'incomplete' ||
      report.analysis?.state !== 'complete' ||
      !coverage ||
      coverage.state !== 'complete' ||
      !Number.isSafeInteger(coverage.eligible) ||
      coverage.eligible < 0 ||
      coverage.scanned !== coverage.eligible ||
      coverage.skipped !== 0 ||
      coverage.failed !== 0
    )
      return result('incomplete', metadata);
    if (policy.decision === 'fail') return result('findings', metadata);
    if (
      policy.decision !== 'pass' ||
      policy.suppressed !== 0 ||
      policy.ruleSets.length !== 1 ||
      policy.ruleSets[0] !== 'all'
    )
      return result('unverified', metadata);
    return result('policy-passing', metadata);
  } catch {
    return result('failed');
  }
}

const text: Record<BadgeState, { label: string; color: string }> = {
  'policy-passing': { label: 'policy passing (scoped)', color: '#237a38' },
  findings: { label: 'findings', color: '#b42318' },
  incomplete: { label: 'incomplete', color: '#9a6700' },
  stale: { label: 'stale', color: '#666666' },
  unverified: { label: 'unverified', color: '#666666' },
  failed: { label: 'failed', color: '#b42318' }
};
/** Fixed literals only: never interpolate report names, paths or markup. */
export function renderStatusBadge(badge: Badge): string {
  const style = Object.hasOwn(text, badge.state)
    ? text[badge.state]
    : text.unverified;
  const label = style.label;
  return (
    '<svg xmlns="http://www.w3.org/2000/svg" width="218" height="24" role="img" aria-label="Toolip: ' +
    label +
    '"><rect width="66" height="24" fill="#333333"/><rect x="66" width="152" height="24" fill="' +
    style.color +
    '"/><g fill="#ffffff" text-anchor="middle" font-family="Verdana,sans-serif" font-size="11"><text x="33" y="16">Toolip</text><text x="142" y="16">' +
    label +
    '</text></g></svg>\n'
  );
}
