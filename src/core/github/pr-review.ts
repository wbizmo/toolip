import { createHash } from 'node:crypto';
import type { PrScanResult } from '../diff/pr-scan.js';
import { redactSensitiveText } from '../safe-output.js';
const sha = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const rule = /^[A-Za-z0-9_.:-]{1,128}$/u;
const safePath = (value: string) =>
  value.length > 0 &&
  value.length <= 4096 &&
  !value.startsWith('/') &&
  !value.includes(':') &&
  !value.includes(String.fromCharCode(92)) &&
  ![...value].some(
    (char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127
  ) &&
  value.split('/').every((p) => p !== '' && p !== '.' && p !== '..') &&
  redactSensitiveText(value) === value;
export type PullRequestReview = {
  commit_id: string;
  event: 'COMMENT';
  body: string;
  comments: Array<{ path: string; line: number; side: 'RIGHT'; body: string }>;
  /** Internal reconciliation metadata, stripped before sending the GitHub review. */
  reconcileAbsent?: boolean;
  /** Hashes of stable finding identities in the exact current PR diff. */
  activeFindingKeys?: string[];
  /** Exact dependency advisory identities proven fixed by complete graph and OSV evidence. */
  resolvedFindingKeys?: string[];
};
/** A PR review describes diff-only evidence; it is never a whole-project policy pass. */
export function buildPullRequestReview(
  scan: PrScanResult,
  base: string,
  head: string
): PullRequestReview {
  if (
    !sha.test(base) ||
    !sha.test(head) ||
    scan.baseCommit !== base ||
    scan.headCommit !== head
  )
    throw new Error('pr-review-revision-mismatch');
  const comments: PullRequestReview['comments'] = [];
  const seen = new Set<string>();
  const identityKeys = scan.reconciliationFindingKeys ?? [];
  const identitySet = new Set(identityKeys);
  const identityCoverageComplete =
    scan.reconciliationIdentityComplete === true &&
    identityKeys.length <= 20_000 &&
    identitySet.size === identityKeys.length &&
    identityKeys.every((key) => /^[a-f0-9]{64}$/u.test(key)) &&
    scan.inlineReviewComments.every((comment) =>
      Boolean(comment.findingId && identitySet.has(comment.findingId))
    );
  const activeFindingKeys = identityCoverageComplete
    ? [
        ...new Set(
          identityKeys.map((identity) =>
            createHash('sha256').update(identity).digest('hex')
          )
        )
      ].sort()
    : [];
  const dependencyImpact = scan.dependencyImpact;
  type DependencyVersionChange = NonNullable<
    typeof dependencyImpact
  >['versionChanged'][number];
  const versionChangeByIdentity = new Map<
    string,
    DependencyVersionChange | null
  >();
  const fixedEvidenceWithinBudget =
    dependencyImpact !== undefined &&
    dependencyImpact.versionChanged.length <= 20_000 &&
    dependencyImpact.fixedAdvisories.length <= 20_000;
  if (dependencyImpact?.state === 'complete' && fixedEvidenceWithinBudget) {
    for (const change of dependencyImpact.versionChanged) {
      const key = JSON.stringify([
        change.before.ecosystem,
        change.before.name,
        change.before.installPath,
        change.before.version
      ]);
      if (versionChangeByIdentity.has(key))
        versionChangeByIdentity.set(key, null);
      else versionChangeByIdentity.set(key, change);
    }
  }
  const resolvedAdvisories =
    dependencyImpact?.state === 'complete' &&
    fixedEvidenceWithinBudget &&
    dependencyImpact.advisoryStatus === 'complete' &&
    dependencyImpact.truncated === false &&
    dependencyImpact.versionChangedCount ===
      dependencyImpact.versionChanged.length &&
    dependencyImpact.warnings.length === 0
      ? dependencyImpact.fixedAdvisories.flatMap((advisory) => {
          if (
            advisory.ecosystem !== 'npm' ||
            !/^[A-Za-z0-9@_./+:-]{1,160}$/u.test(advisory.name) ||
            !/^[A-Za-z0-9@_./:+-]{1,512}$/u.test(advisory.installPath) ||
            advisory.installPath.split('/').includes('..') ||
            !/^[A-Za-z0-9_.:-]{1,128}$/u.test(advisory.advisoryId) ||
            advisory.fixedVersions.length === 0 ||
            advisory.fixedVersions.some(
              (version) => !/^[A-Za-z0-9_.+:-]{1,80}$/u.test(version)
            )
          )
            return [];
          const changeKey = JSON.stringify([
            advisory.ecosystem,
            advisory.name,
            advisory.installPath,
            advisory.version
          ]);
          const change = versionChangeByIdentity.get(changeKey);
          const before = change?.before;
          const after = change?.after;
          if (
            before?.resolutionConfidence !== 'lockfile' ||
            after?.resolutionConfidence !== 'lockfile' ||
            after.ecosystem !== advisory.ecosystem ||
            after.name !== advisory.name ||
            after.installPath !== advisory.installPath ||
            before.version === after.version ||
            !/^[A-Za-z0-9_.+:-]{1,80}$/u.test(before.version) ||
            !advisory.fixedVersions.includes(after.version)
          )
            return [];
          const identity = createHash('sha256')
            .update(
              JSON.stringify([
                'dependency-advisory',
                advisory.ecosystem,
                advisory.name,
                advisory.installPath,
                advisory.advisoryId.toUpperCase()
              ])
            )
            .digest('hex');
          return [
            {
              advisory,
              before: before.version,
              after: after.version,
              key: createHash('sha256').update(identity).digest('hex')
            }
          ];
        })
      : [];
  const resolvedFindingKeys = [
    ...new Set(resolvedAdvisories.map((item) => item.key))
  ].sort();
  for (const finding of scan.inlineReviewComments) {
    const { path, line, ruleId, severity, kind, body } = finding;
    if (comments.length >= 25) break;
    const dependencyBody = body.match(
      /^Toolip: (critical|high|medium|low|info) vulnerable dependency ([A-Za-z0-9@_./+:-]{1,160})@([A-Za-z0-9_.+:-]{1,80}) \(npm\) at ([A-Za-z0-9@_./+:-]{1,512})\. OSV advisory ([A-Za-z0-9_.:-]{1,128}); verified fixed version\(s\): (?:[A-Za-z0-9_.+:-]{1,80}(?:, [A-Za-z0-9_.+:-]{1,80})*|none supplied)\. Reachability is unknown; dependency analysis is incomplete\.$/u
    );
    const safeDependencyBody =
      kind !== 'dependency-advisory' ||
      (Boolean(dependencyBody) &&
        body.length <= 1_200 &&
        redactSensitiveText(body) === body &&
        ruleId === 'TOOLIP-OSV-' + dependencyBody?.[5]?.toUpperCase() &&
        /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json)$/u.test(path));
    if (
      !safePath(path) ||
      !safeDependencyBody ||
      !rule.test(ruleId) ||
      redactSensitiveText(ruleId) !== ruleId ||
      !['critical', 'high', 'medium', 'low', 'info'].includes(severity) ||
      !Number.isSafeInteger(line) ||
      line < 1 ||
      !scan.changedLineRanges[path]?.some(
        (r) => r.start <= line && line <= r.end
      )
    )
      continue;
    // Stable evidence IDs follow the same finding across moved lines. Findings without
    // an unambiguous identity retain a head-bound anchor and disable absence resolution.
    const stableIdentity =
      typeof finding.findingId === 'string' &&
      /^[a-f0-9]{64}$/u.test(finding.findingId)
        ? finding.findingId
        : undefined;
    const fingerprint = stableIdentity
      ? createHash('sha256').update(stableIdentity).digest('hex')
      : createHash('sha256')
          .update(
            JSON.stringify([
              head,
              path,
              line,
              ruleId,
              severity,
              kind ?? 'source'
            ])
          )
          .digest('hex');
    const marker = (stableIdentity ? 'v2:' : '') + fingerprint;
    if (seen.has(marker)) continue;
    seen.add(marker);
    comments.push({
      path,
      line,
      side: 'RIGHT',
      body:
        (kind === 'dependency-advisory'
          ? body +
            ' This positive lockfile evidence remains valid while the overall scan is incomplete. '
          : 'Toolip: ' +
            severity +
            ' finding ' +
            ruleId +
            '. Review the verified changed line and consult the local Toolip report for remediation evidence. ' +
            (scan.analysisState === 'failed'
              ? 'This positive changed-line evidence remains valid while overall analysis is incomplete. '
              : '') +
            'Reachability and complete policy status are not established by this comment.') +
        '\n\n<!-- toolip-finding:' +
        marker +
        ' -->'
    });
  }
  const state = scan.analysisState === 'failed' ? 'failed' : 'partial';
  const advisoryRecords = scan.dependencyImpact?.introducedAdvisories ?? [];
  const eligibleSourceAnchors = scan.inlineReviewComments.filter(
    (finding) => finding.kind !== 'dependency-advisory'
  ).length;
  const eligibleAdvisoryAnchors = scan.inlineReviewComments.filter(
    (finding) => finding.kind === 'dependency-advisory'
  ).length;
  const omitted =
    Math.max(0, scan.inlineReviewComments.length - comments.length) +
    Math.max(0, scan.introduced.length - eligibleSourceAnchors) +
    Math.max(0, advisoryRecords.length - eligibleAdvisoryAnchors);
  const safeValue = (value: string, pattern: RegExp) =>
    pattern.test(value) && redactSensitiveText(value) === value;

  const advisories = advisoryRecords
    .filter(
      (a) =>
        safeValue(a.name, /^[A-Za-z0-9@_./+:-]{1,160}$/u) &&
        safeValue(a.version, /^[A-Za-z0-9_.+:-]{1,80}$/u) &&
        safeValue(a.installPath, /^[A-Za-z0-9@_./:+-]{1,512}$/u) &&
        !a.installPath.split('/').includes('..') &&
        safeValue(a.advisoryId, /^[A-Za-z0-9_.:-]{1,128}$/u) &&
        a.fixedVersions.every((version) =>
          safeValue(version, /^[A-Za-z0-9_.+:-]{1,80}$/u)
        ) &&
        (!a.providerSeverity ||
          ['critical', 'high', 'medium', 'low'].includes(a.providerSeverity))
    )
    .slice(0, 10);
  const resolvedAdvisoryText = resolvedAdvisories.length
    ? '\n\nVerified fixed dependency advisory evidence (complete base/head dependency inventories and OSV comparison):\n' +
      resolvedAdvisories
        .slice(0, 10)
        .map(
          ({ advisory, before, after }) =>
            ` - npm ${String.fromCharCode(96)}${redactSensitiveText(advisory.name)}${String.fromCharCode(96)} at ${String.fromCharCode(96)}${redactSensitiveText(advisory.installPath)}${String.fromCharCode(96)} changed from ${String.fromCharCode(96)}${redactSensitiveText(before)}${String.fromCharCode(96)} to ${String.fromCharCode(96)}${redactSensitiveText(after)}${String.fromCharCode(96)}; OSV advisory ${String.fromCharCode(96)}${redactSensitiveText(advisory.advisoryId)}${String.fromCharCode(96)} lists the new version as fixed.`
        )
        .join('\n') +
      (resolvedAdvisories.length > 10
        ? `\n - ${resolvedAdvisories.length - 10} additional verified fixed advisory instance(s) omitted from this summary.`
        : '')
    : '';
  const advisoryText = advisories.length
    ? '\n\nIntroduced advisory evidence (OSV matched exact resolved versions; reachability is not established):\n' +
      advisories
        .map((a) => {
          const severity = a.providerSeverity
            ? 'OSV severity: ' + a.providerSeverity + '. '
            : 'OSV severity was not supplied. ';
          const fixed = a.fixedVersions.length
            ? 'OSV fixed version(s): ' +
              a.fixedVersions
                .map(
                  (version) =>
                    String.fromCharCode(96) + version + String.fromCharCode(96)
                )
                .join(', ') +
              '.'
            : 'No fixed version was supplied by OSV.';
          return (
            ' - ' +
            a.ecosystem +
            ' ' +
            String.fromCharCode(96) +
            a.name +
            '@' +
            a.version +
            String.fromCharCode(96) +
            ' at ' +
            String.fromCharCode(96) +
            a.installPath +
            String.fromCharCode(96) +
            '; OSV matched this resolved version as affected. ' +
            severity +
            fixed +
            ' [ ' +
            a.advisoryId +
            ' ](https://osv.dev/vulnerability/' +
            encodeURIComponent(a.advisoryId) +
            ')'
          );
        })
        .join('\n') +
      (advisoryRecords.length > advisories.length
        ? '\nAdditional advisory details were omitted.'
        : '')
    : '';
  return {
    commit_id: head,
    event: 'COMMENT',
    comments,
    body:
      'Toolip security diff — ' +
      state +
      ' analysis. Introduced source findings: ' +
      scan.introduced.length +
      '; introduced dependency advisories: ' +
      advisoryRecords.length +
      '; inline comments: ' +
      comments.length +
      '; findings or advisories without a published anchor: ' +
      omitted +
      '. No whole-project policy pass is asserted. ' +
      (resolvedAdvisories.length
        ? 'The specific dependency advisory fix evidence below may resolve only its matching prior thread.'
        : 'No resolved finding is asserted.') +
      ' Consult the protected scanner report for dependency, advisory and remediation evidence.' +
      (scan.inlineReviewCommentsTruncated
        ? ' Additional anchors were truncated.'
        : '') +
      advisoryText +
      resolvedAdvisoryText,
    reconcileAbsent:
      identityCoverageComplete &&
      scan.coverage === 'diff-only' &&
      scan.analysisState === 'partial' &&
      scan.reasons.length === 0 &&
      !scan.inlineReviewCommentsTruncated,
    activeFindingKeys,
    resolvedFindingKeys
  };
}
