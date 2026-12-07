import { createHash } from 'node:crypto';
import type { PrScanResult } from '../diff/pr-scan.js';
import { redactSensitiveText } from '../safe-output.js';
const sha = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
const rule = /^[A-Za-z0-9_.:-]{1,128}$/u;
const findingKey = (id: string) =>
  createHash('sha256').update(id).digest('hex');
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
  /** Internal reconciliation metadata; never serialized to GitHub. */
  reconcileAbsent?: boolean;
  /** Hashes of every finding in the complete current PR diff, including unanchored findings. */
  activeFindingKeys?: string[];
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
  const validFindingId = (id: unknown): id is string =>
    typeof id === 'string' && id.length > 0 && id.length <= 8_192;
  const introducedIds = new Set(
    scan.introduced.filter((finding) => validFindingId(finding.id)).map((finding) => finding.id)
  );
  const identityCoverageComplete =
    introducedIds.size === scan.introduced.length &&
    scan.inlineReviewComments.every(
      (comment) => validFindingId(comment.findingId) && introducedIds.has(comment.findingId)
    );
  const activeFindingKeys = [...new Set([...introducedIds].map(findingKey))].sort();
  const reconcileAbsent =
    identityCoverageComplete &&
    scan.coverage === 'diff-only' &&
    scan.analysisState === 'partial' &&
    scan.reasons.length === 0 &&
    !scan.inlineReviewCommentsTruncated;
  const seen = new Set<string>();
  if (scan.analysisState !== 'failed')
    for (const finding of scan.inlineReviewComments) {
      const { path, line, ruleId, severity, findingId } = finding;
      if (comments.length >= 25) break;
      if (
        !safePath(path) ||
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
      // Scanner identities are stable for the same exact finding. Legacy callers without
      // an identity retain the head-specific anchor so ambiguous occurrences never collide.
      const identityVersion = validFindingId(findingId) ? 'v2:' : '';
      const fingerprint = validFindingId(findingId)
        ? findingKey(findingId)
        : createHash('sha256')
            .update(JSON.stringify([head, path, line, ruleId, severity]))
            .digest('hex');
      const markerValue = identityVersion + fingerprint;
      if (seen.has(markerValue)) continue;
      seen.add(markerValue);
      comments.push({
        path,
        line,
        side: 'RIGHT',
        body:
          'Toolip: ' +
          severity +
          ' finding ' +
          ruleId +
          '. Review the verified changed line and consult the local Toolip report for remediation evidence. Reachability and complete policy status are not established by this comment.\n\n<!-- toolip-finding:' +
          markerValue +
          ' -->'
      });
    }
  const state = scan.analysisState === 'failed' ? 'failed' : 'partial';
  const omitted = Math.max(
    0,
    scan.inlineReviewComments.length - comments.length,
    scan.introduced.length - comments.length
  );
  const safeValue = (value: string, pattern: RegExp) =>
    pattern.test(value) && redactSensitiveText(value) === value;
  const advisories = (scan.dependencyImpact?.introducedAdvisories ?? [])
    .filter(
      (a) =>
        safeValue(a.name, /^[A-Za-z0-9@_./+:-]{1,160}$/u) &&
        safeValue(a.version, /^[A-Za-z0-9_.+:-]{1,80}$/u) &&
        safeValue(a.advisoryId, /^[A-Za-z0-9_.:-]{1,128}$/u)
    )
    .slice(0, 10);
  const advisoryText = advisories.length
    ? '\n\nIntroduced advisory evidence (fixed version and reachability not established):\n' +
      advisories
        .map(
          (a) =>
            ' - ' +
            a.ecosystem +
            ' ' +
            String.fromCharCode(96) +
            a.name +
            '@' +
            a.version +
            String.fromCharCode(96) +
            ' — [ ' +
            a.advisoryId +
            ' ](https://osv.dev/vulnerability/' +
            encodeURIComponent(a.advisoryId) +
            ')'
        )
        .join('\n')
    : '';
  return {
    commit_id: head,
    event: 'COMMENT',
    comments,
    body:
      'Toolip security diff — ' +
      state +
      ' analysis. Introduced findings: ' +
      scan.introduced.length +
      '; inline comments: ' +
      comments.length +
      '; findings without a published anchor: ' +
      omitted +
      '. No whole-project policy pass is asserted. Findings absent from this report are not resolved unless the current exact PR diff qualifies for complete reconciliation. Consult the protected scanner report for dependency, advisory and remediation evidence.' +
      (scan.inlineReviewCommentsTruncated
        ? ' Additional anchors were truncated.'
        : '') +
      advisoryText,
    reconcileAbsent,
    activeFindingKeys
  };
}
