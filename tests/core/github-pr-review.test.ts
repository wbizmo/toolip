import { describe, expect, it } from 'vitest';
import { buildPullRequestReview } from '../../src/core/github/pr-review.js';
import type { PrScanResult } from '../../src/core/diff/pr-scan.js';
const head = 'b'.repeat(40),
  base = 'a'.repeat(40);
const scan: PrScanResult = {
  base,
  head,
  baseCommit: base,
  headCommit: head,
  changedFiles: [],
  changedLineRanges: { 'src/a.ts': [{ start: 2, end: 4 }] },
  introduced: [],
  fixed: [],
  unchangedCount: 0,
  inlineReviewComments: [
    {
      path: 'src/a.ts',
      line: 3,
      ruleId: 'TLP-AST-001',
      severity: 'high',
      body: 'unsafe content @example'
    },
    {
      path: 'src/a.ts',
      line: 99,
      ruleId: 'TLP-AST-002',
      severity: 'high',
      body: 'not changed'
    },
    {
      path: '../bad',
      line: 1,
      ruleId: 'TLP-AST-003',
      severity: 'high',
      body: 'not safe'
    }
  ],
  inlineReviewCommentsTruncated: false,
  coverage: 'diff-only',
  analysisState: 'partial',
  reasons: []
};
describe('GitHub App PR review payload', () => {
  it('publishes only verified changed-line anchors with a bounded redacted comment', () => {
    const result = buildPullRequestReview(scan, base, head);
    expect(result.commit_id).toBe(head);
    expect(result.event).toBe('COMMENT');
    expect(result.comments).toHaveLength(1);
    expect(result.comments[0]).toMatchObject({
      path: 'src/a.ts',
      line: 3,
      side: 'RIGHT'
    });
    expect(result.comments[0]?.body).not.toContain('@example');
    expect(result.body).toContain('partial');
  });
  it('refuses mismatched immutable revisions', () => {
    expect(() => buildPullRequestReview(scan, 'c'.repeat(40), head)).toThrow();
  });
  it('never describes failed or partial scans as clean', () => {
    const result = buildPullRequestReview(
      { ...scan, analysisState: 'failed' },
      base,
      head
    );
    expect(result.comments).toEqual([]);
    expect(result.body).toContain('failed');
    expect(result.body).not.toContain('clean');
  });
});

it('does not conflate a surviving finding with a removed occurrence', () => {
  const entry = scan.inlineReviewComments[0];
  if (!entry) throw new Error('fixture missing');
  const first = { ...entry, line: 2 };
  const second = { ...first, line: 4 };
  const before = buildPullRequestReview(
    { ...scan, inlineReviewComments: [first, second] },
    base,
    head
  );
  const after = buildPullRequestReview(
    { ...scan, headCommit: 'c'.repeat(40), inlineReviewComments: [second] },
    base,
    'c'.repeat(40)
  );
  expect(after.comments[0]?.body).not.toBe(before.comments[0]?.body);
});
