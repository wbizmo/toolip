import { createHash } from 'node:crypto';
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

  it('keeps exact changed-line findings and OSV evidence visible when other analysis is incomplete', () => {
    const finding = {
      id: 'finding-1',
      ruleId: 'TLP-AST-001',
      title: 'Dynamic code evaluation',
      category: 'code-injection',
      severity: 'high' as const,
      confidence: 'high' as const,
      message: 'Dynamic code evaluation was detected.',
      source: 'ast',
      location: { file: 'src/a.ts', line: 3 }
    };
    const dependencyImpact = {
      state: 'complete' as const,
      basePackageCount: 0,
      headPackageCount: 1,
      addedCount: 1,
      removedCount: 0,
      versionChangedCount: 0,
      added: [],
      removed: [],
      versionChanged: [],
      truncated: false,
      warnings: [],
      advisoryStatus: 'complete' as const,
      introducedAdvisories: [
        {
          ecosystem: 'npm' as const,
          name: 'minimist',
          version: '1.2.5',
          installPath: 'node_modules/minimist',
          advisoryId: 'CVE-2021-44906',
          aliases: ['CVE-2021-44906'],
          providerSeverity: 'critical' as const,
          fixedVersions: ['1.2.6']
        }
      ],
      fixedAdvisories: []
    };
    const result = buildPullRequestReview(
      {
        ...scan,
        introduced: [finding],
        dependencyImpact,
        analysisState: 'failed'
      },
      base,
      head
    );
    expect(result.comments).toHaveLength(1);
    expect(result.comments[0]).toMatchObject({ path: 'src/a.ts', line: 3 });
    expect(result.body).toContain('Introduced source findings: 1');
    expect(result.body).toContain('introduced dependency advisories: 1');
    expect(result.body).toContain(
      'OSV matched this resolved version as affected'
    );
    expect(result.body).toContain('OSV severity: critical');
    expect(result.body).toContain('OSV fixed version(s): `1.2.6`');
    expect(result.body).toContain('No whole-project policy pass is asserted.');
  });

  it('publishes verified OSV dependency evidence only on a lockfile anchor', () => {
    const advisoryComment = {
      path: 'package-lock.json',
      line: 14,
      ruleId: 'TOOLIP-OSV-CVE-2021-44906',
      severity: 'critical' as const,
      kind: 'dependency-advisory' as const,
      body: 'Toolip: critical vulnerable dependency minimist@1.2.5 (npm) at node_modules/minimist. OSV advisory CVE-2021-44906; verified fixed version(s): 0.2.4, 1.2.6. Reachability is unknown; dependency analysis is incomplete.'
    };
    const result = buildPullRequestReview(
      {
        ...scan,
        changedLineRanges: {
          ...scan.changedLineRanges,
          'package-lock.json': [{ start: 14, end: 14 }]
        },
        inlineReviewComments: [advisoryComment],
        dependencyImpact: {
          state: 'complete',
          basePackageCount: 0,
          headPackageCount: 1,
          addedCount: 1,
          removedCount: 0,
          versionChangedCount: 0,
          added: [],
          removed: [],
          versionChanged: [],
          truncated: false,
          warnings: [],
          advisoryStatus: 'complete',
          introducedAdvisories: [
            {
              ecosystem: 'npm',
              name: 'minimist',
              version: '1.2.5',
              installPath: 'node_modules/minimist',
              advisoryId: 'CVE-2021-44906',
              aliases: ['CVE-2021-44906'],
              providerSeverity: 'critical',
              fixedVersions: ['0.2.4', '1.2.6']
            }
          ],
          fixedAdvisories: []
        },
        analysisState: 'failed'
      },
      base,
      head
    );
    expect(result.comments).toHaveLength(1);
    expect(result.comments[0]?.path).toBe('package-lock.json');
    expect(result.comments[0]?.line).toBe(14);
    expect(result.comments[0]?.body).toContain('CVE-2021-44906');
    expect(result.comments[0]?.body).toContain('0.2.4, 1.2.6');
    expect(result.comments[0]?.body).toContain('overall scan is incomplete');
    expect(result.body).toContain('failed analysis');
    expect(result.body).toContain('No whole-project policy pass');
  });

  it('resolves a fixed advisory only from complete base/head graph and OSV evidence', () => {
    const findingIdentity = createHash('sha256')
      .update(
        JSON.stringify([
          'dependency-advisory',
          'npm',
          'minimist',
          'node_modules/minimist',
          'CVE-2021-44906'
        ])
      )
      .digest('hex');
    const expectedKey = createHash('sha256')
      .update(findingIdentity)
      .digest('hex');
    const impact = {
      state: 'complete' as const,
      basePackageCount: 1,
      headPackageCount: 1,
      addedCount: 0,
      removedCount: 0,
      versionChangedCount: 1,
      added: [],
      removed: [],
      versionChanged: [
        {
          before: {
            ecosystem: 'npm' as const,
            name: 'minimist',
            version: '1.2.5',
            direct: true,
            installPath: 'node_modules/minimist',
            resolutionConfidence: 'lockfile' as const
          },
          after: {
            ecosystem: 'npm' as const,
            name: 'minimist',
            version: '1.2.6',
            direct: true,
            installPath: 'node_modules/minimist',
            resolutionConfidence: 'lockfile' as const
          }
        }
      ],
      truncated: false,
      warnings: [],
      advisoryStatus: 'complete' as const,
      introducedAdvisories: [],
      fixedAdvisories: [
        {
          ecosystem: 'npm' as const,
          name: 'minimist',
          version: '1.2.5',
          installPath: 'node_modules/minimist',
          advisoryId: 'CVE-2021-44906',
          aliases: ['CVE-2021-44906'],
          providerSeverity: 'critical' as const,
          fixedVersions: ['1.2.6']
        }
      ]
    };
    const result = buildPullRequestReview(
      {
        ...scan,
        inlineReviewComments: [],
        dependencyImpact: impact,
        coverage: 'incomplete',
        analysisState: 'failed',
        reasons: ['dependency-graph-change-requires-full-scan']
      },
      base,
      head
    );
    expect(result.reconcileAbsent).toBe(false);
    expect(result.resolvedFindingKeys).toEqual([expectedKey]);
    expect(result.body).toContain(
      'Verified fixed dependency advisory evidence'
    );
    expect(result.body).toContain('changed from `1.2.5` to `1.2.6`');
    expect(result.body).toContain('No whole-project policy pass is asserted.');
    expect(result.body).toContain(
      'specific dependency advisory fix evidence below may resolve only its matching prior thread.'
    );

    // A repository-controlled path must not leak credential-shaped text.
    const token = 'ghp_' + 'abcdefghijklmnopqrstuvwxyz';
    const installPath = 'node_modules/' + token + '/node_modules/minimist';
    const redactedImpact = {
      ...impact,
      versionChanged: impact.versionChanged.map((change) => ({
        before: { ...change.before, installPath },
        after: { ...change.after, installPath }
      })),
      fixedAdvisories: impact.fixedAdvisories.map((advisory) => ({
        ...advisory, installPath
      }))
    };
    const redacted = buildPullRequestReview(
      { ...scan, inlineReviewComments: [], dependencyImpact: redactedImpact },
      base, head
    );
    expect(redacted.body).not.toContain(token);
    expect(redacted.body).toContain('[redacted-token]');
    const rawIdentity = createHash('sha256').update(JSON.stringify([
      'dependency-advisory', 'npm', 'minimist', installPath, 'CVE-2021-44906'
    ])).digest('hex');
    expect(redacted.resolvedFindingKeys).toEqual([
      createHash('sha256').update(rawIdentity).digest('hex')
    ]);

    const many = buildPullRequestReview({
      ...scan,
      inlineReviewComments: [],
      dependencyImpact: {
        ...impact,
        fixedAdvisories: impact.fixedAdvisories.flatMap((advisory) =>
          Array.from({ length: 30 }, (_, index) => ({
            ...advisory,
            advisoryId: 'CVE-2021-' + (45000 + index)
          }))
        )
      }
    }, base, head);
    expect(many.resolvedFindingKeys).toHaveLength(30);
    expect(many.body).toContain('20 additional verified fixed advisory instance(s)');
    expect(many.body.match(/lists the new version as fixed/g)).toHaveLength(10);
    expect(many.body.length).toBeLessThan(65_536);

    const duplicatedChanges = [
      ...impact.versionChanged,
      ...impact.versionChanged
    ];
    const ambiguousResult = buildPullRequestReview(
      {
        ...scan,
        inlineReviewComments: [],
        dependencyImpact: {
          ...impact,
          versionChanged: duplicatedChanges,
          versionChangedCount: duplicatedChanges.length
        },
        coverage: 'incomplete',
        analysisState: 'failed',
        reasons: ['dependency-graph-change-requires-full-scan']
      },
      base,
      head
    );
    expect(ambiguousResult.resolvedFindingKeys).toEqual([]);

    const truncatedResult = buildPullRequestReview(
      {
        ...scan,
        inlineReviewComments: [],
        dependencyImpact: { ...impact, truncated: true },
        coverage: 'incomplete',
        analysisState: 'failed',
        reasons: ['dependency-graph-change-requires-full-scan']
      },
      base,
      head
    );
    expect(truncatedResult.resolvedFindingKeys).toEqual([]);
  });

  it('rejects dependency inline text that does not match the reviewed evidence format', () => {
    const result = buildPullRequestReview(
      {
        ...scan,
        changedLineRanges: {
          ...scan.changedLineRanges,
          'package-lock.json': [{ start: 14, end: 14 }]
        },
        inlineReviewComments: [
          {
            path: 'package-lock.json',
            line: 14,
            ruleId: 'TOOLIP-OSV-CVE-2021-44906',
            severity: 'critical',
            kind: 'dependency-advisory',
            body: 'Toolip: critical vulnerable dependency minimist@1.2.5. raw repository content'
          }
        ]
      },
      base,
      head
    );
    expect(result.comments).toHaveLength(0);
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
    expect(result.comments).toHaveLength(1);
    expect(result.comments[0]?.body).toContain(
      'positive changed-line evidence'
    );
    expect(result.body).toContain('failed');
    expect(result.body).toContain('No whole-project policy pass is asserted.');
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

it('uses stable scan identities across heads and suppresses reconciliation when identity is ambiguous', () => {
  const findingId = 'a'.repeat(64);
  const finding = {
    id: 'TLP-AST-001:src/a.ts:3:1',
    ruleId: 'TLP-AST-001',
    title: 'Unsafe operation',
    category: 'code-injection',
    severity: 'high' as const,
    confidence: 'high' as const,
    message: 'Unsafe operation',
    source: 'typescript-ast',
    location: { file: 'src/a.ts', line: 3, column: 1 },
    evidence: [{ summary: '[source expression redacted; CallExpression]' }]
  };
  const complete: PrScanResult = {
    ...scan,
    introduced: [finding],
    inlineReviewComments: [
      {
        path: 'src/a.ts',
        line: 3,
        ruleId: finding.ruleId,
        severity: finding.severity,
        body: 'redacted',
        findingId
      }
    ],
    reconciliationFindingKeys: [findingId],
    reconciliationIdentityComplete: true
  };
  const first = buildPullRequestReview(complete, base, head);
  const nextHead = 'c'.repeat(40);
  const next = buildPullRequestReview(
    {
      ...complete,
      headCommit: nextHead,
      inlineReviewComments: complete.inlineReviewComments.map((comment) => ({
        ...comment,
        line: 4
      }))
    },
    base,
    nextHead
  );
  expect(first.reconcileAbsent).toBe(true);
  expect(next.reconcileAbsent).toBe(true);
  expect(next.comments[0]?.body).toBe(first.comments[0]?.body);
  expect(first.activeFindingKeys).toEqual([
    createHash('sha256').update(findingId).digest('hex')
  ]);
  const beyondLimit = Array.from({ length: 26 }, (_, index) => ({
    path: 'src/a.ts',
    line: index + 2,
    ruleId: finding.ruleId,
    severity: finding.severity,
    body: 'redacted',
    findingId: (index + 1).toString(16).padStart(64, '0')
  }));
  const incomplete = buildPullRequestReview(
    {
      ...complete,
      coverage: 'incomplete',
      analysisState: 'failed',
      reasons: ['unsupported-file-change'],
      changedLineRanges: { 'src/a.ts': [{ start: 2, end: 27 }] },
      inlineReviewComments: beyondLimit,
      reconciliationFindingKeys: beyondLimit.map((entry) => entry.findingId)
    },
    base,
    head
  );
  expect(incomplete.reconcileAbsent).toBe(false);
  expect(incomplete.comments).toHaveLength(25);
  expect(incomplete.activeFindingKeys).toContain(
    createHash('sha256').update('1a'.padStart(64, '0')).digest('hex')
  );
  const ambiguous = buildPullRequestReview(
    { ...complete, reconciliationIdentityComplete: false },
    base,
    head
  );
  expect(ambiguous.reconcileAbsent).toBe(false);
  expect(ambiguous.activeFindingKeys).toEqual([]);
});
