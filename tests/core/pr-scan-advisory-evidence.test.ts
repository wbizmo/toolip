import { afterEach, describe, expect, it } from 'vitest';
import {
  mapOsvAdvisoryEvidence,
  scanPullRequestDiff
} from '../../src/core/diff/pr-scan.js';

describe('OSV advisory evidence mapping', () => {
  it('retains exact-package fixes and suppresses conflicting provider severity', () => {
    const result = mapOsvAdvisoryEvidence(
      [
        {
          id: 'GHSA-OLD',
          aliases: ['CVE-2024-1234'],
          affected: [
            {
              package: { ecosystem: 'npm', name: 'alpha' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '1.1.0' }] }]
            }
          ],
          database_specific: { severity: 'MODERATE' }
        },
        {
          id: 'CVE-2024-1234',
          aliases: ['GHSA-old'],
          affected: [
            {
              package: { ecosystem: 'npm', name: 'alpha' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '1.2.0' }] }]
            },
            {
              package: { ecosystem: 'npm', name: 'unrelated' },
              ranges: [{ events: [{ introduced: '0' }, { fixed: '9.9.9' }] }]
            }
          ],
          database_specific: { severity: 'HIGH' }
        },
        { id: '' }
      ],
      { ecosystem: 'npm', name: 'alpha' }
    );

    expect(result.invalidRecordCount).toBe(1);
    expect(result.advisories).toEqual([
      {
        id: 'CVE-2024-1234',
        aliases: ['CVE-2024-1234', 'GHSA-OLD'],
        providerSeverities: ['high', 'medium'],
        fixedVersions: ['1.1.0', '1.2.0']
      }
    ]);
  });

  it('bounds retained aliases and fixed versions and ignores unknown severity', () => {
    const result = mapOsvAdvisoryEvidence(
      [
        {
          id: 'GHSA-LIMIT',
          aliases: Array.from({ length: 40 }, (_, index) => 'ALIAS-' + index),
          affected: [
            {
              package: { ecosystem: 'npm', name: 'alpha' },
              ranges: [
                {
                  events: Array.from({ length: 24 }, (_, index) => ({
                    fixed: '1.' + index + '.0'
                  }))
                }
              ]
            }
          ],
          database_specific: { severity: 'urgent' }
        }
      ],
      { ecosystem: 'npm', name: 'alpha' }
    );

    expect(result.advisories[0]?.aliases).toHaveLength(32);
    expect(result.advisories[0]?.fixedVersions).toHaveLength(16);
    expect(result.advisories[0]?.providerSeverities).toEqual([]);
  });
});
import { cleanupRepos, git, makeRepo, write } from '../helpers/git-repo.js';
afterEach(() => cleanupRepos());

describe('PR npm advisory lockfile anchors', () => {
  it('anchors to the whitespace-prefixed root lockfile, not a matching nested lockfile', async () => {
    const root = makeRepo();
    const writeGraph = (includeVulnerablePackage: boolean) => {
      const packages: Record<string, unknown> = {
        '': {
          name: 'fixture',
          version: '1.0.0',
          dependencies: includeVulnerablePackage ? { minimist: '1.2.5' } : {}
        }
      };
      if (includeVulnerablePackage)
        packages['node_modules/minimist'] = {
          name: 'minimist',
          version: '1.2.5',
          resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz'
        };
      write(
        root,
        'package.json',
        JSON.stringify(
          {
            name: 'fixture',
            version: '1.0.0',
            dependencies: includeVulnerablePackage ? { minimist: '1.2.5' } : {}
          },
          null,
          2
        ) + '\n'
      );
      return (
        JSON.stringify(
          { name: 'fixture', version: '1.0.0', lockfileVersion: 3, packages },
          null,
          2
        ) + '\n'
      );
    };
    write(root, 'package-lock.json', writeGraph(false));
    git(root, 'add', '--all');
    git(root, 'commit', '-qm', 'base without minimist');
    const base = git(root, 'rev-parse', 'HEAD').trim();
    const lockfile = '\n  ' + writeGraph(true);
    write(root, 'package-lock.json', lockfile);
    write(
      root,
      'packages/demo/package-lock.json',
      JSON.stringify(
        {
          name: 'fixture',
          version: '1.0.0',
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: { minimist: '1.2.5' }
            },
            'node_modules/minimist': {
              name: 'minimist',
              version: '1.2.5',
              resolved: 'https://registry.npmjs.org/minimist/-/minimist-1.2.5.tgz'
            }
          }
        },
        null,
        2
      ) + '\n'
    );
    git(root, 'add', '--all');
    git(root, 'commit', '-qm', 'introduce vulnerable minimist');
    const head = git(root, 'rev-parse', 'HEAD').trim();

    const result = await scanPullRequestDiff(root, base, head, undefined, {
      onlineAdvisories: true,
      advisoryClient: {
        async queryBatch(queries) {
          return queries.map((query) => ({
            query,
            vulnerabilities:
              query.version === '1.2.5'
                ? [
                    {
                      id: 'GHSA-xvch-5gv4-984h',
                      aliases: ['CVE-2021-44906'],
                      affected: [
                        {
                          package: { ecosystem: 'npm', name: 'minimist' },
                          ranges: [
                            {
                              events: [{ introduced: '0' }, { fixed: '1.2.6' }]
                            }
                          ]
                        }
                      ],
                      database_specific: { severity: 'CRITICAL' }
                    }
                  ]
                : []
          }));
        }
      }
    });
    const versionLine =
      lockfile
        .split('\n')
        .findIndex((line) => line.includes('"version": "1.2.5"')) + 1;

    expect(result.analysisState).toBe('failed');
    expect(result.dependencyImpact?.introducedAdvisories).toEqual([
      expect.objectContaining({
        name: 'minimist',
        version: '1.2.5',
        advisoryId: 'CVE-2021-44906',
        fixedVersions: ['1.2.6']
      })
    ]);
    expect(result.inlineReviewComments).toContainEqual(
      expect.objectContaining({
        path: 'package-lock.json',
        line: versionLine,
        kind: 'dependency-advisory',
        severity: 'critical',
        ruleId: 'TOOLIP-OSV-CVE-2021-44906',
        body: expect.stringContaining('Reachability is unknown')
      })
    );
    expect(
      result.changedLineRanges['package-lock.json']?.some(
        (range) => range.start <= versionLine && versionLine <= range.end
      )
    ).toBe(true);
    expect(result.inlineReviewComments).toHaveLength(1);
    expect(result.inlineReviewComments).not.toContainEqual(
      expect.objectContaining({ path: 'packages/demo/package-lock.json' })
    );
  });
});
