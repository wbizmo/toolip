import { generateKeyPairSync } from 'node:crypto';
import { AdvisorySnapshotCache } from '../src/providers/intelligence/snapshot-cache.js';
import { describe, expect, it, vi } from 'vitest';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  createProjectSnapshot,
  dependencyFileSourceFromSnapshot
} from '../src/application/project-snapshot.js';
import { AnalysisResultCache } from '../src/application/task-scheduler.js';
import {
  npmProvenanceIdentityDigest,
  parseNpmProvenancePolicy
} from '../src/providers/npm/provenance.js';

const analyzePackageMock = vi.hoisted(() =>
  vi.fn(async (dependency: { name: string; version: string }) => ({
    name: dependency.name,
    installedVersion: dependency.version,
    latestVersion: dependency.name === 'request' ? '2.88.2' : '10.0.0',
    outdated: dependency.name === 'old-lib',
    deprecated:
      dependency.name === 'request' || dependency.name === 'duplicate',
    maintainers: dependency.name === 'orphan-lib' ? 0 : 2,
    publishedAt: null,
    ageInDays: dependency.name === 'stale-lib' ? 900 : null,
    downloads: null,
    riskScore:
      dependency.name === 'request' || dependency.name === 'duplicate' ? 70 : 10
  }))
);

vi.mock('../src/core/analyze-package.js', () => ({
  analyzePackage: analyzePackageMock
}));

function publicNpmSource(name: string, version: string) {
  const tail = name.split('/').at(-1) ?? name;
  return {
    resolved: `https://registry.npmjs.org/${name}/-/${tail}-${version}.tgz`
  };
}

describe('scanDependencies', () => {
  it('matches unresolved graph warnings to exact identities without repeating scans', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-deps-unresolved-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: { '@acme/missing': '^1.0.0' }
            }
          }
        })
      );
      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');

      const result = await scanDependencies(root, { offline: true });

      expect(result.failures).toHaveLength(1);
      expect(result.failures[0]).toMatchObject({
        name: '@acme/missing',
        kind: 'unresolved'
      });
      expect(result.coverage.state).toBe('failed');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('reuses only exact dependency graph parsing across source-only snapshots', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-deps-cache-'));
    const cache = new AnalysisResultCache();
    try {
      await writeFile(
        path.join(root, 'package.json'),
        JSON.stringify({ name: 'fixture', dependencies: { example: '^1.0.0' } })
      );
      await writeFile(path.join(root, 'source.ts'), 'export const value = 1;');
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: { example: '^1.0.0' }
            },
            'node_modules/example': {
              version: '1.2.0',
              ...publicNpmSource('example', '1.2.0')
            }
          }
        })
      );
      const firstSnapshot = await createProjectSnapshot(root);
      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const first = await scanDependencies(root, {
        offline: true,
        fileSource: dependencyFileSourceFromSnapshot(firstSnapshot),
        inventoryCache: cache,
        inventoryCacheKey: firstSnapshot.lockGraphDigest
      });
      expect(first.inventoryCacheHit).toBe(false);
      expect(first.dependencyGraphDigest).toMatch(/^[a-f0-9]{64}$/u);

      await writeFile(path.join(root, 'source.ts'), 'export const value = 2;');
      const sourceOnlySnapshot = await createProjectSnapshot(root, {
        previous: firstSnapshot
      });
      expect(sourceOnlySnapshot.lockGraphDigest).toBe(
        firstSnapshot.lockGraphDigest
      );
      const sourceOnly = await scanDependencies(root, {
        offline: true,
        fileSource: dependencyFileSourceFromSnapshot(sourceOnlySnapshot),
        inventoryCache: cache,
        inventoryCacheKey: sourceOnlySnapshot.lockGraphDigest
      });
      expect(sourceOnly.inventoryCacheHit).toBe(true);
      expect(sourceOnly.identities).toEqual(first.identities);
      expect(sourceOnly.dependencyGraphDigest).toBe(
        first.dependencyGraphDigest
      );

      await writeFile(
        path.join(root, 'package.json'),
        JSON.stringify({
          name: 'fixture',
          description: 'changed manifest',
          dependencies: { example: '^1.0.0' }
        })
      );
      const manifestSnapshot = await createProjectSnapshot(root, {
        previous: sourceOnlySnapshot
      });
      expect(manifestSnapshot.lockGraphDigest).not.toBe(
        sourceOnlySnapshot.lockGraphDigest
      );
      const changedGraph = await scanDependencies(root, {
        offline: true,
        fileSource: dependencyFileSourceFromSnapshot(manifestSnapshot),
        inventoryCache: cache,
        inventoryCacheKey: manifestSnapshot.lockGraphDigest
      });
      expect(changedGraph.inventoryCacheHit).toBe(false);
      expect(changedGraph.dependencyGraphDigest).toBe(
        first.dependencyGraphDigest
      );

      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: { example: '^1.0.0' }
            },
            'node_modules/example': {
              version: '1.3.0',
              ...publicNpmSource('example', '1.3.0')
            }
          }
        })
      );
      const changedLockSnapshot = await createProjectSnapshot(root, {
        previous: manifestSnapshot
      });
      const changedLock = await scanDependencies(root, {
        offline: true,
        fileSource: dependencyFileSourceFromSnapshot(changedLockSnapshot),
        inventoryCache: cache,
        inventoryCacheKey: changedLockSnapshot.lockGraphDigest
      });
      expect(changedLock.dependencyGraphDigest).not.toBe(
        changedGraph.dependencyGraphDigest
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('never calls package metadata providers in offline mode and leaves health unavailable', async () => {
    analyzePackageMock.mockClear();
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-deps-offline-'));
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { name: 'fixture', version: '1.0.0' },
            'node_modules/example-package': { version: '1.0.0' }
          }
        })
      );
      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const result = await scanDependencies(root, { offline: true });

      expect(analyzePackageMock).not.toHaveBeenCalled();
      expect(result.packages).toEqual([]);
      expect(result.failures).toMatchObject([
        {
          name: 'example-package',
          version: '1.0.0',
          kind: 'unavailable'
        }
      ]);
      expect(result.coverage.state).toBe('failed');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('surfaces opt-in npm provenance failures as explicit supply-chain findings', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-deps-provenance-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { name: 'fixture', version: '1.0.0' },
            'node_modules/example': {
              version: '1.2.3',
              resolved:
                'https://registry.npmjs.org/example/-/example-1.2.3.tgz',
              integrity: `sha512-${Buffer.alloc(64, 0x41).toString('base64')}`
            }
          }
        })
      );
      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const policy = parseNpmProvenancePolicy({
        version: 1,
        packages: {
          example: {
            certificateIssuer: 'https://token.actions.githubusercontent.com',
            certificateIdentity:
              'https://github.com/acme/example/.github/workflows/release.yml@refs/tags/v1.2.3',
            sourceRepository: 'https://github.com/acme/example'
          }
        }
      });
      const verifier = vi.fn(async (identity) => ({
        identityDigest: npmProvenanceIdentityDigest(identity),
        name: identity.name,
        version: identity.version,
        status: 'untrusted' as const,
        reason: 'repository_mismatch' as const,
        artifactIntegrity: 'declared-not-verified' as const
      }));
      const result = await scanDependencies(root, {
        npmProvenancePolicy: policy,
        npmProvenanceVerifier: verifier
      });

      expect(verifier).toHaveBeenCalledTimes(1);
      expect(result.npmProvenance).toMatchObject([
        {
          name: 'example',
          version: '1.2.3',
          status: 'untrusted',
          reason: 'repository_mismatch'
        }
      ]);
      expect(result.findings).toContainEqual(
        expect.objectContaining({
          ruleId: 'TOOLIP-NPM-PROVENANCE-UNVERIFIED',
          category: 'supply-chain',
          severity: 'info'
        })
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('does not query npm provenance providers in offline mode', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-deps-provenance-offline-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { name: 'fixture', version: '1.0.0' },
            'node_modules/example': {
              version: '1.2.3',
              ...publicNpmSource('example', '1.2.3'),
              integrity: `sha512-${Buffer.alloc(64, 0x41).toString('base64')}`
            }
          }
        })
      );
      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const policy = parseNpmProvenancePolicy({
        version: 1,
        packages: {
          example: {
            certificateIssuer: 'https://token.actions.githubusercontent.com',
            certificateIdentity:
              'https://github.com/acme/example/.github/workflows/release.yml@refs/tags/v1.2.3',
            sourceRepository: 'https://github.com/acme/example'
          }
        }
      });
      const verifier = vi.fn();
      const result = await scanDependencies(root, {
        offline: true,
        npmProvenancePolicy: policy,
        npmProvenanceVerifier: verifier
      });
      expect(verifier).not.toHaveBeenCalled();
      expect(result.npmProvenance).toMatchObject([
        {
          name: 'example',
          status: 'unavailable',
          reason: 'registry_metadata_unavailable',
          artifactIntegrity: 'declared-not-verified'
        }
      ]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('uses exact resolved transitive versions instead of package.json specifiers', async () => {
    analyzePackageMock.mockClear();
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-deps-'));

    try {
      await writeFile(
        path.join(root, 'package.json'),
        JSON.stringify({
          dependencies: {
            wrapper: 'workspace:*',
            alias: 'npm:actual-package@^1.0.0',
            tagged: 'latest',
            gitdep: 'github:example/repo'
          }
        })
      );
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: {
                wrapper: 'workspace:*'
              }
            },
            'node_modules/wrapper': {
              version: '1.2.3',
              ...publicNpmSource('wrapper', '1.2.3'),
              dependencies: {
                request: '^2.0.0',
                'old-lib': '^1.0.0'
              }
            },
            'node_modules/request': {
              version: '2.88.2',
              ...publicNpmSource('request', '2.88.2')
            },
            'node_modules/old-lib': {
              version: '1.4.7',
              ...publicNpmSource('old-lib', '1.4.7'),
              dependencies: {
                'orphan-lib': '^3.0.0'
              }
            },
            'node_modules/orphan-lib': {
              version: '3.1.0',
              ...publicNpmSource('orphan-lib', '3.1.0'),
              dependencies: {
                'stale-lib': '^4.0.0'
              }
            },
            'node_modules/stale-lib': {
              version: '4.0.2',
              ...publicNpmSource('stale-lib', '4.0.2')
            }
          }
        })
      );

      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const result = await scanDependencies(root);
      const analyzed = analyzePackageMock.mock.calls.map(
        ([dependency]) => dependency
      );

      expect(result.summary.totalDependencies).toBe(5);
      expect(result.packages).toHaveLength(5);
      expect(result.summary.deprecated).toBe(1);
      expect(result.summary.outdated).toBe(1);
      expect('dependencyHealth' in result).toBe(false);
      expect(analyzed).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ name: 'wrapper', version: '1.2.3' }),
          expect.objectContaining({ name: 'request', version: '2.88.2' }),
          expect.objectContaining({ name: 'old-lib', version: '1.4.7' }),
          expect.objectContaining({ name: 'orphan-lib', version: '3.1.0' }),
          expect.objectContaining({ name: 'stale-lib', version: '4.0.2' })
        ])
      );
      expect(
        analyzed.some((dependency) => dependency.version === 'workspace:*')
      ).toBe(false);
      expect(
        analyzed.some((dependency) => dependency.version === 'latest')
      ).toBe(false);
      expect(
        result.findings.some((finding) =>
          finding.id.includes('DEPRECATED-REQUEST-2-88-2')
        )
      ).toBe(true);
      expect(
        result.findings.some((finding) =>
          finding.id.includes('OUTDATED-OLD-LIB-1-4-7')
        )
      ).toBe(true);
      expect(
        result.findings.some((finding) => finding.id.includes('NO-MAINTAINERS'))
      ).toBe(true);
      expect(
        result.findings.some((finding) => finding.id.includes('STALE'))
      ).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('keeps findings unique when multiple resolved versions of one transitive package exist', async () => {
    analyzePackageMock.mockClear();
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-deps-versions-'));

    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: {
                first: '^1.0.0',
                second: '^1.0.0'
              }
            },
            'node_modules/first': {
              version: '1.0.0',
              ...publicNpmSource('first', '1.0.0'),
              dependencies: {
                duplicate: '^1.0.0'
              }
            },
            'node_modules/first/node_modules/duplicate': {
              version: '1.0.0',
              ...publicNpmSource('duplicate', '1.0.0')
            },
            'node_modules/second': {
              version: '1.0.0',
              ...publicNpmSource('second', '1.0.0'),
              dependencies: {
                duplicate: '^2.0.0'
              }
            },
            'node_modules/second/node_modules/duplicate': {
              version: '2.0.0',
              ...publicNpmSource('duplicate', '2.0.0')
            }
          }
        })
      );

      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const result = await scanDependencies(root);
      const duplicateFindings = result.findings.filter(
        (finding) =>
          finding.ruleId === 'TOOLIP-DEP-DEPRECATED' &&
          finding.metadata?.package === 'duplicate'
      );

      expect(result.summary.totalDependencies).toBe(4);
      expect(result.packages).toHaveLength(4);
      expect(duplicateFindings.map((finding) => finding.id).sort()).toEqual([
        'TOOLIP-DEP-DEPRECATED-DUPLICATE-1-0-0',
        'TOOLIP-DEP-DEPRECATED-DUPLICATE-2-0-0'
      ]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('does not report manifest ranges as installed when package-lock.json is absent', async () => {
    analyzePackageMock.mockClear();
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-deps-manifest-'));

    try {
      await writeFile(
        path.join(root, 'package.json'),
        JSON.stringify({
          dependencies: {
            request: '^2.0.0'
          },
          devDependencies: {
            'old-lib': '~1.4.0'
          },
          optionalDependencies: {
            'optional-lib': 'latest'
          },
          peerDependencies: {
            'peer-lib': '>=1'
          }
        })
      );

      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const result = await scanDependencies(root);
      const analyzed = analyzePackageMock.mock.calls.map(
        ([dependency]) => dependency
      );

      expect(result.summary.totalDependencies).toBe(4);
      expect(result.packages).toHaveLength(0);
      expect(analyzed).toEqual([]);
      expect(result.coverage.state).toBe('failed');
      expect(result.coverage.eligible).toBe(4);
      expect(result.coverage.skipped).toBe(0);
      expect(result.coverage.failed).toBe(4);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('does not send scoped or custom-registry package identities to public npm by default', async () => {
    analyzePackageMock.mockClear();
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-deps-private-'));
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: {
                '@private/secret': '1.0.0',
                'custom-library': '2.0.0'
              }
            },
            'node_modules/@private/secret': { version: '1.0.0' },
            'node_modules/custom-library': {
              version: '2.0.0',
              resolved:
                'https://packages.example.test/custom-library/-/custom-library-2.0.0.tgz'
            }
          }
        })
      );

      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const result = await scanDependencies(root);

      expect(analyzePackageMock).not.toHaveBeenCalled();
      expect(result.coverage.state).toBe('failed');
      expect(result.failures).toHaveLength(2);
      expect(
        result.failures.every((failure) => failure.kind === 'unavailable')
      ).toBe(true);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('permits public scoped package metadata only with explicit consent', async () => {
    analyzePackageMock.mockClear();
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-deps-public-scope-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': {
              name: 'fixture',
              version: '1.0.0',
              dependencies: { '@public/library': '1.0.0' }
            },
            'node_modules/@public/library': {
              version: '1.0.0',
              resolved:
                'https://registry.npmjs.org/@public%2flibrary/-/library-1.0.0.tgz'
            }
          }
        })
      );

      const { scanDependencies } =
        await import('../src/core/dependency-scan.js');
      const result = await scanDependencies(root, { allowPublicScope: true });

      expect(analyzePackageMock).toHaveBeenCalledTimes(1);
      expect(result.coverage.state).toBe('complete');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

it('reuses only fresh, authenticated npm health in offline mode without a registry call', async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-offline-health-'));
  try {
    const project = path.join(root, 'project');
    await (await import('node:fs/promises')).mkdir(project);
    await writeFile(
      path.join(project, 'package.json'),
      JSON.stringify({ name: 'fixture', dependencies: { example: '1.2.0' } })
    );
    await writeFile(
      path.join(project, 'package-lock.json'),
      JSON.stringify({
        lockfileVersion: 3,
        packages: {
          '': {
            name: 'fixture',
            version: '1.0.0',
            dependencies: { example: '1.2.0' }
          },
          'node_modules/example': {
            version: '1.2.0',
            ...publicNpmSource('example', '1.2.0')
          }
        }
      })
    );
    const { scanDependencies } = await import('../src/core/dependency-scan.js');
    const key = generateKeyPairSync('ed25519');
    const file = path.join(root, 'snapshot.json');
    const signing = await AdvisorySnapshotCache.open(file, {
      signingPrivateKeyPem: key.privateKey
        .export({ type: 'pkcs8', format: 'pem' })
        .toString(),
      signingKeyId: 'test-health'
    });
    const online = await scanDependencies(project, { providerCache: signing });
    expect(online.coverage.state).toBe('complete');
    await signing.flush();
    const publicKey = key.publicKey
      .export({ type: 'spki', format: 'pem' })
      .toString();
    const verified = await AdvisorySnapshotCache.open(file, {
      trustedPublicKeyPem: publicKey,
      trustedKeyId: 'test-health',
      requireSignature: true
    });
    const calls = analyzePackageMock.mock.calls.length;
    const result = await scanDependencies(project, {
      offline: true,
      providerCache: verified
    });
    expect(result.coverage.state).toBe('complete');
    expect(result.packages).toEqual(online.packages);
    expect(analyzePackageMock.mock.calls.length).toBe(calls);
    const unsigned = await AdvisorySnapshotCache.open(file);
    expect(
      (
        await scanDependencies(project, {
          offline: true,
          providerCache: unsigned
        })
      ).coverage.state
    ).not.toBe('complete');
    const stale = await AdvisorySnapshotCache.open(file, {
      trustedPublicKeyPem: publicKey,
      trustedKeyId: 'test-health',
      requireSignature: true,
      now: () => new Date(Date.now() + 31 * 86400000)
    });
    expect(
      (await scanDependencies(project, { offline: true, providerCache: stale }))
        .coverage.state
    ).not.toBe('complete');
    expect(analyzePackageMock.mock.calls.length).toBe(calls);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
