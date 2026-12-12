import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  assertNpmLockEntryLimit,
  assertNpmLockByteLimit,
  readNpmDependencyGraph,
  readNpmDependencyInventory
} from '../src/core/dependencies/inventory.js';

describe('npm dependency inventory', () => {
  it('allows the root metadata entry in addition to the exact dependency limit', () => {
    const packages = {
      '': { version: '1.0.0' },
      'node_modules/a': { version: '1.0.0' },
      'node_modules/b': { version: '1.0.0' }
    };
    expect(() => assertNpmLockEntryLimit(packages, 2)).not.toThrow();
    expect(() => assertNpmLockEntryLimit(packages, 1)).toThrow('1-entry limit');
  });

  it('checks the byte budget of captured npm lockfile text including multibyte characters', () => {
    expect(() => assertNpmLockByteLimit('abc', 3)).not.toThrow();
    expect(() => assertNpmLockByteLimit('éé', 3)).toThrow(
      'npm lockfile exceeds the bounded byte limit'
    );
  });

  it('counts malformed and workspace records against the dependency limit', () => {
    const packages = Object.assign(Object.create(null), {
      '': {},
      'packages/workspace': {},
      'node_modules/broken': null
    });
    expect(() => assertNpmLockEntryLimit(packages, 2)).not.toThrow();
    expect(() => assertNpmLockEntryLimit(packages, 1)).toThrow('1-entry limit');
  });

  it('fails closed for authoritative shrinkwrap instead of trusting a conflicting package lock', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-inventory-shrinkwrap-')
    );
    try {
      const lock = (version: string) =>
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { minimist: '1.2.5' } },
            'node_modules/minimist': { version }
          }
        });
      await writeFile(path.join(root, 'package-lock.json'), lock('1.2.6'));
      const packageOnly = await readNpmDependencyGraph(root);
      expect(packageOnly.complete).toBe(true);
      expect(packageOnly.packages[0]?.version).toBe('1.2.6');
      await writeFile(path.join(root, 'npm-shrinkwrap.json'), lock('1.2.5'));
      await expect(readNpmDependencyGraph(root)).rejects.toMatchObject({
        code: 'DEPENDENCY_LOCKFILE_UNSUPPORTED'
      });
      const files = new Map([
        ['package-lock.json', lock('1.2.6')],
        ['npm-shrinkwrap.json', lock('1.2.5')]
      ]);
      await expect(
        readNpmDependencyGraph(root, {
          files: [...files.keys()],
          hasFile: (name) => files.has(name),
          readText: (name) => files.get(name)
        })
      ).rejects.toMatchObject({ code: 'DEPENDENCY_LOCKFILE_UNSUPPORTED' });
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('marks malformed package-map shapes and records incomplete instead of empty graphs', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-inventory-shape-')
    );
    try {
      const malformedLockfiles = [
        { lockfileVersion: 3, packages: 7 },
        {
          lockfileVersion: 3,
          packages: {
            'node_modules/broken': { version: '1.0.0', dependencies: 'bad' }
          }
        },
        {
          lockfileVersion: 3,
          packages: {
            'node_modules/broken': { name: 7, version: '1.0.0' }
          }
        },
        {
          lockfileVersion: 3,
          packages: {
            'node_modules/broken': {
              version: '1.0.0',
              peerDependenciesMeta: { optionalPeer: { optional: 'yes' } }
            }
          }
        },
        { lockfileVersion: 3, packages: { 'node_modules/broken': null } }
      ];

      for (const lockfile of malformedLockfiles) {
        await writeFile(
          path.join(root, 'package-lock.json'),
          JSON.stringify(lockfile)
        );
        if (typeof lockfile.packages !== 'object' || lockfile.packages === null)
          await expect(readNpmDependencyGraph(root)).rejects.toThrow(
            'packages object'
          );
        else {
          const graph = await readNpmDependencyGraph(root);
          expect(graph.complete).toBe(false);
          expect(graph.warnings).toContain(
            'npm-lockfile-package-entry-invalid'
          );
          expect(graph.packages).toEqual([]);
        }
      }
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('keeps prototype-like lock paths inert and warns for unidentified records', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-inventory-proto-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        '{"lockfileVersion":3,"packages":{"":{"dependencies":{}},"__proto__":{"version":"1.0.0"}}}'
      );
      const graph = await readNpmDependencyGraph(root);

      expect(graph.complete).toBe(false);
      expect(graph.warnings).toContain('npm-lockfile-package-name-unresolved');
      expect(graph.packages).toEqual([]);
      expect(Object.prototype).not.toHaveProperty('version');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('marks unreferenced versionless packages incomplete but accepts valid links', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-inventory-version-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { dependencies: {} },
            'node_modules/unresolved': {},
            'node_modules/workspace-link': {
              link: true,
              resolved: 'packages/workspace-link'
            },
            'packages/workspace-link': {
              name: 'workspace-link',
              version: '1.0.0'
            }
          }
        })
      );
      const graph = await readNpmDependencyGraph(root);

      expect(graph.complete).toBe(false);
      expect(graph.warnings).toContain('npm-lockfile-version-unresolved');
      expect(graph.packages.map((item) => item.name)).toEqual([
        'workspace-link'
      ]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('does not report an absent optional peer as a missing installed package', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-inventory-peer-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { 'optional-peer-owner': '1.0.0' } },
            'node_modules/optional-peer-owner': {
              version: '1.0.0',
              peerDependencies: { optionalPeer: '^2.0.0' },
              peerDependenciesMeta: { optionalPeer: { optional: true } }
            }
          }
        })
      );
      const graph = await readNpmDependencyGraph(root);

      expect(graph.complete).toBe(true);
      expect(graph.packages.map((item) => item.name)).toEqual([
        'optional-peer-owner'
      ]);
      expect(graph.edges).toHaveLength(1);
      expect(graph.unresolvedDependencies).toEqual([]);

      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { 'required-peer-owner': '1.0.0' } },
            'node_modules/required-peer-owner': {
              version: '1.0.0',
              peerDependencies: { requiredPeer: '^2.0.0' }
            }
          }
        })
      );
      const requiredPeerGraph = await readNpmDependencyGraph(root);
      expect(requiredPeerGraph.complete).toBe(false);
      expect(requiredPeerGraph.unresolvedDependencies).toContainEqual(
        expect.objectContaining({ name: 'requiredPeer' })
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('rejects range-shaped lock versions and removes credentials from resolved URLs', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-inventory-origin-')
    );
    try {
      await writeFile(
        path.join(root, 'package-lock.json'),
        JSON.stringify({
          lockfileVersion: 3,
          packages: {
            '': { dependencies: { ranged: '^1.0.0', private: '2.0.0' } },
            'node_modules/ranged': { version: '^1.0.0' },
            'node_modules/private': {
              version: '2.0.0',
              resolved:
                'https://alice:secret@registry.private.example/private/-/private-2.0.0.tgz?token=secret'
            }
          }
        })
      );

      const graph = await readNpmDependencyGraph(root);
      const privatePackage = graph.packages.find(
        (item) => item.name === 'private'
      );

      expect(graph.packages.map((item) => item.name)).toEqual(['private']);
      expect(privatePackage).toMatchObject({
        version: '2.0.0',
        resolved: 'https://registry.private.example/private/-/private-2.0.0.tgz'
      });
      expect(privatePackage?.registry).toBeUndefined();
      expect(graph.warnings).toContain('npm-lockfile-version-unresolved');
      expect(JSON.stringify(graph)).not.toContain('secret');
      expect(graph.complete).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('derives directness and edges from lock metadata rather than hoisting', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-inventory-'));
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
                'direct-package': '^2.0.0',
                'other-package': '^1.0.0'
              }
            },
            'node_modules/direct-package': {
              version: '2.0.0',
              dependencies: {
                'transitive-package': '^3.0.0',
                duplicated: '^1.0.0'
              }
            },
            'node_modules/transitive-package': {
              version: '3.0.0'
            },
            'node_modules/direct-package/node_modules/duplicated': {
              version: '1.0.0'
            },
            'node_modules/other-package': {
              version: '1.0.0',
              dependencies: {
                duplicated: '^2.0.0'
              }
            },
            'node_modules/other-package/node_modules/duplicated': {
              version: '2.0.0',
              dev: true
            }
          }
        })
      );

      const inventory = await readNpmDependencyInventory(root);
      const direct = inventory.find((item) => item.name === 'direct-package');
      const hoistedTransitive = inventory.find(
        (item) => item.name === 'transitive-package'
      );
      const duplicates = inventory.filter((item) => item.name === 'duplicated');

      expect(direct?.direct).toBe(true);
      expect(hoistedTransitive).toMatchObject({
        direct: false,
        installPath: 'node_modules/transitive-package'
      });
      expect(
        duplicates.map((item) => [item.version, item.installPath])
      ).toEqual([
        ['1.0.0', 'node_modules/direct-package/node_modules/duplicated'],
        ['2.0.0', 'node_modules/other-package/node_modules/duplicated']
      ]);

      const graph = await readNpmDependencyGraph(root);
      const directId = direct?.id;
      const transitiveId = hoistedTransitive?.id;

      expect(graph.edges).toContainEqual(
        expect.objectContaining({
          from: directId,
          to: transitiveId,
          name: 'transitive-package'
        })
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('resolves npm workspace link entries to the exact workspace package identity', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-inventory-workspace-')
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
              dependencies: {
                '@fixture/workspace-package': 'workspace:*'
              }
            },
            'node_modules/@fixture/workspace-package': {
              resolved: 'packages/workspace-package',
              link: true
            },
            'packages/workspace-package': {
              name: '@fixture/workspace-package',
              version: '1.5.0',
              dependencies: {
                'transitive-package': '^3.0.0'
              }
            },
            'node_modules/transitive-package': {
              version: '3.0.0'
            }
          }
        })
      );

      const graph = await readNpmDependencyGraph(root);
      const workspace = graph.packages.find(
        (item) => item.name === '@fixture/workspace-package'
      );
      const transitive = graph.packages.find(
        (item) => item.name === 'transitive-package'
      );

      expect(workspace).toMatchObject({
        version: '1.5.0',
        direct: true,
        installPath: 'packages/workspace-package'
      });
      expect(graph.rootDependencies).toContain(workspace?.id);
      expect(graph.edges).toContainEqual(
        expect.objectContaining({
          from: 'root',
          to: workspace?.id,
          name: '@fixture/workspace-package',
          requirement: 'workspace:*'
        })
      );
      expect(graph.edges).toContainEqual(
        expect.objectContaining({
          from: workspace?.id,
          to: transitive?.id,
          name: 'transitive-package'
        })
      );
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
