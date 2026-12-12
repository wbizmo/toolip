import { describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync } from 'node:crypto';
import { mkdtemp, rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {
  enrichAdvisories,
  matchAdvisoryClaims
} from '../src/providers/intelligence/advisory-enrichment.js';
import { AdvisorySnapshotCache } from '../src/providers/intelligence/snapshot-cache.js';

describe('Batch 18 exact version and signed evidence boundaries', () => {
  it.each([
    [
      'PyPI',
      'pip',
      'urllib3',
      'urllib3',
      '1.26.16',
      '1.26.17',
      '>= 1.26.0, < 1.26.17'
    ],
    [
      'PyPI',
      'pip',
      'Example_Package',
      'example-package',
      '1.2',
      '1.3',
      '>= 1.0, < 1.3'
    ],
    [
      'Maven',
      'maven',
      'org.apache.commons:commons-text',
      'org.apache.commons:commons-text',
      '1.9',
      '1.10.0',
      '>= 1.5, < 1.10.0'
    ],
    [
      'Packagist',
      'composer',
      'symfony/http-foundation',
      'symfony/http-foundation',
      '7.1.6',
      '7.1.7',
      '>= 7.0.0, < 7.1.7'
    ]
  ])(
    'matches supported numeric release interval for %s %s',
    (ecosystem, provider, name, claimName, vulnerable, fixed, range) => {
      const sources = [
        {
          source: 'GHSA' as const,
          status: 'available' as const,
          records: [
            {
              id: 'GHSA-abcd-1234-efgh',
              type: 'reviewed',
              packageClaims: [
                { ecosystem: provider, package: claimName, range }
              ]
            }
          ]
        }
      ];
      expect(
        matchAdvisoryClaims(sources, { ecosystem, name, version: vulnerable })
          .status
      ).toBe('affected');
      expect(
        matchAdvisoryClaims(sources, { ecosystem, name, version: fixed }).status
      ).toBe('unknown');
      expect(
        matchAdvisoryClaims(sources, { ecosystem, name, version: fixed }).claims
      ).toContainEqual({ id: 'GHSA-abcd-1234-efgh', state: 'outside-range' });
    }
  );
  it('does not treat an overlong provider range as a truncated match', async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({
        ghsa_id: 'GHSA-abcd-1234-efgh',
        type: 'reviewed',
        vulnerabilities: [
          {
            package: { ecosystem: 'npm', name: 'example' },
            vulnerable_version_range:
              '< 2.0.0' + ' '.repeat(1024) + ', >= 3.0.0'
          }
        ]
      })
    );
    const result = await enrichAdvisories(['GHSA-abcd-1234-efgh'], {
      online: true,
      fetchImplementation: fetcher
    });
    expect(
      matchAdvisoryClaims(result.advisories[0]?.sources ?? [], {
        ecosystem: 'npm',
        name: 'example',
        version: '1.0.0'
      }).status
    ).toBe('unknown');
  });
  it('rejects malformed package-claim arrays rather than certifying empty coverage', async () => {
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({
        ghsa_id: 'GHSA-abcd-1234-efgh',
        type: 'reviewed',
        vulnerabilities: { bad: true }
      })
    );
    expect(
      (
        await enrichAdvisories(['GHSA-abcd-1234-efgh'], {
          online: true,
          fetchImplementation: fetcher
        })
      ).state
    ).toBe('incomplete');
  });
  it('does not treat unsigned pending updates as part of a verified snapshot', async () => {
    const root = await mkdtemp(
      path.join(os.tmpdir(), 'toolip-verified-cache-')
    );
    try {
      const keys = generateKeyPairSync('ed25519');
      const file = path.join(root, 'snapshot.json');
      const signingPrivateKeyPem = keys.privateKey
        .export({ type: 'pkcs8', format: 'pem' })
        .toString();
      const trustedPublicKeyPem = keys.publicKey
        .export({ type: 'spki', format: 'pem' })
        .toString();
      const writer = await AdvisorySnapshotCache.open(file, {
        signingPrivateKeyPem,
        signingKeyId: 'fixture'
      });
      const id = 'GHSA-abcd-1234-efgh';
      const key = 'advisory-enrichment:v1:GHSA:' + id;
      await writer.set(key, {
        source: 'GHSA',
        status: 'available',
        records: [{ id, type: 'reviewed', packageClaims: [] }]
      });
      await writer.flush();
      const cache = await AdvisorySnapshotCache.open(file, {
        trustedPublicKeyPem,
        trustedKeyId: 'fixture',
        requireSignature: true
      });
      await cache.set(key, {
        source: 'GHSA',
        status: 'available',
        records: [
          {
            id,
            type: 'reviewed',
            packageClaims: [
              { ecosystem: 'npm', package: 'example', range: '< 2.0.0' }
            ]
          }
        ]
      });
      const result = await enrichAdvisories([id], { offline: true, cache });
      expect(
        matchAdvisoryClaims(result.advisories[0]?.sources ?? [], {
          ecosystem: 'npm',
          name: 'example',
          version: '1.0.0'
        }).status
      ).toBe('unknown');
      expect(
        result.advisories[0]?.sources[0]?.records[0]?.packageClaims
      ).toEqual([]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});
