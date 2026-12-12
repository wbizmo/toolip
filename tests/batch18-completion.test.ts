import { describe, expect, it, vi } from 'vitest';
import { mkdtemp, rm, mkdir, writeFile } from 'node:fs/promises';
import { generateKeyPairSync, createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { advise, loadPatchContext } from '../src/assistant/advice.js';
import {
  enrichAdvisories,
  matchAdvisoryClaims
} from '../src/providers/intelligence/advisory-enrichment.js';
import {
  getExternalSecret,
  listExternalSecrets,
  mutateExternalSecret,
  providerCapabilities
} from '../src/vault/providers/external.js';
import { optionalJson } from '../src/core/optional-http.js';
import { AdvisorySnapshotCache } from '../src/providers/intelligence/snapshot-cache.js';

describe('Batch 18 completion boundaries', () => {
  it('emits a value-free success audit for an explicitly authorized vault read', async () => {
    const scope = { project: 'project', environment: 'dev' };
    const audit = vi.fn();
    const config = {
      provider: 'vault' as const,
      origin: 'https://vault.example.com',
      mount: 'secret',
      credential: 'fixture-credential'
    };
    const fetcher = vi.fn<typeof fetch>(async () =>
      Response.json({ data: { data: { value: 'fixture-value' } } })
    );
    expect(
      await getExternalSecret(config, scope, scope, 'secret-name', {
        consent: true,
        fetchImplementation: fetcher,
        audit
      })
    ).toBe('fixture-value');
    expect(audit).toHaveBeenCalledTimes(1);
    const event = audit.mock.calls[0]?.[0];
    expect(event).toMatchObject({
      provider: 'vault',
      operation: 'get',
      outcome: 'success'
    });
    expect(JSON.stringify(event)).not.toMatch(
      /fixture-value|fixture-credential|secret-name|project/
    );
  });

  it('returns signed fresh offline advisory metadata without contacting providers', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-advisory-'));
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
      const fetcher = vi.fn<typeof fetch>(async () =>
        Response.json({
          ghsa_id: 'GHSA-abcd-1234-efgh',
          type: 'reviewed',
          vulnerabilities: []
        })
      );
      const ids = ['GHSA-abcd-1234-efgh'];
      expect(
        (
          await enrichAdvisories(ids, {
            online: true,
            fetchImplementation: fetcher,
            cache: writer
          })
        ).state
      ).toBe('complete');
      await writer.flush();
      const cache = await AdvisorySnapshotCache.open(file, {
        trustedPublicKeyPem,
        trustedKeyId: 'fixture',
        requireSignature: true
      });
      fetcher.mockClear();
      const result = await enrichAdvisories(ids, {
        offline: true,
        cache,
        fetchImplementation: fetcher
      });
      expect(result.state).toBe('complete');
      expect(fetcher).not.toHaveBeenCalled();
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it('retains a bounded dry-run replacement as unverified review material', async () => {
    const evidence = {
      findingId: 'TLP-1',
      severity: 'high',
      category: 'configuration',
      title: 'Local finding',
      evidence: 'Observed unsafe setting',
      recommendation: 'Review',
      location: 'src/config.ts'
    };
    const provider = vi.fn(async () => ({
      explanation: 'Review setting',
      proposal: 'Change the setting after tests',
      replacement: 'const enabled = false;'
    }));
    const result = await advise(evidence, 'suggest-fix', {
      provider,
      consent: true,
      patchContext: {
        line: 3,
        before: 'const enabled = true;',
        file: 'src/config.ts',
        sha256: 'a'.repeat(64)
      }
    });
    expect(result).toMatchObject({
      isVerified: false,
      dryRun: true,
      requiresHumanReview: true,
      proposedPatch: {
        file: 'src/config.ts',
        line: 3,
        before: 'const enabled = true;',
        after: 'const enabled = false;',
        baseSha256: 'a'.repeat(64)
      }
    });
  });
  it('supports scoped list and CAS mutation without returning a secret', async () => {
    const scope = { project: 'project', environment: 'dev' };
    const config = {
      provider: 'vault' as const,
      origin: 'https://vault.example.com',
      mount: 'secret',
      credential: 'fixture-credential'
    };
    const fetcher = vi.fn<typeof fetch>(async (_url, init) =>
      init?.method === 'PATCH'
        ? Response.json({ data: { version: 3 } })
        : Response.json({ data: { keys: ['key', 'folder/'] } })
    );
    expect(
      await listExternalSecrets(config, scope, scope, {
        consent: true,
        fetchImplementation: fetcher
      })
    ).toEqual(['key']);
    expect(
      await mutateExternalSecret(
        config,
        scope,
        scope,
        'key',
        { operation: 'set', value: 'fixture-secret', cas: 2 },
        { consent: true, fetchImplementation: fetcher }
      )
    ).toEqual({ state: 'updated' });
    expect(JSON.parse(String(fetcher.mock.calls[1]?.[1]?.body))).toMatchObject({
      options: { cas: 2 }
    });
    expect(fetcher.mock.calls[1]?.[1]?.headers).toMatchObject({
      'content-type': 'application/merge-patch+json'
    });
    await expect(
      mutateExternalSecret(
        config,
        scope,
        scope,
        'key',
        { operation: 'set', value: 'test', cas: 0 },
        { consent: true, fetchImplementation: fetcher }
      )
    ).rejects.toThrow();
    expect(providerCapabilities('1password').set).toBe(false);
    expect(providerCapabilities('vault').rotate).toBe(false);
    await expect(
      mutateExternalSecret(
        config,
        scope,
        scope,
        'key',
        { operation: 'set', value: 'fixture-secret' },
        { consent: true, fetchImplementation: fetcher }
      )
    ).rejects.toThrow();
    expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it('fails closed on expired credentials and emits only a failure event', async () => {
    const scope = { project: 'project', environment: 'dev' };
    const config = {
      provider: 'vault' as const,
      origin: 'https://vault.example.com',
      mount: 'secret',
      credential: 'fixture-credential'
    };
    const fetcher = vi.fn<typeof fetch>();
    const audit = vi.fn();
    await expect(
      getExternalSecret(config, scope, scope, 'key', {
        consent: true,
        expiresAt: '2000-01-01T00:00:00Z',
        fetchImplementation: fetcher,
        audit
      })
    ).rejects.toThrow();
    expect(fetcher).not.toHaveBeenCalled();
    expect(audit).toHaveBeenCalledWith(
      expect.objectContaining({ outcome: 'failed' })
    );
  });
  it('does not interpret unsupported or withdrawn ranges or CPE metadata as a package match', () => {
    const sources = [
      {
        source: 'GHSA' as const,
        status: 'available' as const,
        records: [
          {
            id: 'GHSA-abcd-1234-efgh',
            type: 'reviewed',
            packageClaims: [
              {
                ecosystem: 'npm',
                package: 'example',
                range: '>= 1.0.0, < 2.0.0'
              }
            ]
          }
        ]
      }
    ];
    expect(
      matchAdvisoryClaims(sources, {
        ecosystem: 'npm',
        name: 'example',
        version: '1.5.0'
      }).status
    ).toBe('affected');
    expect(
      matchAdvisoryClaims(sources, {
        ecosystem: 'npm',
        name: 'example',
        version: '2.0.0'
      }).status
    ).toBe('unknown');
    expect(
      matchAdvisoryClaims(sources, {
        ecosystem: 'PyPI',
        name: 'example',
        version: '1.5.0'
      }).status
    ).toBe('unknown');
    expect(
      matchAdvisoryClaims(
        [
          {
            source: 'NVD',
            status: 'available',
            records: [{ id: 'CVE-2024-1234' }]
          }
        ],
        { ecosystem: 'npm', name: 'example', version: '1.5.0' }
      ).status
    ).toBe('unknown');
  });
  it('rejects an out-of-project patch location before reading it', async () => {
    const parent = await mkdtemp(path.join(os.tmpdir(), 'toolip-patch-'));
    try {
      const root = path.join(parent, 'project');
      await mkdir(root);
      await writeFile(path.join(parent, 'outside.ts'), 'outside');
      const bytes = Buffer.from('\uFEFFx\n');
      await writeFile(path.join(root, 'inside.ts'), bytes);
      await expect(loadPatchContext(root, '../outside.ts', 1)).rejects.toThrow(
        'not an eligible project file'
      );
      expect((await loadPatchContext(root, 'inside.ts', 1)).sha256).toBe(
        createHash('sha256').update(bytes).digest('hex')
      );
      await expect(loadPatchContext(root, 'inside.ts', 2)).rejects.toThrow(
        'Patch line is missing'
      );
    } finally {
      await rm(parent, { recursive: true, force: true });
    }
  });
  it('retries transient read errors only and does not retry writes', async () => {
    let attempts = 0;
    const fetcher = vi.fn<typeof fetch>(async () =>
      ++attempts === 1
        ? new Response('', { status: 503, headers: { 'retry-after': '0' } })
        : Response.json({ ok: true })
    );
    const url = new URL('https://example.com');
    expect(
      await optionalJson(url, {
        allowed: true,
        retryRead: true,
        fetchImplementation: fetcher
      })
    ).toEqual({ ok: true });
    expect(attempts).toBe(2);
    attempts = 0;
    await expect(
      optionalJson(url, {
        allowed: true,
        retryRead: true,
        method: 'POST',
        fetchImplementation: fetcher
      })
    ).rejects.toThrow();
    expect(attempts).toBe(1);
  });
});
