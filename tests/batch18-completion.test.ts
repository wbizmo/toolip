import { describe, expect, it, vi } from 'vitest';
import { mkdtemp, rm, mkdir, writeFile } from 'node:fs/promises';
import { generateKeyPairSync, createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import {
  advise,
  loadPatchContext,
  loadAdviceEvidence
} from '../src/assistant/advice.js';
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

describe('Batch 18 review regressions', () => {
  it('supports safe spaced paths and tabs and rejects Unicode multiline model replacements', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-advice-review-'));
    try {
      await writeFile(path.join(root, 'safe file.ts'), '\tconst x = 1;\n');
      const patch = await loadPatchContext(root, 'safe file.ts', 1);
      expect(patch.before).toBe('\tconst x = 1;');
      const evidence = {
        findingId: 'TLP-1',
        severity: 'high',
        category: 'configuration',
        title: 'fixture',
        evidence: 'fixture',
        recommendation: 'review',
        location: 'safe file.ts'
      };
      const result = await advise(evidence, 'suggest-fix', {
        consent: true,
        patchContext: patch,
        provider: async () => ({
          explanation: 'Review',
          proposal: 'Manual',
          replacement: 'x;\u2028y;'
        })
      });
      expect(result.status).toBe('unverified-model-advice');
      expect(result).not.toHaveProperty('proposedPatch');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
  it('redacts whole evidence before cutting display and disambiguates exact file', async () => {
    const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-report-review-'));
    try {
      const file = path.join(root, 'report.json');
      const finding = {
        id: 'TLP-1',
        severity: 'high',
        category: 'configuration',
        title: 'fixture',
        message: 'https://' + 'fixture-user-'.repeat(200) + '@example.test/',
        recommendation: 'review'
      };
      await writeFile(
        file,
        JSON.stringify({
          tool: 'toolip',
          root,
          findings: [
            { ...finding, file: 'a.ts' },
            { ...finding, file: 'b.ts' }
          ]
        })
      );
      await expect(loadAdviceEvidence(file, 'TLP-1', root)).rejects.toThrow(
        'ambiguous'
      );
      const evidence = await loadAdviceEvidence(file, 'TLP-1', root, {
        file: 'b.ts'
      });
      expect(evidence.location).toBe('b.ts');
      expect(evidence.evidence).not.toContain('fixture-user');
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
  it('preserves supported Vault leaves and counts unsupported names without exposing them', async () => {
    const config = {
      provider: 'vault' as const,
      origin: 'https://vault.example.com',
      mount: 'secret',
      credential: 'fixture'
    };
    const scope = { project: 'p', environment: 'dev' };
    const warn = vi.fn();
    expect(
      await listExternalSecrets(config, scope, scope, {
        consent: true,
        warn,
        fetchImplementation: async () =>
          Response.json({
            data: { keys: ['api-key', 'db.password', 'folder/'] }
          })
      })
    ).toEqual(['api-key']);
    expect(warn).toHaveBeenCalledWith(
      'Unsupported Vault leaf names omitted: 1'
    );
  });
  it('audits a lost mutation response as unknown and a definite rejection as failed', async () => {
    const config = {
      provider: 'vault' as const,
      origin: 'https://vault.example.com',
      mount: 'secret',
      credential: 'fixture'
    };
    const scope = { project: 'p', environment: 'dev' };
    const audit = vi.fn();
    const fetcher = vi.fn<typeof fetch>(async () => {
      throw Error('lost response');
    });
    await expect(
      mutateExternalSecret(
        config,
        scope,
        scope,
        'key',
        { operation: 'set', value: 'fixture', cas: 1 },
        { consent: true, audit, fetchImplementation: fetcher }
      )
    ).rejects.toThrow('unknown');
    expect(audit).toHaveBeenLastCalledWith(
      expect.objectContaining({ outcome: 'unknown' })
    );
    expect(fetcher).toHaveBeenCalledTimes(1);
    await expect(
      mutateExternalSecret(
        config,
        scope,
        scope,
        'key',
        { operation: 'set', value: 'fixture', cas: 1 },
        {
          consent: true,
          audit,
          fetchImplementation: async () => new Response('', { status: 403 })
        }
      )
    ).rejects.toThrow();
    expect(audit).toHaveBeenLastCalledWith(
      expect.objectContaining({ outcome: 'failed' })
    );
  });
  it('retries AWS read POST but distinguishes acknowledged noncurrent versions', async () => {
    const scope = { project: 'p', environment: 'dev' };
    const arn =
      'arn:aws:secretsmanager:us-east-1:123456789012:secret:p/dev/key-abcdef';
    const config = {
      provider: 'aws' as const,
      region: 'us-east-1',
      account: '123456789012',
      accessKey: 'A'.repeat(20),
      signingKey: 'fixture',
      sessionCredential: 'fixture',
      secretArn: arn
    };
    let calls = 0;
    const read = async () =>
      ++calls === 1
        ? new Response('', { status: 503, headers: { 'retry-after': '0' } })
        : Response.json({
            Name: 'p/dev/key',
            ARN: arn,
            SecretString: 'fixture'
          });
    expect(
      await getExternalSecret(config, scope, scope, 'key', {
        consent: true,
        fetchImplementation: read
      })
    ).toBe('fixture');
    expect(calls).toBe(2);
    const id = 'a'.repeat(32);
    expect(
      await mutateExternalSecret(
        config,
        scope,
        scope,
        'key',
        { operation: 'set', value: 'fixture', requestId: id },
        {
          consent: true,
          fetchImplementation: async () =>
            Response.json({
              ARN: arn,
              VersionId: id,
              VersionStages: ['AWSPREVIOUS']
            })
        }
      )
    ).toEqual({ state: 'version-not-current' });
  });
  it('does not retry with expired credentials', async () => {
    const config = {
      provider: 'vault' as const,
      origin: 'https://vault.example.com',
      mount: 'secret',
      credential: 'fixture'
    };
    const scope = { project: 'p', environment: 'dev' };
    const fetcher = vi.fn<typeof fetch>(
      async () =>
        new Response('', { status: 503, headers: { 'retry-after': '1' } })
    );
    await expect(
      getExternalSecret(config, scope, scope, 'key', {
        consent: true,
        expiresAt: new Date(Date.now() + 300).toISOString(),
        fetchImplementation: fetcher
      })
    ).rejects.toThrow();
    expect(fetcher).toHaveBeenCalledTimes(1);
  });
});
