import { generateKeyPairSync, verify as verifySignature } from 'node:crypto';
import { describe, expect, it } from 'vitest';
import { GitHubAppApiClient } from '../../src/core/github/app-api.js';
import type {
  GitHubAppRepository,
  GitHubAppScanSummary,
  GitHubAppScanWork
} from '../../src/core/github/app-webhook.js';

const keyPair = generateKeyPairSync('rsa', { modulusLength: 2048 });
const privateKey = keyPair.privateKey
  .export({ type: 'pkcs8', format: 'pem' })
  .toString();
const publicKey = keyPair.publicKey;
const now = Date.parse('2026-11-07T00:00:00.000Z');
const installationToken = ['ghs_', 'test_installation_token_value'].join('');
const repository: GitHubAppRepository = {
  name: 'acme/service',
  installationId: 42,
  repositoryId: 123,
  root: '/srv/acme-service'
};
const work: GitHubAppScanWork = {
  kind: 'push',
  installationId: 42,
  repository: 'acme/service',
  repositoryId: 123,
  revision: 'a'.repeat(40),
  deliveryId: 'delivery-1'
};

function response(value: unknown, status: number): Response {
  return new Response(JSON.stringify(value), { status });
}

describe('least-privilege GitHub App check-run API', () => {
  it('signs a short-lived App JWT, scopes one-repository checks token, and uploads only a redacted result', async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    let tokenRequests = 0;
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        requests.push({ url, init });
        if (url.endsWith('/app/installations/42/access_tokens')) {
          tokenRequests++;
          return response(
            {
              token: installationToken,
              expires_at: '2026-11-07T01:00:00.000Z',
              repository_selection: 'selected',
              repositories: [{ id: 123 }],
              permissions: { checks: 'write', metadata: 'read' }
            },
            201
          );
        }
        return response({ id: 456 }, 201);
      }
    });

    const complete: GitHubAppScanSummary = {
      status: 'complete',
      findingCount: 0,
      revision: 'a'.repeat(40),
      snapshotId: 'b'.repeat(64)
    };
    await client.createSecurityCheck(work, repository, complete);
    await client.createSecurityCheck(
      { ...work, deliveryId: 'delivery-2' },
      repository,
      {
        ...complete,
        findingCount: 2,
        annotations: [
          {
            path: 'src/a.ts',
            line: 12,
            severity: 'high',
            ruleId: 'TLP-TEST-001'
          },
          {
            path: '../../etc/passwd',
            line: 1,
            severity: 'critical',
            ruleId: 'TLP-TEST-002'
          }
        ]
      }
    );
    await client.createSecurityCheck(
      { ...work, deliveryId: 'delivery-3' },
      repository,
      { ...complete, status: 'incomplete' }
    );

    expect(tokenRequests).toBe(1);
    const tokenRequest = requests[0];
    expect(tokenRequest?.url).toBe(
      'https://api.github.com/app/installations/42/access_tokens'
    );
    expect(JSON.parse(String(tokenRequest?.init.body))).toEqual({
      repository_ids: [123],
      permissions: { checks: 'write' }
    });
    const jwt = new Headers(tokenRequest?.init.headers)
      .get('authorization')
      ?.slice('Bearer '.length);
    expect(jwt).toBeDefined();
    const [header, payload, signature] = (jwt ?? '').split('.');
    expect(
      JSON.parse(Buffer.from(header ?? '', 'base64url').toString())
    ).toEqual({
      alg: 'RS256',
      typ: 'JWT'
    });
    expect(
      JSON.parse(Buffer.from(payload ?? '', 'base64url').toString())
    ).toMatchObject({
      iss: '12345',
      iat: Math.floor(now / 1_000) - 30,
      exp: Math.floor(now / 1_000) + 8 * 60
    });
    expect(
      verifySignature(
        'RSA-SHA256',
        Buffer.from(`${header}.${payload}`),
        publicKey,
        Buffer.from(signature ?? '', 'base64url')
      )
    ).toBe(true);

    const checks = requests.filter((request) =>
      request.url.endsWith('/check-runs')
    );
    expect(checks).toHaveLength(3);
    const checkBodies = checks.map(
      (request) =>
        JSON.parse(String(request.init.body)) as Record<string, unknown>
    );
    expect(checkBodies.map((body) => body.conclusion)).toEqual([
      'success',
      'failure',
      'failure'
    ]);
    expect(checkBodies[0]).toMatchObject({
      name: 'Toolip Security',
      head_sha: 'a'.repeat(40),
      status: 'completed',
      output: { title: 'Toolip scan completed with no findings' }
    });
    const annotatedOutput = checkBodies[1]?.output as Record<string, unknown>;
    expect(annotatedOutput?.annotations).toEqual([
      {
        path: 'src/a.ts',
        start_line: 12,
        end_line: 12,
        annotation_level: 'failure',
        message: expect.stringContaining('TLP-TEST-001')
      }
    ]);
    expect(JSON.stringify(checkBodies)).not.toContain('/srv/acme-service');
    expect(JSON.stringify(checkBodies)).not.toContain('/src/');
    expect(checkBodies).not.toContainEqual(
      expect.objectContaining({ source: expect.anything() })
    );
    expect(
      checks.every(
        (request) =>
          new Headers(request.init.headers).get('authorization') ===
          `Bearer ${installationToken}`
      )
    ).toBe(true);
  });

  it('fails closed for malformed scan identity and failed GitHub API responses', async () => {
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async () => response({ message: 'unavailable' }, 403)
    });
    await expect(
      client.createSecurityCheck(work, repository, {
        status: 'complete',
        findingCount: 0,
        revision: 'invalid'
      })
    ).rejects.toThrow('github-check-revision-unavailable');
    await expect(
      client.createSecurityCheck(work, repository, {
        status: 'incomplete',
        findingCount: 0,
        revision: 'a'.repeat(40)
      })
    ).rejects.toThrow('github-installation-token-request-failed');
    expect(() => new GitHubAppApiClient({ appId: '0', privateKey })).toThrow(
      'App ID is invalid'
    );
  });

  it('rejects RSA private keys below the 2048-bit minimum', () => {
    const weakKey = generateKeyPairSync('rsa', { modulusLength: 1024 })
      .privateKey.export({ type: 'pkcs8', format: 'pem' })
      .toString();
    expect(
      () => new GitHubAppApiClient({ appId: '12345', privateKey: weakKey })
    ).toThrow('at least 2048 bits');
  });

  it('rejects dot-segment repository names before requesting an installation token', async () => {
    let requests = 0;
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async () => {
        requests += 1;
        return response({}, 201);
      }
    });
    const unsafeRepository = { ...repository, name: 'acme/..' };
    await expect(
      client.createSecurityCheck(
        { ...work, repository: unsafeRepository.name },
        unsafeRepository,
        { status: 'incomplete', findingCount: 0, revision: work.revision }
      )
    ).rejects.toThrow('github-check-identity-mismatch');
    expect(requests).toBe(0);
  });

  it('requires a scan revision and rejects one different from its webhook work', async () => {
    let requests = 0;
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async () => {
        requests += 1;
        return response({}, 201);
      }
    });
    await expect(
      client.createSecurityCheck(work, repository, {
        status: 'complete',
        findingCount: 0
      })
    ).rejects.toThrow('github-check-revision-unavailable');
    expect(requests).toBe(0);
    await expect(
      client.createSecurityCheck(work, repository, {
        status: 'complete',
        findingCount: 0,
        revision: 'b'.repeat(40)
      })
    ).rejects.toThrow('github-check-revision-mismatch');
    expect(requests).toBe(0);
  });

  it('keeps cancellation and timeout active while reading an API response body', async () => {
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (_input, init = {}) => {
        let streamController:
          ReadableStreamDefaultController<Uint8Array> | undefined;
        const stream = new ReadableStream<Uint8Array>({
          start(value) {
            streamController = value;
          }
        });
        init.signal?.addEventListener(
          'abort',
          () => streamController?.error(new Error('aborted')),
          { once: true }
        );
        return new Response(stream, { status: 201 });
      }
    });
    const abort = new AbortController();
    const pending = client.createSecurityCheck(
      work,
      repository,
      { status: 'complete', findingCount: 0, revision: work.revision },
      abort.signal
    );
    await new Promise((resolve) => setTimeout(resolve, 10));
    abort.abort();
    await expect(pending).rejects.toThrow('github-api-request-aborted');
  });

  it('cancels rejected API response bodies instead of retaining them', async () => {
    let cancelled = false;
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async () => {
        const body = new ReadableStream<Uint8Array>({
          cancel() {
            cancelled = true;
          }
        });
        return new Response(body, { status: 403 });
      }
    });
    await expect(
      client.createSecurityCheck(work, repository, {
        status: 'incomplete',
        findingCount: 0,
        revision: work.revision
      })
    ).rejects.toThrow('github-installation-token-request-failed');
    expect(cancelled).toBe(true);
  });

  it('rejects an installation token response broader than the requested scope', async () => {
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async () =>
        response(
          {
            token: installationToken,
            expires_at: '2026-11-07T01:00:00.000Z',
            repository_selection: 'selected',
            repositories: [{ id: 123 }, { id: 456 }],
            permissions: { checks: 'write', contents: 'read' }
          },
          201
        )
    });
    await expect(
      client.createSecurityCheck(work, repository, {
        status: 'incomplete',
        findingCount: 0,
        revision: work.revision
      })
    ).rejects.toThrow('github-installation-token-response-invalid');
  });
});

describe('opt-in GitHub App review publisher', () => {
  const pr: GitHubAppScanWork = {
    ...work,
    kind: 'pull-request',
    baseRevision: 'b'.repeat(40),
    pullRequestNumber: 7,
    headRepositoryId: 456
  };
  const opted = { ...repository, pullRequestReview: true };
  const review = {
    commit_id: 'a'.repeat(40),
    event: 'COMMENT' as const,
    body: 'Partial diff only',
    comments: []
  };
  it('scopes a separate PR token and rechecks exact fork head and base before posting', async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    let claims = 0;
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        requests.push({ url, init });
        if (url.endsWith('/access_tokens')) {
          const body = JSON.parse(String(init.body));
          return response(
            {
              token: installationToken,
              expires_at: '2026-11-07T01:00:00.000Z',
              repository_selection: 'selected',
              repositories: [{ id: 123 }],
              permissions: { ...body.permissions, metadata: 'read' }
            },
            201
          );
        }
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?')) return response([], 200);
        if (init.method === 'GET')
          return response(
            {
              number: 7,
              state: 'open',
              draft: false,
              base: { sha: pr.baseRevision, repo: { id: 123 } },
              head: { sha: pr.revision, repo: { id: 456 } }
            },
            200
          );
        return response({ id: 1 }, 201);
      }
    });
    await client.createSecurityCheck(work, repository, {
      status: 'incomplete',
      findingCount: 0,
      revision: work.revision
    });
    expect(
      await client.publishPullRequestReview(pr, opted, review, async () => {
        claims++;
        return true;
      })
    ).toBe('published');
    expect(claims).toBe(1);
    expect(
      requests
        .filter((r) => r.url.endsWith('/access_tokens'))
        .map((r) => JSON.parse(String(r.init.body)).permissions)
    ).toEqual([{ checks: 'write' }, { pull_requests: 'write' }]);
    expect(
      requests.filter(
        (r) => r.init.method === 'GET' && r.url.endsWith('/pulls/7')
      )
    ).toHaveLength(3);
    expect(requests.at(-1)?.url).toBe(
      'https://api.github.com/repos/acme/service/pulls/7/reviews'
    );
    expect(
      await client.publishPullRequestReview(
        pr,
        opted,
        review,
        async () => false
      )
    ).toBe('duplicate');
    expect(requests.filter((r) => r.url.endsWith('/reviews'))).toHaveLength(1);
  });
  it('accepts a bounded comment page larger than the token response budget', async () => {
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        if (url.endsWith('/access_tokens'))
          return response(
            {
              token: installationToken,
              expires_at: '2026-11-07T01:00:00.000Z',
              repository_selection: 'selected',
              repositories: [{ id: 123 }],
              permissions: { pull_requests: 'write' }
            },
            201
          );
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?'))
          return response(
            Array.from({ length: 24 }, (_, i) => ({
              id: i + 1,
              body: 'x'.repeat(4000),
              path: 'src/a.ts',
              user: { login: 'human', type: 'User' }
            })),
            200
          );
        if (init.method === 'GET')
          return response(
            {
              number: 7,
              state: 'open',
              draft: false,
              base: { sha: pr.baseRevision, repo: { id: 123 } },
              head: { sha: pr.revision, repo: { id: 456 } }
            },
            200
          );
        return response({ id: 1 }, 201);
      }
    });
    expect(
      await client.publishPullRequestReview(pr, opted, review, async () => true)
    ).toBe('published');
  });
  it('releases a reservation when the PR becomes stale before any write', async () => {
    let reads = 0,
      claims = 0,
      releases = 0;
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        if (url.endsWith('/access_tokens'))
          return response(
            {
              token: installationToken,
              expires_at: '2026-11-07T01:00:00.000Z',
              repository_selection: 'selected',
              repositories: [{ id: 123 }],
              permissions: { pull_requests: 'write' }
            },
            201
          );
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?')) return response([], 200);
        if (init.method === 'GET')
          return response(
            {
              number: 7,
              state: 'open',
              draft: ++reads > 1,
              base: { sha: pr.baseRevision, repo: { id: 123 } },
              head: { sha: pr.revision, repo: { id: 456 } }
            },
            200
          );
        throw Error('unexpected write');
      }
    });
    const result = await client.publishPullRequestReview(
      pr,
      opted,
      review,
      async () => {
        claims++;
        return true;
      },
      undefined,
      async () => {
        releases++;
      }
    );
    expect(result).toBe('stale');
    expect(claims).toBe(1);
    expect(releases).toBe(1);
  });
  it('reconciles only App-authored existing finding threads and does not delete human comments', async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    const marker = '<!-- toolip-finding:' + 'f'.repeat(64) + ' -->';
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        requests.push({ url, init });
        if (url.endsWith('/access_tokens'))
          return response(
            {
              token: installationToken,
              expires_at: '2026-11-07T01:00:00.000Z',
              repository_selection: 'selected',
              repositories: [{ id: 123 }],
              permissions: { pull_requests: 'write' }
            },
            201
          );
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?'))
          return response(
            [
              {
                id: 21,
                user: { login: 'human', type: 'User' },
                body: marker,
                path: 'src/a.ts'
              },
              {
                id: 22,
                user: { login: 'toolip-security[bot]', type: 'Bot' },
                body: 'old ' + marker,
                path: 'src/a.ts'
              }
            ],
            200
          );
        if (init.method === 'GET')
          return response(
            {
              number: 7,
              state: 'open',
              draft: false,
              base: { sha: pr.baseRevision, repo: { id: 123 } },
              head: { sha: pr.revision, repo: { id: 456 } }
            },
            200
          );
        return response({ id: 1 }, init.method === 'PATCH' ? 200 : 201);
      }
    });
    expect(
      await client.publishPullRequestReview(
        pr,
        opted,
        {
          ...review,
          comments: [
            {
              path: 'src/a.ts',
              line: 2,
              side: 'RIGHT',
              body: 'safe finding ' + marker
            }
          ]
        },
        async () => true
      )
    ).toBe('published');
    const patches = requests.filter((r) => r.init.method === 'PATCH');
    expect(patches).toHaveLength(1);
    expect(patches[0]?.url).toBe(
      'https://api.github.com/repos/acme/service/pulls/comments/22'
    );
    expect(JSON.parse(String(patches[0]?.init.body)).body).toContain(
      'Current reviewed head'
    );
    expect(JSON.parse(String(requests.at(-1)?.init.body)).comments).toEqual([]);
    expect(requests.some((r) => r.url.endsWith('/comments/21'))).toBe(false);
  });
  it('rejects unopted or stale PR and does not claim or post', async () => {
    let requests = 0;
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input) => {
        requests++;
        return String(input).endsWith('/access_tokens')
          ? response(
              {
                token: installationToken,
                expires_at: '2026-11-07T01:00:00.000Z',
                repository_selection: 'selected',
                repositories: [{ id: 123 }],
                permissions: { pull_requests: 'write' }
              },
              201
            )
          : response(
              {
                number: 7,
                state: 'open',
                draft: false,
                base: { sha: pr.baseRevision, repo: { id: 123 } },
                head: { sha: 'c'.repeat(40), repo: { id: 456 } }
              },
              200
            );
      }
    });
    const claim = async () => {
      throw Error('must not claim stale review');
    };
    await expect(
      client.publishPullRequestReview(pr, repository, review, claim)
    ).rejects.toThrow('github-review-identity-mismatch');
    expect(requests).toBe(0);
    expect(
      await client.publishPullRequestReview(pr, opted, review, claim)
    ).toBe('stale');
    expect(requests).toBe(2);
  });
});

describe('safe PR finding reconciliation lifecycle', () => {
  const pr: GitHubAppScanWork = {
    ...work,
    kind: 'pull-request',
    baseRevision: 'b'.repeat(40),
    pullRequestNumber: 7,
    headRepositoryId: 456
  };
  const opted = { ...repository, pullRequestReview: true };

  it.each([true, false])('restores active resolved threads and resolves absent findings only with complete evidence (%s)', async (reconcileAbsent) => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    const f = 'f'.repeat(64);
    const e = 'e'.repeat(64);
    const g = 'c'.repeat(64);
    const review = {
      commit_id: pr.revision ?? '',
      event: 'COMMENT' as const,
      body: 'Partial diff only',
      comments: [{
        path: 'src/a.ts',
        line: 4,
        side: 'RIGHT' as const,
        body: 'Toolip finding\n\n<!-- toolip-finding:v2:' + f + ' -->'
      }],
      reconcileAbsent,
      activeFindingKeys: [f, g]
    };
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        requests.push({ url, init });
        if (url.endsWith('/access_tokens'))
          return response({
            token: installationToken,
            expires_at: '2026-11-07T01:00:00.000Z',
            repository_selection: 'selected',
            repositories: [{ id: 123 }],
            permissions: { pull_requests: 'write' }
          }, 201);
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?'))
          return response([
            {
              id: 21,
              user: { login: 'human', type: 'User' },
              body: '<!-- toolip-finding:v2:' + f + ' -->',
              path: 'src/a.ts'
            },
            {
              id: 22,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'resolved old anchor\n\n<!-- toolip-resolved-at:old -->\n\n<!-- toolip-finding:v2:' + f + ' -->',
              path: 'src/a.ts'
            },
            {
              id: 23,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'stale <!-- toolip-finding:v2:' + e + ' -->',
              path: 'src/old.ts'
            },
            {
              id: 24,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'resolved unanchored thread\n\n<!-- toolip-resolved-at:old -->\n\n<!-- toolip-finding:v2:' + g + ' -->',
              path: 'src/unanchored.ts'
            }
          ], 200);
        if (init.method === 'GET')
          return response({
            number: pr.pullRequestNumber,
            state: 'open',
            draft: false,
            base: { sha: pr.baseRevision, repo: { id: 123 } },
            head: { sha: pr.revision, repo: { id: 456 } }
          }, 200);
        return response({ id: 1 }, init.method === 'PATCH' ? 200 : 201);
      }
    });

    expect(
      await client.publishPullRequestReview(
        pr,
        opted,
        review,
        async () => true
      )
    ).toBe('published');

    const patches = requests.filter((request) => request.init.method === 'PATCH');
    expect(patches.map((request) => request.url)).toEqual([
      'https://api.github.com/repos/acme/service/pulls/comments/22',
      ...(reconcileAbsent
        ? ['https://api.github.com/repos/acme/service/pulls/comments/23']
        : []),
      'https://api.github.com/repos/acme/service/pulls/comments/24'
    ]);
    expect(JSON.parse(String(patches[0]?.init.body)).body).not.toContain(
      '<!-- toolip-resolved-at:'
    );
    if (reconcileAbsent)
      expect(JSON.parse(String(patches[1]?.init.body)).body).toContain(
        'complete current PR diff'
      );
    expect(JSON.parse(String(patches.at(-1)?.init.body)).body).toContain(
      'No safe inline anchor is available'
    );
    expect(requests.some((request) => request.url.endsWith('/comments/21'))).toBe(false);
    const publication = JSON.parse(String(requests.at(-1)?.init.body));
    expect(publication).not.toHaveProperty('reconcileAbsent');
    expect(publication).not.toHaveProperty('activeFindingKeys');
    expect(publication.body).toContain(reconcileAbsent
      ? 'Newly resolved absent App-owned threads: 1'
      : 'Absent findings remain unresolved');
    expect(publication.body.toLowerCase()).toContain('previously resolved active threads restored: 1');
  });

  it('resolves only explicitly verified dependency advisory threads when broader diff analysis is incomplete', async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    const fixed = 'a'.repeat(64);
    const unrelated = 'b'.repeat(64);
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        requests.push({ url, init });
        if (url.endsWith('/access_tokens'))
          return response({
            token: installationToken,
            expires_at: '2026-11-07T01:00:00.000Z',
            repository_selection: 'selected',
            repositories: [{ id: 123 }],
            permissions: { pull_requests: 'write' }
          }, 201);
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?'))
          return response([
            {
              id: 41,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'vulnerable advisory <!-- toolip-finding:v2:' + fixed + ' -->',
              path: 'package-lock.json'
            },
            {
              id: 42,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'unrelated finding <!-- toolip-finding:v2:' + unrelated + ' -->',
              path: 'src/a.ts'
            },
            {
              id: 43,
              user: { login: 'human', type: 'User' },
              body: 'human comment',
              path: 'src/a.ts'
            }
          ], 200);
        if (init.method === 'GET')
          return response({
            number: pr.pullRequestNumber,
            state: 'open',
            draft: false,
            base: { sha: pr.baseRevision, repo: { id: 123 } },
            head: { sha: pr.revision, repo: { id: 456 } }
          }, 200);
        return response({ id: 1 }, init.method === 'PATCH' ? 200 : 201);
      }
    });
    await client.publishPullRequestReview(pr, opted, {
      commit_id: pr.revision ?? '',
      event: 'COMMENT',
      body: 'Dependency graph is complete; other PR analysis is incomplete.',
      comments: [],
      reconcileAbsent: false,
      activeFindingKeys: [],
      resolvedFindingKeys: [fixed]
    }, async () => true);
    const patches = requests.filter((request) => request.init.method === 'PATCH');
    expect(patches.map((request) => request.url)).toEqual([
      'https://api.github.com/repos/acme/service/pulls/comments/41'
    ]);
    const resolved = JSON.parse(String(patches[0]?.init.body)).body as string;
    expect(resolved).toContain('verified this dependency advisory is fixed');
    expect(resolved).toContain(pr.revision);
    const publication = JSON.parse(String(requests.at(-1)?.init.body));
    expect(publication.comments).toEqual([]);
    expect(publication.body).toContain('Verified and resolved matching dependency advisory thread(s): 1');
    expect(publication.body).toContain('No unrelated absent finding was resolved.');
    expect(publication).not.toHaveProperty('resolvedFindingKeys');
    expect(requests.some((request) => request.url.endsWith('/comments/42'))).toBe(false);
    expect(requests.some((request) => request.url.endsWith('/comments/43'))).toBe(false);
  });

  it('resolves only explicitly verified dependency advisory threads when broader diff analysis is incomplete', async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    const fixed = 'a'.repeat(64);
    const unrelated = 'b'.repeat(64);
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        requests.push({ url, init });
        if (url.endsWith('/access_tokens'))
          return response({
            token: installationToken,
            expires_at: '2026-11-07T01:00:00.000Z',
            repository_selection: 'selected',
            repositories: [{ id: 123 }],
            permissions: { pull_requests: 'write' }
          }, 201);
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?'))
          return response([
            {
              id: 41,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'vulnerable advisory <!-- toolip-finding:v2:' + fixed + ' -->',
              path: 'package-lock.json'
            },
            {
              id: 42,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'unrelated finding <!-- toolip-finding:v2:' + unrelated + ' -->',
              path: 'src/a.ts'
            },
            {
              id: 43,
              user: { login: 'human', type: 'User' },
              body: 'human comment',
              path: 'src/a.ts'
            }
          ], 200);
        if (init.method === 'GET')
          return response({
            number: pr.pullRequestNumber,
            state: 'open',
            draft: false,
            base: { sha: pr.baseRevision, repo: { id: 123 } },
            head: { sha: pr.revision, repo: { id: 456 } }
          }, 200);
        return response({ id: 1 }, init.method === 'PATCH' ? 200 : 201);
      }
    });
    await client.publishPullRequestReview(pr, opted, {
      commit_id: pr.revision ?? '',
      event: 'COMMENT',
      body: 'Dependency graph is complete; other PR analysis is incomplete.',
      comments: [],
      reconcileAbsent: false,
      activeFindingKeys: [],
      resolvedFindingKeys: [fixed]
    }, async () => true);
    const patches = requests.filter((request) => request.init.method === 'PATCH');
    expect(patches.map((request) => request.url)).toEqual([
      'https://api.github.com/repos/acme/service/pulls/comments/41'
    ]);
    const resolved = JSON.parse(String(patches[0]?.init.body)).body as string;
    expect(resolved).toContain('verified this dependency advisory is fixed');
    expect(resolved).toContain(pr.revision);
    const publication = JSON.parse(String(requests.at(-1)?.init.body));
    expect(publication.comments).toEqual([]);
    expect(publication.body).toContain('Verified and resolved matching dependency advisory thread(s): 1');
    expect(publication.body).toContain('No unrelated absent finding was resolved.');
    expect(publication).not.toHaveProperty('resolvedFindingKeys');
    expect(requests.some((request) => request.url.endsWith('/comments/42'))).toBe(false);
    expect(requests.some((request) => request.url.endsWith('/comments/43'))).toBe(false);
  });

  it('keeps human-replied App threads untouched', async () => {
    const requests: Array<{ url: string; init: RequestInit }> = [];
    const identity = 'd'.repeat(64);
    const client = new GitHubAppApiClient({
      appId: '12345',
      privateKey,
      now: () => now,
      fetchImplementation: async (input, init = {}) => {
        const url = String(input);
        requests.push({ url, init });
        if (url.endsWith('/access_tokens'))
          return response({
            token: installationToken,
            expires_at: '2026-11-07T01:00:00.000Z',
            repository_selection: 'selected',
            repositories: [{ id: 123 }],
            permissions: { pull_requests: 'write' }
          }, 201);
        if (url.endsWith('/app'))
          return response({ id: 12345, slug: 'toolip-security' }, 200);
        if (url.includes('/comments?'))
          return response([
            {
              id: 30,
              user: { login: 'toolip-security[bot]', type: 'Bot' },
              body: 'old <!-- toolip-finding:v2:' + identity + ' -->',
              path: 'src/a.ts'
            },
            {
              id: 31,
              in_reply_to_id: 30,
              user: { login: 'human', type: 'User' },
              body: 'Please explain this finding.',
              path: 'src/a.ts'
            }
          ], 200);
        if (init.method === 'GET')
          return response({
            number: pr.pullRequestNumber,
            state: 'open',
            draft: false,
            base: { sha: pr.baseRevision, repo: { id: 123 } },
            head: { sha: pr.revision, repo: { id: 456 } }
          }, 200);
        return response({ id: 1 }, init.method === 'PATCH' ? 200 : 201);
      }
    });
    await client.publishPullRequestReview(
      pr,
      opted,
      {
        commit_id: pr.revision ?? '',
        event: 'COMMENT',
        body: 'Complete diff',
        comments: [{
          path: 'src/a.ts',
          line: 4,
          side: 'RIGHT',
          body: 'current <!-- toolip-finding:v2:' + identity + ' -->'
        }],
        reconcileAbsent: true,
        activeFindingKeys: [identity]
      },
      async () => true
    );
    expect(requests.some((request) => request.url.endsWith('/comments/30'))).toBe(false);
    const publication = JSON.parse(String(requests.at(-1)?.init.body));
    expect(publication.comments).toEqual([]);
  });
});
