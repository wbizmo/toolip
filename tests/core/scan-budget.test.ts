import { once } from 'node:events';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { buildSecurityScorecard } from '../../src/application/security-scorecard.js';
import { fetchPackageManifest } from '../../src/core/npm-registry.js';
import { scanDependencies } from '../../src/core/dependency-scan.js';
import {
  createScanBudget,
  ProviderError,
  type ScanBudget,
  withBudget
} from '../../src/core/scan-budget.js';

const disposers: Array<() => void> = [];
const servers: http.Server[] = [];
const dirs: string[] = [];

afterEach(async () => {
  vi.restoreAllMocks();
  for (const dispose of disposers.splice(0)) dispose();
  for (const dir of dirs.splice(0))
    rmSync(dir, { recursive: true, force: true });
  for (const server of servers.splice(0)) {
    server.closeAllConnections?.();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});

function budget(
  options: Parameters<typeof createScanBudget>[0] = {}
): ScanBudget {
  const created = createScanBudget(options);
  disposers.push(created.dispose);
  return created.budget;
}

const noSleep = { sleep: async () => undefined, random: () => 0.5 };
const httpError = (statusCode: number, headers?: Record<string, string>) =>
  Object.assign(new Error(`HTTP ${statusCode}`), { statusCode, headers });

// Issue #48: pacote requests ran outside every deadline and could hang a scan forever.
describe('scan budget and bounded retries (issue #48)', () => {
  it('rejects invalid scan duration, request timeout and provider concurrency', () => {
    for (const totalMs of [0, 600_001, 1.5, Number.NaN, Infinity])
      expect(() => createScanBudget({ totalMs })).toThrow(
        'scan duration must be an integer from 1 to 600000 milliseconds'
      );
    for (const requestTimeoutMs of [0, 600_001, 1.5, Number.NaN, Infinity])
      expect(() => createScanBudget({ requestTimeoutMs })).toThrow(
        'provider request timeout must be an integer from 1 to 600000 milliseconds'
      );
    for (const maxConcurrentRequests of [0, -1, 1.5, Number.NaN, Infinity, 33])
      expect(() => createScanBudget({ maxConcurrentRequests })).toThrow(
        'provider concurrency must be an integer from 1 to 32'
      );
  });

  it('rejects malformed budgets and unbounded retry policy values', async () => {
    const valid = budget();
    const malformed = [
      { ...valid, deadlineAt: Number.POSITIVE_INFINITY },
      { ...valid, maxConcurrentRequests: 33 },
      { ...valid, requestTimeoutMs: Number.NaN }
    ];
    for (const item of malformed)
      await expect(
        withBudget(async () => 'unused', item, { retries: 0 })
      ).rejects.toThrow('provider scan budget is invalid');

    for (const retries of [-1, 6, 1.5, Number.NaN, Infinity])
      await expect(
        withBudget(async () => 'unused', valid, { retries })
      ).rejects.toThrow('provider retries must be an integer from 0 to 5');

    for (const ms of [-1, 60_001, 1.5, Number.NaN, Infinity])
      await expect(
        withBudget(async () => 'unused', valid, { baseMs: ms })
      ).rejects.toThrow(
        'provider retry delays must be integers from 0 to 60000 milliseconds'
      );
    await expect(
      withBudget(
        async () => {
          throw httpError(503);
        },
        valid,
        { retries: 1, random: () => 2 }
      )
    ).rejects.toThrow('provider retry random value must be from 0 to 1');
  });

  it('returns a bounded timed_out result for a hanging provider and aborts the request signal', async () => {
    const b = budget({ requestTimeoutMs: 60, totalMs: 5_000 });
    let observed: AbortSignal | undefined;
    const startedAt = performance.now();

    const failure = await withBudget(
      (signal) => {
        observed = signal;
        return new Promise<never>(() => undefined); // never settles, ignores the signal
      },
      b,
      { ...noSleep, retries: 0 }
    ).catch((e) => e);

    expect(failure).toBeInstanceOf(ProviderError);
    expect(failure.kind).toBe('timed_out');
    expect(performance.now() - startedAt).toBeLessThan(1_000);
    expect(observed?.aborted).toBe(true);
  });

  it('retries transient failures with capped attempts and then reports unavailable', async () => {
    const attempts = vi.fn(async () => {
      throw httpError(503);
    });

    const failure = await withBudget(attempts, budget(), {
      ...noSleep,
      retries: 2
    }).catch((e) => e);

    expect(attempts).toHaveBeenCalledTimes(3); // 1 + 2 retries, never more
    expect(failure.kind).toBe('unavailable');
    expect(failure.message).toContain('HTTP 503');
    expect(failure.message).toContain('3 attempts');
  });

  it('recovers when a transient error clears, and does not retry permanent errors', async () => {
    let calls = 0;
    const flaky = vi.fn(async () => {
      calls += 1;
      if (calls < 3) throw httpError(429);
      return 'ok';
    });
    await expect(
      withBudget(flaky, budget(), { ...noSleep, retries: 3 })
    ).resolves.toBe('ok');
    expect(flaky).toHaveBeenCalledTimes(3);

    const notFound = vi.fn(async () => {
      throw httpError(404);
    });
    const failure = await withBudget(notFound, budget(), {
      ...noSleep,
      retries: 3
    }).catch((e) => e);
    expect(notFound).toHaveBeenCalledTimes(1);
    expect(failure.kind).toBe('failed');
  });

  it('honors Retry-After (seconds and HTTP-date) capped by maxMs', async () => {
    const sleeps: number[] = [];
    const sleep = async (ms: number) => {
      sleeps.push(ms);
    };
    let calls = 0;
    const op = async () => {
      calls += 1;
      if (calls === 1) throw httpError(429, { 'retry-after': '2' });
      if (calls === 2)
        throw httpError(503, {
          'retry-after': new Date(Date.now() + 60_000).toUTCString()
        });
      return 'done';
    };

    await withBudget(op, budget(), {
      retries: 3,
      maxMs: 3_000,
      sleep,
      random: () => 0.5
    });

    expect(sleeps[0]).toBe(2_000);
    expect(sleeps[1]).toBe(3_000); // 60 s requested, capped
  });

  it('applies exponential backoff with jitter, bounded by maxMs', async () => {
    const sleeps: number[] = [];
    await withBudget(
      async () => {
        throw httpError(502);
      },
      budget(),
      {
        retries: 3,
        baseMs: 100,
        maxMs: 350,
        random: () => 1,
        sleep: async (ms) => void sleeps.push(ms)
      }
    ).catch(() => undefined);

    expect(sleeps).toEqual([100, 200, 350]); // 100·2^n·(0.5+random/2), capped at 350
  });

  it('never retries past the scan deadline', async () => {
    const b = budget({ totalMs: 40, requestTimeoutMs: 1_000 });
    const attempts = vi.fn(async () => {
      throw httpError(503, { 'retry-after': '30' }); // would sleep 30 s
    });
    const startedAt = performance.now();

    const failure = await withBudget(attempts, b, { retries: 5 }).catch(
      (e) => e
    );

    expect(attempts).toHaveBeenCalledTimes(1);
    expect(failure).toBeInstanceOf(ProviderError);
    expect(performance.now() - startedAt).toBeLessThan(1_000);
  });

  it('reports cancelled (not timed_out) when the caller aborts, and stops retrying', async () => {
    const controller = new AbortController();
    const b = budget({ signal: controller.signal });
    const op = vi.fn(
      (signal: AbortSignal) =>
        new Promise<never>((_, reject) =>
          signal.addEventListener('abort', () => reject(new Error('aborted')))
        )
    );
    setTimeout(() => controller.abort(), 20);

    const failure = await withBudget(op, b).catch((e) => e);

    expect(failure.kind).toBe('cancelled');
    expect(op).toHaveBeenCalledTimes(1);
  });

  it('closes the underlying socket when a request is cancelled', async () => {
    const closed = { value: false };
    const server = http.createServer(() => undefined);
    server.on('connection', (socket) =>
      socket.on('close', () => (closed.value = true))
    );
    servers.push(server);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address() as AddressInfo;

    const failure = await withBudget(
      (signal) => fetch(`http://127.0.0.1:${port}/`, { signal }),
      budget({ requestTimeoutMs: 80 }),
      { retries: 0 }
    ).catch((e) => e);

    expect(failure.kind).toBe('timed_out');
    await new Promise((resolve) => setTimeout(resolve, 200));
    expect(closed.value).toBe(true);
  });

  it('retries a real HTTP 503 and then succeeds', async () => {
    let hits = 0;
    const server = http.createServer((_req, res) => {
      hits += 1;
      res.statusCode = hits < 3 ? 503 : 200;
      res.setHeader('retry-after', '0');
      res.end(hits < 3 ? '' : '{"ok":true}');
    });
    servers.push(server);
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    const { port } = server.address() as AddressInfo;

    const body = await withBudget(
      async (signal) => {
        const response = await fetch(`http://127.0.0.1:${port}/`, { signal });
        if (!response.ok)
          throw httpError(response.status, {
            'retry-after': response.headers.get('retry-after') ?? ''
          });
        return response.json();
      },
      budget(),
      { retries: 3, baseMs: 1, maxMs: 5 }
    );

    expect(body).toEqual({ ok: true });
    expect(hits).toBe(3);
  });
});

describe('registry manifest fetching under a budget (issue #48)', () => {
  let registry: ReturnType<typeof vi.spyOn<typeof globalThis, 'fetch'>>;
  const packument = (name: string) => new Response(JSON.stringify({
    name, 'dist-tags': { latest: '1.0.0' },
    versions: { '1.0.0': { name, version: '1.0.0' } },
    time: { '1.0.0': '2026-01-01T00:00:00Z' }
  }));

  beforeEach(() => {
    registry = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new Error('unexpected real registry call in a unit test'));
  });

  it('uses only the fixed public registry, disables redirects and passes the deadline signal', async () => {
    registry.mockResolvedValueOnce(packument('@scope/left'));
    await expect(fetchPackageManifest('@scope/left', budget({ requestTimeoutMs: 1234 }))).resolves.toMatchObject({
      name: '@scope/left', version: '1.0.0', time: { '1.0.0': '2026-01-01T00:00:00Z' }
    });
    expect(registry).toHaveBeenCalledWith('https://registry.npmjs.org/%40scope%2Fleft',
      expect.objectContaining({ redirect: 'error', signal: expect.any(AbortSignal) }));
  });

  it.each(['file:../fixture', 'https://example.invalid/pkg.tgz', 'foo@2', '../foo', '@scope/..'])(
    'rejects non-package identities before dispatch (%s)', async (name) => {
      await expect(fetchPackageManifest(name)).rejects.toMatchObject({ kind: 'failed' });
      expect(registry).not.toHaveBeenCalled();
    });

  it('rejects mismatched response identity and version', async () => {
    registry.mockResolvedValueOnce(packument('other'));
    await expect(fetchPackageManifest('x', budget())).rejects.toMatchObject({ kind: 'failed' });
    registry.mockResolvedValueOnce(new Response(JSON.stringify({
      name: 'x', 'dist-tags': { latest: '1.0.0' }, versions: { '1.0.0': { name: 'x', version: '2.0.0' } }
    })));
    await expect(fetchPackageManifest('x', budget())).rejects.toMatchObject({ kind: 'failed' });
  });

  it('a hanging mocked registry yields a bounded timed_out result', async () => {
    registry.mockImplementation(() => new Promise(() => undefined));
    const startedAt = performance.now();
    const failure = await fetchPackageManifest('hang', budget({ requestTimeoutMs: 50 })).catch((e) => e);
    expect(failure).toBeInstanceOf(ProviderError);
    expect(failure.kind).toBe('timed_out');
    expect(performance.now() - startedAt).toBeLessThan(3_000);
  });

  it.each([['empty object', {}], ['null', null], ['truncated manifest without a version', { name: 'x' }], ['non-object', 'oops']])(
    'fails closed on a malformed response (%s)', async (_label, response) => {
      registry.mockResolvedValueOnce(new Response(JSON.stringify(response)));
      await expect(fetchPackageManifest('x', budget())).rejects.toMatchObject({ kind: 'failed' });
    });

  it('fails closed without retry on malformed JSON', async () => {
    registry.mockResolvedValueOnce(new Response('{'));
    await expect(fetchPackageManifest('x', budget())).rejects.toMatchObject({ kind: 'failed' });
    expect(registry).toHaveBeenCalledTimes(1);
  });

  it('rejects declared and streamed oversized metadata', async () => {
    registry.mockResolvedValueOnce(new Response('{}', { headers: { 'content-length': '99999999' } }));
    await expect(fetchPackageManifest('x', budget())).rejects.toMatchObject({ kind: 'failed' });
    registry.mockResolvedValueOnce(new Response(new Uint8Array(16 * 1024 * 1024 + 1)));
    await expect(fetchPackageManifest('x', budget())).rejects.toMatchObject({ kind: 'failed' });
  });

  it('retries HTTP 429/503 from the registry a bounded number of times', async () => {
    registry.mockImplementation(async () => new Response('', { status: 503 }));
    const failure = await fetchPackageManifest('flaky', budget()).catch((e) => e);
    expect(failure.kind).toBe('unavailable');
    expect(failure.message).toContain('attempts');
    expect(registry.mock.calls.length).toBeLessThanOrEqual(3);
    expect(registry.mock.calls.length).toBeGreaterThan(1);
  });
});

describe('scanDependencies and the scorecard under a budget (issue #48)', () => {
  function project(dependencies: Record<string, string>): string {
    const dir = mkdtempSync(path.join(os.tmpdir(), 'toolip-budget-'));
    dirs.push(dir);
    writeFileSync(
      path.join(dir, 'package.json'),
      JSON.stringify({ name: 'p', version: '1.0.0', dependencies })
    );
    return dir;
  }

  it('does not query manifest ranges as if they were installed identities', async () => {
    const root = project({ good: '1.0.0', slow: '1.0.0', broken: '1.0.0' });
    const registry = vi.spyOn(globalThis, 'fetch');

    const result = await scanDependencies(root, {
      budget: budget({ requestTimeoutMs: 60 })
    });

    expect(result.packages).toEqual([]);
    expect(registry).not.toHaveBeenCalled();
    expect(result.failures.map((f) => [f.name, f.kind]).sort()).toEqual([
      ['broken', 'unresolved'],
      ['good', 'unresolved'],
      ['slow', 'unresolved']
    ]);
    expect(result.coverage).toMatchObject({
      state: 'failed',
      eligible: 3,
      scanned: 0
    });
  });

  it('marks manifest-only packages unresolved without querying the provider', async () => {
    const names = Object.fromEntries(
      Array.from({ length: 12 }, (_, i) => [`pkg-${i}`, '1.0.0'])
    );
    const root = project(names);
    const registry = vi.spyOn(globalThis, 'fetch');

    const result = await scanDependencies(root, {
      budget: budget({ maxConcurrentRequests: 3 })
    });

    expect(registry).not.toHaveBeenCalled();
    expect(result.failures).toHaveLength(12);
    expect(result.coverage.state).toBe('failed');
  });

  it('the scorecard returns within its deadline, marks dependency health unmeasured and the run partial', async () => {
    const root = project({ slow: '1.0.0' });
    vi.spyOn(globalThis, 'fetch').mockImplementation(
      () => new Promise(() => undefined)
    );
    const startedAt = performance.now();

    const scorecard = await buildSecurityScorecard(
      root,
      {
        // The vulnerability lookup is not under test here.
        vulnerabilityAnalyzer: {
          id: 'osv',
          version: '1',
          analyze: async () => ({
            analyzer: 'osv',
            durationMs: 0,
            findings: []
          })
        }
      },
      { budget: { totalMs: 5_000, requestTimeoutMs: 60 } }
    );

    expect(performance.now() - startedAt).toBeLessThan(4_000);
    expect(scorecard.score.dependencyHealth).toBeNull();
    expect(scorecard.analysis.state).toBe('partial');
    expect(scorecard.analysis.reasons.join(' ')).toContain('dependency health');
    expect(scorecard.warnings.join(' ')).toContain('slow@1.0.0: unresolved');
  });
});
