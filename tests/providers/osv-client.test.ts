import { describe, expect, it, vi } from 'vitest';
import { OsvClient } from '../../src/providers/osv/client.js';

describe('OsvClient', () => {
  it('hydrates and deduplicates real OSV batch stubs before returning results', async () => {
    const id = 'GHSA-test-0001';
    const detail = {
      id,
      summary: 'Test advisory',
      affected: [
        {
          package: { ecosystem: 'npm', name: 'example-package' },
          ranges: [{ events: [{ introduced: '0' }, { fixed: '1.0.1' }] }]
        }
      ]
    };
    const fetchImplementation = vi.fn(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (init?.method === 'POST') {
          return new Response(
            JSON.stringify({
              results: [
                { vulns: [{ id, modified: '2026-11-01T00:00:00Z' }] },
                { vulns: [{ id, modified: '2026-11-01T00:00:00Z' }] }
              ]
            })
          );
        }
        expect(String(input)).toBe('https://api.osv.dev/v1/vulns/' + id);
        expect(init?.redirect).toBe('error');
        return new Response(JSON.stringify(detail));
      }
    );
    const query = {
      package: { ecosystem: 'npm' as const, name: 'example-package' },
      version: '1.0.0'
    };
    const results = await new OsvClient({ fetchImplementation }).queryBatch([
      query,
      { ...query, version: '0.9.0' }
    ]);
    expect(results.map((result) => result.vulnerabilities)).toEqual([
      [detail],
      [detail]
    ]);
    expect(fetchImplementation).toHaveBeenCalledTimes(2);
  });

  it('rejects unavailable or mismatched advisory details and paginated results', async () => {
    const query = {
      package: { ecosystem: 'npm' as const, name: 'example-package' },
      version: '1.0.0'
    };
    const stub = { id: 'GHSA-test-0001', modified: '2026-11-01T00:00:00Z' };
    for (const detail of [
      () => new Response('', { status: 503 }),
      () => new Response(JSON.stringify({ id: 'different-id', affected: [] }))
    ]) {
      const client = new OsvClient({
        fetchImplementation: async (_input, init) =>
          init?.method === 'POST'
            ? new Response(JSON.stringify({ results: [{ vulns: [stub] }] }))
            : detail()
      });
      await expect(client.queryBatch([query])).rejects.toThrow(
        /OSV advisory detail/
      );
    }
    const paginated = new OsvClient({
      fetchImplementation: async () =>
        new Response(
          JSON.stringify({
            results: [{ vulns: [], next_page_token: 'next' }]
          })
        )
    });
    await expect(paginated.queryBatch([query])).rejects.toThrow(
      'OSV query result is paginated'
    );
  });

  it('accounts for advisory details within the same aggregate response budget', async () => {
    const query = {
      package: { ecosystem: 'npm' as const, name: 'example-package' },
      version: '1.0.0'
    };
    const id = 'GHSA-test-0001';
    const client = new OsvClient({
      maxResponseBytes: 2048,
      maxTotalResponseBytes: 1024,
      fetchImplementation: async (_input, init) =>
        init?.method === 'POST'
          ? new Response(
              JSON.stringify({
                results: [
                  { vulns: [{ id, modified: '2026-11-01T00:00:00Z' }] }
                ],
                padding: 'x'.repeat(500)
              })
            )
          : new Response(
              JSON.stringify({ id, affected: [{}], summary: 'y'.repeat(500) })
            )
    });
    await expect(client.queryBatch([query])).rejects.toThrow(
      'OSV aggregate response exceeds its byte budget'
    );
  });

  it('rejects oversized OSV response bodies before parsing JSON', async () => {
    const oversized = new Response('x'.repeat(2_048), { status: 200 });
    const client = new OsvClient({
      maxResponseBytes: 1_024,
      fetchImplementation: (async () => oversized) as typeof fetch
    });

    await expect(
      client.queryBatch([
        {
          package: { ecosystem: 'npm', name: 'example-package' },
          version: '1.0.0'
        }
      ])
    ).rejects.toThrow('OSV response exceeds its byte budget');
  });

  it('caps response bytes across all sequential query batches', async () => {
    const fetchImplementation = vi.fn(
      async () =>
        new Response(
          JSON.stringify({
            results: [{ vulns: [] }],
            padding: 'x'.repeat(500)
          }),
          { status: 200 }
        )
    ) as unknown as typeof fetch;
    const client = new OsvClient({
      batchSize: 1,
      maxResponseBytes: 2_048,
      maxTotalResponseBytes: 1_024,
      fetchImplementation
    });

    await expect(
      client.queryBatch([
        {
          package: { ecosystem: 'npm', name: 'first-package' },
          version: '1.0.0'
        },
        {
          package: { ecosystem: 'npm', name: 'second-package' },
          version: '1.0.0'
        }
      ])
    ).rejects.toThrow('OSV aggregate response exceeds its byte budget');
    expect(fetchImplementation).toHaveBeenCalledTimes(2);
  });

  it('rejects a declared oversized response and preserves exact result counts', async () => {
    const declaredOversize = new OsvClient({
      maxResponseBytes: 1_024,
      fetchImplementation: (async () =>
        new Response('{}', {
          status: 200,
          headers: { 'content-length': '2048' }
        })) as typeof fetch
    });
    await expect(
      declaredOversize.queryBatch([
        {
          package: { ecosystem: 'npm', name: 'example-package' },
          version: '1.0.0'
        }
      ])
    ).rejects.toThrow('OSV response exceeds its byte budget');

    const wrongCount = new OsvClient({
      fetchImplementation: (async () =>
        new Response(JSON.stringify({ results: [] }), {
          status: 200
        })) as typeof fetch
    });
    await expect(
      wrongCount.queryBatch([
        {
          package: { ecosystem: 'npm', name: 'example-package' },
          version: '1.0.0'
        }
      ])
    ).rejects.toThrow('returned 0 results for 1 queries');
  });

  it('does not send queries when the caller cancelled before the batch began', async () => {
    const fetchImplementation = vi.fn(
      async () =>
        new Response(JSON.stringify({ results: [{ vulns: [] }] }), {
          status: 200
        })
    ) as unknown as typeof fetch;
    const controller = new AbortController();
    controller.abort();

    await expect(
      new OsvClient({ fetchImplementation }).queryBatch(
        [
          {
            package: { ecosystem: 'npm', name: 'example-package' },
            version: '1.0.0'
          }
        ],
        controller.signal
      )
    ).rejects.toThrow('timed out or was cancelled');
    expect(fetchImplementation).not.toHaveBeenCalled();
  });
});
