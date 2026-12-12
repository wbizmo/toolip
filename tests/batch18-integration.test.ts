import { describe, expect, it, vi } from 'vitest';
import {
  enrichAdvisories,
  enrichOsvEvidence
} from '../src/providers/intelligence/advisory-enrichment.js';
import { createReport } from '../src/core/report.js';
import { generateSbom } from '../src/core/sbom/generate.js';
import type { Finding } from '../src/contracts/finding.js';
describe('Batch 18 integration contracts', () => {
  it('deduplicates public aliases and preserves distinct OSV findings in the report', async () => {
    const provider = vi.fn(async (ids: readonly string[]) => ({
      scope: 'metadata-only' as const,
      packageMatch: 'not-asserted' as const,
      state: 'complete',
      advisories: ids.map((id) => ({
        id,
        sources: [
          { source: 'GHSA' as const, status: 'available' as const, records: [] }
        ]
      }))
    }));
    const bundle = await enrichOsvEvidence(
      [
        { id: 'GHSA-abcd-1234-efgh', aliases: ['CVE-2021-44906'] },
        { id: 'CVE-2021-44906' },
        { id: 'GHSA-wxyz-1234-efgh' }
      ],
      { online: true },
      provider
    );
    expect(provider).toHaveBeenCalledTimes(1);
    expect(provider.mock.calls[0]?.[0]).toEqual([
      'CVE-2021-44906',
      'GHSA-wxyz-1234-efgh'
    ]);
    const findings: Finding[] = ['one', 'two'].map((id) => ({
      id,
      ruleId: 'TLP-CVE-001',
      title: 'test',
      category: 'vulnerability',
      severity: 'high',
      confidence: 'high',
      message: 'test',
      source: 'osv',
      metadata: { advisoryEnrichmentId: 'CVE-2021-44906' }
    }));
    const report = createReport({
      version: 'test',
      command: 'scan',
      root: '/fixture',
      findings,
      advisoryEnrichment: bundle
    });
    expect(report.summary.totalFindings).toBe(2);
    expect(report.findings[0]?.advisoryEnrichmentId).toBe('CVE-2021-44906');
    expect(report.advisoryEnrichment?.advisories).toHaveLength(2);
  });
  it('keeps an unsupported or failed enrichment incomplete without changing OSV evidence', async () => {
    const provider = vi.fn(async () => {
      throw Error('provider failure');
    });
    const result = await enrichOsvEvidence(
      [{ id: 'UNKNOWN-fixture' }, { id: 'CVE-2021-44906' }],
      { online: true },
      provider
    );
    expect(result).toMatchObject({
      state: 'incomplete',
      requested: 1,
      omitted: 1,
      advisories: []
    });
  });
  it('rejects conflicting offline SBOM network capabilities before inspecting the project', async () => {
    const goCommandRunner = vi.fn();
    await expect(
      generateSbom('/nonexistent', 'cyclonedx', {
        offline: true,
        allowGoToolExecution: true,
        goCommandRunner
      })
    ).rejects.toThrow('Offline SBOM');
    expect(goCommandRunner).not.toHaveBeenCalled();
  });
});

it('retains completed GHSA evidence when the optional enrichment deadline aborts a stalled NVD request', async () => {
  const controller = new AbortController();
  const fetcher = vi.fn<typeof fetch>(async (url) => {
    if (String(url).includes('api.github.com'))
      return Response.json([
        {
          ghsa_id: 'GHSA-abcd-1234-efgh',
          cve_id: 'CVE-2021-44906',
          vulnerabilities: []
        }
      ]);
    controller.abort();
    throw new Error('stalled provider cancelled');
  });
  const result = await enrichAdvisories(['CVE-2021-44906', 'CVE-2024-1234'], {
    online: true,
    partialOnAbort: true,
    signal: controller.signal,
    fetchImplementation: fetcher
  });
  expect(result.state).toBe('incomplete');
  expect(result.advisories[0]?.sources[0]).toMatchObject({
    source: 'GHSA',
    status: 'available'
  });
  expect(fetcher).toHaveBeenCalledTimes(2);
});
