import { describe, expect, it } from 'vitest';
import type { Finding } from '../../src/contracts/finding.js';
import { createGitLabReports } from '../../src/core/gitlab-report.js';

const finding: Finding = {
  id: 'local-1',
  ruleId: 'TLP-AST-001',
  title: 'Dangerous code',
  category: 'dangerous-code',
  severity: 'high',
  confidence: 'high',
  message: 'Review the code',
  source: 'fixture',
  location: { file: 'src/example.ts', line: 3 },
  evidence: [{ summary: 'NEVER_EXPORT_RAW_EVIDENCE' }]
};
const dependency: Finding = {
  ...finding,
  id: 'dependency-1',
  ruleId: 'TLP-CVE-001',
  category: 'vulnerability',
  source: 'osv',
  location: undefined,
  metadata: {
    package: 'fixture-package',
    installedVersion: '1.0.0',
    ecosystem: 'npm',
    resolutionConfidence: 'lockfile',
    dependencySource: 'package-lock',
    vulnerabilityId: 'GHSA-2345-6789-cfgh',
    direct: true
  }
};
const input = {
  findings: [finding, dependency],
  analysisState: 'complete' as const,
  toolVersion: '2.2.1',
  startedAt: '2026-12-02T00:00:00.000Z',
  endedAt: '2026-12-02T00:00:01.000Z',
  capturedFiles: new Set(['src/example.ts', 'package-lock.json'])
};
describe('GitLab native security reports', () => {
  it('maps normalized SAST and lock-resolved dependencies without raw evidence', () => {
    const result = createGitLabReports(input);
    expect(result.sast.scan.status).toBe('success');
    expect(result.dependencyScanning.scan.status).toBe('success');
    expect(result.sast.vulnerabilities[0]?.location).toEqual({
      file: 'src/example.ts',
      start_line: 3
    });
    expect(result.dependencyScanning.vulnerabilities[0]?.location).toEqual({
      file: 'package-lock.json',
      dependency: {
        package: { name: 'fixture-package' },
        version: '1.0.0',
        direct: true
      }
    });
    expect(JSON.stringify(result)).not.toContain('NEVER_EXPORT_RAW_EVIDENCE');
  });
  it('does not claim successful export when coverage or a trustworthy source anchor is missing', () => {
    const result = createGitLabReports({
      ...input,
      analysisState: 'partial',
      findings: [
        { ...finding, location: { file: '../escape.ts', line: 1 } },
        {
          ...dependency,
          metadata: { ...dependency.metadata, dependencySource: 'unknown' }
        }
      ]
    });
    expect(result.sast.scan.status).toBe('failure');
    expect(result.dependencyScanning.scan.status).toBe('failure');
    expect(result.sast.vulnerabilities).toEqual([]);
    expect(result.dependencyScanning.vulnerabilities).toEqual([]);
    expect(result.coverage.omitted).toBe(2);
  });
  it('marks unsupported dependency declarations and missing captured lock files as incomplete', () => {
    for (const bad of [
      {
        ...dependency,
        metadata: {
          ...dependency.metadata,
          resolutionConfidence: 'declared-pin'
        }
      },
      dependency
    ]) {
      const result = createGitLabReports({
        ...input,
        findings: [bad],
        capturedFiles: new Set()
      });
      expect(result.dependencyScanning.scan.status).toBe('failure');
      expect(result.coverage.omitted).toBe(1);
    }
  });
  it('preserves distinct finding occurrences and deterministic identifiers', () => {
    const first = createGitLabReports({
      ...input,
      findings: [finding, { ...finding, id: 'local-2' }]
    });
    const second = createGitLabReports({
      ...input,
      findings: [finding, { ...finding, id: 'local-2' }]
    });
    expect(first).toEqual(second);
    expect(
      new Set(first.sast.vulnerabilities.map((item) => item.id)).size
    ).toBe(2);
  });
  it('rejects invalid timestamps and unsafe versions', () => {
    expect(() =>
      createGitLabReports({ ...input, startedAt: 'invalid' })
    ).toThrow();
    expect(() =>
      createGitLabReports({ ...input, toolVersion: '<script>' })
    ).toThrow();
  });
});
