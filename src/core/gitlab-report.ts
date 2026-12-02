import { createHash } from 'node:crypto';
import type { AnalysisState } from '../contracts/analysis.js';
import type { Finding } from '../contracts/finding.js';
import { redactSensitiveText } from './safe-output.js';

const rulePattern = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/u;
const sastCategories = new Set([
  'dangerous-code',
  'authorization',
  'concurrency',
  'sensitive-data',
  'configuration',
  'malicious-content',
  'security-headers',
  'injection'
]);
const knownLockfiles = new Map([
  ['package-lock', 'package-lock.json'],
  ['pnpm-lock.yaml', 'pnpm-lock.yaml'],
  ['yarn.lock', 'yarn.lock']
]);
const severity = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  info: 'Info'
} as const;

type Location = {
  file: string;
  start_line?: number;
  end_line?: number;
  dependency?: { package: { name: string }; version: string; direct?: boolean };
};
type NativeFinding = {
  id: string;
  name: string;
  description: string;
  severity: string;
  identifiers: Array<{ type: string; name: string; value: string }>;
  location: Location;
};
type NativeScan = {
  analyzer: {
    id: string;
    name: string;
    version: string;
    vendor: { name: string };
  };
  scanner: {
    id: string;
    name: string;
    version: string;
    vendor: { name: string };
  };
  start_time: string;
  end_time: string;
  status: 'success' | 'failure';
  type: 'sast' | 'dependency_scanning';
};

function timestamp(value: string): string {
  const date = new Date(value);
  if (!Number.isFinite(date.getTime()) || date.toISOString() !== value)
    throw new TypeError('Invalid GitLab report timestamp');
  return value.slice(0, 19);
}

function safePath(
  file: unknown,
  captured: ReadonlySet<string>
): file is string {
  return (
    typeof file === 'string' &&
    file.length > 0 &&
    file.length <= 4096 &&
    ![...file].some((char) => {
      const n = char.charCodeAt(0);
      return n < 32 || n === 127 || char === '\\' || char === ':';
    }) &&
    file
      .split('/')
      .every((part) => part !== '' && part !== '.' && part !== '..') &&
    captured.has(file) &&
    redactSensitiveText(file) === file
  );
}

function safeIdentity(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    value.length <= 256 &&
    /^[A-Za-z0-9@][A-Za-z0-9@/._:+~-]*$/u.test(value) &&
    redactSensitiveText(value) === value
  );
}

function dependencyLocation(
  finding: Finding,
  captured: ReadonlySet<string>
): Location | undefined {
  const meta = finding.metadata;
  if (
    finding.source !== 'osv' ||
    !meta ||
    meta.ecosystem !== 'npm' ||
    meta.resolutionConfidence !== 'lockfile' ||
    typeof meta.dependencySource !== 'string' ||
    !safeIdentity(meta.package) ||
    !safeIdentity(meta.installedVersion) ||
    !safeIdentity(meta.vulnerabilityId)
  )
    return undefined;
  const file = knownLockfiles.get(meta.dependencySource);
  if (!safePath(file, captured)) return undefined;
  return {
    file,
    dependency: {
      package: { name: meta.package },
      version: meta.installedVersion,
      ...(typeof meta.direct === 'boolean' ? { direct: meta.direct } : {})
    }
  };
}

function sourceLocation(
  finding: Finding,
  captured: ReadonlySet<string>
): Location | undefined {
  const location = finding.location;
  if (
    !sastCategories.has(finding.category) ||
    !location ||
    !safePath(location.file, captured) ||
    !Number.isSafeInteger(location.line) ||
    (location.line ?? 0) < 1
  )
    return undefined;
  return {
    file: location.file,
    start_line: location.line,
    ...(Number.isSafeInteger(location.endLine) &&
    (location.endLine ?? 0) >= (location.line ?? 0)
      ? { end_line: location.endLine }
      : {})
  };
}

/** Native export of supported findings only. No guessed location or package version. */
export function createGitLabReports(input: {
  findings: readonly Finding[];
  analysisState: AnalysisState;
  toolVersion: string;
  startedAt: string;
  endedAt: string;
  capturedFiles: ReadonlySet<string>;
}) {
  if (
    !/^\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?$/u.test(input.toolVersion) ||
    input.toolVersion.length > 64 ||
    input.findings.length > 100_000
  )
    throw new TypeError('Invalid GitLab report identity or finding budget');
  const startTime = timestamp(input.startedAt);
  const endTime = timestamp(input.endedAt);
  if (endTime < startTime)
    throw new TypeError('GitLab report ends before it starts');
  const scanner = {
    id: 'toolip',
    name: 'Toolip',
    version: input.toolVersion,
    vendor: { name: 'Toolip' }
  };
  const sast: NativeFinding[] = [];
  const dependencyScanning: NativeFinding[] = [];
  const occurrences = new Map<string, number>();
  let omitted = 0;
  for (const finding of input.findings) {
    const isDependency = finding.category === 'vulnerability';
    const location = isDependency
      ? dependencyLocation(finding, input.capturedFiles)
      : sourceLocation(finding, input.capturedFiles);
    if (
      !location ||
      !rulePattern.test(finding.ruleId) ||
      !Object.hasOwn(severity, finding.severity)
    ) {
      omitted++;
      continue;
    }
    const key = createHash('sha256')
      .update(JSON.stringify([finding.ruleId, finding.id, location]))
      .digest('hex');
    const occurrence = occurrences.get(key) ?? 0;
    occurrences.set(key, occurrence + 1);
    const identifiers = [
      { type: 'toolip_rule', name: finding.ruleId, value: finding.ruleId }
    ];
    if (isDependency && typeof finding.metadata?.vulnerabilityId === 'string') {
      const advisory = finding.metadata.vulnerabilityId;
      identifiers.unshift({
        type: advisory.startsWith('CVE-')
          ? 'cve'
          : advisory.startsWith('GHSA-')
            ? 'ghsa'
            : 'osv',
        name: advisory,
        value: advisory
      });
    }
    (isDependency ? dependencyScanning : sast).push({
      id: createHash('sha256')
        .update(key)
        .update(String(occurrence))
        .digest('hex'),
      name: redactSensitiveText(finding.title).slice(0, 255),
      description: redactSensitiveText(finding.message).slice(0, 4096),
      severity: severity[finding.severity],
      identifiers,
      location
    });
  }
  const status =
    input.analysisState === 'complete' && omitted === 0 ? 'success' : 'failure';
  function report(type: NativeScan['type'], vulnerabilities: NativeFinding[]) {
    const scan: NativeScan = {
      analyzer: scanner,
      scanner,
      start_time: startTime,
      end_time: endTime,
      status,
      type
    };
    return { version: '15.2.5', scan, vulnerabilities };
  }
  return {
    sast: report('sast', sast),
    dependencyScanning: report('dependency_scanning', dependencyScanning),
    coverage: {
      analysisState: input.analysisState,
      omitted,
      mapped: sast.length + dependencyScanning.length
    }
  };
}
