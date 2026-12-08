import { createHash } from 'node:crypto';
import { TextDecoder } from 'node:util';
import { analyzeAstSource } from '../../analyzers/ast/source-analysis.js';
import {
  analyzeMaliciousContent,
  shouldInspectMaliciousContent,
  type MaliciousContentFile
} from '../../analyzers/malicious-content/analyzer.js';
import type { Finding, FindingSeverity } from '../../contracts/finding.js';
import { resolveCommit } from '../git/revision.js';
import { runGitChecked } from '../git/safe-git.js';
import {
  readNpmDependencyGraph,
  type DependencyFileSource,
  type DependencyIdentity
} from '../dependencies/inventory.js';
import { readOtherEcosystemInventoryDetailed } from '../dependencies/ecosystem-inventory.js';
import { OsvClient } from '../../providers/osv/client.js';
import type { OsvVulnerability } from '../../providers/osv/types.js';
import {
  scanConfigurationContent,
  scanSecretContent
} from '../security-doctor.js';

const zeroOid = /^0+$/u;
const maxChangedFiles = 2_000;
const maxFileBytes = 2 * 1024 * 1024;
const maxTotalBytes = 64 * 1024 * 1024;
const maxDependencyInputs = 512;
const maxDependencyTreeEntries = 100_000;
const maxExecutionTreeInputs = 20_000;
const maxPrAdvisoryQueries = 2_000;
const maxDependencyImpactItems = 500;
const maxPrAdvisoryResponseBytes = 8 * 1024 * 1024;
const maxInlineReviewComments = 500;
const sourceExtensions = new Set(['js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs']);
const dependencyGraphInput =
  /(?:^|\/)(?:package\.json|npm-shrinkwrap\.json|package-lock\.json|pnpm-lock\.yaml|pnpm-workspace\.yaml|yarn\.lock|\.npmrc|\.yarnrc(?:\.yml)?|Cargo\.(?:toml|lock)|go\.(?:mod|sum|work|work\.sum)|vendor\/modules\.txt|pyproject\.toml|Pipfile(?:\.lock)?|poetry\.lock|uv\.lock|pdm\.lock|requirements(?:-[^/]+)?\.(?:txt|in)|constraints(?:-[^/]+)?\.(?:txt|in)|setup\.(?:py|cfg)|composer\.(?:json|lock)|pom\.xml|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?|gradle\.lockfile|libs\.versions\.toml)$/iu;
const infrastructurePath =
  /(?:^|\/)(?:Dockerfile(?:\.[^/]*)?|docker-compose(?:\.[^/]*)?\.ya?ml|[^/]+\.(?:tf|hcl))$/iu;
const infrastructureWorkflowPath = /^\.github\/workflows\/[^/]+\.ya?ml$/iu;
const policyPath =
  /(?:^|\/)(?:\.toolip\/)?(?:organization-)?(?:toolip-)?policy\.(?:json|ya?ml)$/iu;

export type PrFileChange = Readonly<{
  status: string;
  oldPath: string;
  newPath: string;
  oldOid?: string;
  newOid?: string;
  oldMode: string;
  newMode: string;
}>;

export type ChangedLineRange = Readonly<{
  start: number;
  end: number;
}>;

export type SafeInlineReviewComment = Readonly<{
  path: string;
  line: number;
  ruleId: string;
  severity: FindingSeverity;
  body: string;
  kind?: 'source' | 'dependency-advisory';
  /** Internal stable evidence key; never included in GitHub text. */
  findingId?: string;
}>;

export type PrScanResult = Readonly<{
  base: string;
  head: string;
  baseCommit: string;
  headCommit: string;
  changedFiles: readonly PrFileChange[];
  changedLineRanges: Readonly<Record<string, readonly ChangedLineRange[]>>;
  introduced: readonly Finding[];
  inlineReviewComments: readonly SafeInlineReviewComment[];
  inlineReviewCommentsTruncated: boolean;
  fixed: readonly Finding[];
  unchangedCount: number;
  dependencyImpact?: DependencyGraphImpact;
  executionGraph?: Readonly<{
    state: 'complete' | 'incomplete';
    baseFindings: readonly Finding[];
    headFindings: readonly Finding[];
  }>;
  coverage: 'diff-only' | 'incomplete';
  analysisState: 'partial' | 'failed';
  reasons: readonly string[];
  /** Stable identities for all introduced findings when the scan can disambiguate them. */
  reconciliationFindingKeys?: readonly string[];
  /** False when any introduced finding occurrence cannot be matched unambiguously. */
  reconciliationIdentityComplete?: boolean;
}>;

export type DependencyGraphImpact = Readonly<{
  state: 'complete' | 'incomplete';
  basePackageCount: number;
  headPackageCount: number;
  addedCount: number;
  removedCount: number;
  versionChangedCount: number;
  added: readonly DependencyGraphImpactItem[];
  removed: readonly DependencyGraphImpactItem[];
  versionChanged: readonly {
    before: DependencyGraphImpactItem;
    after: DependencyGraphImpactItem;
  }[];
  truncated: boolean;
  warnings: readonly string[];
  advisoryStatus: 'not-recomputed' | 'complete' | 'incomplete';
  introducedAdvisories: readonly DependencyAdvisoryImpact[];
  fixedAdvisories: readonly DependencyAdvisoryImpact[];
}>;

export type DependencyAdvisoryImpact = Readonly<{
  ecosystem: DependencyIdentity['ecosystem'];
  name: string;
  version: string;
  installPath: string;
  advisoryId: string;
  aliases: readonly string[];
  providerSeverity?: 'critical' | 'high' | 'medium' | 'low';
  fixedVersions: readonly string[];
}>;

export type PrScanOptions = {
  /** Query OSV only when the caller explicitly opts into external requests. */
  onlineAdvisories?: boolean;
  /** Consent to send public npm scoped names to OSV. */
  allowPublicScope?: boolean;
  /** Injectable provider for deterministic tests and approved deployments. */
  advisoryClient?: Pick<OsvClient, 'queryBatch'>;
};

export type DependencyGraphImpactItem = Readonly<{
  ecosystem: DependencyIdentity['ecosystem'];
  name: string;
  version: string;
  direct: boolean;
  installPath: string;
  resolutionConfidence: DependencyIdentity['resolutionConfidence'];
}>;

/** Parses NUL-delimited `git diff --raw` without interpreting paths as options. */
export function parseRawChanges(output: Buffer): PrFileChange[] {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(output);
  } catch {
    throw new Error('Git change paths contain invalid UTF-8.');
  }
  const fields = text.split('\0');
  if (fields.at(-1) !== '') throw new Error('Git change list is truncated.');
  const changes: PrFileChange[] = [];
  for (let index = 0; index < fields.length - 1;) {
    const header = fields[index++];
    const match = header?.match(
      /^:([0-7]{6}) ([0-7]{6}) ([a-f0-9]{40,64}) ([a-f0-9]{40,64}) ([A-Z][0-9]*)$/u
    );
    if (!match?.[1] || !match[2] || !match[3] || !match[4] || !match[5])
      throw new Error('Git change metadata is malformed.');
    const firstPath = fields[index++];
    if (!firstPath) throw new Error('Git change path is missing.');
    const status = match[5];
    const renamed = status.startsWith('R') || status.startsWith('C');
    const secondPath = renamed ? fields[index++] : firstPath;
    if (!secondPath) throw new Error('Git rename target is missing.');
    const oldOid = zeroOid.test(match[3]) ? undefined : match[3];
    const newOid = zeroOid.test(match[4]) ? undefined : match[4];
    changes.push(
      Object.freeze({
        status,
        oldPath: firstPath,
        newPath: secondPath,
        ...(oldOid ? { oldOid } : {}),
        ...(newOid ? { newOid } : {}),
        oldMode: match[1],
        newMode: match[2]
      })
    );
    if (changes.length > maxChangedFiles)
      throw new Error('Git change list exceeds the file-count budget.');
  }
  return changes;
}

export function parseChangedLineRanges(
  output: Buffer
): Readonly<Record<string, readonly ChangedLineRange[]>> {
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(output);
  } catch {
    throw new Error('Git diff contains invalid UTF-8.');
  }
  const ranges = new Map<string, ChangedLineRange[]>();
  let currentPath: string | undefined;
  for (const line of text.split(/\r?\n/u)) {
    if (line.startsWith('+++ ')) {
      const value = line.slice(4).replace(/\t.*$/u, '');
      if (value.startsWith('"'))
        throw new Error(
          'Quoted Git paths cannot be mapped to changed lines safely.'
        );
      currentPath =
        value === '/dev/null' ? undefined : value.replace(/^b\//u, '');
      continue;
    }
    if (!currentPath || !line.startsWith('@@ ')) continue;
    const hunk = line.match(/\+([0-9]+)(?:,([0-9]+))?/u);
    if (!hunk?.[1]) continue;
    const start = Number(hunk[1]);
    const count = Number(hunk[2] ?? '1');
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(count) ||
      count < 1
    )
      continue;
    const current = ranges.get(currentPath) ?? [];
    current.push(Object.freeze({ start, end: start + count - 1 }));
    ranges.set(currentPath, current);
  }
  return Object.freeze(
    Object.fromEntries(
      [...ranges].map(([file, fileRanges]) => [file, Object.freeze(fileRanges)])
    )
  );
}

function parseBatchBlobs(
  output: Buffer,
  oids: readonly string[]
): Map<string, Buffer> {
  const blobs = new Map<string, Buffer>();
  let offset = 0;
  for (const oid of oids) {
    const newline = output.indexOf(10, offset);
    if (newline < 0) throw new Error('Git blob response header is truncated.');
    const header = output.subarray(offset, newline).toString('ascii');
    const match = header.match(/^([a-f0-9]{40,64}) blob ([0-9]+)$/u);
    if (!match || match[1] !== oid)
      throw new Error('Git blob response does not match the requested object.');
    const bytes = Number(match[2]);
    if (!Number.isSafeInteger(bytes) || bytes < 0 || bytes > maxFileBytes)
      throw new Error('Changed Git blob exceeds the per-file byte budget.');
    const start = newline + 1;
    const end = start + bytes;
    if (end >= output.length || output[end] !== 10)
      throw new Error('Git blob response is truncated.');
    blobs.set(oid, output.subarray(start, end));
    offset = end + 1;
  }
  if (offset !== output.length)
    throw new Error('Git returned unexpected trailing blob data.');
  return blobs;
}

async function loadBlobs(
  root: string,
  oids: readonly string[],
  signal?: AbortSignal
): Promise<Map<string, Buffer>> {
  const unique = [...new Set(oids)];
  if (unique.length === 0) return new Map();
  const output = await runGitChecked(
    ['--no-replace-objects', 'cat-file', '--batch'],
    {
      cwd: root,
      signal,
      timeoutMs: 30_000,
      maxBuffer: maxTotalBytes + unique.length * 128,
      input: `${unique.join('\n')}\n`
    }
  );
  return parseBatchBlobs(output, unique);
}

type DependencyTreeEntry = {
  oid: string;
  mode: string;
  type: string;
  path: string;
};

function parseDependencyTree(
  output: Buffer,
  execution = false
): {
  entries: DependencyTreeEntry[];
  warnings: string[];
} {
  const warnings: string[] = [];
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(output);
  } catch {
    return { entries: [], warnings: ['dependency-tree-paths-invalid-utf8'] };
  }
  if (text !== '' && !text.endsWith('\0'))
    return { entries: [], warnings: ['dependency-tree-list-truncated'] };
  const entries: DependencyTreeEntry[] = [];
  const fields = text.split('\0');
  let treeEntriesSeen = 0;
  for (const field of fields) {
    if (!field) continue;
    if (++treeEntriesSeen > maxDependencyTreeEntries) {
      warnings.push('dependency-tree-entry-budget-exceeded');
      break;
    }
    const separator = field.indexOf('\t');
    if (separator < 0) {
      warnings.push('dependency-tree-entry-malformed');
      continue;
    }
    const metadata = field.slice(0, separator).split(' ');
    const relativePath = field.slice(separator + 1);
    const [mode, type, oid] = metadata;
    if (
      !mode ||
      !type ||
      !oid ||
      !/^[0-7]{6}$/u.test(mode) ||
      !/^(?:blob|commit)$/u.test(type) ||
      !/^[a-f0-9]{40,64}$/iu.test(oid)
    ) {
      warnings.push('dependency-tree-entry-malformed');
      continue;
    }
    if (
      execution
        ? !shouldInspectMaliciousContent(
            relativePath,
            relativePath.split('.').at(-1) ?? ''
          )
        : !dependencyGraphInput.test(relativePath)
    )
      continue;
    if (
      relativePath.includes('\\') ||
      relativePath.includes('\0') ||
      relativePath.startsWith('/') ||
      relativePath.split('/').some((part) => part === '..') ||
      hasControlCharacter(relativePath)
    ) {
      warnings.push('dependency-tree-input-path-invalid');
      continue;
    }
    if (mode === '120000' || mode === '160000' || type !== 'blob') {
      warnings.push(`dependency-tree-input-not-regular-blob:${relativePath}`);
      continue;
    }
    entries.push({ mode, type, oid, path: relativePath });
    const inputLimit = execution ? maxExecutionTreeInputs : maxDependencyInputs;
    if (entries.length > inputLimit) {
      warnings.push('dependency-tree-input-count-budget-exceeded');
      entries.length = inputLimit;
      break;
    }
  }
  return { entries, warnings: [...new Set(warnings)].sort() };
}

async function executionGraphAtCommit(
  root: string,
  commit: string,
  signal?: AbortSignal
): Promise<{ findings: readonly Finding[]; complete: boolean }> {
  const tree = await runGitChecked(
    ['--no-replace-objects', 'ls-tree', '-r', '-z', '--full-tree', commit],
    { cwd: root, signal, timeoutMs: 30_000, maxBuffer: maxTotalBytes }
  );
  const listed = parseDependencyTree(tree, true);
  let complete = listed.warnings.length === 0;
  const blobs = await loadBlobs(
    root,
    listed.entries.map((entry) => entry.oid),
    signal
  );
  const contents: MaliciousContentFile[] = [];
  let bytes = 0;
  for (const entry of listed.entries) {
    signal?.throwIfAborted();
    const blob = blobs.get(entry.oid);
    if (!blob || blob.includes(0)) {
      complete = false;
      continue;
    }
    bytes += blob.length;
    if (bytes > maxTotalBytes) {
      complete = false;
      break;
    }
    try {
      const content = new TextDecoder('utf-8', { fatal: true }).decode(blob);
      if (
        /^version https:\/\/git-lfs\.github\.com\/spec\/v1(?:\r?\n|$)/u.test(
          content
        )
      ) {
        complete = false;
        continue;
      }
      contents.push({ path: entry.path, content });
    } catch {
      complete = false;
    }
  }
  signal?.throwIfAborted();
  const result = analyzeMaliciousContent(contents);
  signal?.throwIfAborted();
  return {
    findings: result.findings,
    complete: complete && result.coverage.state === 'complete'
  };
}

type ExactDependencyInventory = {
  packages: DependencyIdentity[];
  warnings: string[];
  complete: boolean;
};

async function dependencyInventoryAtCommit(
  root: string,
  commit: string,
  signal?: AbortSignal
): Promise<ExactDependencyInventory> {
  const warnings = new Set<string>();
  const treeOutput = await runGitChecked(
    ['--no-replace-objects', 'ls-tree', '-r', '-z', '--full-tree', commit],
    {
      cwd: root,
      signal,
      timeoutMs: 30_000,
      maxBuffer: maxTotalBytes
    }
  );
  const listed = parseDependencyTree(treeOutput);
  listed.warnings.forEach((warning) => {
    warnings.add(warning);
  });
  const entries = listed.entries;
  const blobs = await loadBlobs(
    root,
    entries.map((entry) => entry.oid),
    signal
  );
  let bytes = 0;
  const contents = new Map<string, string>();
  for (const entry of entries) {
    const blob = blobs.get(entry.oid);
    if (!blob) {
      warnings.add(`dependency-tree-blob-unavailable:${entry.path}`);
      continue;
    }
    bytes += blob.byteLength;
    if (bytes > maxTotalBytes) {
      warnings.add('dependency-tree-byte-budget-exceeded');
      break;
    }
    if (blob.includes(0)) {
      warnings.add(`dependency-tree-input-binary:${entry.path}`);
      continue;
    }
    try {
      contents.set(
        entry.path,
        new TextDecoder('utf-8', { fatal: true }).decode(blob)
      );
    } catch {
      warnings.add(`dependency-tree-input-invalid-utf8:${entry.path}`);
    }
  }
  const fileSource: DependencyFileSource = Object.freeze({
    files: Object.freeze([...contents.keys()].sort()),
    sourceRevision: commit,
    hasFile: (relativePath) => contents.has(relativePath),
    readText: (relativePath) => contents.get(relativePath)
  });
  const packages: DependencyIdentity[] = [];
  try {
    const npm = await readNpmDependencyGraph(root, fileSource);
    for (const item of npm.packages) packages.push(item);
    npm.warnings.forEach((warning) => {
      warnings.add(`npm:${warning}`);
    });
    if (!npm.complete) warnings.add('npm:dependency-graph-incomplete');
    if (
      fileSource.hasFile('package.json') &&
      !fileSource.files.some((file) =>
        /(?:^|\/)(?:package-lock\.json|npm-shrinkwrap\.json|pnpm-lock\.yaml|yarn\.lock)$/u.test(
          file
        )
      )
    )
      warnings.add('npm:lockfile-missing-exact-versions-unknown');
  } catch (error) {
    const code =
      error && typeof error === 'object' && 'code' in error
        ? String(error.code)
        : 'unavailable';
    if (code !== 'ENOENT')
      warnings.add(`npm:dependency-graph-unavailable:${code}`);
    if (fileSource.hasFile('package.json'))
      warnings.add('npm:manifest-requirements-not-installed-identities');
  }
  const other = await readOtherEcosystemInventoryDetailed(root, fileSource);
  for (const item of other.packages) packages.push(item);
  other.warnings.forEach((warning) => {
    warnings.add(`other:${warning}`);
  });
  if (!other.complete) warnings.add('other:dependency-inventory-incomplete');
  return {
    packages,
    warnings: [...warnings].sort(),
    complete: warnings.size === 0
  };
}

function dependencyImpactItem(
  item: DependencyIdentity
): DependencyGraphImpactItem {
  return Object.freeze({
    ecosystem: item.ecosystem,
    name: item.name,
    version: item.version,
    direct: item.direct,
    installPath: item.installPath,
    resolutionConfidence: item.resolutionConfidence
  });
}

function publicNpmOrigin(value: string | undefined): boolean {
  try {
    const url = new URL(value ?? '');
    return (
      url.protocol === 'https:' && url.origin === 'https://registry.npmjs.org'
    );
  } catch {
    return false;
  }
}

function advisoryQueryKey(
  dependency: Pick<DependencyIdentity, 'ecosystem' | 'name' | 'version'>
): string {
  return `${dependency.ecosystem}\0${dependency.name}\0${dependency.version}`;
}

function advisoryIdentity(vulnerability: OsvVulnerability):
  | {
      id: string;
      aliases: string[];
    }
  | undefined {
  if (typeof vulnerability.id !== 'string' || !vulnerability.id.trim())
    return undefined;
  const aliases = Array.isArray(vulnerability.aliases)
    ? vulnerability.aliases.filter(
        (alias): alias is string =>
          typeof alias === 'string' && Boolean(alias.trim())
      )
    : [];
  const identifiers = [...new Set([vulnerability.id, ...aliases])].map((id) =>
    id.toUpperCase()
  );
  const id =
    identifiers
      .filter((candidate) => /^CVE-\d{4}-\d{4,}$/u.test(candidate))
      .sort()[0] ?? vulnerability.id;
  return { id, aliases: identifiers.sort() };
}

type ProviderSeverity = 'critical' | 'high' | 'medium' | 'low';

export type OsvAdvisoryEvidence = Readonly<{
  id: string;
  aliases: readonly string[];
  providerSeverities: readonly ProviderSeverity[];
  fixedVersions: readonly string[];
}>;

export function mapOsvAdvisoryEvidence(
  vulnerabilities: readonly OsvVulnerability[],
  queryPackage: Readonly<{ ecosystem: string; name: string }>
): Readonly<{
  advisories: readonly OsvAdvisoryEvidence[];
  invalidRecordCount: number;
}> {
  const mapped = new Map<
    string,
    {
      aliases: Set<string>;
      providerSeverities: Set<ProviderSeverity>;
      fixedVersions: Set<string>;
    }
  >();
  let invalidRecordCount = 0;
  for (const vulnerability of vulnerabilities) {
    const identity = advisoryIdentity(vulnerability);
    if (!identity) {
      invalidRecordCount += 1;
      continue;
    }
    const rawSeverity = vulnerability.database_specific?.severity;
    const normalizedSeverity =
      typeof rawSeverity === 'string' ? rawSeverity.trim().toLowerCase() : '';
    const providerSeverity =
      normalizedSeverity === 'moderate'
        ? 'medium'
        : ['critical', 'high', 'medium', 'low'].includes(normalizedSeverity)
          ? (normalizedSeverity as ProviderSeverity)
          : undefined;
    const evidence = mapped.get(identity.id) ?? {
      aliases: new Set<string>(),
      providerSeverities: new Set<ProviderSeverity>(),
      fixedVersions: new Set<string>()
    };
    for (const alias of identity.aliases) evidence.aliases.add(alias);
    if (providerSeverity) evidence.providerSeverities.add(providerSeverity);
    for (const affected of vulnerability.affected ?? []) {
      const affectedPackage = affected.package;
      if (
        affectedPackage &&
        ((affectedPackage.ecosystem &&
          affectedPackage.ecosystem !== queryPackage.ecosystem) ||
          (affectedPackage.name && affectedPackage.name !== queryPackage.name))
      )
        continue;
      for (const range of affected.ranges ?? [])
        for (const event of range.events ?? [])
          if (
            typeof event.fixed === 'string' &&
            /^[A-Za-z0-9_.+:-]{1,80}$/u.test(event.fixed)
          )
            evidence.fixedVersions.add(event.fixed);
    }
    mapped.set(identity.id, evidence);
  }
  const advisories = [...mapped.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([id, evidence]) =>
      Object.freeze({
        id,
        aliases: Object.freeze([...evidence.aliases].sort().slice(0, 32)),
        providerSeverities: Object.freeze(
          [...evidence.providerSeverities].sort()
        ),
        fixedVersions: Object.freeze(
          [...evidence.fixedVersions].sort().slice(0, 16)
        )
      })
    );
  return Object.freeze({
    advisories: Object.freeze(advisories),
    invalidRecordCount
  });
}

async function recomputeAdvisoryImpact(
  before: readonly DependencyIdentity[],
  after: readonly DependencyIdentity[],
  options: PrScanOptions,
  signal?: AbortSignal
): Promise<{
  status: 'complete' | 'incomplete';
  introduced: DependencyAdvisoryImpact[];
  fixed: DependencyAdvisoryImpact[];
  warnings: string[];
}> {
  const instanceKey = (item: DependencyIdentity): string =>
    [item.ecosystem, item.name, item.installPath].join('\0');
  const previous = new Map(before.map((item) => [instanceKey(item), item]));
  const current = new Map(after.map((item) => [instanceKey(item), item]));
  const changed: Array<{
    key: string;
    before?: DependencyIdentity;
    after?: DependencyIdentity;
  }> = [];
  for (const key of new Set([...previous.keys(), ...current.keys()])) {
    const oldItem = previous.get(key);
    const newItem = current.get(key);
    if (oldItem?.version !== newItem?.version)
      changed.push({ key, before: oldItem, after: newItem });
  }
  const warnings: string[] = [];
  const identities = changed.flatMap(({ before: oldItem, after: newItem }) =>
    [oldItem, newItem].filter(
      (item): item is DependencyIdentity => item !== undefined
    )
  );
  const queryInstances = new Map<string, DependencyIdentity>();
  for (const identity of identities) {
    if (
      identity.resolutionConfidence === 'unknown' ||
      identity.resolutionConfidence === 'workspace'
    ) {
      warnings.push(`advisory-resolution-unknown:${identity.ecosystem}`);
      continue;
    }
    if (
      identity.ecosystem === 'npm' &&
      (!publicNpmOrigin(identity.registry) ||
        (identity.name.startsWith('@') && !options.allowPublicScope))
    ) {
      warnings.push(
        identity.name.startsWith('@') && !options.allowPublicScope
          ? 'advisory-scoped-npm-query-withheld'
          : 'advisory-nonpublic-npm-query-withheld'
      );
      continue;
    }
    queryInstances.set(advisoryQueryKey(identity), identity);
  }
  const queries = [...queryInstances.values()].sort((left, right) =>
    advisoryQueryKey(left).localeCompare(advisoryQueryKey(right))
  );
  if (queries.length > maxPrAdvisoryQueries) {
    warnings.push('advisory-query-count-budget-exceeded');
    return {
      status: 'incomplete',
      introduced: [],
      fixed: [],
      warnings: [...new Set(warnings)].sort()
    };
  }
  if (signal?.aborted) throw signal.reason;
  const foundByQuery = new Map<string, Map<string, OsvAdvisoryEvidence>>();
  if (queries.length > 0) {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 60_000);
    const abort = (): void => controller.abort(signal?.reason);
    signal?.addEventListener('abort', abort, { once: true });
    try {
      const results = await (
        options.advisoryClient ??
        new OsvClient({
          timeoutMs: 15_000,
          batchSize: 500,
          maxResponseBytes: maxPrAdvisoryResponseBytes
        })
      ).queryBatch(
        queries.map((item) => ({
          package: { ecosystem: item.ecosystem, name: item.name },
          version: item.version
        })),
        controller.signal
      );
      if (results.length !== queries.length) {
        warnings.push('advisory-provider-response-incomplete');
      } else {
        const returnedQueries = new Set<string>();
        for (const result of results) {
          const queryKey = `${result.query.package.ecosystem}\0${result.query.package.name}\0${result.query.version}`;
          if (
            !queryInstances.has(queryKey) ||
            returnedQueries.has(queryKey) ||
            !Array.isArray(result.vulnerabilities)
          ) {
            warnings.push('advisory-provider-response-invalid');
            continue;
          }
          returnedQueries.add(queryKey);
          const mappedEvidence = mapOsvAdvisoryEvidence(
            result.vulnerabilities,
            result.query.package
          );
          if (mappedEvidence.invalidRecordCount > 0)
            warnings.push('advisory-record-invalid');
          const vulnerabilities = new Map(
            mappedEvidence.advisories.map((evidence) => [evidence.id, evidence])
          );
          foundByQuery.set(queryKey, vulnerabilities);
        }
        if (returnedQueries.size !== queries.length)
          warnings.push('advisory-provider-response-incomplete');
      }
    } catch (error) {
      if (signal?.aborted) throw error;
      warnings.push('advisory-provider-unavailable');
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener('abort', abort);
    }
  }
  const advisoriesFor = (
    item: DependencyIdentity | undefined
  ): Map<string, OsvAdvisoryEvidence> =>
    item ? (foundByQuery.get(advisoryQueryKey(item)) ?? new Map()) : new Map();
  const toImpact = (
    item: DependencyIdentity,
    advisoryId: string,
    evidence: OsvAdvisoryEvidence
  ): DependencyAdvisoryImpact => {
    const providerSeverity =
      evidence.providerSeverities.length === 1
        ? evidence.providerSeverities[0]
        : undefined;
    return Object.freeze({
      ecosystem: item.ecosystem,
      name: item.name,
      version: item.version,
      installPath: item.installPath,
      advisoryId,
      aliases: Object.freeze(evidence.aliases),
      ...(providerSeverity ? { providerSeverity } : {}),
      fixedVersions: Object.freeze(evidence.fixedVersions)
    });
  };
  const introduced: DependencyAdvisoryImpact[] = [];
  const fixed: DependencyAdvisoryImpact[] = [];
  for (const change of changed) {
    const oldAdvisories = advisoriesFor(change.before);
    const newAdvisories = advisoriesFor(change.after);
    for (const [id, evidence] of newAdvisories)
      if (!oldAdvisories.has(id) && change.after)
        introduced.push(toImpact(change.after, id, evidence));
    for (const [id, evidence] of oldAdvisories)
      if (!newAdvisories.has(id) && change.before)
        fixed.push(toImpact(change.before, id, evidence));
  }
  const order = (
    left: DependencyAdvisoryImpact,
    right: DependencyAdvisoryImpact
  ) =>
    `${left.ecosystem}:${left.name}:${left.installPath}:${left.advisoryId}`.localeCompare(
      `${right.ecosystem}:${right.name}:${right.installPath}:${right.advisoryId}`
    );
  introduced.sort(order);
  fixed.sort(order);
  if (
    introduced.length > maxDependencyImpactItems ||
    fixed.length > maxDependencyImpactItems
  )
    warnings.push('advisory-output-budget-exceeded');
  return {
    status: warnings.length === 0 ? 'complete' : 'incomplete',
    introduced,
    fixed,
    warnings: [...new Set(warnings)].sort()
  };
}

async function compareDependencyInventories(
  root: string,
  base: string,
  head: string,
  signal: AbortSignal | undefined,
  options: PrScanOptions
): Promise<DependencyGraphImpact> {
  const [before, after] = await Promise.all([
    dependencyInventoryAtCommit(root, base, signal),
    dependencyInventoryAtCommit(root, head, signal)
  ]);
  const instanceKey = (item: DependencyIdentity): string =>
    [item.ecosystem, item.name, item.installPath].join('\0');
  const previous = new Map(
    before.packages.map((item) => [instanceKey(item), item])
  );
  const current = new Map(
    after.packages.map((item) => [instanceKey(item), item])
  );
  const added: DependencyGraphImpactItem[] = [];
  const removed: DependencyGraphImpactItem[] = [];
  const versionChanged: Array<{
    before: DependencyGraphImpactItem;
    after: DependencyGraphImpactItem;
  }> = [];
  for (const [key, item] of current) {
    const old = previous.get(key);
    if (!old) added.push(dependencyImpactItem(item));
    else if (old.version !== item.version)
      versionChanged.push({
        before: dependencyImpactItem(old),
        after: dependencyImpactItem(item)
      });
  }
  for (const [key, item] of previous)
    if (!current.has(key)) removed.push(dependencyImpactItem(item));
  const order = (
    left: DependencyGraphImpactItem,
    right: DependencyGraphImpactItem
  ): number =>
    `${left.ecosystem}:${left.name}:${left.installPath}:${left.version}`.localeCompare(
      `${right.ecosystem}:${right.name}:${right.installPath}:${right.version}`
    );
  added.sort(order);
  removed.sort(order);
  versionChanged.sort((left, right) => order(left.after, right.after));
  const advisory = options.onlineAdvisories
    ? await recomputeAdvisoryImpact(
        before.packages,
        after.packages,
        options,
        signal
      )
    : {
        status: 'incomplete' as const,
        introduced: [],
        fixed: [],
        warnings: ['advisory-recomputation-not-requested']
      };
  const maxItems = maxDependencyImpactItems;
  return Object.freeze({
    state: before.complete && after.complete ? 'complete' : 'incomplete',
    basePackageCount: before.packages.length,
    headPackageCount: after.packages.length,
    addedCount: added.length,
    removedCount: removed.length,
    versionChangedCount: versionChanged.length,
    added: Object.freeze(added.slice(0, maxItems)),
    removed: Object.freeze(removed.slice(0, maxItems)),
    versionChanged: Object.freeze(versionChanged.slice(0, maxItems)),
    truncated:
      added.length > maxItems ||
      removed.length > maxItems ||
      versionChanged.length > maxItems,
    warnings: Object.freeze(
      [
        ...new Set([
          ...before.warnings,
          ...after.warnings,
          ...advisory.warnings
        ])
      ].sort()
    ),
    advisoryStatus: options.onlineAdvisories
      ? advisory.status
      : 'not-recomputed',
    introducedAdvisories: Object.freeze(advisory.introduced.slice(0, maxItems)),
    fixedAdvisories: Object.freeze(advisory.fixed.slice(0, maxItems))
  });
}

function findingKeys(
  findings: readonly Finding[],
  content: string,
  normalizedPath: string
): string[] {
  const lineFingerprints = content
    .split(/\r?\n/u)
    .map((line) =>
      createHash('sha256')
        .update(line.trim().replace(/\s+/gu, ' '))
        .digest('hex')
    );
  const occurrences = new Map<string, number>();
  return findings.map((finding) => {
    const current = finding.location?.line ? finding.location.line - 1 : 0;
    const context = lineFingerprints
      .slice(
        Math.max(0, current - 1),
        Math.min(lineFingerprints.length, current + 2)
      )
      .join('\n');
    const fingerprint = createHash('sha256').update(context).digest('hex');
    const evidenceFingerprints = (finding.evidence ?? [])
      .map((evidence) => evidence.fingerprint ?? '')
      .join('\0');
    const baseKey = [
      finding.ruleId,
      finding.category,
      normalizedPath,
      finding.title,
      fingerprint,
      evidenceFingerprints
    ].join('\0');
    const occurrence = occurrences.get(baseKey) ?? 0;
    occurrences.set(baseKey, occurrence + 1);
    return `${baseKey}\0${occurrence}`;
  });
}

function scanText(filePath: string, content: string): Finding[] {
  const findings = [
    ...scanSecretContent(filePath, content),
    ...scanConfigurationContent(filePath, content)
  ];
  const extension = filePath.split('.').at(-1)?.toLowerCase() ?? '';
  if (sourceExtensions.has(extension))
    for (const finding of analyzeAstSource(filePath, content))
      findings.push(finding);
  return findings;
}

/**
 * Scans exact Git blobs for changed paths, comparing the same paths in the
 * baseline. Scope is deliberately always partial: unaffected repository paths,
 * dependency graph impacts, and specialized non-source analyzers are unknown.
 */
function stableFindingEvidenceKey(finding: Finding, path: string): string | undefined {
  const items = finding.evidence ?? [];
  if (items.length === 0 || items.length > 20) return undefined;
  const evidence = items
    .map((item) => item.summary)
    .filter((summary): summary is string =>
      typeof summary === 'string' &&
      summary.length > 0 &&
      summary.length <= 512 &&
      ![...summary].some(
        (char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127
      )
    )
    .sort();
  if (
    evidence.length === 0 ||
    !/^[A-Za-z0-9_.:-]{1,128}$/u.test(finding.ruleId) ||
    finding.title.length > 512 ||
    finding.category.length > 128
  )
    return undefined;
  return createHash('sha256')
    .update(
      JSON.stringify([
        finding.ruleId,
        path,
        finding.title,
        finding.category,
        evidence
      ])
    )
    .digest('hex');
}

/** Identify only source findings with unique, bounded evidence within this scan. */
export function identifyPrFindingOccurrences(findings: readonly Finding[]): {
  keys: readonly string[];
  byFinding: ReadonlyMap<Finding, string>;
  complete: boolean;
} {
  if (findings.length > 20_000)
    return { keys: [], byFinding: new Map(), complete: false };
  const candidates = new Map<Finding, string | undefined>();
  const counts = new Map<string, number>();
  for (const finding of findings) {
    const path = finding.location?.file?.replaceAll('\\', '/');
    const identity = path ? stableFindingEvidenceKey(finding, path) : undefined;
    candidates.set(finding, identity);
    if (identity) counts.set(identity, (counts.get(identity) ?? 0) + 1);
  }
  const byFinding = new Map<Finding, string>();
  for (const [finding, identity] of candidates)
    if (identity && counts.get(identity) === 1) byFinding.set(finding, identity);
  const keys = [...byFinding.values()].sort();
  return {
    keys: Object.freeze(keys),
    byFinding,
    complete:
      findings.length <= 20_000 &&
      keys.length === findings.length &&
      new Set(keys).size === keys.length
  };
}

function dependencyFindingEvidenceKey(advisory: DependencyAdvisoryImpact): string {
  return createHash('sha256')
    .update(
      JSON.stringify([
        'dependency-advisory',
        advisory.ecosystem,
        advisory.name,
        advisory.installPath,
        advisory.advisoryId.toUpperCase()
      ])
    )
    .digest('hex');
}

export async function scanPullRequestDiff(
  root: string,
  base: string,
  head = 'HEAD',
  signal?: AbortSignal,
  options: PrScanOptions = {}
): Promise<PrScanResult> {
  const [baseRevision, headRevision] = await Promise.all([
    resolveCommit(root, base, signal),
    resolveCommit(root, head, signal)
  ]);
  const [rawOutput, lineOutput] = await Promise.all([
    runGitChecked(
      [
        '--no-replace-objects',
        'diff',
        '--raw',
        '-z',
        '--abbrev=64',
        '-M',
        '--no-ext-diff',
        '--no-textconv',
        baseRevision.oid,
        headRevision.oid,
        '--'
      ],
      { cwd: root, signal, timeoutMs: 30_000, maxBuffer: 8 * 1024 * 1024 }
    ),
    runGitChecked(
      [
        '--no-replace-objects',
        '-c',
        'core.quotepath=false',
        'diff',
        '--unified=0',
        '--no-ext-diff',
        '--no-textconv',
        baseRevision.oid,
        headRevision.oid,
        '--'
      ],
      { cwd: root, signal, timeoutMs: 30_000, maxBuffer: maxTotalBytes }
    )
  ]);
  const changes = parseRawChanges(rawOutput);
  const reasons = new Set<string>();
  const dependencyGraphChanged = changes.some(
    (change) =>
      dependencyGraphInput.test(change.oldPath) ||
      dependencyGraphInput.test(change.newPath)
  );
  for (const change of changes) {
    if (
      hasControlCharacter(change.oldPath) ||
      hasControlCharacter(change.newPath)
    )
      reasons.add('control-character-path-requires-review');
  }
  let totalBytes = 0;
  const oids: string[] = [];
  for (const change of changes) {
    const changedPaths = [...new Set([change.oldPath, change.newPath])];
    if (change.oldOid) oids.push(change.oldOid);
    if (change.newOid) oids.push(change.newOid);
    if (change.oldMode === '120000' || change.newMode === '120000')
      reasons.add(`symlink-change:${change.newPath}`);
    if (change.oldMode === '160000' || change.newMode === '160000')
      reasons.add(`submodule-change:${change.newPath}`);
    if (dependencyGraphInput.test(change.newPath))
      reasons.add('dependency-graph-change-requires-full-scan');
    if (
      changedPaths.some(
        (changedPath) =>
          infrastructurePath.test(changedPath) ||
          infrastructureWorkflowPath.test(changedPath) ||
          /(?:^|\/)(?:k8s|kubernetes|manifests)\/[^/]+\.ya?ml$/iu.test(
            changedPath
          )
      )
    )
      reasons.add('infrastructure-analysis-not-run');
    if (changedPaths.some((changedPath) => policyPath.test(changedPath)))
      reasons.add('policy-effects-not-recomputed');
    for (const changedPath of changedPaths) {
      const extension = changedPath.split('.').at(-1)?.toLowerCase() ?? '';
      if (
        !sourceExtensions.has(extension) &&
        !/(?:\.env(?:\..*)?|\.(?:json|ya?ml|toml|ini|conf|cfg|tf|hcl|md)|Dockerfile(?:\..*)?)$/iu.test(
          changedPath
        )
      )
        reasons.add(`specialized-analysis-not-run:${changedPath}`);
    }
  }
  if (dependencyGraphChanged) {
    reasons.add('dependency-license-impact-not-recomputed');
    reasons.add('dependency-reachability-impact-not-recomputed');
    reasons.add('dependency-provenance-impact-not-recomputed');
    reasons.add('dependency-maintainer-impact-not-recomputed');
    reasons.add('dependency-policy-impact-not-recomputed');
  }
  const blobs = await loadBlobs(root, oids, signal);
  for (const blob of blobs.values()) {
    totalBytes += blob.length;
    if (totalBytes > maxTotalBytes)
      throw new Error('Changed Git blobs exceed the aggregate byte budget.');
  }
  const decode = (oid: string | undefined): string | undefined => {
    if (!oid) return undefined;
    const blob = blobs.get(oid);
    if (!blob) throw new Error('A changed Git blob is unavailable.');
    if (blob.includes(0)) {
      reasons.add('binary-change-requires-review');
      return undefined;
    }
    try {
      return new TextDecoder('utf-8', { fatal: true }).decode(blob);
    } catch {
      reasons.add('non-utf8-change-requires-review');
      return undefined;
    }
  };
  const baseline = new Map<string, Finding>();
  const current = new Map<string, Finding>();
  for (const change of changes) {
    const oldText = decode(change.oldOid);
    const newText = decode(change.newOid);
    const comparisonPath = change.newPath;
    if (oldText !== undefined) {
      const findings = scanText(change.oldPath, oldText);
      const keys = findingKeys(findings, oldText, comparisonPath);
      for (let index = 0; index < findings.length; index++) {
        const finding = findings[index];
        const key = keys[index];
        if (finding && key) baseline.set(key, finding);
      }
    }
    if (newText !== undefined) {
      const findings = scanText(change.newPath, newText);
      const keys = findingKeys(findings, newText, comparisonPath);
      for (let index = 0; index < findings.length; index++) {
        const finding = findings[index];
        const key = keys[index];
        if (finding && key) current.set(key, finding);
      }
    }
  }
  const executionIntroduced: Finding[] = [];
  const executionFixed: Finding[] = [];
  let executionUnchanged = 0;
  let executionGraph: PrScanResult['executionGraph'];
  if (changes.length > 0) {
    try {
      // Sequential snapshots keep retained source/blob bytes bounded per tree.
      const before = await executionGraphAtCommit(
        root,
        baseRevision.oid,
        signal
      );
      const after = await executionGraphAtCommit(
        root,
        headRevision.oid,
        signal
      );
      const complete = before.complete && after.complete;
      executionGraph = {
        state: complete ? 'complete' : 'incomplete',
        baseFindings: before.findings,
        headFindings: after.findings
      };
      if (!complete) reasons.add('malicious-execution-graph-incomplete');
      // A missing input is not evidence that a prior finding was fixed.
      // Report complete current results separately even if the comparison is incomplete.
      if (complete) {
        // Equal IDs identify a trace, not a unique entrypoint occurrence.
        // Match exact risk buckets first, then pair remaining occurrences in
        // descending risk order; newly added or escalated occurrences gate.
        const risk = (f: Finding): number =>
          ['info', 'low', 'medium', 'high', 'critical'].indexOf(f.severity) *
            6 +
          ['low', 'medium', 'high'].indexOf(f.confidence) * 2 +
          Number(f.metadata?.automatic === true);
        const group = (findings: readonly Finding[]) => {
          const groups = new Map<string, Map<number, Finding[]>>();
          for (const finding of findings) {
            const buckets =
              groups.get(finding.id) ?? new Map<number, Finding[]>();
            const rank = risk(finding);
            const bucket = buckets.get(rank) ?? [];
            bucket.push(finding);
            buckets.set(rank, bucket);
            groups.set(finding.id, buckets);
          }
          return groups;
        };
        const oldGroups = group(before.findings);
        const newGroups = group(after.findings);
        for (const id of new Set([...oldGroups.keys(), ...newGroups.keys()])) {
          const old = oldGroups.get(id) ?? new Map<number, Finding[]>();
          const next = newGroups.get(id) ?? new Map<number, Finding[]>();
          const unmatchedBefore: Finding[] = [];
          const unmatchedAfter: Finding[] = [];
          for (const rank of [...new Set([...old.keys(), ...next.keys()])].sort(
            (a, b) => b - a
          )) {
            const previous = old.get(rank) ?? [];
            const latest = next.get(rank) ?? [];
            const common = Math.min(previous.length, latest.length);
            executionUnchanged += common;
            unmatchedBefore.push(...previous.slice(common));
            unmatchedAfter.push(...latest.slice(common));
          }
          const paired = Math.min(
            unmatchedBefore.length,
            unmatchedAfter.length
          );
          for (let index = 0; index < paired; index++) {
            const previous = unmatchedBefore[index];
            const latest = unmatchedAfter[index];
            if (!previous || !latest)
              throw new Error('Invalid occurrence comparison.');
            if (risk(latest) > risk(previous)) executionIntroduced.push(latest);
            else executionUnchanged++;
          }
          executionFixed.push(...unmatchedBefore.slice(paired));
          executionIntroduced.push(...unmatchedAfter.slice(paired));
        }
      }
    } catch (error) {
      if (signal?.aborted) throw error;
      reasons.add('malicious-execution-graph-incomplete');
      executionGraph = {
        state: 'incomplete',
        baseFindings: [],
        headFindings: []
      };
    }
  }
  const introduced = [...current]
    .filter(([key]) => !baseline.has(key))
    .map(([, finding]) => finding);
  const fixed = [...baseline]
    .filter(([key]) => !current.has(key))
    .map(([, finding]) => finding);
  introduced.push(...executionIntroduced);
  fixed.push(...executionFixed);
  const unchangedCount =
    [...current.keys()].filter((key) => baseline.has(key)).length +
    executionUnchanged;
  const changedLineRanges = parseChangedLineRanges(lineOutput);
  const sourceIdentities = identifyPrFindingOccurrences(introduced);
  const sourceIdentityByFinding = sourceIdentities.byFinding;
  const sourceFindingKeys = [...sourceIdentities.keys];
  const sourceIdentityComplete = sourceIdentities.complete;
  const inlineReviewComments: SafeInlineReviewComment[] = [];
  let eligibleInlineReviewComments = 0;
  for (const finding of introduced) {
    const location = finding.location;
    const path = location?.file?.replaceAll('\\', '/');
    const line = location?.line;
    if (
      !path ||
      path.startsWith('/') ||
      /^[A-Za-z]:\//u.test(path) ||
      path.split('/').some((segment) => segment === '..') ||
      hasControlCharacter(path) ||
      !Number.isSafeInteger(line) ||
      (line ?? 0) < 1 ||
      !lineIsChanged(changedLineRanges[path] ?? [], line ?? 0)
    )
      continue;
    eligibleInlineReviewComments++;
    if (inlineReviewComments.length >= maxInlineReviewComments) continue;
    const ruleId = /^[A-Za-z0-9_.:-]{1,128}$/u.test(finding.ruleId)
      ? finding.ruleId
      : 'unknown-rule';
    inlineReviewComments.push(
      Object.freeze({
        path,
        line: line ?? 0,
        ruleId,
        severity: finding.severity,
        kind: 'source',
        ...(sourceIdentityByFinding.get(finding)
          ? { findingId: sourceIdentityByFinding.get(finding) }
          : {}),
        // Never interpolate source text, excerpts, evidence or provider detail.
        body: `Toolip reports a ${finding.severity} security finding on this changed line. See the SARIF report for details; source evidence is intentionally omitted.`
      })
    );
  }
  inlineReviewComments.sort(
    (left, right) =>
      left.path.localeCompare(right.path) ||
      left.line - right.line ||
      left.ruleId.localeCompare(right.ruleId)
  );
  let dependencyImpact: DependencyGraphImpact | undefined;
  if (dependencyGraphChanged) {
    try {
      dependencyImpact = await compareDependencyInventories(
        root,
        baseRevision.oid,
        headRevision.oid,
        signal,
        options
      );
    } catch (error) {
      if (signal?.aborted) throw error;
      dependencyImpact = {
        state: 'incomplete',
        basePackageCount: 0,
        headPackageCount: 0,
        addedCount: 0,
        removedCount: 0,
        versionChangedCount: 0,
        added: [],
        removed: [],
        versionChanged: [],
        truncated: false,
        warnings: ['dependency-impact-comparison-failed'],
        advisoryStatus: 'not-recomputed',
        introducedAdvisories: [],
        fixedAdvisories: []
      };
    }
  }
  const advisoryIdentityCounts = new Map<string, number>();
  for (const advisory of dependencyImpact?.introducedAdvisories ?? []) {
    const identity = dependencyFindingEvidenceKey(advisory);
    advisoryIdentityCounts.set(
      identity,
      (advisoryIdentityCounts.get(identity) ?? 0) + 1
    );
  }
  if (dependencyImpact?.advisoryStatus === 'complete') {
    const lockfileChanges = changes.filter(
      (change) => change.newOid && change.newPath === 'package-lock.json'
    );
    const lockfileIndices: Array<{
      path: string;
      versionLines: ReadonlyMap<string, number>;
    }> = [];
    if (lockfileChanges.length <= maxDependencyInputs) {
      for (const change of lockfileChanges) {
        const content = decode(change.newOid);
        if (content === undefined) continue;
        lockfileIndices.push({
          path: change.newPath,
          versionLines: indexNpmPackageLockVersionLines(content)
        });
      }
    }
    for (const advisory of dependencyImpact.introducedAdvisories) {
      if (
        advisory.ecosystem !== 'npm' ||
        !/^[A-Za-z0-9@_./+:-]{1,160}$/u.test(advisory.name) ||
        !/^[A-Za-z0-9_.+:-]{1,80}$/u.test(advisory.version) ||
        !/^[A-Za-z0-9_.:-]{1,128}$/u.test(advisory.advisoryId) ||
        !/^[A-Za-z0-9@_./+:-]{1,512}$/u.test(advisory.installPath) ||
        advisory.installPath.split('/').includes('..') ||
        advisory.fixedVersions.some(
          (version) => !/^[A-Za-z0-9_.+:-]{1,80}$/u.test(version)
        )
      )
        continue;
      const anchorKey = advisory.installPath + '\0' + advisory.version;
      const anchors = lockfileIndices.flatMap((lockfile) => {
        const line = lockfile.versionLines.get(anchorKey);
        return line !== undefined &&
          lineIsChanged(changedLineRanges[lockfile.path] ?? [], line)
          ? [{ path: lockfile.path, line }]
          : [];
      });
      // Multiple lockfiles or duplicate package paths are ambiguous. Keep the
      // advisory in the review summary instead of guessing an anchor.
      if (anchors.length !== 1) continue;
      eligibleInlineReviewComments++;
      if (inlineReviewComments.length >= maxInlineReviewComments) continue;
      const anchor = anchors[0];
      if (!anchor) continue;
      const severity = advisory.providerSeverity ?? 'info';
      const fixed = advisory.fixedVersions.length
        ? advisory.fixedVersions.join(', ')
        : 'none supplied';
      inlineReviewComments.push(
        Object.freeze({
          path: anchor.path,
          line: anchor.line,
          ruleId: 'TOOLIP-OSV-' + advisory.advisoryId.toUpperCase(),
          severity,
          kind: 'dependency-advisory',
          ...(advisoryIdentityCounts.get(dependencyFindingEvidenceKey(advisory)) === 1
            ? { findingId: dependencyFindingEvidenceKey(advisory) }
            : {}),
          body:
            'Toolip: ' +
            severity +
            ' vulnerable dependency ' +
            advisory.name +
            '@' +
            advisory.version +
            ' (' +
            advisory.ecosystem +
            ') at ' +
            advisory.installPath +
            '. OSV advisory ' +
            advisory.advisoryId +
            '; verified fixed version(s): ' +
            fixed +
            '. Reachability is unknown; dependency analysis is incomplete.'
        })
      );
    }
  }
  if (dependencyImpact?.state === 'incomplete')
    reasons.add('dependency-impact-comparison-incomplete');
  if (dependencyImpact?.advisoryStatus === 'not-recomputed')
    reasons.add('dependency-advisory-impact-not-recomputed');
  else if (dependencyImpact?.advisoryStatus === 'incomplete')
    reasons.add('dependency-advisory-impact-incomplete');
  const advisoryRecords = dependencyImpact?.introducedAdvisories ?? [];
  const advisoryCounts = new Map<string, number>();
  for (const advisory of advisoryRecords) {
    const identity = dependencyFindingEvidenceKey(advisory);
    advisoryCounts.set(identity, (advisoryCounts.get(identity) ?? 0) + 1);
  }
  const dependencyIdentityComplete =
    !dependencyGraphChanged ||
    (dependencyImpact?.state === 'complete' &&
      dependencyImpact.advisoryStatus === 'complete');
  const allReconciliationKeys = [
    ...sourceFindingKeys,
    ...[...advisoryCounts]
      .filter(([, count]) => count === 1)
      .map(([identity]) => identity)
  ].sort();
  const reconciliationIdentityComplete =
    sourceIdentityComplete &&
    dependencyIdentityComplete &&
    [...advisoryCounts.values()].every((count) => count === 1) &&
    allReconciliationKeys.length <= 20_000;
  const reconciliationFindingKeys = reconciliationIdentityComplete
    ? allReconciliationKeys
    : [];
  return Object.freeze({
    base,
    head,
    baseCommit: baseRevision.oid,
    headCommit: headRevision.oid,
    changedFiles: Object.freeze(changes),
    changedLineRanges,
    introduced: Object.freeze(introduced),
    inlineReviewComments: Object.freeze(inlineReviewComments),
    inlineReviewCommentsTruncated:
      eligibleInlineReviewComments > inlineReviewComments.length,
    fixed: Object.freeze(fixed),
    unchangedCount,
    ...(dependencyImpact ? { dependencyImpact } : {}),
    ...(executionGraph ? { executionGraph } : {}),
    coverage: reasons.size > 0 ? 'incomplete' : 'diff-only',
    analysisState: reasons.size > 0 ? 'failed' : 'partial',
    reasons: Object.freeze([...reasons].sort()),
    reconciliationFindingKeys: Object.freeze(reconciliationFindingKeys),
    reconciliationIdentityComplete
  });
}

function readJsonStringToken(
  text: string,
  start: number
): { value: string; end: number } | undefined {
  if (text[start] !== '"') return undefined;
  let escaped = false;
  for (let index = start + 1; index < text.length; index++) {
    const char = text[index] ?? '';
    if (escaped) escaped = false;
    else if (char === '\\') escaped = true;
    else if (char === '"') {
      try {
        const value: unknown = JSON.parse(text.slice(start, index + 1));
        return typeof value === 'string'
          ? { value, end: index + 1 }
          : undefined;
      } catch {
        return undefined;
      }
    }
  }
  return undefined;
}

function skipJsonWhitespace(text: string, start: number): number {
  let index = start;
  while (index < text.length && /\s/u.test(text[index] ?? '')) index++;
  return index;
}

/** Skip one syntactically valid JSON value in O(value bytes). */
function skipJsonValue(text: string, start: number): number {
  const first = text[start];
  if (first === '"') return readJsonStringToken(text, start)?.end ?? -1;
  if (first !== '{' && first !== '[') {
    let index = start;
    while (index < text.length && !/[\s,}\]]/u.test(text[index] ?? '')) index++;
    return index;
  }
  const closers: string[] = [];
  let inString = false;
  let escaped = false;
  for (let index = start; index < text.length; index++) {
    const char = text[index] ?? '';
    if (inString) {
      if (escaped) escaped = false;
      else if (char === '\\') escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') inString = true;
    else if (char === '{') closers.push('}');
    else if (char === '[') closers.push(']');
    else if (char === '}' || char === ']') {
      if (closers.pop() !== char) return -1;
      if (closers.length === 0) return index + 1;
    }
  }
  return -1;
}

function forEachJsonObjectProperty(
  text: string,
  start: number,
  visit: (key: string, valueStart: number) => void
): boolean {
  if (text[start] !== '{') return false;
  let cursor = start + 1;
  while (cursor < text.length) {
    cursor = skipJsonWhitespace(text, cursor);
    if (text[cursor] === '}') return true;
    const property = readJsonStringToken(text, cursor);
    if (!property) return false;
    cursor = skipJsonWhitespace(text, property.end);
    if (text[cursor] !== ':') return false;
    const valueStart = skipJsonWhitespace(text, cursor + 1);
    const valueEnd = skipJsonValue(text, valueStart);
    if (valueEnd <= valueStart) return false;
    visit(property.value, valueStart);
    cursor = skipJsonWhitespace(text, valueEnd);
    if (text[cursor] === ',') cursor++;
    else if (text[cursor] === '}') return true;
    else return false;
  }
  return false;
}

/**
 * Index exact package-lock package versions in one bounded JSON pass. Parsing
 * plus token traversal is O(B); subsequent advisory lookups are O(1), avoiding
 * rescanning a multi-megabyte lockfile once per advisory.
 */
function indexNpmPackageLockVersionLines(
  text: string
): ReadonlyMap<string, number> {
  let document: unknown;
  try {
    document = JSON.parse(text);
  } catch {
    return new Map();
  }
  if (
    !document ||
    typeof document !== 'object' ||
    Array.isArray(document) ||
    !('packages' in document)
  )
    return new Map();
  const parsedPackages = document.packages;
  if (
    !parsedPackages ||
    typeof parsedPackages !== 'object' ||
    Array.isArray(parsedPackages)
  )
    return new Map();

  let packageObjectStart = -1;
  let packagesPropertyCount = 0;
  const rootObjectStart = skipJsonWhitespace(text, 0);
  if (
    !forEachJsonObjectProperty(text, rootObjectStart, (key, valueStart) => {
      if (key === 'packages') {
        packagesPropertyCount++;
        packageObjectStart = valueStart;
      }
    }) ||
    packagesPropertyCount !== 1 ||
    packageObjectStart < 0
  )
    return new Map();

  const records: Array<{ path: string; version: string; offset: number }> = [];
  const pathCounts = new Map<string, number>();
  const parsedPackageMap = parsedPackages as Record<string, unknown>;
  const packagesValid = forEachJsonObjectProperty(
    text,
    packageObjectStart,
    (installPath, valueStart) => {
      pathCounts.set(installPath, (pathCounts.get(installPath) ?? 0) + 1);
      if (
        text[valueStart] !== '{' ||
        !Object.hasOwn(parsedPackageMap, installPath)
      )
        return;
      const entry = parsedPackageMap[installPath];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return;
      let versionCount = 0;
      let versionValue: string | undefined;
      let versionOffset = -1;
      const entryValid = forEachJsonObjectProperty(
        text,
        valueStart,
        (key, propertyValueStart) => {
          if (key !== 'version') return;
          versionCount++;
          const token = readJsonStringToken(text, propertyValueStart);
          if (token) {
            versionValue = token.value;
            versionOffset = propertyValueStart;
          }
        }
      );
      if (
        entryValid &&
        versionCount === 1 &&
        versionOffset >= 0 &&
        versionValue !== undefined &&
        'version' in entry &&
        entry.version === versionValue
      )
        records.push({
          path: installPath,
          version: versionValue,
          offset: versionOffset
        });
    }
  );
  if (!packagesValid) return new Map();

  const lines = new Map<string, number>();
  let cursor = 0;
  let line = 1;
  for (const record of records) {
    while (cursor < record.offset) {
      if (text[cursor] === '\n') line++;
      cursor++;
    }
    if (pathCounts.get(record.path) !== 1) continue;
    const key = record.path + '\0' + record.version;
    if (lines.has(key)) {
      lines.delete(key);
      continue;
    }
    lines.set(key, line);
  }
  return lines;
}

/** O(log H) lookup over the sorted zero-context hunk ranges for one path. */
function lineIsChanged(ranges: readonly ChangedLineRange[], line: number) {
  let low = 0;
  let high = ranges.length;
  while (low < high) {
    const middle = low + Math.floor((high - low) / 2);
    const range = ranges[middle];
    if (!range || line < range.start) high = middle;
    else if (line > range.end) low = middle + 1;
    else return true;
  }
  return false;
}

function hasControlCharacter(value: string): boolean {
  for (let index = 0; index < value.length; index++) {
    const code = value.charCodeAt(index);
    if (code < 32 || code === 127) return true;
  }
  return false;
}

export function hasFindingAtSeverity(
  findings: readonly Finding[],
  minimum: FindingSeverity
): boolean {
  const order: Record<FindingSeverity, number> = {
    critical: 0,
    high: 1,
    medium: 2,
    low: 3,
    info: 4
  };
  return findings.some((finding) => order[finding.severity] <= order[minimum]);
}
