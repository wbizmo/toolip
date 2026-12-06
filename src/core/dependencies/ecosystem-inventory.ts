import { readdir } from 'node:fs/promises';
import type { Dirent } from 'node:fs';
import { createHash } from 'node:crypto';
import path from 'node:path';
import { setImmediate as yieldToEventLoop } from 'node:timers/promises';
import { parse as parseToml } from 'smol-toml';
import semver from 'semver';
import type {
  DependencyEdge,
  DependencyFileSource,
  DependencyIdentity
} from './inventory.js';
import { readBoundedDependencyText } from './lockfile-resolvers.js';
import {
  captureGoMvsGraph,
  parseGoModuleJsonStream,
  type GoCommandRunner
} from './go-module-graph.js';
import {
  evaluatePythonMarkerExpression,
  normalizePythonExtra,
  parsePythonMarkerExpression,
  parsePythonTargetProfile,
  pythonVersionSatisfies,
  type PythonTargetProfile
} from './python-target.js';
import {
  goSourceFileMatchesTarget,
  parseGoTargetProfile,
  type GoTargetProfile
} from './go-target.js';

type LockedPackage = {
  name: string;
  version: string;
  ecosystem: DependencyIdentity['ecosystem'];
  source: string;
  /** Raw Cargo source URL used only for matching lockfile dependency IDs. */
  cargoLockSource?: string;
  resolutionConfidence?: 'lockfile' | 'declared-pin' | 'workspace' | 'unknown';
  development?: boolean;
  optional?: boolean;
  integrity?: string;
  direct?: boolean;
  installPath?: string;
  classifier?: string;
  packageType?: string;
  module?: string;
  resolutionContext?: string;
  resolutionTarget?: string;
  artifactIntegrityStatus?: DependencyIdentity['artifactIntegrityStatus'];
  declaredFeatures?: string[];
  activeFeatures?: string[];
  /** Composer alias versions used for constraints; never replace the locked version. */
  composerAliasVersions?: string[];
  /** Raw, bounded Composer license metadata. */
  licenses?: string[];
  dependencies?: Array<{
    name: string;
    requirement: string;
    section: DependencyEdge['section'];
    module?: string;
    marker?: string;
    extras?: string[];
    requestedFeatures?: string[];
    target?: string;
    alias?: string;
    cargoLockSource?: string;
  }>;
};

type RecordValue = Record<string, unknown>;
const composerParseYieldInterval = 256;
const maximumComposerWorkspaceManifests = 5_000;
const maximumComposerWorkspaceEntries = 50_000;
const maximumComposerPathRepositories = 128;
const maximumComposerLockPackages = 100_000;
const maximumComposerLockAliases = 10_000;
const maximumComposerAliasesPerPackage = 8;
const maximumComposerRequirementsPerPackage = 10_000;
const maximumComposerRootRequirements = 10_000;
const maximumCargoWorkspaceManifests = 5_000;
const maximumCargoLockBytes = 256 * 1024 * 1024;
const maximumGradleWorkspaceManifests = 5_000;
const maximumGradleWorkspaceEntries = 50_000;
const maximumGradleWorkspaceLockfiles = 128;
const maximumGradleLockfileBytes = 8 * 1024 * 1024;
const maximumGradleLockBytes = 32 * 1024 * 1024;
const maximumGoSourceFiles = 20_000;
const maximumGoSourceFileBytes = 1_048_576;
const maximumGoSourceBytes = 32 * 1024 * 1024;
const maximumPythonLockPackages = 10_000;
const maximumPipfileLockSources = 128;
const maximumPipfileRequirements = 10_000;
const maximumPythonRequirementFiles = 128;
const maximumPythonRequirementDepth = 16;
const maximumPythonRequirementBytes = 32 * 1024 * 1024;
const maximumPythonWorkspaceManifests = 5_000;
const maximumPythonWorkspaceEntries = 50_000;
const maximumWorkspaceGlobWork = 16_000_000;
const maximumCargoDeclarationWork = 250_000;
// A 250k exact-instance Cargo graph can require one candidate comparison plus
// one workspace-context comparison per edge. Keep this globally bounded while
// allowing the explicit qualification ceiling to resolve completely.
const maximumEcosystemResolutionWork = 1_000_000;

function throwIfAborted(signal: AbortSignal | undefined): void {
  if (!signal?.aborted) return;
  if (signal.reason instanceof Error) throw signal.reason;
  throw new DOMException('The operation was aborted.', 'AbortError');
}

async function yieldForCancellation(
  work: number,
  signal: AbortSignal | undefined
): Promise<void> {
  if (work === 0 || work % composerParseYieldInterval !== 0) return;
  throwIfAborted(signal);
  await yieldToEventLoop(undefined, { signal });
  throwIfAborted(signal);
}
const javaScopes = new Set([
  'compile',
  'provided',
  'runtime',
  'test',
  'system',
  'import'
]);
const gradleScopeAliases = new Map([
  ['api', 'compile'],
  ['apielements', 'compile'],
  ['implementation', 'compile'],
  ['compileclasspath', 'compile'],
  ['compileonlyapi', 'provided'],
  ['compileonly', 'provided'],
  ['annotationprocessor', 'provided'],
  ['runtimeonly', 'runtime'],
  ['runtimeclasspath', 'runtime'],
  ['runtimeelements', 'runtime'],
  ['testapi', 'test'],
  ['testapielements', 'test'],
  ['testcompileonly', 'test'],
  ['testcompileclasspath', 'test'],
  ['testimplementation', 'test'],
  ['testannotationprocessor', 'test'],
  ['testruntimeonly', 'test'],
  ['testruntimeclasspath', 'test'],
  ['testfixtures', 'test']
]);

function asRecord(value: unknown): RecordValue | undefined {
  return value && typeof value === 'object' && !Array.isArray(value)
    ? (value as RecordValue)
    : undefined;
}

function identity(item: LockedPackage): DependencyIdentity {
  const installPath =
    item.installPath ?? `${item.ecosystem}:${item.name}@${item.version}`;
  return {
    id: `${item.ecosystem}:${item.source}:${installPath}`,
    ecosystem: item.ecosystem,
    name: item.name,
    version: item.version,
    direct: item.direct ?? false,
    development: item.development ?? false,
    ...(item.optional ? { optional: true } : {}),
    source: item.source,
    resolutionConfidence: item.resolutionConfidence ?? 'lockfile',
    installPath,
    ...(item.licenses?.length
      ? { licenses: [...new Set(item.licenses)].sort() }
      : {}),
    ...(item.module ? { workspace: item.module } : {}),
    ...(item.classifier ? { classifier: item.classifier } : {}),
    ...(item.packageType ? { packageType: item.packageType } : {}),
    ...(item.resolutionContext
      ? { resolutionContext: item.resolutionContext }
      : {}),
    ...(item.resolutionTarget
      ? { resolutionTarget: item.resolutionTarget }
      : {}),
    ...(item.artifactIntegrityStatus
      ? { artifactIntegrityStatus: item.artifactIntegrityStatus }
      : {}),
    ...(item.declaredFeatures?.length
      ? { declaredFeatures: [...item.declaredFeatures].sort() }
      : {}),
    ...(item.activeFeatures !== undefined
      ? { activeFeatures: [...item.activeFeatures].sort() }
      : {}),
    ...(item.integrity ? { integrity: item.integrity } : {})
  };
}

export type OtherEcosystemInventoryResult = {
  packages: DependencyIdentity[];
  edges: DependencyEdge[];
  warnings: string[];
  complete: boolean;
};

export type OtherEcosystemInventoryOptions = {
  /** Explicitly invoke the Go tool against captured metadata to resolve MVS. */
  allowGoToolExecution?: boolean;
  /** Strict offline mode always disables Go subprocesses. */
  offline?: boolean;
  signal?: AbortSignal;
  /** Injectable process boundary for deterministic integration tests. */
  goCommandRunner?: GoCommandRunner;
  /** Resolve one exact Python marker/extras graph for this target. */
  pythonTarget?: PythonTargetProfile;
  /** Resolve vendored source imports for one explicit GOOS/GOARCH target. */
  goTarget?: GoTargetProfile;
  /** Resolve Cargo target-specific dependencies for one explicit Rust target triple. */
  cargoTarget?: string;
  /** Authenticated checkout identity for imported JVM exports, when available. */
  sourceRevision?: string;
};

function exact(value: unknown): value is string {
  return (
    typeof value === 'string' &&
    value.length > 0 &&
    !/[<>=*^~|,\s]/u.test(value)
  );
}

function validCargoPackageName(value: string): boolean {
  return value.length <= 256 && /^[A-Za-z0-9_-]+$/u.test(value);
}

function validComposerPackageName(value: string): boolean {
  if (value.length > 512) return false;
  const parts = value.toLowerCase().split('/');
  return (
    parts.length === 2 &&
    parts.every(
      (part) =>
        part !== '.' && part !== '..' && /^[a-z0-9][a-z0-9_.-]*$/u.test(part)
    )
  );
}

function isComposerPlatformPackage(name: string): boolean {
  const normalized = name.toLowerCase();
  return (
    normalized === 'php' ||
    normalized.startsWith('php-') ||
    normalized === 'hhvm' ||
    normalized.startsWith('ext-') ||
    normalized.startsWith('lib-') ||
    normalized === 'composer' ||
    normalized === 'composer-plugin-api' ||
    normalized === 'composer-runtime-api'
  );
}

function composerNormalizedAliasVersion(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > 256) return undefined;
  const match =
    /^(\d{1,16})\.(\d{1,16})\.(\d{1,16})\.\d{1,16}(?:-([0-9A-Za-z.-]{1,128}))?$/u.exec(
      value
    );
  const major = match?.[1];
  const minor = match?.[2];
  const patch = match?.[3];
  if (!major || !minor || !patch) return undefined;
  const candidate = `${major}.${minor}.${patch}${match[4] ? `-${match[4]}` : ''}`;
  return semver.valid(candidate) ?? undefined;
}

function composerAliasKey(name: string, version: string): string {
  return JSON.stringify([name.toLowerCase(), version]);
}

function composerLicenseValues(
  pkg: RecordValue,
  name: string,
  warnings: string[]
): string[] | undefined {
  const raw = pkg.license;
  if (raw === undefined) return undefined;
  const values = typeof raw === 'string' ? [raw] : raw;
  if (
    !Array.isArray(values) ||
    values.length > 32 ||
    values.some(
      (value) =>
        typeof value !== 'string' ||
        value.length === 0 ||
        value.length > 512 ||
        /[\p{Cc}]/u.test(value) ||
        value.trim().length === 0
    )
  ) {
    warnings.push(`composer-lock-license-invalid:${name}`);
    return undefined;
  }
  return [...new Set(values.map((value) => value.trim()))].sort();
}

type ComposerPlatformOverrides = {
  known: boolean;
  values: Map<string, string | false>;
};

function parseComposerPlatformOverrides(
  raw: unknown,
  present: boolean,
  label: 'composer-lock' | 'composer-manifest',
  warnings: string[]
): ComposerPlatformOverrides {
  const values = new Map<string, string | false>();
  if (!present) return { known: true, values };
  const record = asRecord(raw);
  if (!record) {
    warnings.push(`${label}-platform-overrides-invalid`);
    return { known: false, values };
  }
  let count = 0;
  for (const name in record) {
    if (!Object.hasOwn(record, name)) continue;
    if (count >= 256) {
      warnings.push(`${label}-platform-overrides-invalid`);
      return { known: false, values: new Map() };
    }
    count += 1;
    const value = record[name];
    const normalizedName = name.toLowerCase();
    if (
      !isComposerPlatformPackage(normalizedName) ||
      !validComposerPackageName(`platform/${normalizedName}`) ||
      (value !== false &&
        (typeof value !== 'string' || !exact(value) || value.length > 256))
    ) {
      warnings.push(`${label}-platform-overrides-invalid`);
      return { known: false, values: new Map() };
    }
    values.set(normalizedName, value as string | false);
  }
  return { known: true, values };
}

function composerPlatformOverridesEqual(
  left: ComposerPlatformOverrides,
  right: ComposerPlatformOverrides
): boolean {
  if (!left.known || !right.known || left.values.size !== right.values.size)
    return false;
  for (const [name, version] of left.values)
    if (right.values.get(name) !== version) return false;
  return true;
}

function validPythonPackageName(value: string): boolean {
  return (
    value.length <= 256 &&
    /^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/u.test(value)
  );
}

const pipfileLockSupportedFields = new Set([
  'version',
  'hashes',
  'markers',
  'extras',
  'index',
  'git',
  'ref',
  'path',
  'file',
  'editable',
  'subdirectory',
  'url'
]);

type PipfileLockSourceIndex = {
  records: RecordValue[];
  byName: Map<string, RecordValue[]>;
  known: boolean;
};

function pipfileLockSourceIndex(
  lock: RecordValue,
  warnings: string[]
): PipfileLockSourceIndex {
  const metadata = asRecord(lock._meta);
  const rawSources = metadata?.sources;
  if (rawSources === undefined)
    return { records: [], byName: new Map(), known: true };
  if (!Array.isArray(rawSources)) {
    warnings.push('pipfile-lock-sources-invalid');
    return { records: [], byName: new Map(), known: false };
  }
  if (rawSources.length > maximumPipfileLockSources) {
    warnings.push('pipfile-lock-source-budget-exceeded');
    return { records: [], byName: new Map(), known: false };
  }
  const records: RecordValue[] = [];
  const byName = new Map<string, RecordValue[]>();
  let known = true;
  for (const raw of rawSources) {
    const record = asRecord(raw);
    if (!record) {
      known = false;
      continue;
    }
    records.push(record);
    if (typeof record.name !== 'string') continue;
    const named = byName.get(record.name) ?? [];
    named.push(record);
    byName.set(record.name, named);
  }
  if (!known) warnings.push('pipfile-lock-sources-invalid');
  return { records, byName, known };
}

async function fromJsonLock(
  value: unknown,
  ecosystem: LockedPackage['ecosystem'],
  source: string,
  warnings: string[],
  signal?: AbortSignal,
  pythonTarget?: PythonTargetProfile
): Promise<LockedPackage[]> {
  throwIfAborted(signal);
  const record = asRecord(value);
  if (!record) {
    if (ecosystem === 'Packagist') warnings.push('composer-lock-invalid');
    return [];
  }
  if (ecosystem === 'PyPI' && ('default' in record || 'develop' in record)) {
    const output: LockedPackage[] = [];
    const sources = pipfileLockSourceIndex(record, warnings);
    const metadata = asRecord(record._meta);
    const requirements = asRecord(metadata?.requires);
    let pythonTargetCompatible = true;
    if (metadata?.requires !== undefined && !requirements) {
      warnings.push('pipfile-lock-python-target-invalid');
      pythonTargetCompatible = false;
    }
    if (requirements) {
      for (const field of ['python_version', 'python_full_version'] as const) {
        const required = requirements[field];
        if (required === undefined) continue;
        if (
          typeof required !== 'string' ||
          !/^\d+\.\d+(?:\.\d+)?$/u.test(required)
        ) {
          warnings.push('pipfile-lock-python-target-invalid');
          pythonTargetCompatible = false;
        } else if (!pythonTarget) {
          warnings.push('pipfile-lock-python-target-unverified');
          pythonTargetCompatible = false;
        } else if (pythonTarget.environment[field] !== required) {
          warnings.push('pipfile-lock-python-target-mismatch');
          pythonTargetCompatible = false;
        }
      }
    }
    let pipfilePackageCount = 0;
    let packageBudgetExceeded = false;
    for (const section of ['default', 'develop']) {
      const rawEntries = record[section];
      if (rawEntries === undefined) continue;
      const entries = asRecord(rawEntries);
      if (!entries) {
        warnings.push(`pipfile-lock-section-invalid:${section}`);
        continue;
      }
      for (const name in entries) {
        if (!Object.hasOwn(entries, name)) continue;
        if (pipfilePackageCount >= maximumPythonLockPackages) {
          warnings.push('pipfile-lock-package-budget-exceeded');
          packageBudgetExceeded = true;
          break;
        }
        await yieldForCancellation(++pipfilePackageCount, signal);
        const raw = entries[name];
        const pkg = asRecord(raw);
        const version = pkg?.version;
        if (
          !validPythonPackageName(name) ||
          !pkg ||
          typeof version !== 'string' ||
          !/^==?\d[^,;\s]*$/u.test(version) ||
          pythonVersionSatisfies(version.replace(/^==?/u, ''), '*') !== true
        ) {
          warnings.push('pipfile-lock-package-unresolved');
          continue;
        }
        const registry = pipfileLockRegistry(sources, pkg, warnings);
        const hashes = pipfileLockHashes(pkg, warnings);
        const rawExtras = pkg.extras;
        const extrasValid =
          rawExtras === undefined ||
          (Array.isArray(rawExtras) &&
            rawExtras.length <= 64 &&
            rawExtras.every(
              (extra) =>
                typeof extra === 'string' &&
                /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,126}[A-Za-z0-9])?$/u.test(
                  extra
                )
            ));
        if (!extrasValid) warnings.push('pipfile-lock-extra-context-invalid');
        const extras = extrasValid
          ? [
              ...new Set(
                (Array.isArray(rawExtras) ? rawExtras : []).map((extra) =>
                  canonicalPythonName(extra as string)
                )
              )
            ].sort()
          : [];
        const marker =
          typeof pkg.markers === 'string' ? pkg.markers : undefined;
        const markerValid =
          pkg.markers === undefined ||
          (marker !== undefined && validPythonMarkerExpression(marker));
        if (!markerValid) warnings.push('pipfile-lock-marker-invalid');
        const resolutionConfidence =
          registry.confidence === 'unknown' ||
          !hashes.valid ||
          !extrasValid ||
          !markerValid ||
          !pythonTargetCompatible
            ? 'unknown'
            : 'lockfile';
        const contextFields = {
          ...(markerValid && marker ? { markers: [marker] } : {}),
          ...(extras.length > 0 ? { extras } : {}),
          ...(hashes.values.length > 0 ? { hashes: hashes.values } : {})
        };
        output.push({
          name: canonicalPythonName(name),
          version: version.replace(/^==?/u, ''),
          ecosystem,
          source: registry.source,
          resolutionConfidence,
          development: section === 'develop',
          artifactIntegrityStatus:
            hashes.values.length > 0 ? 'declared-not-verified' : 'unavailable',
          ...(Object.keys(contextFields).length > 0
            ? { resolutionContext: JSON.stringify(contextFields) }
            : {}),
          installPath: `Pipfile.lock:${section}:${canonicalPythonName(name)}@${version.replace(/^==?/u, '')}${marker ? `:marker-${createHash('sha256').update(marker).digest('hex').slice(0, 16)}` : ''}${extras.length > 0 ? `:extras-${createHash('sha256').update(JSON.stringify(extras)).digest('hex').slice(0, 16)}` : ''}`
        });
      }
      if (packageBudgetExceeded) break;
    }
    return output;
  }
  if (ecosystem === 'Packagist') {
    const output: LockedPackage[] = [];
    const aliases = new Map<string, string[]>();
    const rawAliases = record.aliases;
    if (rawAliases !== undefined && !Array.isArray(rawAliases))
      warnings.push('composer-lock-aliases-invalid');
    const aliasBudgetExceeded =
      Array.isArray(rawAliases) &&
      rawAliases.length > maximumComposerLockAliases;
    if (aliasBudgetExceeded)
      warnings.push('composer-lock-alias-budget-exceeded');
    const unresolvedAliasKeys = new Set<string>();
    const overBudgetAliasKeys = new Set<string>();
    const aliasCounts = new Map<string, number>();
    let rawAliasCount = 0;
    if (Array.isArray(rawAliases)) {
      for (const rawAlias of rawAliases.slice(0, maximumComposerLockAliases)) {
        await yieldForCancellation(++rawAliasCount, signal);
        const alias = asRecord(rawAlias);
        const name = alias?.package;
        const version = alias?.version;
        const prettyAlias = alias?.alias;
        const normalizedAlias = composerNormalizedAliasVersion(
          alias?.alias_normalized
        );
        if (
          !alias ||
          typeof name !== 'string' ||
          !validComposerPackageName(name) ||
          typeof version !== 'string' ||
          !exact(version) ||
          typeof prettyAlias !== 'string' ||
          !exact(prettyAlias) ||
          prettyAlias.length > 256 ||
          !normalizedAlias
        ) {
          warnings.push('composer-lock-alias-invalid');
          if (
            typeof name === 'string' &&
            validComposerPackageName(name) &&
            typeof version === 'string' &&
            exact(version)
          )
            unresolvedAliasKeys.add(composerAliasKey(name, version));
          continue;
        }
        const key = composerAliasKey(name, version);
        const aliasCount = aliasCounts.get(key) ?? 0;
        if (aliasCount >= maximumComposerAliasesPerPackage) {
          if (!overBudgetAliasKeys.has(key))
            warnings.push('composer-lock-alias-package-budget-exceeded');
          overBudgetAliasKeys.add(key);
          unresolvedAliasKeys.add(key);
          continue;
        }
        aliasCounts.set(key, aliasCount + 1);
        const values = aliases.get(key) ?? [];
        for (const candidate of [prettyAlias, normalizedAlias])
          if (!values.includes(candidate)) values.push(candidate);
        aliases.set(key, values);
      }
    }
    const matchedAliases = new Set<string>();
    let composerPackageCount = 0;
    let composerPackageBudgetWarned = false;
    for (const section of ['packages', 'packages-dev']) {
      const entries = record[section];
      if (entries === undefined && section === 'packages-dev') continue;
      if (!Array.isArray(entries)) {
        warnings.push(`composer-lock-section-invalid:${section}`);
        continue;
      }
      if (
        entries.length > maximumComposerLockPackages - composerPackageCount &&
        !composerPackageBudgetWarned
      ) {
        warnings.push('composer-lock-package-budget-exceeded');
        composerPackageBudgetWarned = true;
      }
      for (const item of entries) {
        if (composerPackageCount >= maximumComposerLockPackages) break;
        composerPackageCount += 1;
        await yieldForCancellation(composerPackageCount, signal);
        const pkg = asRecord(item);
        if (
          !pkg ||
          typeof pkg.name !== 'string' ||
          !validComposerPackageName(pkg.name) ||
          typeof pkg.version !== 'string' ||
          !exact(pkg.version)
        ) {
          warnings.push(`composer-lock-package-unresolved:${section}`);
          continue;
        }
        const name = pkg.name.toLowerCase();
        const version = pkg.version.replace(/^v/u, '');
        const aliasKey = composerAliasKey(name, pkg.version);
        const composerAliasVersions = aliases.get(aliasKey);
        if (composerAliasVersions) matchedAliases.add(aliasKey);
        const composerAliasUnverified =
          aliasBudgetExceeded || unresolvedAliasKeys.has(aliasKey);
        const stableVersion = semver.valid(version) !== null;
        const distribution = asRecord(pkg.dist);
        const packageSource = asRecord(pkg.source);
        const isPathRepository =
          distribution?.type === 'path' || packageSource?.type === 'path';
        const rawPath =
          typeof distribution?.url === 'string'
            ? distribution.url
            : typeof packageSource?.url === 'string'
              ? packageSource.url
              : undefined;
        const normalizedPath = rawPath
          ? safeComposerRelativePath(rawPath)
          : undefined;
        const safePath = normalizedPath !== undefined;
        const rawRequirements = pkg.require;
        const requirements = asRecord(rawRequirements);
        if (rawRequirements !== undefined && !requirements)
          warnings.push(`composer-lock-require-invalid:${name}`);
        const dependencies: NonNullable<LockedPackage['dependencies']> = [];
        let requirementCount = 0;
        for (const dependencyName in requirements) {
          if (!Object.hasOwn(requirements, dependencyName)) continue;
          await yieldForCancellation(requirementCount + 1, signal);
          if (requirementCount >= maximumComposerRequirementsPerPackage) {
            warnings.push(`composer-lock-require-budget-exceeded:${name}`);
            break;
          }
          requirementCount += 1;
          const requirement = requirements[dependencyName];
          const normalizedName = dependencyName.toLowerCase();
          if (isComposerPlatformPackage(normalizedName)) continue;
          if (
            !validComposerPackageName(dependencyName) ||
            typeof requirement !== 'string' ||
            requirement.length === 0 ||
            requirement.length > 4_096
          ) {
            warnings.push(`composer-lock-require-unresolved:${name}`);
            continue;
          }
          dependencies.push({
            name: normalizedName,
            requirement,
            section: section === 'packages-dev' ? 'devDependency' : 'dependency'
          });
        }
        const licenses = composerLicenseValues(pkg, name, warnings);
        output.push({
          name,
          version,
          ecosystem,
          source: isPathRepository
            ? safePath
              ? 'composer.lock:path-repository'
              : 'composer.lock:path-unverified'
            : source,
          ...(!isPathRepository && !stableVersion
            ? { resolutionConfidence: 'unknown' as const }
            : {}),
          ...(composerAliasUnverified
            ? { resolutionConfidence: 'unknown' as const }
            : {}),
          ...(isPathRepository
            ? {
                resolutionConfidence: safePath
                  ? ('workspace' as const)
                  : ('unknown' as const),
                ...(safePath ? { module: normalizedPath } : {})
              }
            : {}),
          ...(composerAliasVersions ? { composerAliasVersions } : {}),
          ...(licenses ? { licenses } : {}),
          development: section === 'packages-dev',
          dependencies
        });
      }
    }
    for (const key of aliases.keys())
      if (!matchedAliases.has(key))
        warnings.push('composer-lock-alias-package-unresolved');
    return output;
  }
  return [];
}

function pipfileLockRegistry(
  sources: PipfileLockSourceIndex,
  pkg: Record<string, unknown>,
  warnings: string[]
): { source: string; confidence: 'lockfile' | 'unknown' } {
  if (
    Object.keys(pkg).some((key) => !pipfileLockSupportedFields.has(key)) ||
    ['git', 'ref', 'path', 'file', 'editable', 'subdirectory', 'url'].some(
      (key) => pkg[key] !== undefined
    )
  ) {
    warnings.push('pipfile-lock-source-unverified');
    return { source: 'Pipfile.lock:source-unverified', confidence: 'unknown' };
  }
  if (!sources.known) {
    warnings.push('pipfile-lock-source-unresolved');
    return { source: 'Pipfile.lock:source-unverified', confidence: 'unknown' };
  }
  const selectedName = typeof pkg.index === 'string' ? pkg.index : undefined;
  if (pkg.index !== undefined && typeof pkg.index !== 'string') {
    warnings.push('pipfile-lock-source-unresolved');
    return { source: 'Pipfile.lock:source-unverified', confidence: 'unknown' };
  }
  const selected = selectedName
    ? (sources.byName.get(selectedName) ?? [])
    : sources.records.length === 1
      ? sources.records
      : [];
  if (selected.length !== 1 || typeof selected[0]?.url !== 'string') {
    warnings.push('pipfile-lock-source-unresolved');
    return { source: 'Pipfile.lock:source-unverified', confidence: 'unknown' };
  }
  const rawUrl = selected[0].url;
  if (isTrustedPipfilePypiSource(selected[0]))
    return { source: 'Pipfile.lock:pypi', confidence: 'lockfile' };
  const digest = createHash('sha256').update(rawUrl).digest('hex').slice(0, 16);
  warnings.push('pipfile-lock-source-unverified');
  return {
    source: `Pipfile.lock:source-unverified:${digest}`,
    confidence: 'unknown'
  };
}

function isTrustedPipfilePypiSource(source: Record<string, unknown>): boolean {
  if (typeof source.url !== 'string' || source.verify_ssl !== true)
    return false;
  try {
    const url = new URL(source.url);
    return (
      url.protocol === 'https:' &&
      !url.username &&
      !url.password &&
      !url.search &&
      !url.hash &&
      url.hostname === 'pypi.org' &&
      /^\/(?:simple|pypi)(?:\/|$)/u.test(url.pathname)
    );
  } catch {
    return false;
  }
}

function pipfileLockHashes(
  pkg: Record<string, unknown>,
  warnings: string[]
): { values: string[]; valid: boolean } {
  if (pkg.hashes === undefined) return { values: [], valid: true };
  if (
    !Array.isArray(pkg.hashes) ||
    pkg.hashes.length === 0 ||
    pkg.hashes.length > 32 ||
    pkg.hashes.some(
      (value) =>
        typeof value !== 'string' || !/^sha256:[a-f0-9]{64}$/iu.test(value)
    )
  ) {
    warnings.push('pipfile-lock-hash-invalid');
    return { values: [], valid: false };
  }
  return {
    values: [...new Set(pkg.hashes as string[])]
      .map((hash) => hash.toLowerCase())
      .sort(),
    valid: true
  };
}

function fromTomlLock(
  text: string,
  ecosystem: LockedPackage['ecosystem'],
  source: string,
  warnings: string[]
): LockedPackage[] {
  const output: LockedPackage[] = [];
  const cargoInstances = new Map<string, LockedPackage>();
  const stable = (value: unknown): string => {
    if (Array.isArray(value)) return `[${value.map(stable).join(',')}]`;
    const record = asRecord(value);
    if (record)
      return `{${Object.keys(record)
        .sort()
        .map((key) => `${JSON.stringify(key)}:${stable(record[key])}`)
        .join(',')}}`;
    return JSON.stringify(value) ?? 'null';
  };
  let document: RecordValue;
  try {
    document = parseToml(text, { unsafeKeyBehaviour: 'throw' }) as RecordValue;
  } catch {
    warnings.push(`toml-lock-invalid:${source}`);
    return output;
  }
  if (!Array.isArray(document.package)) {
    warnings.push(`toml-lock-packages-missing:${source}`);
    return output;
  }
  if (
    ecosystem === 'crates.io' &&
    document.version !== 3 &&
    document.version !== 4
  ) {
    warnings.push('cargo-lock-version-unsupported');
    return output;
  }

  const packageSourceForPython = (
    value: unknown
  ): {
    source: string;
    confidence: LockedPackage['resolutionConfidence'];
    module?: string;
  } => {
    if (value === undefined && source === 'poetry.lock')
      return { source: 'poetry.lock:pypi-default', confidence: 'lockfile' };
    const sourceRecord = asRecord(value);
    const localPath =
      typeof sourceRecord?.editable === 'string'
        ? sourceRecord.editable
        : typeof sourceRecord?.directory === 'string'
          ? sourceRecord.directory
          : undefined;
    if (localPath !== undefined) {
      const normalized = path.posix.normalize(localPath.replaceAll('\\', '/'));
      if (
        path.posix.isAbsolute(normalized) ||
        normalized === '..' ||
        normalized.startsWith('../') ||
        normalized.includes('\0')
      )
        return {
          source: `${source}:workspace-unverified`,
          confidence: 'unknown'
        };
      return {
        source: `${source}:workspace`,
        confidence: 'workspace',
        module: normalized === '.' ? 'root' : normalized
      };
    }
    const registry =
      typeof value === 'string'
        ? value
        : typeof sourceRecord?.registry === 'string'
          ? sourceRecord.registry
          : undefined;
    if (registry) {
      try {
        const url = new URL(registry);
        if (
          url.protocol === 'https:' &&
          !url.username &&
          !url.password &&
          !url.search &&
          !url.hash &&
          url.hostname === 'pypi.org' &&
          /^\/(?:simple|pypi)(?:\/|$)/u.test(url.pathname)
        )
          return { source: `${source}:pypi`, confidence: 'lockfile' };
      } catch {
        // Invalid and credential-bearing source URLs are hashed below.
      }
    }
    return {
      source: `${source}:source-unverified:${createHash('sha256').update(stable(value)).digest('hex').slice(0, 16)}`,
      confidence: 'unknown'
    };
  };

  for (const rawPackage of document.package) {
    const pkg = asRecord(rawPackage);
    if (!pkg) {
      warnings.push(`toml-lock-package-unresolved:${source}`);
      continue;
    }
    const packageName = pkg?.name;
    const version = pkg?.version;
    if (
      typeof packageName !== 'string' ||
      (ecosystem === 'PyPI' && !validPythonPackageName(packageName)) ||
      (ecosystem === 'crates.io' &&
        (!validCargoPackageName(packageName) ||
          typeof version !== 'string' ||
          semver.valid(version) === null)) ||
      typeof version !== 'string' ||
      !exact(version) ||
      version.length > 256 ||
      (ecosystem === 'PyPI' && pythonVersionSatisfies(version, '*') !== true)
    ) {
      warnings.push(`toml-lock-package-unresolved:${source}`);
      continue;
    }
    const dependencies: NonNullable<LockedPackage['dependencies']> = [];
    const addDependency = (
      rawName: unknown,
      rawValue: unknown,
      section: DependencyEdge['section'] = 'dependency',
      extra?: string,
      cargoLockSource?: string
    ): void => {
      if (
        typeof rawName !== 'string' ||
        !rawName ||
        rawName.length > 256 ||
        (ecosystem === 'crates.io' && !validCargoPackageName(rawName))
      ) {
        if (ecosystem === 'crates.io')
          warnings.push(`toml-lock-dependency-unresolved:${source}`);
        return;
      }
      const dep = asRecord(rawValue);
      const name =
        ecosystem === 'PyPI' ? canonicalPythonName(rawName) : rawName;
      const requirement =
        typeof rawValue === 'string'
          ? rawValue
          : typeof dep?.version === 'string'
            ? dep.version
            : '*';
      const marker =
        typeof dep?.marker === 'string'
          ? dep.marker
          : typeof dep?.markers === 'string'
            ? dep.markers
            : undefined;
      if (
        ecosystem === 'PyPI' &&
        marker &&
        !validPythonMarkerExpression(marker)
      ) {
        warnings.push(`python-lock-marker-invalid:${source}`);
        return;
      }
      const extras = Array.isArray(dep?.extras)
        ? dep.extras
            .filter((item): item is string => typeof item === 'string')
            .sort()
        : extra
          ? [extra]
          : undefined;
      if (
        ecosystem === 'PyPI' &&
        ((extra !== undefined &&
          !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(extra)) ||
          (Array.isArray(dep?.extras) &&
            (dep.extras.length > 64 ||
              dep.extras.some(
                (item) =>
                  typeof item !== 'string' ||
                  !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(item)
              ))))
      ) {
        warnings.push(`python-lock-extra-context-invalid:${source}`);
        return;
      }
      dependencies.push({
        name,
        requirement,
        section: dep?.optional === true ? 'optionalDependency' : section,
        ...(marker ? { marker } : {}),
        ...(extras?.length ? { extras } : {}),
        ...(cargoLockSource ? { cargoLockSource } : {})
      });
    };
    const rawDependencies = pkg?.dependencies;
    if (Array.isArray(rawDependencies)) {
      for (const rawDependency of rawDependencies) {
        if (typeof rawDependency === 'string' && ecosystem === 'crates.io') {
          const match = rawDependency.match(
            /^([A-Za-z0-9_-]{1,256})(?:\s+([^\s]+))?(?:\s+\(([^)]+)\))?$/u
          );
          if (match?.[1])
            addDependency(
              match[1],
              match[2] ?? '*',
              'dependency',
              undefined,
              match[3]
            );
          else warnings.push(`toml-lock-dependency-unresolved:${source}`);
        } else {
          const dependency = asRecord(rawDependency);
          if (dependency) addDependency(dependency.name, dependency);
          else warnings.push(`toml-lock-dependency-unresolved:${source}`);
        }
      }
    } else if (asRecord(rawDependencies)) {
      for (const [name, requirement] of Object.entries(
        asRecord(rawDependencies) ?? {}
      ))
        addDependency(name, requirement);
    } else if (rawDependencies !== undefined) {
      warnings.push(`toml-lock-dependencies-invalid:${source}`);
    }

    const optionalDependencies = asRecord(pkg?.['optional-dependencies']);
    const optionalRecord = optionalDependencies ?? {};
    let optionalContextCount = 0;
    for (const extra in optionalRecord) {
      if (!Object.hasOwn(optionalRecord, extra)) continue;
      optionalContextCount += 1;
      if (optionalContextCount > 64) {
        warnings.push(`python-lock-extra-context-invalid:${source}`);
        break;
      }
      const rawItems = optionalRecord[extra];
      if (Array.isArray(rawItems)) {
        for (const rawItem of rawItems) {
          if (typeof rawItem === 'string')
            addDependency(rawItem, '*', 'optionalDependency', extra);
          else {
            const dependency = asRecord(rawItem);
            if (dependency)
              addDependency(
                dependency.name,
                { ...dependency, extras: [extra] },
                'optionalDependency',
                extra
              );
          }
        }
      } else if (asRecord(rawItems)) {
        for (const [name, requirement] of Object.entries(
          asRecord(rawItems) ?? {}
        ))
          addDependency(name, requirement, 'optionalDependency', extra);
      } else {
        warnings.push(`toml-lock-extra-invalid:${source}`);
      }
    }

    const markerFields =
      ecosystem === 'PyPI'
        ? {
            markers: pkg.markers ?? pkg['resolution-markers'],
            groups: pkg.groups,
            optional: pkg.optional === true ? true : undefined,
            providesExtras: pkg.provides_extras
          }
        : undefined;
    let pythonContextInvalid = false;
    if (ecosystem === 'PyPI' && markerFields?.groups !== undefined) {
      warnings.push(`python-lock-dependency-groups-unresolved:${source}`);
      pythonContextInvalid = true;
    }
    if (ecosystem === 'PyPI' && markerFields?.markers !== undefined) {
      const markers = Array.isArray(markerFields.markers)
        ? markerFields.markers
        : [markerFields.markers];
      if (
        markers.length === 0 ||
        markers.length > 64 ||
        markers.some(
          (marker) =>
            typeof marker !== 'string' || !validPythonMarkerExpression(marker)
        )
      ) {
        warnings.push(`python-lock-marker-context-invalid:${source}`);
        pythonContextInvalid = true;
      }
    }
    const markerContext = markerFields
      ? Object.fromEntries(
          Object.entries(markerFields).filter(
            ([, value]) => value !== undefined
          )
        )
      : undefined;
    const context =
      markerContext && Object.keys(markerContext).length > 0
        ? stable(markerContext)
        : '';
    if (context.length > 1_024) {
      warnings.push(`toml-lock-context-over-budget:${source}`);
      if (ecosystem === 'PyPI') pythonContextInvalid = true;
    }
    const resolutionContext =
      markerContext !== undefined &&
      context.length > 0 &&
      context.length <= 1_024
        ? context
        : undefined;
    let packageSource = source;
    let resolutionConfidence: LockedPackage['resolutionConfidence'] =
      'lockfile';
    let packageModule: string | undefined;
    let integrity = typeof pkg.checksum === 'string' ? pkg.checksum : undefined;
    if (ecosystem === 'crates.io') {
      const provenance = cargoProvenance(
        typeof pkg.source === 'string' ? pkg.source : undefined,
        integrity
      );
      packageSource = provenance.source;
      resolutionConfidence = provenance.resolutionConfidence;
      integrity = provenance.integrity;
      if (provenance.warning) warnings.push(provenance.warning);
    } else if (ecosystem === 'PyPI') {
      const provenance = packageSourceForPython(pkg.source);
      packageSource = provenance.source;
      resolutionConfidence = provenance.confidence;
      if (provenance.module) packageModule = provenance.module;
      if (pythonContextInvalid) resolutionConfidence = 'unknown';
      if (resolutionConfidence === 'unknown')
        warnings.push(`python-source-provenance-unverified:${source}`);
    }
    const normalizedName =
      ecosystem === 'PyPI' ? canonicalPythonName(packageName) : packageName;
    const variant = resolutionContext
      ? `:context-${createHash('sha256').update(resolutionContext).digest('hex').slice(0, 16)}`
      : '';
    const cargoKey =
      ecosystem === 'crates.io'
        ? JSON.stringify([normalizedName, version, pkg.source ?? null])
        : undefined;
    if (cargoKey && cargoInstances.has(cargoKey)) {
      const previous = cargoInstances.get(cargoKey);
      if (previous) {
        previous.resolutionConfidence = 'unknown';
        previous.integrity = undefined;
        previous.dependencies = [];
      }
      warnings.push(
        `cargo-lock-duplicate-identity:${normalizedName}@${version}`
      );
      warnings.push(
        `ecosystem-lock-identity-conflict:crates.io:${normalizedName}`
      );
      continue;
    }
    const locked: LockedPackage = {
      name: normalizedName,
      version: version.replace(/^v/u, ''),
      ecosystem,
      source: packageSource,
      ...(ecosystem === 'crates.io' && typeof pkg.source === 'string'
        ? { cargoLockSource: pkg.source }
        : {}),
      resolutionConfidence,
      ...(integrity ? { integrity } : {}),
      ...(resolutionContext ? { resolutionContext } : {}),
      ...(packageModule ? { module: packageModule } : {}),
      installPath: `${packageSource}:${packageModule ?? ''}:${normalizedName}@${version}${variant}`,
      dependencies
    };
    output.push(locked);
    if (cargoKey) cargoInstances.set(cargoKey, locked);
  }
  return output;
}

function cargoProvenance(
  source: string | undefined,
  checksum: string | undefined
): {
  source: string;
  resolutionConfidence: NonNullable<LockedPackage['resolutionConfidence']>;
  integrity?: string;
  warning?: string;
} {
  if (!source) {
    return {
      source: 'Cargo.lock:path-or-workspace-unverified',
      resolutionConfidence: 'unknown'
    };
  }

  const scheme = source.startsWith('registry+')
    ? 'registry+'
    : source.startsWith('sparse+')
      ? 'sparse+'
      : source.startsWith('git+')
        ? 'git+'
        : undefined;
  if (scheme === 'registry+' || scheme === 'sparse+') {
    try {
      const url = new URL(source.slice(scheme.length));
      const officialRegistry =
        url.protocol === 'https:' &&
        !url.username &&
        !url.password &&
        !url.search &&
        !url.hash &&
        ((url.hostname === 'github.com' &&
          /^\/rust-lang\/crates\.io-index(?:\.git)?\/?$/u.test(url.pathname)) ||
          (url.hostname === 'index.crates.io' && /^\/?$/u.test(url.pathname)));
      if (officialRegistry && /^[a-f0-9]{64}$/iu.test(checksum ?? '')) {
        return {
          source: 'Cargo.lock:registry:crates.io',
          resolutionConfidence: 'lockfile',
          integrity: checksum
        };
      }
    } catch {
      // The redacted unknown result below preserves incomplete coverage.
    }
    return {
      source: `Cargo.lock:registry-unverified:${createHash('sha256').update(source).digest('hex').slice(0, 16)}`,
      resolutionConfidence: 'unknown',
      warning: 'cargo-registry-provenance-unverified'
    };
  }

  if (scheme === 'git+') {
    return {
      source: `Cargo.lock:git-unverified:${createHash('sha256').update(source).digest('hex').slice(0, 16)}`,
      resolutionConfidence: 'unknown',
      warning: 'cargo-git-provenance-unverified'
    };
  }

  return {
    source: `Cargo.lock:source-unverified:${createHash('sha256').update(source).digest('hex').slice(0, 16)}`,
    resolutionConfidence: 'unknown',
    warning: 'cargo-source-provenance-unverified'
  };
}

type CargoDependencyDeclaration = {
  name: string;
  alias: string;
  requirement: string;
  section: DependencyEdge['section'];
  module?: string;
  target?: string;
  requestedFeatures?: string[];
  optional: boolean;
  defaultFeatures: boolean;
};

type CargoWorkspacePackage = {
  name: string;
  version: string;
  module: string;
  file: string;
  declarations: CargoDependencyDeclaration[];
  manifest: RecordValue;
  workspaceItem: LockedPackage;
};

type CargoTargetProfile = {
  triple: string;
  arch: string;
  vendor: string;
  os: string;
  env?: string;
  family?: 'unix' | 'windows' | 'wasm';
  pointerWidth?: string;
  endian?: 'little' | 'big';
};

const cargoTargetOs = new Set([
  'android',
  'androideabi',
  'cuda',
  'dragonfly',
  'emscripten',
  'espidf',
  'freebsd',
  'fuchsia',
  'haiku',
  'illumos',
  'ios',
  'linux',
  'macos',
  'netbsd',
  'none',
  'openbsd',
  'solaris',
  'tvos',
  'uefi',
  'unknown',
  'visionos',
  'darwin',
  'wasip1',
  'wasip2',
  'wasi',
  'watchos',
  'windows'
]);

function parseCargoTargetProfile(
  value: string
): CargoTargetProfile | undefined {
  if (
    value.length > 128 ||
    !/^[A-Za-z0-9_]+(?:-[A-Za-z0-9_.]+){1,4}$/u.test(value)
  )
    return undefined;
  const parts = value.toLowerCase().split('-');
  const rawArch = parts[0];
  const rawVendor = parts[1];
  if (!rawArch || !rawVendor) return undefined;
  const arch = /^(?:armv|thumbv)/u.test(rawArch)
    ? 'arm'
    : /^(?:i[3-6]86)$/u.test(rawArch)
      ? 'x86'
      : rawArch === 'armeb' || rawArch === 'aarch64_be'
        ? rawArch === 'armeb'
          ? 'arm'
          : 'aarch64'
        : rawArch === 'mipsel'
          ? 'mips'
          : rawArch === 'mips64el'
            ? 'mips64'
            : rawArch === 'powerpc64le'
              ? 'powerpc64'
              : /^riscv(?:32|64)(?:gc|imac)?$/u.test(rawArch)
                ? rawArch.startsWith('riscv32')
                  ? 'riscv32'
                  : 'riscv64'
                : rawArch;
  let vendor = rawVendor;
  const osPosition = parts.findIndex(
    (part, index) => index >= 2 && cargoTargetOs.has(part)
  );
  let os: string;
  let env: string | undefined;
  if (
    parts.length === 2 &&
    rawArch.startsWith('wasm') &&
    /^wasi(?:p[12])?$/u.test(rawVendor)
  ) {
    vendor = 'unknown';
    os = 'wasi';
    env = rawVendor === 'wasip1' ? 'p1' : rawVendor === 'wasip2' ? 'p2' : '';
  } else if (rawVendor === 'none' && osPosition < 0) {
    vendor = 'unknown';
    os = 'none';
    env = '';
  } else {
    if (osPosition < 0) return undefined;
    const rawOs = parts[osPosition] ?? '';
    os =
      rawOs === 'androideabi'
        ? 'android'
        : rawOs === 'darwin'
          ? 'macos'
          : rawOs === 'wasip1' || rawOs === 'wasip2'
            ? 'wasi'
            : rawOs;
    if (rawVendor === 'linux' && os === 'android') vendor = 'unknown';
    const suffix = parts.slice(osPosition + 1).join('-');
    if (os === 'android' || os === 'none' || os === 'unknown') env = '';
    else if (os === 'linux')
      env = suffix.startsWith('gnu')
        ? 'gnu'
        : suffix.startsWith('musl')
          ? 'musl'
          : suffix === ''
            ? ''
            : undefined;
    else if (os === 'windows')
      env = ['gnu', 'msvc'].includes(suffix)
        ? suffix
        : suffix === ''
          ? ''
          : undefined;
    else if (os === 'ios' && ['sim', 'macabi'].includes(suffix)) env = '';
    else
      env = [
        '',
        'gnu',
        'musl',
        'msvc',
        'sgx',
        'ohos',
        'newlib',
        'uclibc',
        'nto70',
        'nto71',
        'p1',
        'p2'
      ].includes(suffix)
        ? suffix
        : undefined;
  }
  const unixOs = new Set([
    'android',
    'dragonfly',
    'freebsd',
    'haiku',
    'illumos',
    'ios',
    'linux',
    'macos',
    'netbsd',
    'openbsd',
    'solaris',
    'tvos',
    'visionos',
    'watchos'
  ]);
  const pointerWidths = new Map([
    ['aarch64', '64'],
    ['arm', '32'],
    ['arm64ec', '64'],
    ['i386', '32'],
    ['i586', '32'],
    ['i686', '32'],
    ['mips', '32'],
    ['mips64', '64'],
    ['nvptx64', '64'],
    ['powerpc', '32'],
    ['powerpc64', '64'],
    ['riscv32', '32'],
    ['riscv64', '64'],
    ['s390x', '64'],
    ['sparc64', '64'],
    ['wasm32', '32'],
    ['wasm64', '64'],
    ['x86', '32'],
    ['x86_64', '64']
  ]);
  const knownLittleEndian = new Set([
    'aarch64',
    'arm',
    'arm64ec',
    'i386',
    'i586',
    'i686',
    'riscv32',
    'riscv64',
    'nvptx64',
    'wasm32',
    'wasm64',
    'x86',
    'x86_64'
  ]);
  const knownBigEndian = new Set([
    'mips',
    'mips64',
    'powerpc',
    'powerpc64',
    's390x',
    'sparc',
    'sparc64'
  ]);
  const rawLittleEndian = new Set([
    'mipsel',
    'mips64el',
    'powerpc64le',
    'wasm32',
    'wasm64'
  ]);
  const rawBigEndian = new Set([
    'armeb',
    'armv7eb',
    'aarch64_be',
    'mips',
    'mips64',
    'powerpc'
  ]);
  return {
    triple: value.toLowerCase(),
    arch,
    vendor,
    os,
    env,
    ...(os === 'windows'
      ? { family: 'windows' as const }
      : unixOs.has(os)
        ? { family: 'unix' as const }
        : arch.startsWith('wasm')
          ? { family: 'wasm' as const }
          : {}),
    ...(pointerWidths.has(arch)
      ? { pointerWidth: pointerWidths.get(arch) }
      : {}),
    // Some triples normalize to a generic architecture name. Explicit
    // endian suffixes take precedence: powerpc64le is NOT powerpc64 BE,
    // and aarch64_be/armv7eb must not inherit generic ARM little-endian.
    ...(rawLittleEndian.has(rawArch)
      ? { endian: 'little' as const }
      : rawBigEndian.has(rawArch)
        ? { endian: 'big' as const }
        : knownLittleEndian.has(arch)
          ? { endian: 'little' as const }
          : knownBigEndian.has(arch)
            ? { endian: 'big' as const }
            : {})
  };
}

function cargoTargetConditionMatches(
  condition: string | undefined,
  target: CargoTargetProfile | undefined
): boolean | undefined {
  if (condition === undefined) return true;
  if (condition.length > 1_024) return undefined;
  if (!target) return undefined;
  const normalized = condition.trim();
  if (!normalized.startsWith('cfg('))
    return normalized.toLowerCase() === target.triple;
  if (!normalized.endsWith(')')) return undefined;
  const source = normalized.slice(4, -1);
  let offset = 0;
  const skipWhitespace = () => {
    while (/\s/u.test(source[offset] ?? '')) offset++;
  };
  const parse = (depth: number): boolean | undefined => {
    if (depth > 16) return undefined;
    skipWhitespace();
    const nameMatch = /^[A-Za-z_][A-Za-z0-9_]*/u.exec(source.slice(offset));
    if (!nameMatch) return undefined;
    const name = nameMatch[0];
    offset += name.length;
    skipWhitespace();
    if (source[offset] === '(') {
      offset++;
      const values: Array<boolean | undefined> = [];
      while (offset < source.length) {
        skipWhitespace();
        if (source[offset] === ')') {
          offset++;
          break;
        }
        const value = parse(depth + 1);
        if (value === undefined && !values.length && name === 'not')
          return undefined;
        values.push(value);
        skipWhitespace();
        if (source[offset] === ',') offset++;
        else if (source[offset] !== ')') return undefined;
      }
      if (source[offset - 1] !== ')') return undefined;
      if (name === 'not') return values.length === 1 ? !values[0] : undefined;
      if (name === 'all') {
        if (values.includes(false)) return false;
        return values.includes(undefined) ? undefined : true;
      }
      if (name === 'any') {
        if (values.includes(true)) return true;
        return values.includes(undefined) ? undefined : false;
      }
      return undefined;
    }
    const values: Record<string, string | undefined> = {
      target_arch: target.arch,
      target_env: target.env,
      target_endian: target.endian,
      target_family: target.family,
      target_os: target.os,
      target_pointer_width: target.pointerWidth,
      target_vendor: target.vendor
    };
    if (source[offset] === '=') {
      offset++;
      skipWhitespace();
      const quote = source[offset];
      if (quote !== '"' && quote !== "'") return undefined;
      offset++;
      let value = '';
      while (offset < source.length && source[offset] !== quote) {
        if (source[offset] === '\\') {
          offset++;
          if (offset >= source.length) return undefined;
        }
        value += source[offset];
        offset++;
      }
      if (source[offset] !== quote) return undefined;
      offset++;
      const actual = values[name];
      return actual === undefined ? undefined : actual === value;
    }
    if (name === 'unix') return target.family === 'unix';
    if (name === 'windows') return target.family === 'windows';
    return undefined;
  };
  const result = parse(0);
  skipWhitespace();
  return offset === source.length ? result : undefined;
}

function cargoPatternMatches(
  pattern: string,
  directory: string,
  budget: { used: number; exceeded: boolean }
): boolean {
  if (pattern.length > 512 || !pattern) return false;
  budget.used += pattern.length;
  if (budget.used > maximumWorkspaceGlobWork) {
    budget.exceeded = true;
    return false;
  }
  if (
    path.posix.isAbsolute(pattern) ||
    pattern.includes('\\') ||
    pattern.includes('\0') ||
    pattern.split('/').some((part) => part === '..')
  )
    return false;
  return workspacePatternMatches(pattern, directory, budget);
}

function cargoWorkspacePatterns(
  raw: unknown,
  field: 'members' | 'exclude',
  warnings: string[]
): string[] {
  if (raw === undefined) return [];
  if (!Array.isArray(raw)) {
    warnings.push(`cargo-workspace-${field}-invalid`);
    return [];
  }
  if (raw.length > maximumCargoWorkspaceManifests) {
    warnings.push('cargo-workspace-pattern-budget-exceeded');
    return raw
      .filter((pattern): pattern is string => typeof pattern === 'string')
      .slice(0, maximumCargoWorkspaceManifests);
  }
  const patterns = raw.filter(
    (pattern): pattern is string => typeof pattern === 'string'
  );
  if (
    patterns.length !== raw.length ||
    patterns.some(
      (pattern) =>
        !pattern ||
        pattern.length > 512 ||
        path.posix.isAbsolute(pattern) ||
        pattern.includes('\\') ||
        pattern.includes('\0') ||
        pattern.split('/').some((part) => part === '..')
    )
  )
    warnings.push(`cargo-workspace-${field}-invalid`);
  return patterns.filter(
    (pattern) =>
      pattern.length > 0 &&
      pattern.length <= 512 &&
      !path.posix.isAbsolute(pattern) &&
      !pattern.includes('\\') &&
      !pattern.includes('\0') &&
      !pattern.split('/').some((part) => part === '..')
  );
}

function cargoRequirementMatches(
  version: string,
  requirement: string
): boolean {
  const normalizedVersion = version.replace(/^v/u, '');
  const normalizedRequirement = requirement.trim().replace(/^=/u, '');
  if (normalizedRequirement === '*' || normalizedRequirement.length === 0)
    return true;
  if (semver.valid(normalizedRequirement) && semver.valid(normalizedVersion))
    return semver.eq(normalizedVersion, normalizedRequirement);
  return Boolean(
    semver.valid(normalizedVersion) &&
    semver.validRange(normalizedRequirement) &&
    semver.satisfies(normalizedVersion, normalizedRequirement, {
      includePrerelease: true
    })
  );
}

/** Resolves a PEP 440-style requirement only against captured exact lock entries. */
function pythonRequirementMatches(
  version: string,
  requirement: string
): boolean {
  const pep440 = pythonVersionSatisfies(version, requirement);
  if (pep440 !== undefined) return pep440;
  // Poetry's caret and tilde requirements are intentionally handled separately
  // from PEP 440. Unknown PEP 440 syntax never falls through to semver.
  const specifier = requirement.trim();
  if (!/(?:^|,\s*)\^|(?:^|,\s*)~(?![=])/u.test(specifier)) return false;
  const candidate = semver.valid(version);
  const range = semver.validRange(specifier);
  return Boolean(candidate && range && semver.satisfies(candidate, range));
}

function validPythonMarkerExpression(value: string): boolean {
  return parsePythonMarkerExpression(value) !== undefined;
}

function cargoDependencyDeclarations(
  manifest: RecordValue,
  module: string,
  workspaceDependencies: RecordValue,
  warnings: string[],
  sourcePath: string
): CargoDependencyDeclaration[] {
  const result: CargoDependencyDeclaration[] = [];
  const readTable = (
    table: unknown,
    section: DependencyEdge['section'],
    target?: string
  ): void => {
    for (const [alias, raw] of Object.entries(asRecord(table) ?? {})) {
      const local = asRecord(raw);
      const inherited =
        local?.workspace === true
          ? asRecord(workspaceDependencies[alias])
          : undefined;
      const inheritedFeatures = Array.isArray(inherited?.features)
        ? inherited.features
        : [];
      const localFeatures = Array.isArray(local?.features)
        ? local.features
        : [];
      const spec: RecordValue = {
        ...(inherited ?? {}),
        ...(local ?? {}),
        features: [...inheritedFeatures, ...localFeatures]
      };
      if (local?.workspace === true && !inherited) {
        warnings.push(
          `cargo-workspace-dependency-unavailable:${sourcePath}:${alias}`
        );
        continue;
      }
      const packageName =
        typeof spec.package === 'string' ? spec.package : alias;
      if (!/^[A-Za-z0-9_-]{1,256}$/u.test(packageName)) {
        warnings.push(`cargo-dependency-identity-invalid:${sourcePath}`);
        continue;
      }
      const rawVersion = typeof raw === 'string' ? raw : spec.version;
      const requirement =
        typeof rawVersion === 'string' && rawVersion.length <= 256
          ? rawVersion
          : '*';
      let dependencyModule: string | undefined;
      if (typeof spec.path === 'string') {
        const dependencyBase = local?.workspace === true ? '' : module;
        const normalized = path.posix.normalize(
          path.posix.join(
            dependencyBase || '.',
            spec.path.replaceAll('\\', '/')
          )
        );
        if (
          path.posix.isAbsolute(spec.path) ||
          normalized === '..' ||
          normalized.startsWith('../') ||
          normalized.includes('\0')
        ) {
          warnings.push(
            `cargo-path-dependency-outside-project:${sourcePath}:${alias}`
          );
          continue;
        } else dependencyModule = normalized === '.' ? 'root' : normalized;
      }
      const requestedFeatures = Array.isArray(spec.features)
        ? spec.features
            .filter(
              (feature): feature is string =>
                typeof feature === 'string' &&
                /^[A-Za-z0-9_-]{1,128}$/u.test(feature)
            )
            .sort()
        : [];
      result.push({
        name: packageName,
        alias,
        requirement,
        section: spec.optional === true ? 'optionalDependency' : section,
        optional: spec.optional === true,
        defaultFeatures: spec['default-features'] !== false,
        ...(dependencyModule !== undefined ? { module: dependencyModule } : {}),
        ...(target ? { target } : {}),
        ...(requestedFeatures.length ? { requestedFeatures } : {})
      });
    }
  };
  for (const [key, section] of [
    ['dependencies', 'dependency'],
    ['dev-dependencies', 'devDependency'],
    ['build-dependencies', 'dependency']
  ] as const)
    readTable(manifest[key], section);
  for (const [target, value] of Object.entries(
    asRecord(manifest.target) ?? {}
  )) {
    if (target.length > 512) {
      warnings.push(`cargo-target-context-over-budget:${sourcePath}`);
      continue;
    }
    const targetTable = asRecord(value);
    if (!targetTable) {
      warnings.push(`cargo-target-context-invalid:${sourcePath}`);
      continue;
    }
    for (const [key, section] of [
      ['dependencies', 'dependency'],
      ['dev-dependencies', 'devDependency'],
      ['build-dependencies', 'dependency']
    ] as const)
      readTable(targetTable[key], section, target);
  }
  return result;
}

function resolveCargoWorkspaceFeatures(
  packages: readonly CargoWorkspacePackage[],
  target: CargoTargetProfile | undefined,
  warnings: string[]
): {
  activeFeatures: Map<string, string[]>;
  enabledDependencies: Map<string, Set<string>>;
  unresolvedModules: Set<string>;
} {
  const byModule = new Map<string, CargoWorkspacePackage>();
  for (const item of packages) byModule.set(item.module || 'root', item);
  const featureValues = new Map<string, Map<string, string[]>>();
  const declarationsByModuleAlias = new Map<
    string,
    Map<string, CargoDependencyDeclaration[]>
  >();
  const optionalAliasesByModule = new Map<string, Set<string>>();
  const activeFeatures = new Map<string, Set<string>>();
  const enabledDependencies = new Map<string, Set<string>>();
  const unresolvedModules = new Set<string>();
  const pending: Array<{ module: string; feature: string }> = [];
  const weakFeatureRequests = new Map<string, Set<string>>();
  const warned = new Set<string>();
  const warnOnce = (value: string): void => {
    if (warned.has(value)) return;
    warned.add(value);
    warnings.push(value);
  };
  const work = { value: 0, exceeded: false };
  const maximumFeatureWork = maximumEcosystemResolutionWork;

  for (const item of packages) {
    const module = item.module || 'root';
    const rawFeatures = asRecord(item.manifest.features) ?? {};
    const normalized = new Map<string, string[]>();
    let featureCount = 0;
    for (const name in rawFeatures) {
      if (!Object.hasOwn(rawFeatures, name)) continue;
      featureCount += 1;
      if (featureCount > 4_096) {
        warnOnce(`cargo-feature-count-over-budget:${item.file}`);
        unresolvedModules.add(module);
        break;
      }
      const rawValues = rawFeatures[name];
      if (
        !/^[A-Za-z0-9_-]{1,128}$/u.test(name) ||
        !Array.isArray(rawValues) ||
        rawValues.length > 4_096 ||
        rawValues.some(
          (value) => typeof value !== 'string' || value.length > 256
        )
      ) {
        warnOnce(`cargo-feature-definition-invalid:${item.file}`);
        unresolvedModules.add(module);
        continue;
      }
      normalized.set(name, rawValues as string[]);
    }
    const dependencyFeatureSuppressions = new Set<string>();
    for (const values of normalized.values())
      for (const value of values)
        if (value.startsWith('dep:'))
          dependencyFeatureSuppressions.add(value.slice(4));
    const declarationsByAlias = new Map<string, CargoDependencyDeclaration[]>();
    const optionalAliases = new Set<string>();
    for (const declaration of item.declarations) {
      const declarations = declarationsByAlias.get(declaration.alias) ?? [];
      declarations.push(declaration);
      declarationsByAlias.set(declaration.alias, declarations);
      if (declaration.optional) optionalAliases.add(declaration.alias);
      if (
        declaration.optional &&
        !dependencyFeatureSuppressions.has(declaration.alias) &&
        !normalized.has(declaration.alias)
      )
        normalized.set(declaration.alias, [`dep:${declaration.alias}`]);
    }
    declarationsByModuleAlias.set(module, declarationsByAlias);
    optionalAliasesByModule.set(module, optionalAliases);
    featureValues.set(module, normalized);
    activeFeatures.set(module, new Set());
    enabledDependencies.set(module, new Set());
  }

  const targetState = (
    item: CargoWorkspacePackage,
    declaration: CargoDependencyDeclaration
  ): boolean | undefined => {
    const state = cargoTargetConditionMatches(declaration.target, target);
    if (state === undefined) {
      warnOnce(`cargo-target-context-unverified:${item.file}`);
      unresolvedModules.add(item.module || 'root');
    }
    return state;
  };

  const enqueueFeature = (module: string, feature: string): void => {
    const table = featureValues.get(module);
    if (!table?.has(feature)) {
      const item = byModule.get(module);
      warnOnce(
        `cargo-feature-reference-unresolved:${item?.file ?? 'workspace'}`
      );
      unresolvedModules.add(module);
      return;
    }
    const active = activeFeatures.get(module);
    if (!active || active.has(feature)) return;
    active.add(feature);
    pending.push({ module, feature });
    if (++work.value > maximumFeatureWork) work.exceeded = true;
  };

  const activateDependency = (
    parent: CargoWorkspacePackage,
    alias: string,
    feature?: string
  ): void => {
    const module = parent.module || 'root';
    const declarations = (
      declarationsByModuleAlias.get(module)?.get(alias) ?? []
    ).filter((item) => targetState(parent, item) !== false);
    if (declarations.length === 0) {
      warnOnce(`cargo-feature-dependency-unresolved:${parent.file}`);
      unresolvedModules.add(module);
      return;
    }
    const aliases = enabledDependencies.get(module);
    const wasEnabled = aliases?.has(alias) ?? false;
    aliases?.add(alias);
    for (const declaration of declarations) {
      if (declaration.optional && !aliases?.has(alias)) continue;
      const dependencyModule = declaration.module;
      const dependency = dependencyModule
        ? byModule.get(dependencyModule)
        : undefined;
      if (!dependency) {
        if (
          declaration.defaultFeatures ||
          declaration.requestedFeatures?.length
        )
          warnOnce(
            `cargo-external-feature-resolution-unverified:${declaration.name}`
          );
        continue;
      }
      const dependencyKey = dependency.module || 'root';
      if (
        declaration.defaultFeatures &&
        featureValues.get(dependencyKey)?.has('default')
      )
        enqueueFeature(dependencyKey, 'default');
      for (const requested of declaration.requestedFeatures ?? [])
        enqueueFeature(dependencyKey, requested);
      if (feature) enqueueFeature(dependencyKey, feature);
    }
    if (!wasEnabled) {
      const weakFeatures = weakFeatureRequests.get(`${module}\0${alias}`);
      const declaration = declarations.find((item) => item.module);
      const dependency = declaration?.module
        ? byModule.get(declaration.module)
        : undefined;
      if (dependency)
        for (const requested of weakFeatures ?? [])
          enqueueFeature(dependency.module || 'root', requested);
    }
  };

  for (const item of packages) {
    const module = item.module || 'root';
    const table = featureValues.get(module);
    if (table?.has('default')) enqueueFeature(module, 'default');
    for (const declaration of item.declarations) {
      if (targetState(item, declaration) === false || declaration.optional)
        continue;
      activateDependency(item, declaration.alias);
    }
  }

  for (
    let pendingIndex = 0;
    pendingIndex < pending.length && !work.exceeded;
    pendingIndex++
  ) {
    const current = pending[pendingIndex];
    if (!current) continue;
    const item = byModule.get(current.module);
    const values = featureValues.get(current.module)?.get(current.feature);
    if (!item || !values) continue;
    for (const value of values) {
      if (++work.value > maximumFeatureWork) {
        work.exceeded = true;
        break;
      }
      const dependencyFeature = value.match(
        /^([A-Za-z0-9_-]{1,128})(\?)?\/([A-Za-z0-9_-]{1,128})$/u
      );
      if (dependencyFeature?.[1] && dependencyFeature[3]) {
        const alias = dependencyFeature[1];
        const requested = dependencyFeature[3];
        const weak = dependencyFeature[2] === '?';
        if (weak && !enabledDependencies.get(current.module)?.has(alias)) {
          const key = `${current.module}\0${alias}`;
          const requests = weakFeatureRequests.get(key) ?? new Set<string>();
          requests.add(requested);
          weakFeatureRequests.set(key, requests);
          continue;
        }
        activateDependency(item, alias, requested);
        continue;
      }
      if (value.startsWith('dep:')) {
        const alias = value.slice(4);
        if (!/^[A-Za-z0-9_-]{1,128}$/u.test(alias)) {
          warnOnce(`cargo-feature-reference-invalid:${item.file}`);
          unresolvedModules.add(current.module);
        } else activateDependency(item, alias);
        continue;
      }
      if (featureValues.get(current.module)?.has(value)) {
        enqueueFeature(current.module, value);
        continue;
      }
      const implicitDependency = optionalAliasesByModule
        .get(current.module)
        ?.has(value)
        ? (
            declarationsByModuleAlias.get(current.module)?.get(value) ?? []
          ).some((declaration) => targetState(item, declaration) !== false)
        : false;
      if (implicitDependency) {
        activateDependency(item, value);
        continue;
      }
      warnOnce(`cargo-feature-reference-unresolved:${item.file}`);
      unresolvedModules.add(current.module);
    }
  }

  if (work.exceeded) {
    warnings.push('cargo-feature-resolution-work-budget-exceeded');
    for (const item of packages) unresolvedModules.add(item.module || 'root');
  }

  return {
    activeFeatures: new Map(
      [...activeFeatures]
        .filter(([module]) => !unresolvedModules.has(module))
        .map(([module, features]) => [module, [...features].sort()])
    ),
    enabledDependencies,
    unresolvedModules
  };
}

async function cargoManifestPaths(
  root: string,
  fileSource: DependencyFileSource | undefined,
  warnings: string[]
): Promise<string[]> {
  if (fileSource) {
    const paths = fileSource.files
      .filter((file) => path.posix.basename(file) === 'Cargo.toml')
      .sort();
    if (paths.length > maximumCargoWorkspaceManifests)
      warnings.push('cargo-workspace-manifest-budget-exceeded');
    return paths.slice(0, maximumCargoWorkspaceManifests);
  }
  const pending: Array<{ directory: string; depth: number }> = [
    { directory: '', depth: 0 }
  ];
  const paths: string[] = [];
  let entries = 0;
  while (pending.length > 0) {
    const current = pending.pop();
    if (!current) continue;
    if (current.depth > 32) {
      warnings.push('cargo-workspace-depth-budget-exceeded');
      continue;
    }
    let children: Dirent[];
    try {
      children = await readdir(path.join(root, current.directory), {
        withFileTypes: true
      });
    } catch {
      warnings.push('cargo-workspace-directory-unavailable');
      continue;
    }
    children.sort((left, right) => left.name.localeCompare(right.name));
    for (const child of children) {
      if (++entries > maximumComposerWorkspaceEntries) {
        warnings.push('cargo-workspace-entry-budget-exceeded');
        return paths.sort();
      }
      const relative = current.directory
        ? `${current.directory}/${child.name}`
        : child.name;
      if (
        child.isDirectory() &&
        !child.isSymbolicLink() &&
        !['.git', 'node_modules', 'vendor', 'target', 'dist', 'build'].includes(
          child.name
        )
      )
        pending.push({ directory: relative, depth: current.depth + 1 });
      else if (child.isFile() && child.name === 'Cargo.toml') {
        paths.push(relative);
        if (paths.length >= maximumCargoWorkspaceManifests) {
          warnings.push('cargo-workspace-manifest-budget-exceeded');
          return paths.sort();
        }
      }
    }
  }
  return paths.sort();
}

async function gradleWorkspaceFiles(
  root: string,
  fileSource: DependencyFileSource | undefined,
  warnings: string[]
): Promise<{ manifests: string[]; lockfiles: string[] }> {
  const isSafeRelativePath = (file: string): boolean =>
    file.length <= 4_096 &&
    !file.startsWith('/') &&
    !file.includes('\\') &&
    !file.includes('\0') &&
    !file
      .split('/')
      .some((segment) => segment === '..' || segment === '.' || segment === '');
  const collect = (files: readonly string[]) => {
    const safeFiles = files.filter(isSafeRelativePath);
    const manifests = safeFiles
      .filter((file) =>
        /^(?:build|settings)\.gradle(?:\.kts)?$/u.test(
          path.posix.basename(file)
        )
      )
      .sort();
    const lockfiles = safeFiles
      .filter((file) => path.posix.basename(file) === 'gradle.lockfile')
      .sort();
    if (manifests.length > maximumGradleWorkspaceManifests)
      warnings.push('gradle-workspace-manifest-budget-exceeded');
    if (lockfiles.length > maximumGradleWorkspaceLockfiles)
      warnings.push('gradle-workspace-lockfile-budget-exceeded');
    return {
      manifests: manifests.slice(0, maximumGradleWorkspaceManifests),
      lockfiles: lockfiles.slice(0, maximumGradleWorkspaceLockfiles)
    };
  };
  if (fileSource) return collect(fileSource.files);

  let rootChildren: Dirent[];
  try {
    rootChildren = await readdir(root, { withFileTypes: true });
  } catch {
    warnings.push('gradle-workspace-directory-unavailable');
    return { manifests: [], lockfiles: [] };
  }
  if (
    !rootChildren.some(
      (entry) =>
        entry.isFile() &&
        (entry.name === 'gradle.lockfile' ||
          /^(?:build|settings)\.gradle(?:\.kts)?$/u.test(entry.name))
    )
  )
    return { manifests: [], lockfiles: [] };

  const pending: Array<{ directory: string; depth: number }> = [
    { directory: '', depth: 0 }
  ];
  const files: string[] = [];
  let entries = 0;
  while (pending.length > 0) {
    const current = pending.pop();
    if (!current) continue;
    if (current.depth > 32) {
      warnings.push('gradle-workspace-depth-budget-exceeded');
      continue;
    }
    let children: Dirent[];
    try {
      children = await readdir(path.join(root, current.directory), {
        withFileTypes: true
      });
    } catch {
      warnings.push('gradle-workspace-directory-unavailable');
      continue;
    }
    children.sort((left, right) => left.name.localeCompare(right.name));
    for (const child of children) {
      if (++entries > maximumGradleWorkspaceEntries) {
        warnings.push('gradle-workspace-entry-budget-exceeded');
        return collect(files);
      }
      const relative = current.directory
        ? `${current.directory}/${child.name}`
        : child.name;
      if (
        child.isDirectory() &&
        !child.isSymbolicLink() &&
        ![
          '.git',
          '.gradle',
          'build',
          'dist',
          'node_modules',
          'target'
        ].includes(child.name)
      ) {
        pending.push({ directory: relative, depth: current.depth + 1 });
      } else if (child.isFile()) {
        files.push(relative);
      }
    }
  }
  return collect(files);
}

function fromGradleLock(
  text: string,
  file: string,
  warnings: string[]
): LockedPackage[] {
  const output: LockedPackage[] = [];
  const byName = new Map<string, string>();
  const conflicted = new Set<string>();
  const directory = path.posix.dirname(file);
  const module = directory === '.' ? 'root' : directory;
  for (const raw of text.split(/\r?\n/u)) {
    const line = raw.trim();
    if (!line || line.startsWith('#') || /^empty=[A-Za-z0-9_,.-]*$/u.test(line))
      continue;
    const match = line.match(
      /^([^:#\s=]+):([^:#\s=]+):([^\s=]+)(?:=([A-Za-z0-9_,.-]+))?(?:\s+#.*)?$/u
    );
    if (
      !match?.[1] ||
      !match[2] ||
      !match[3] ||
      !exact(match[3]) ||
      // Gradle dynamic selectors and Maven property interpolations are
      // declarations, not exact resolved artifact versions.
      /[+*()[\]${}]/u.test(match[3]) ||
      (line.includes('=') && match[4] === undefined)
    ) {
      warnings.push(`gradle-lockfile-entry-invalid:${file}`);
      continue;
    }
    const name = `${match[1]}:${match[2]}`;
    const prior = byName.get(name);
    if (prior !== undefined) {
      if (prior !== match[3]) {
        conflicted.add(name);
        warnings.push(`gradle-lockfile-conflicting-version:${file}:${name}`);
      }
      continue;
    }
    byName.set(name, match[3]);
    output.push({
      name,
      version: match[3],
      ecosystem: 'Maven',
      source: 'gradle.lockfile',
      module,
      installPath: `gradle:${file}:${name}@${match[3]}`
    });
  }
  // A lockfile that claims two selected versions of the same module cannot
  // prove either exact selected identity without configuration resolution.
  return conflicted.size > 0
    ? output.filter((item) => !conflicted.has(item.name))
    : output;
}

function fromMavenDependencyTree(
  text: string,
  warnings: string[]
): LockedPackage[] {
  const output: LockedPackage[] = [];
  const stack: Array<LockedPackage | undefined> = [];
  for (const line of text.split(/\r?\n/u)) {
    const rawInfo = line.match(/^\s*\[INFO\](.*)$/u)?.[1];
    if (rawInfo === undefined) continue;
    const info = rawInfo.startsWith(' ') ? rawInfo.slice(1) : rawInfo;
    const marker = info.search(/[+\\]-\s/u);
    if (marker < 0) continue;
    const prefix = info.slice(0, marker);
    const depth = mavenTreeDepth(prefix);
    if (depth === undefined) {
      warnings.push('maven-tree-layout-unresolved');
      // An unparseable indentation destroys knowledge of the active branch:
      // never attach later grandchildren to a stale ancestor.
      stack.length = 0;
      continue;
    }
    const invalidateBranch = (): void => {
      // Keep only *strict* ancestors. If this branch's coordinate was
      // malformed, its children have no proven parent until the next valid
      // branch at that depth or higher.
      stack.length = Math.min(stack.length, depth);
    };
    let coordinateText = info.slice(marker + 2).trim();
    if (/\bomitted for conflict\b/iu.test(coordinateText)) {
      // A displayed loser is not the selected resolved version. The
      // winner must be proven by the authoritative graph export; never
      // create edges under an omitted branch or trust its old coordinate.
      warnings.push('maven-tree-conflict-resolution-unavailable');
      invalidateBranch();
      continue;
    }
    let optional = false;
    const annotations: string[] = [];
    while (coordinateText.endsWith(')')) {
      const annotationStart = coordinateText.lastIndexOf(' (');
      if (annotationStart < 0) break;
      annotations.unshift(coordinateText.slice(annotationStart + 2, -1));
      coordinateText = coordinateText.slice(0, annotationStart).trimEnd();
    }
    let annotationsValid = true;
    for (const annotation of annotations) {
      if (annotation.toLowerCase() === 'optional') optional = true;
      else if (!/^version managed from \S+$/iu.test(annotation))
        annotationsValid = false;
    }
    const parts = coordinateText.split(':');
    if (
      !annotationsValid ||
      (parts.length !== 5 && parts.length !== 6) ||
      !parts[0] ||
      !parts[1] ||
      !parts[2] ||
      !parts[3]
    ) {
      warnings.push('maven-tree-coordinate-unresolved');
      invalidateBranch();
      continue;
    }
    if (/\bomitted for conflict\b/iu.test(coordinateText)) {
      warnings.push('maven-tree-conflict-resolution-unavailable');
      invalidateBranch();
      continue;
    }
    const hasClassifier = parts.length === 6;
    const packageType = parts[2];
    const classifier = hasClassifier ? parts[3] : undefined;
    const version = hasClassifier ? parts[4] : parts[3];
    const scope = (hasClassifier ? parts[5] : parts[4])?.toLowerCase();
    if (
      !exact(parts[0]) ||
      !exact(parts[1]) ||
      !exact(packageType) ||
      (hasClassifier && !exact(classifier)) ||
      !exact(version) ||
      /[${}]/u.test(version) ||
      !scope ||
      !['compile', 'provided', 'runtime', 'test', 'system', 'import'].includes(
        scope
      )
    ) {
      warnings.push('maven-tree-version-unresolved');
      invalidateBranch();
      continue;
    }
    const section: DependencyEdge['section'] = optional
      ? 'optionalDependency'
      : scope === 'test' || scope === 'provided'
        ? 'devDependency'
        : 'dependency';
    const item: LockedPackage = {
      name: `${parts[0]}:${parts[1]}`,
      version,
      ecosystem: 'Maven',
      source: 'maven-dependency-tree.txt',
      packageType,
      ...(classifier ? { classifier } : {}),
      ...(optional ? { optional: true } : {}),
      development: section === 'devDependency',
      direct: depth === 1,
      dependencies: []
    };
    const parent = depth === 1 ? undefined : stack[depth - 1];
    if (depth > 1 && !parent) {
      warnings.push('maven-tree-parent-edge-unresolved');
      invalidateBranch();
      continue;
    }
    const mavenPathComponent = `${item.name}@${item.version}:${packageType}:${classifier ?? ''}`;
    item.installPath = parent
      ? `${parent.installPath}/${mavenPathComponent}`
      : `maven-tree:${mavenPathComponent}`;
    if (parent) {
      parent.dependencies?.push({
        name: item.name,
        requirement: item.version,
        section
      });
    }
    stack[depth] = item;
    stack.length = depth + 1;
    output.push(item);
  }
  return output;
}

function mavenTreeDepth(prefix: string): number | undefined {
  if (!prefix) return 1;
  if (prefix.length % 3 !== 0) return undefined;
  if (!/^(?:(?:\| {2})|(?: {3}))+$/u.test(prefix)) return undefined;
  return 1 + prefix.length / 3;
}

/**
 * An exported JVM graph cannot establish that it describes *this* source
 * checkout by carrying exact versions alone. Bind its manifest byte digests
 * to the same bounded read-only input used for inventory; refuse malformed,
 * missing, partial or stale proof without discarding the observed graph.
 *
 * toolipSource.manifestHashes is an explicit export contract, NOT a signature.
 * A separately authenticated revision can also be supplied by the caller.
 */
async function verifyJavaExportSource(
  value: unknown,
  source: 'maven-dependency-tree.json' | 'gradle-dependencies.json',
  root: string,
  fileSource: DependencyFileSource | undefined,
  manifests: readonly string[],
  warnings: string[],
  expectedRevision?: string,
  signal?: AbortSignal
): Promise<boolean> {
  if (manifests.length === 0) {
    // An export's self-declared manifestHashes cannot bind a graph to this
    // checkout if no corresponding project build manifests were discovered.
    // In particular, absence of a requested revision is not trust evidence.
    warnings.push(`java-export-source-manifest-unavailable:${source}`);
    return false;
  }
  const manifestPaths = [...new Set(manifests)].sort();
  if (manifestPaths.length > maximumGradleWorkspaceManifests) {
    warnings.push(`java-export-source-manifest-budget-exceeded:${source}`);
    return false;
  }
  const document = asRecord(value);
  const proof = asRecord(document?.toolipSource);
  const hashes = asRecord(proof?.manifestHashes);
  if (
    !hashes ||
    Object.keys(hashes).length !== manifestPaths.length ||
    manifestPaths.some((file) => !Object.hasOwn(hashes, file))
  ) {
    warnings.push(`java-export-source-provenance-unverified:${source}`);
    return false;
  }
  if (
    expectedRevision !== undefined &&
    (typeof proof?.sourceRevision !== 'string' ||
      proof.sourceRevision !== expectedRevision)
  ) {
    warnings.push(`java-export-source-revision-mismatch:${source}`);
    return false;
  }
  let bytes = 0;
  for (const manifest of manifestPaths) {
    throwIfAborted(signal);
    const expected = hashes[manifest];
    if (typeof expected !== 'string' || !/^[a-f0-9]{64}$/u.test(expected)) {
      warnings.push(`java-export-source-provenance-invalid:${source}`);
      return false;
    }
    let actual: string | undefined;
    try {
      actual = await readInput(root, manifest, fileSource);
    } catch {
      warnings.push(`java-export-source-manifest-unreadable:${source}`);
      return false;
    }
    if (actual === undefined) {
      warnings.push(`java-export-source-manifest-unavailable:${source}`);
      return false;
    }
    bytes += Buffer.byteLength(actual);
    if (bytes > maximumGradleLockBytes) {
      warnings.push(`java-export-source-manifest-budget-exceeded:${source}`);
      return false;
    }
    if (createHash('sha256').update(actual).digest('hex') !== expected) {
      warnings.push(`java-export-source-digest-mismatch:${source}`);
      return false;
    }
  }
  return true;
}

/** Parses Maven/Gradle exported resolved graphs without invoking build tooling. */
function fromJavaDependencyGraph(
  value: unknown,
  ecosystem: 'Maven',
  source: 'maven-dependency-tree.json' | 'gradle-dependencies.json',
  warnings: string[]
): LockedPackage[] {
  const record = (item: unknown): Record<string, unknown> | undefined =>
    item && typeof item === 'object' && !Array.isArray(item)
      ? (item as Record<string, unknown>)
      : undefined;
  const document = record(value);
  const roots = Array.isArray(value)
    ? value
    : Array.isArray(document?.modules)
      ? document.modules
      : document
        ? [document]
        : [];
  if (roots.length === 0) {
    warnings.push(`java-export-invalid:${source}`);
    return [];
  }

  const output: LockedPackage[] = [];
  const maxPackages = 100_000;
  const maxDepth = 512;
  const rootCount = Math.min(roots.length, maxPackages);
  if (roots.length > rootCount)
    warnings.push(`java-export-module-budget-exceeded:${source}`);
  const moduleIdentities = new Map<number, string>();
  const identityCounts = new Map<string, number>();
  for (let rootIndex = 0; rootIndex < rootCount; rootIndex += 1) {
    const root = record(roots[rootIndex]);
    if (!root) continue;
    const group = root.groupId ?? root.group;
    const artifact = root.artifactId ?? root.module ?? root.name;
    const version = root.version;
    const explicitProjectPath =
      root.projectPath ?? root.path ?? root.modulePath;
    const hasControlCharacter = (value: string): boolean => {
      for (const character of value) {
        const code = character.codePointAt(0) ?? 0;
        if (code < 32 || code === 127) return true;
      }
      return false;
    };
    const validCoordinatePart = (part: unknown): part is string =>
      typeof part === 'string' &&
      part.length > 0 &&
      part.length <= 512 &&
      /^[A-Za-z0-9_.-]+$/u.test(part);
    const coordinateIdentity =
      validCoordinatePart(group) &&
      validCoordinatePart(artifact) &&
      exact(version) &&
      version.length <= 256 &&
      !/[${}]/u.test(version)
        ? `${group}:${artifact}:${version}`
        : undefined;
    const validProjectPath =
      typeof explicitProjectPath === 'string' &&
      explicitProjectPath.length > 0 &&
      explicitProjectPath.length <= 2_048 &&
      !hasControlCharacter(explicitProjectPath);
    const identity = coordinateIdentity
      ? validProjectPath
        ? `project:${explicitProjectPath}\0${coordinateIdentity}`
        : `coordinate:${coordinateIdentity}`
      : validProjectPath
        ? `path:${explicitProjectPath}`
        : undefined;
    if (!identity) {
      warnings.push(`java-export-module-identity-unresolved:${source}`);
      continue;
    }
    moduleIdentities.set(rootIndex, identity);
    identityCounts.set(identity, (identityCounts.get(identity) ?? 0) + 1);
  }
  const ambiguousModuleIdentities = new Set(
    [...identityCounts]
      .filter(([, count]) => count > 1)
      .map(([identity]) => identity)
  );
  if (ambiguousModuleIdentities.size > 0)
    warnings.push(`java-export-module-identity-ambiguous:${source}`);
  for (let rootIndex = 0; rootIndex < rootCount; rootIndex += 1) {
    const rootValue = roots[rootIndex];
    const root = record(rootValue);
    if (!root) {
      warnings.push(`java-export-module-invalid:${source}`);
      continue;
    }
    const rootIdentity = moduleIdentities.get(rootIndex);
    if (!rootIdentity) continue;
    if (ambiguousModuleIdentities.has(rootIdentity)) continue;
    const module = `module-${createHash('sha256')
      .update(`${source}\0${rootIdentity}`)
      .digest('hex')
      .slice(0, 16)}`;
    const moduleOutputStart = output.length;
    const rootChildren = root.children ?? root.dependencies;
    if (rootChildren === undefined) {
      warnings.push(`java-export-edges-unavailable:${source}`);
      continue;
    }
    if (!Array.isArray(rootChildren)) {
      warnings.push(`java-export-edges-invalid:${source}`);
      continue;
    }
    if (rootChildren.length > maxPackages) {
      warnings.push(`java-export-package-budget-exceeded:${source}`);
    }
    const queue: Array<{
      value: unknown;
      parent?: LockedPackage;
      depth: number;
    }> = rootChildren
      .slice(0, maxPackages)
      .map((child) => ({ value: child, depth: 1 }));
    const instances = new Map<string, LockedPackage>();
    let visited = 0;
    for (let cursor = 0; cursor < queue.length; cursor++) {
      const item = queue[cursor];
      if (!item) continue;
      if (++visited > maxPackages) {
        warnings.push(`java-export-package-budget-exceeded:${source}`);
        break;
      }
      if (item.depth > maxDepth) {
        warnings.push(`java-export-depth-budget-exceeded:${source}`);
        break;
      }
      if (output.length >= maxPackages) {
        warnings.push(`java-export-package-budget-exceeded:${source}`);
        break;
      }
      const dependency = record(item.value);
      if (!dependency) {
        warnings.push(`java-export-dependency-invalid:${source}`);
        continue;
      }
      const group = dependency.groupId ?? dependency.group;
      const artifact =
        dependency.artifactId ?? dependency.module ?? dependency.name;
      const version = dependency.version;
      const packageType = dependency.type ?? 'jar';
      const classifier =
        source === 'maven-dependency-tree.json' &&
        (dependency.classifier === '' || dependency.classifier === null)
          ? undefined
          : dependency.classifier;
      const parseExportFlag = (flag: unknown): boolean | undefined => {
        if (typeof flag === 'boolean') return flag;
        if (source === 'maven-dependency-tree.json') {
          if (flag === 'true') return true;
          if (flag === 'false') return false;
        }
        return undefined;
      };
      const isValidName = (part: unknown): part is string =>
        typeof part === 'string' &&
        part.length > 0 &&
        part.length <= 512 &&
        /^[A-Za-z0-9_.-]+$/u.test(part);
      if (
        !isValidName(group) ||
        !isValidName(artifact) ||
        !exact(version) ||
        version.length > 256 ||
        /[${}]/u.test(version) ||
        !isValidName(packageType) ||
        (classifier !== undefined && !isValidName(classifier))
      ) {
        warnings.push(`java-export-coordinate-unresolved:${source}`);
        continue;
      }
      const omitted =
        dependency.omitted === undefined
          ? false
          : parseExportFlag(dependency.omitted);
      if (omitted === true) {
        warnings.push(`java-export-conflict-omitted:${source}`);
        continue;
      }
      if (omitted === undefined)
        warnings.push(`java-export-omitted-state-invalid:${source}`);
      const optional =
        dependency.optional === undefined
          ? false
          : parseExportFlag(dependency.optional);
      if (optional === undefined)
        warnings.push(`java-export-optional-state-invalid:${source}`);
      let scope = 'compile';
      if (dependency.scope !== undefined) {
        if (typeof dependency.scope !== 'string') {
          warnings.push(`java-export-scope-unresolved:${source}`);
        } else {
          scope = dependency.scope.toLowerCase();
        }
      }
      if (source === 'gradle-dependencies.json') {
        scope = gradleScopeAliases.get(scope) ?? scope;
      }
      if (!javaScopes.has(scope)) {
        warnings.push(`java-export-scope-unresolved:${source}`);
        scope = 'compile';
      }
      const section: DependencyEdge['section'] =
        optional === true
          ? 'optionalDependency'
          : scope === 'test' || scope === 'provided'
            ? 'devDependency'
            : 'dependency';
      const coordinate = `${group}:${artifact}@${version}:${packageType}:${classifier ?? ''}`;
      const key = `${module}\0${coordinate}`;
      let resolved = instances.get(key);
      if (!resolved) {
        resolved = {
          name: `${group}:${artifact}`,
          version,
          ecosystem,
          source,
          module,
          packageType,
          ...(classifier ? { classifier } : {}),
          installPath: `java:${module}/${coordinate}`,
          direct: item.depth === 1,
          development: section === 'devDependency',
          dependencies: []
        };
        instances.set(key, resolved);
        output.push(resolved);
        if (item.parent) {
          item.parent.dependencies?.push({
            name: resolved.name,
            requirement: resolved.version,
            section,
            module
          });
        }
      } else if (item.parent) {
        item.parent.dependencies?.push({
          name: resolved.name,
          requirement: resolved.version,
          section,
          module
        });
      }
      const children = dependency.children ?? dependency.dependencies;
      if (children === undefined) continue;
      if (!Array.isArray(children)) {
        warnings.push(`java-export-edges-invalid:${source}`);
        continue;
      }
      if (queue.length + children.length > maxPackages) {
        warnings.push(`java-export-package-budget-exceeded:${source}`);
      }
      for (const child of children.slice(
        0,
        Math.max(0, maxPackages - queue.length)
      ))
        queue.push({ value: child, parent: resolved, depth: item.depth + 1 });
    }
    const modulePackages = output.slice(moduleOutputStart);
    const packagesByArtifact = new Map<
      string,
      { name: string; versions: Set<string>; packages: LockedPackage[] }
    >();
    for (const dependency of modulePackages) {
      const key = JSON.stringify([
        dependency.name,
        dependency.packageType ?? 'jar',
        dependency.classifier ?? ''
      ]);
      const group = packagesByArtifact.get(key) ?? {
        name: dependency.name,
        versions: new Set<string>(),
        packages: []
      };
      group.versions.add(dependency.version);
      group.packages.push(dependency);
      packagesByArtifact.set(key, group);
    }
    for (const { name, versions, packages } of packagesByArtifact.values()) {
      if (versions.size < 2) continue;
      warnings.push(
        `java-export-version-conflict-unresolved:${source}:${name}`
      );
      for (const dependency of packages)
        dependency.resolutionConfidence = 'unknown';
    }
  }
  return output;
}

/** Read exact, lockfile-resolved identities from supported non-npm ecosystems.
 * Missing or unsupported manifests intentionally produce no guessed identities.
 */
async function readInput(
  root: string,
  relativePath: string,
  fileSource?: DependencyFileSource,
  maximumBytes?: number
): Promise<string | undefined> {
  if (fileSource) {
    if (!fileSource.hasFile(relativePath)) return undefined;
    const text = fileSource.readText(relativePath);
    if (text === undefined)
      throw new Error(`Dependency snapshot has no text for ${relativePath}.`);
    return text;
  }
  try {
    return await readBoundedDependencyText(
      path.join(root, relativePath),
      maximumBytes
    );
  } catch (error) {
    if (
      error &&
      typeof error === 'object' &&
      'code' in error &&
      error.code === 'ENOENT'
    )
      return undefined;
    throw error;
  }
}

type GoReplacement = {
  module: string;
  version?: string;
};

function parseGoReplacement(value: string): GoReplacement | undefined {
  const match = value.match(
    /^([^\s]+)(?:\s+([^\s]+))?\s+=>\s+([^\s]+)(?:\s+([^\s]+))?$/u
  );
  if (!match?.[1] || !match[3]) return undefined;
  return {
    module: decodeGoModulePath(match[1]),
    ...(match[2] ? { version: match[2].replace(/^v/u, '') } : {})
  };
}

function parseGoMod(
  text: string,
  source: string,
  warnings: string[],
  replacements: GoReplacement[] = []
): LockedPackage[] {
  const module = text.match(/^\s*module\s+(?:"([^"]+)"|([^\s]+))/mu);
  const output: LockedPackage[] = [];
  let inRequire = false;
  let inResolutionDirective = '';
  for (const line of text.split(/\r?\n/u)) {
    const indirect = /\/\/\s*indirect\s*$/u.test(line);
    const trimmed = line.replace(/\/\/.*$/u, '').trim();
    if (!trimmed) continue;
    const directive = trimmed.match(/^(replace|exclude|retract)\s*(.*)$/u);
    if (directive?.[1]) {
      warnings.push(`go-${directive[1]}-resolution-incomplete:${source}`);
      if (directive[1] === 'replace' && directive[2] !== '(') {
        const replacement = parseGoReplacement(directive[2] ?? '');
        if (replacement) replacements.push(replacement);
        else warnings.push(`go-replacement-invalid:${source}`);
      }
      inResolutionDirective = directive[2] === '(' ? directive[1] : '';
      continue;
    }
    if (inResolutionDirective && trimmed === ')') {
      inResolutionDirective = '';
      continue;
    }
    if (inResolutionDirective) {
      if (inResolutionDirective === 'replace') {
        const replacement = parseGoReplacement(trimmed);
        if (replacement) replacements.push(replacement);
        else warnings.push(`go-replacement-invalid:${source}`);
      }
      continue;
    }
    if (/^require\s*\($/u.test(trimmed)) {
      inRequire = true;
      continue;
    }
    if (inRequire && trimmed === ')') {
      inRequire = false;
      continue;
    }
    const single = trimmed.match(
      /^require\s+([^\s]+)\s+([^\s]+)(?:\s+\/\/\s*indirect)?$/u
    );
    const block = inRequire
      ? trimmed.match(/^([^\s]+)\s+([^\s]+)(?:\s+\/\/\s*indirect)?$/u)
      : undefined;
    const match = single ?? block;
    if (!match?.[1] || !match[2]) {
      if (/^(?:require\s+|[A-Za-z0-9_.-]+\/)/u.test(trimmed))
        warnings.push(`go-module-requirement-unresolved:${source}`);
      continue;
    }
    if (!/^v\d[^\s]*$/iu.test(match[2])) {
      warnings.push(`go-module-requirement-unresolved:${source}`);
      continue;
    }
    const moduleName = module?.[1] ?? module?.[2] ?? 'unknown';
    const name = decodeGoModulePath(match[1]);
    output.push({
      name,
      version: match[2],
      ecosystem: 'Go',
      source: `${source}:${moduleName}`,
      installPath: `go:${source}:${moduleName}:${name}@${match[2]}`,
      resolutionConfidence: 'declared-pin',
      direct: !indirect
    });
  }
  markGoReplacedPackages(output, replacements, warnings, source);
  return output;
}

function parseGoExcludedVersions(
  text: string,
  warnings: string[]
): Set<string> {
  const excluded = new Set<string>();
  let inBlock = false;
  let lineCount = 0;
  for (const rawLine of text.split(/\r?\n/u)) {
    lineCount += 1;
    if (lineCount > 100_000) {
      warnings.push('go-exclude-record-budget-exceeded');
      break;
    }
    const line = rawLine.replace(/\/\/.*$/u, '').trim();
    if (!line) continue;
    if (/^exclude\s*\($/u.test(line)) {
      if (inBlock) warnings.push('go-exclude-format-invalid');
      inBlock = true;
      continue;
    }
    if (inBlock && line === ')') {
      inBlock = false;
      continue;
    }
    const single = line.match(/^exclude\s+([^\s]+)\s+([^\s]+)$/u);
    const block = inBlock ? line.match(/^([^\s]+)\s+([^\s]+)$/u) : undefined;
    const match = single ?? block;
    if (!match?.[1] || !match[2]) {
      if (line.startsWith('exclude '))
        warnings.push('go-exclude-format-invalid');
      continue;
    }
    if (!semver.valid(match[2])) {
      warnings.push('go-exclude-version-invalid');
      continue;
    }
    excluded.add(`${decodeGoModulePath(match[1])}@${match[2]}`);
  }
  if (inBlock) warnings.push('go-exclude-format-invalid');
  return excluded;
}

function markGoReplacedPackages(
  packages: LockedPackage[],
  replacements: readonly GoReplacement[],
  warnings: string[],
  source: string
): void {
  type IndexedReplacement = { position: number; replacement: GoReplacement };
  type ReplacementCandidates = {
    anyVersion?: IndexedReplacement;
    versions: Map<string, IndexedReplacement>;
  };
  const byModule = new Map<string, ReplacementCandidates>();
  for (const [position, replacement] of replacements.entries()) {
    let candidates = byModule.get(replacement.module);
    if (!candidates) {
      candidates = { versions: new Map() };
      byModule.set(replacement.module, candidates);
    }
    const indexed = { position, replacement };
    if (replacement.version === undefined) {
      candidates.anyVersion ??= indexed;
    } else if (!candidates.versions.has(replacement.version)) {
      candidates.versions.set(replacement.version, indexed);
    }
  }
  for (const item of packages) {
    const candidates = byModule.get(item.name);
    const exact = candidates?.versions.get(item.version.replace(/^v/u, ''));
    const general = candidates?.anyVersion;
    const replacement =
      exact && general
        ? exact.position < general.position
          ? exact.replacement
          : general.replacement
        : (exact?.replacement ?? general?.replacement);
    if (!replacement) continue;
    item.source = `${source}:replacement-unverified`;
    item.resolutionConfidence = 'unknown';
    warnings.push(`go-replacement-provenance-unverified:${item.name}`);
  }
}

function parseGoWorkspace(text: string, warnings: string[]): string[] {
  const output = new Set<string>();
  let inUse = false;
  let lineCount = 0;
  const parseLine = (line: string): void => {
    const clean = line.replace(/\/\/.*$/u, '').trim();
    if (!clean) return;
    if (inUse) {
      if (clean === ')') {
        inUse = false;
        return;
      }
      const member = parseGoWorkspaceUsePath(clean);
      if (member) output.add(member);
      else warnings.push('go-work-use-directive-invalid');
      return;
    }
    if (/^use\s*\(/u.test(clean)) {
      if (/^use\s*\(\s*$/u.test(clean)) inUse = true;
      else warnings.push('go-work-use-directive-invalid');
      return;
    }
    const use = clean.match(/^use\s+(.+)$/u);
    if (use?.[1]) {
      const member = parseGoWorkspaceUsePath(use[1]);
      if (member) output.add(member);
      else warnings.push('go-work-use-directive-invalid');
      return;
    }
    if (/^use(?:\s|$)/u.test(clean)) {
      warnings.push('go-work-use-directive-invalid');
      return;
    }
    if (/^go\s+/u.test(clean)) {
      if (!/^go\s+\d+\.\d+(?:\.\d+)?$/u.test(clean))
        warnings.push('go-work-version-directive-invalid');
      return;
    }
    if (/^toolchain\s+/u.test(clean)) {
      if (!/^toolchain\s+go\d+\.\d+(?:\.\d+)?(?:[a-z0-9.-]+)?$/iu.test(clean))
        warnings.push('go-work-toolchain-directive-invalid');
      return;
    }
    if (/^replace(?:\s|$)/u.test(clean)) return;
    warnings.push('go-work-directive-unresolved');
  };
  let lineStart = 0;
  while (lineStart <= text.length) {
    lineCount += 1;
    if (lineCount > 100_000) {
      warnings.push('go-work-directive-budget-exceeded');
      break;
    }
    const newline = text.indexOf('\n', lineStart);
    const lineEnd = newline < 0 ? text.length : newline;
    const line =
      text[lineEnd - 1] === '\r'
        ? text.slice(lineStart, lineEnd - 1)
        : text.slice(lineStart, lineEnd);
    parseLine(line);
    if (newline < 0) break;
    lineStart = newline + 1;
  }
  if (inUse) warnings.push('go-work-use-block-unclosed');
  return [...output];
}

function parseGoWorkspaceUsePath(value: string): string | undefined {
  let directory = value;
  if (value.startsWith('"')) {
    try {
      const parsed: unknown = JSON.parse(value);
      if (typeof parsed !== 'string' || parsed.length === 0) return undefined;
      directory = parsed;
    } catch {
      return undefined;
    }
  } else if (!/^[^\s"`]+$/u.test(value)) {
    return undefined;
  }
  return directory.length <= 4_096 ? directory : undefined;
}

function decodeGoModulePath(value: string): string {
  return value.replace(/!([a-z])/gu, (_match, letter: string) =>
    letter.toUpperCase()
  );
}

function encodeGoModulePath(value: string): string {
  return value.replace(/[A-Z]/gu, (letter) => `!${letter.toLowerCase()}`);
}

function goModuleReference(
  value: unknown
): { name: string; version: string } | undefined {
  if (typeof value !== 'string' || value.length > 4_096) return undefined;
  const separator = value.lastIndexOf('@');
  if (separator < 1 || separator === value.length - 1) return undefined;
  const name = decodeGoModulePath(value.slice(0, separator));
  const version = value.slice(separator + 1);
  if (!name || !semver.valid(version)) return undefined;
  return { name, version };
}

function resolveGoToolGraph(input: {
  modulesJson: string;
  graphText: string;
  goSums: ReadonlyMap<string, string>;
  sourceGoSums: ReadonlyMap<string, string>;
}): { packages: LockedPackage[]; edges: DependencyEdge[]; warnings: string[] } {
  const records = parseGoModuleJsonStream(input.modulesJson);
  const packages: LockedPackage[] = [];
  const edges: DependencyEdge[] = [];
  const warnings = new Set<string>();
  const identities = new Map<string, LockedPackage | 'root'>();
  const selectedByModule = new Map<string, LockedPackage | 'root'>();
  const selectedVersionByModule = new Map<string, string>();
  const roots: Array<{ name: string; version: string }> = [];

  for (const record of records) {
    const name =
      typeof record.Path === 'string' && record.Path.length <= 2_048
        ? decodeGoModulePath(record.Path)
        : undefined;
    if (!name) {
      warnings.add('go-tool-module-identity-invalid');
      continue;
    }
    const version = typeof record.Version === 'string' ? record.Version : '';
    if (record.Main === true) {
      roots.push({ name, version });
      identities.set(name, 'root');
      selectedByModule.set(name, 'root');
      if (version) identities.set(`${name}@${version}`, 'root');
      continue;
    }
    if (!version || !semver.valid(version)) {
      warnings.add(`go-tool-module-version-invalid:${name}`);
      continue;
    }
    const reference = `${name}@${version}`;
    const escapedReference = `${encodeGoModulePath(name)}@${version}`;
    if (identities.has(reference) || identities.has(escapedReference)) {
      warnings.add(`go-tool-module-duplicate:${name}`);
      continue;
    }
    const replacement = asRecord(record.Replace);
    const replacementPath =
      typeof replacement?.Path === 'string'
        ? decodeGoModulePath(replacement.Path)
        : undefined;
    const replacementVersion =
      typeof replacement?.Version === 'string' ? replacement.Version : '';
    const replaced = replacement !== undefined;
    const replacementIsExternal =
      Boolean(replacementPath) &&
      !path.isAbsolute(replacementPath ?? '') &&
      !replacementPath?.startsWith('.') &&
      !replacementPath?.includes('\\') &&
      !replacementPath?.includes('@') &&
      replacementVersion.length > 0 &&
      semver.valid(replacementVersion) !== null;
    const packageName =
      replaced && replacementIsExternal ? (replacementPath ?? name) : name;
    const packageVersion =
      replaced && replacementIsExternal ? replacementVersion : version;
    const checksumRecord =
      replaced && replacementIsExternal ? replacement : record;
    const goModSumKey = `${encodeGoModulePath(packageName)}@${packageVersion}/go.mod`;
    const capturedGoModSum = input.goSums.get(goModSumKey);
    // `go list -m -json all` does not consistently expose GoModSum. Go may
    // instead write the checksum-db-verified value into the isolated copy's
    // go.sum, so use that only when the JSON record omits the field.
    const goModSum =
      typeof checksumRecord.GoModSum === 'string'
        ? checksumRecord.GoModSum
        : capturedGoModSum;
    const moduleSum =
      typeof checksumRecord.Sum === 'string' ? checksumRecord.Sum : undefined;
    const moduleSumKey = `${encodeGoModulePath(packageName)}@${packageVersion}`;
    const capturedModuleSum = input.goSums.get(moduleSumKey);
    const sourceGoModSum = input.sourceGoSums.get(goModSumKey);
    const sourceModuleSum = input.sourceGoSums.get(moduleSumKey);
    const sourceChecksumsAgree =
      (sourceGoModSum === undefined || sourceGoModSum === goModSum) &&
      (sourceModuleSum === undefined ||
        (moduleSum !== undefined && sourceModuleSum === moduleSum));
    const validGoModSum =
      goModSum !== undefined &&
      /^h1:[A-Za-z0-9+/]+={0,2}$/u.test(goModSum) &&
      capturedGoModSum === goModSum &&
      (sourceGoModSum === undefined || sourceGoModSum === goModSum);
    const validModuleSum =
      moduleSum === undefined ||
      (/^h1:[A-Za-z0-9+/]+={0,2}$/u.test(moduleSum) &&
        capturedModuleSum === moduleSum &&
        (sourceModuleSum === undefined || sourceModuleSum === moduleSum));
    const trusted =
      validGoModSum &&
      validModuleSum &&
      sourceChecksumsAgree &&
      (!replaced || replacementIsExternal);
    const source = trusted
      ? replaced
        ? 'go-tool:mvs-replacement-sumdb-verified'
        : 'go-tool:mvs-sumdb-verified'
      : 'go-tool:mvs-provenance-unverified';
    const item: LockedPackage = {
      name: packageName,
      version: packageVersion,
      ecosystem: 'Go',
      source,
      resolutionConfidence: trusted ? 'lockfile' : 'unknown',
      installPath: `go:mvs:${name}@${version}${replaced ? `=>${packageName}@${packageVersion}` : ''}`,
      direct: record.Indirect !== true,
      ...(moduleSum ? { integrity: moduleSum } : {})
    };
    packages.push(item);
    identities.set(reference, item);
    identities.set(escapedReference, item);
    identities.set(`${packageName}@${packageVersion}`, item);
    identities.set(
      `${encodeGoModulePath(packageName)}@${packageVersion}`,
      item
    );
    selectedByModule.set(name, item);
    selectedVersionByModule.set(name, version);
    if (replaced && replacementIsExternal && packageName !== name) {
      selectedByModule.set(packageName, item);
      selectedVersionByModule.set(packageName, packageVersion);
    }
    if (replaced && !replacementIsExternal)
      warnings.add(`go-replacement-provenance-unverified:${name}`);
    if (!validGoModSum)
      warnings.add(
        `go-checksum-database-unverified:${packageName}@${packageVersion}`
      );
    if (!validModuleSum)
      warnings.add(`go-checksum-mismatch:${packageName}@${packageVersion}`);
    if (!sourceChecksumsAgree)
      warnings.add(
        `go-checksum-source-mismatch:${packageName}@${packageVersion}`
      );
    if (Array.isArray(record.Retracted) && record.Retracted.length > 0)
      warnings.add(`go-module-retracted:${name}@${version}`);
    if (typeof record.Deprecated === 'string' && record.Deprecated.length > 0)
      warnings.add(`go-module-deprecated:${name}@${version}`);
  }

  if (roots.length === 0) warnings.add('go-tool-main-module-missing');
  const rootNames = new Set(roots.map((root) => root.name));
  let graphLines = 0;
  for (const line of input.graphText.split(/\r?\n/u)) {
    const clean = line.trim();
    if (!clean) continue;
    graphLines++;
    const fields = clean.split(/\s+/u);
    // Newer Go versions represent the `go` directive and selected toolchain
    // as pseudo-nodes in `go mod graph`; they are not package dependencies.
    if (
      fields.some(
        (field) =>
          /^go@\d+\.\d+(?:\.\d+)?$/u.test(field) ||
          /^toolchain@go\d+\.\d+(?:\.\d+)?$/u.test(field)
      )
    )
      continue;
    if (fields.length === 3 && fields[1] === '=>') {
      const original = goModuleReference(fields[0]);
      const replacement = goModuleReference(fields[2]);
      const originalIdentity = original
        ? identities.get(`${original.name}@${original.version}`)
        : undefined;
      const replacementIdentity = replacement
        ? identities.get(`${replacement.name}@${replacement.version}`)
        : undefined;
      if (
        !originalIdentity ||
        !replacementIdentity ||
        originalIdentity !== replacementIdentity
      )
        warnings.add('go-module-replacement-graph-unresolved');
      continue;
    }
    if (fields.length !== 2 || fields.some((field) => field.includes('=>'))) {
      warnings.add('go-module-graph-replacement-or-record-unsupported');
      continue;
    }
    const rawFrom = fields[0] ?? '';
    const from = goModuleReference(rawFrom);
    const to = goModuleReference(fields[1]);
    const rootFrom = !from && rootNames.has(decodeGoModulePath(rawFrom));
    if (
      from &&
      selectedVersionByModule.has(from.name) &&
      selectedVersionByModule.get(from.name) !== from.version
    ) {
      // `go mod graph` includes requirements from older, unselected versions.
      // Their outgoing edges are not part of the resolved MVS graph.
      continue;
    }
    if ((!from && !rootFrom) || !to) {
      warnings.add('go-module-graph-record-invalid');
      continue;
    }
    const fromIdentity = rootFrom
      ? 'root'
      : (identities.get(`${from?.name}@${from?.version}`) ??
        (from ? selectedByModule.get(from.name) : undefined) ??
        (from && rootNames.has(from.name) ? 'root' : undefined));
    const target =
      identities.get(`${to.name}@${to.version}`) ??
      selectedByModule.get(to.name);
    if (!fromIdentity || !target) {
      warnings.add('go-module-graph-reference-unresolved');
      continue;
    }
    if (target === 'root') continue;
    const targetIdentity = identity(target);
    if (fromIdentity === 'root') {
      target.direct = true;
      continue;
    }
    const sourceIdentity = identity(fromIdentity).id;
    edges.push({
      from: sourceIdentity,
      to: targetIdentity.id,
      name: target.name,
      requirement: target.version,
      section: 'dependency'
    });
  }
  if (graphLines === 0) warnings.add('go-module-graph-empty');
  const uniqueEdges = new Map<string, DependencyEdge>();
  for (const edge of edges) uniqueEdges.set(`${edge.from}\0${edge.to}`, edge);
  return {
    packages,
    edges: [...uniqueEdges.values()],
    warnings: [...warnings].sort()
  };
}

function goSumChecksums(text: string, warnings: string[]): Map<string, string> {
  const checksums = new Map<string, string>();
  const manifestChecksums = new Map<string, string>();
  const conflicting = new Set<string>();
  for (const line of text.split(/\r?\n/u)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const fields = trimmed.split(/\s+/u);
    const rawVersion = fields[1] ?? '';
    const moduleManifestSum = rawVersion.endsWith('/go.mod');
    const version = moduleManifestSum
      ? rawVersion.slice(0, -'/go.mod'.length)
      : rawVersion;
    const match = version.match(/^(v?\d[^\s]*)$/u);
    const checksum = fields[2] ?? '';
    const encoded = /^h1:([A-Za-z0-9+/]+={0,2})$/u.exec(checksum)?.[1];
    if (fields.length !== 3 || !fields[0] || !match?.[1] || !encoded) {
      warnings.push('go-checksum-format-invalid');
      continue;
    }
    const digest = Buffer.from(encoded, 'base64');
    if (digest.length !== 32 || digest.toString('base64') !== encoded) {
      warnings.push('go-checksum-format-invalid');
      continue;
    }
    const key = `${decodeGoModulePath(fields[0])}@${match[1].replace(/^v/u, '')}${moduleManifestSum ? '/go.mod' : ''}`;
    if (moduleManifestSum) {
      if (conflicting.has(key)) continue;
      const existing = manifestChecksums.get(key);
      if (existing && existing !== checksum) {
        manifestChecksums.delete(key);
        conflicting.add(key);
        warnings.push(`go-checksum-conflict:${key}`);
      } else {
        manifestChecksums.set(key, checksum);
      }
      continue;
    }
    if (conflicting.has(key)) continue;
    const prior = checksums.get(key);
    if (prior && prior !== checksum) {
      checksums.delete(key);
      conflicting.add(key);
      warnings.push(`go-checksum-conflict:${key}`);
      continue;
    }
    checksums.set(key, checksum);
  }
  if (checksums.size > 0 || manifestChecksums.size > 0)
    warnings.push('go-checksum-database-status-unverified');
  return checksums;
}

function fromGoVendorModules(
  text: string,
  warnings: string[]
): LockedPackage[] {
  const output: LockedPackage[] = [];
  let current:
    | { name: string; version: string; explicit: boolean; replaced: boolean }
    | undefined;
  const flush = (): void => {
    if (!current) return;
    if (current.version === 'unknown') {
      current = undefined;
      return;
    }
    const source = current.replaced
      ? 'vendor/modules.txt:replacement-unverified'
      : 'vendor/modules.txt';
    output.push({
      name: current.name,
      version: current.version,
      ecosystem: 'Go',
      source,
      installPath: `go:vendor:${current.name}@${current.version}`,
      resolutionConfidence: current.replaced ? 'unknown' : 'lockfile',
      artifactIntegrityStatus: 'unavailable',
      direct: current.explicit
    });
    if (current.replaced)
      warnings.push('go-vendor-replacement-provenance-unverified');
  };
  for (const line of text.split(/\r?\n/u)) {
    const header = line.match(
      /^#\s+([^\s]+)\s+(v\d+[^\s]*)(?:\s+=>\s+.*)?\s*$/u
    );
    if (header?.[1] && header[2]) {
      flush();
      const name = decodeGoModulePath(header[1]);
      if (!validGoImportPath(name)) {
        warnings.push('go-vendor-module-path-invalid');
        current = {
          name,
          version: 'unknown',
          explicit: false,
          replaced: false
        };
        continue;
      }
      if (!semver.valid(header[2])) {
        warnings.push('go-vendor-version-invalid');
        current = {
          name,
          version: 'unknown',
          explicit: false,
          replaced: false
        };
        continue;
      }
      current = {
        name,
        version: header[2],
        explicit: false,
        replaced: /\s=>\s/u.test(line)
      };
      continue;
    }
    const replacementOnly = line.match(/^#\s+([^\s]+)\s+=>\s+.*$/u);
    if (replacementOnly?.[1]) {
      flush();
      const name = decodeGoModulePath(replacementOnly[1]);
      if (!validGoImportPath(name)) {
        warnings.push('go-vendor-module-path-invalid');
        current = undefined;
        continue;
      }
      current = {
        name,
        version: 'unknown',
        explicit: false,
        replaced: true
      };
      warnings.push('go-vendor-replacement-version-unresolved');
      continue;
    }
    if (current && /^##\s+explicit(?:;|\s|$)/u.test(line))
      current.explicit = true;
  }
  flush();
  return output;
}

/** Extracts Go import declarations without interpreting comments or string contents. */
function parseGoImports(source: string): {
  imports: string[];
  complete: boolean;
} {
  type Token = { kind: 'word' | 'string' | 'symbol'; value: string };
  const tokens: Token[] = [];
  let complete = true;
  for (let index = 0; index < source.length;) {
    const current = source[index] ?? '';
    const next = source[index + 1] ?? '';
    if (/\s/u.test(current)) {
      index++;
      continue;
    }
    if (current === '/' && next === '/') {
      index += 2;
      while (index < source.length && source[index] !== '\n') index++;
      continue;
    }
    if (current === '/' && next === '*') {
      index += 2;
      const end = source.indexOf('*/', index);
      if (end < 0) return { imports: [], complete: false };
      index = end + 2;
      continue;
    }
    if (current === '"' || current === '`') {
      const quote = current;
      const start = index++;
      let escaped = false;
      while (index < source.length) {
        const character = source[index] ?? '';
        if (quote === '"' && !escaped && character === '"') break;
        if (quote === '`' && character === '`') break;
        if (quote === '"' && !escaped && character === '\\') {
          escaped = true;
          index++;
          continue;
        }
        escaped = false;
        if (quote === '`' && character === '\0') complete = false;
        index++;
      }
      if (index >= source.length) return { imports: [], complete: false };
      const literal = source.slice(start, index + 1);
      let value: string;
      if (quote === '`') value = literal.slice(1, -1);
      else {
        try {
          value = JSON.parse(literal) as string;
        } catch {
          complete = false;
          value = '';
        }
      }
      tokens.push({ kind: 'string', value });
      index++;
      continue;
    }
    if (current === "'") {
      index++;
      let escaped = false;
      while (index < source.length) {
        const character = source[index] ?? '';
        if (!escaped && character === "'") break;
        if (!escaped && character === '\\') escaped = true;
        else escaped = false;
        index++;
      }
      if (index >= source.length) return { imports: [], complete: false };
      index++;
      continue;
    }
    if (/[A-Za-z_]/u.test(current)) {
      const start = index++;
      while (index < source.length && /[A-Za-z0-9_]/u.test(source[index] ?? ''))
        index++;
      tokens.push({ kind: 'word', value: source.slice(start, index) });
      continue;
    }
    if (current === '(' || current === ')' || current === '.')
      tokens.push({ kind: 'symbol', value: current });
    index++;
  }
  const imports: string[] = [];
  for (let index = 0; index < tokens.length; index++) {
    if (tokens[index]?.kind !== 'word' || tokens[index]?.value !== 'import')
      continue;
    const next = tokens[index + 1];
    if (next?.kind === 'string') {
      if (validGoImportPath(next.value)) imports.push(next.value);
      else complete = false;
      index++;
      continue;
    }
    if (next?.kind === 'symbol' && next.value === '(') {
      let foundClose = false;
      for (index += 2; index < tokens.length; index++) {
        const token = tokens[index];
        if (token?.kind === 'symbol' && token.value === ')') {
          foundClose = true;
          break;
        }
        if (token?.kind !== 'string') continue;
        if (validGoImportPath(token.value)) imports.push(token.value);
        else complete = false;
      }
      if (!foundClose) complete = false;
      continue;
    }
    const aliasedPath =
      (next?.kind === 'word' ||
        (next?.kind === 'symbol' && next.value === '.')) &&
      tokens[index + 2]?.kind === 'string'
        ? tokens[index + 2]
        : undefined;
    if (aliasedPath?.kind === 'string') {
      if (validGoImportPath(aliasedPath.value)) imports.push(aliasedPath.value);
      else complete = false;
      index += 2;
      continue;
    }
    complete = false;
  }
  return { imports: [...new Set(imports)], complete };
}

function validGoImportPath(value: string): boolean {
  return (
    value.length > 0 &&
    value.length <= 2_048 &&
    !value.startsWith('/') &&
    !value.endsWith('/') &&
    !/[\s\0\\]/u.test(value) &&
    !value.split('/').some((segment) => segment === '.' || segment === '..')
  );
}

function goVendorPath(module: string): string {
  return module.replace(/[A-Z]/gu, (letter) => `!${letter.toLowerCase()}`);
}

type PathPrefixNode<T> = {
  value?: T;
  children: Map<string, PathPrefixNode<T>>;
};

function pathPrefixIndex<T>(
  entries: readonly { prefix: string; value: T }[]
): PathPrefixNode<T> {
  const root: PathPrefixNode<T> = { children: new Map() };
  for (const entry of entries) {
    let current = root;
    for (const segment of entry.prefix.split('/')) {
      let child = current.children.get(segment);
      if (!child) {
        child = { children: new Map() };
        current.children.set(segment, child);
      }
      current = child;
    }
    current.value ??= entry.value;
  }
  return root;
}

function longestPathPrefix<T>(
  index: PathPrefixNode<T>,
  value: string
): T | undefined {
  let current = index;
  let match = current.value;
  for (const segment of value.split('/')) {
    const child = current.children.get(segment);
    if (!child) break;
    current = child;
    if (current.value !== undefined) match = current.value;
  }
  return match;
}

function longestGoModuleMatch<T extends { name: string }>(
  importPath: string,
  moduleIndex: PathPrefixNode<T>
): T | undefined {
  return longestPathPrefix(moduleIndex, decodeGoModulePath(importPath));
}

function addGoVendorImportGraph(
  packages: LockedPackage[],
  fileSource: DependencyFileSource | undefined,
  warnings: string[],
  target: GoTargetProfile | undefined,
  vendorManifestText: string
): void {
  if (!fileSource) {
    warnings.push('go-vendor-transitive-edges-unresolved');
    return;
  }
  const sourceFiles = fileSource.files
    .filter((file) => file.endsWith('.go'))
    .sort();
  if (sourceFiles.length === 0) {
    warnings.push('go-vendor-transitive-edges-unresolved');
    return;
  }
  let complete = sourceFiles.length <= maximumGoSourceFiles;
  if (!complete) warnings.push('go-source-file-budget-exceeded');
  let totalBytes = 0;
  const boundedFiles = sourceFiles.slice(0, maximumGoSourceFiles);
  const modules = packages.filter(
    (item) => item.ecosystem === 'Go' && item.resolutionConfidence !== 'unknown'
  );
  const modulesByName = new Map(modules.map((item) => [item.name, item]));
  const moduleIndex = pathPrefixIndex(
    modules.map((item) => ({ prefix: item.name, value: item }))
  );
  const vendorIndex = pathPrefixIndex(
    modules.map((item) => ({ prefix: goVendorPath(item.name), value: item }))
  );
  const vendorManifest = parseGoVendorManifestPackages(
    vendorManifestText,
    warnings
  );
  const vendorFiles = fileSource.files.filter(
    (file) => file.startsWith('vendor/') && file !== 'vendor/modules.txt'
  );
  const vendorPackageDirectories = new Set(
    vendorFiles.map((file) => path.posix.dirname(file))
  );
  const declaredVendorPackagePaths = new Set(
    vendorManifest.map((entry) => entry.packagePath)
  );
  for (const entry of vendorManifest) {
    const packagePrefix = `vendor/${goVendorPath(entry.packagePath)}/`;
    if (!modulesByName.has(entry.module)) {
      complete = false;
      warnings.push('go-vendor-manifest-module-unresolved');
    }
    if (!vendorPackageDirectories.has(packagePrefix.slice(0, -1))) {
      complete = false;
      warnings.push('go-vendor-manifest-content-mismatch');
    }
  }
  const vendorModulePackageCounts = new Map<string, number>();
  for (const entry of vendorManifest)
    vendorModulePackageCounts.set(
      entry.module,
      (vendorModulePackageCounts.get(entry.module) ?? 0) + 1
    );
  if (modules.some((module) => !vendorModulePackageCounts.has(module.name))) {
    complete = false;
    warnings.push('go-vendor-manifest-module-incomplete');
  }
  for (const file of vendorFiles) {
    const owner = longestPathPrefix(vendorIndex, file.slice('vendor/'.length));
    if (!owner) {
      complete = false;
      warnings.push('go-vendor-file-not-in-modules-manifest');
      continue;
    }
    if (!file.endsWith('.go')) continue;
    const packageDirectory = path.posix.dirname(file.slice('vendor/'.length));
    const packagePath = decodeGoModulePath(packageDirectory);
    if (!declaredVendorPackagePaths.has(packagePath)) {
      complete = false;
      warnings.push('go-vendor-source-package-not-in-modules-manifest');
    }
  }
  const importsByModule = new Map<LockedPackage, Set<string>>();
  const rootImports = new Set<string>();
  for (const file of boundedFiles) {
    const normalized = path.posix.normalize(file);
    if (
      normalized !== file ||
      path.posix.isAbsolute(file) ||
      file.includes('\\') ||
      file === '..' ||
      file.startsWith('../')
    ) {
      complete = false;
      warnings.push('go-source-path-invalid');
      continue;
    }
    let source: string | undefined;
    try {
      source = fileSource.readText(file);
    } catch {
      complete = false;
      warnings.push(`go-source-unavailable:${file}`);
      continue;
    }
    if (source === undefined) {
      complete = false;
      warnings.push(`go-source-unavailable:${file}`);
      continue;
    }
    const bytes = Buffer.byteLength(source, 'utf8');
    totalBytes += bytes;
    if (bytes > maximumGoSourceFileBytes || totalBytes > maximumGoSourceBytes) {
      complete = false;
      warnings.push('go-source-byte-budget-exceeded');
      break;
    }
    const selected = goSourceFileMatchesTarget(file, source, target);
    if (selected === undefined) {
      complete = false;
      warnings.push('go-source-build-target-unresolved');
      continue;
    }
    if (!selected) continue;
    const parsed = parseGoImports(source);
    if (!parsed.complete) {
      complete = false;
      warnings.push(`go-source-imports-incomplete:${file}`);
    }
    const vendorPrefix = 'vendor/';
    const vendorRelative = file.startsWith(vendorPrefix)
      ? file.slice(vendorPrefix.length)
      : undefined;
    const owner = vendorRelative
      ? longestPathPrefix(vendorIndex, vendorRelative)
      : undefined;
    if (vendorRelative && !owner) {
      complete = false;
      warnings.push('go-vendor-file-not-in-modules-manifest');
      continue;
    }
    const dependencies = owner
      ? (importsByModule.get(owner) ?? new Set<string>())
      : rootImports;
    for (const importPath of parsed.imports) {
      const target = longestGoModuleMatch(importPath, moduleIndex);
      if (!target) {
        if (importPath.split('/')[0]?.includes('.')) {
          complete = false;
          warnings.push(
            `go-import-not-in-vendor:${decodeGoModulePath(importPath)}`
          );
        }
        continue;
      }
      if (owner?.name === target.name) continue;
      dependencies.add(target.name);
      if (owner) importsByModule.set(owner, dependencies);
      else target.direct = true;
    }
  }
  for (const item of modules) {
    const imported = importsByModule.get(item);
    if (!imported) continue;
    item.dependencies = [...imported]
      .map((name) => {
        const target = modulesByName.get(name);
        return target
          ? {
              name: target.name,
              requirement: target.version,
              section: 'dependency' as const
            }
          : undefined;
      })
      .filter((dependency) => dependency !== undefined);
  }
  if (!complete) warnings.push('go-vendor-transitive-edges-unresolved');
}

function parseGoVendorManifestPackages(
  text: string,
  warnings: string[]
): Array<{ module: string; packagePath: string }> {
  const output: Array<{ module: string; packagePath: string }> = [];
  let currentModule: string | undefined;
  const seenModules = new Set<string>();
  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.trim();
    if (!line) continue;
    const header = line.match(
      /^#\s+([^\s]+)\s+(v\d+\.[^\s]+)(?:\s+=>\s+.*)?$/u
    );
    if (header?.[1] && header[2]) {
      const module = decodeGoModulePath(header[1]);
      if (!validGoImportPath(module)) {
        warnings.push('go-vendor-module-path-invalid');
        currentModule = undefined;
        continue;
      }
      if (!semver.valid(header[2])) {
        warnings.push('go-vendor-version-invalid');
        currentModule = undefined;
        continue;
      }
      const key = `${module}@${header[2]}`;
      if (seenModules.has(key)) {
        warnings.push('go-vendor-module-entry-duplicate');
        currentModule = undefined;
        continue;
      }
      seenModules.add(key);
      currentModule = module;
      continue;
    }
    if (line.startsWith('#')) {
      if (line.startsWith('##')) continue;
      const legacyReplacement = line.match(/^#\s+([^\s]+)\s+=>\s+.*$/u);
      if (legacyReplacement?.[1]) {
        const module = decodeGoModulePath(legacyReplacement[1]);
        if (!validGoImportPath(module)) {
          warnings.push('go-vendor-module-path-invalid');
          currentModule = undefined;
          continue;
        }
        currentModule = module;
      } else if (!/^#\s+Modules by dependency graph\.?$/u.test(line))
        currentModule = undefined;
      continue;
    }
    if (!currentModule || !validGoImportPath(line) || line.includes('\\')) {
      warnings.push('go-vendor-manifest-entry-invalid');
      currentModule = undefined;
      continue;
    }
    if (line !== currentModule && !line.startsWith(`${currentModule}/`)) {
      warnings.push('go-vendor-manifest-package-outside-module');
      continue;
    }
    output.push({ module: currentModule, packagePath: line });
  }
  if (output.length === 0)
    warnings.push('go-vendor-manifest-packages-unavailable');
  return output;
}

type PythonRootRequirement = {
  name: string;
  requirement: string;
  section: DependencyEdge['section'];
  module?: string;
  marker?: string;
  extras?: string[];
  optionalGroup?: string;
  dependencyGroup?: string;
  nonRegistrySource?: boolean;
};

function parsePythonRequirement(
  value: unknown,
  section: DependencyEdge['section'],
  optionalGroup?: string,
  module?: string
): PythonRootRequirement | undefined {
  if (typeof value !== 'string' || value.length > 4_096) return undefined;
  const text = value.trim();
  const match = text.match(
    /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?(.*)$/u
  );
  if (!match?.[1]) return undefined;
  const tail = match[3] ?? '';
  const markerIndex = tail.indexOf(';');
  const requirement = (
    markerIndex < 0 ? tail : tail.slice(0, markerIndex)
  ).trim();
  const nonRegistrySource = /^@\s+\S/u.test(requirement);
  const marker =
    markerIndex < 0 ? undefined : tail.slice(markerIndex + 1).trim();
  const extras = (match[2]?.split(',').map((extra) => extra.trim()) ?? [])
    .filter(Boolean)
    .map((extra) => extra.toLowerCase().replace(/[-_.]+/gu, '-'))
    .sort();
  return {
    name: canonicalPythonName(match[1]),
    requirement: requirement || '*',
    section,
    ...(module ? { module } : {}),
    ...(marker ? { marker } : {}),
    ...(nonRegistrySource ? { nonRegistrySource: true } : {}),
    ...(extras.length ? { extras: [...new Set(extras)] } : {}),
    ...(optionalGroup
      ? { optionalGroup: normalizePythonExtra(optionalGroup) }
      : {})
  };
}

function pythonManifestRequirements(
  value: unknown,
  module?: string,
  unresolvedSources: Set<string> = new Set()
): PythonRootRequirement[] {
  const manifest = asRecord(value);
  if (!manifest) return [];
  const output: PythonRootRequirement[] = [];
  const project = asRecord(manifest.project);
  if (Array.isArray(project?.dependencies)) {
    for (const raw of project.dependencies) {
      const parsed = parsePythonRequirement(
        raw,
        'dependency',
        undefined,
        module
      );
      if (parsed) {
        if (parsed.nonRegistrySource) unresolvedSources.add(parsed.name);
        output.push(parsed);
      }
    }
  }
  const projectOptional = asRecord(project?.['optional-dependencies']);
  for (const [group, dependencies] of Object.entries(projectOptional ?? {})) {
    if (!Array.isArray(dependencies)) continue;
    for (const raw of dependencies) {
      const parsed = parsePythonRequirement(
        raw,
        'optionalDependency',
        group,
        module
      );
      if (parsed) {
        if (parsed.nonRegistrySource) unresolvedSources.add(parsed.name);
        output.push(parsed);
      }
    }
  }

  const poetry = asRecord(asRecord(manifest.tool)?.poetry);
  const poetryDependencies = asRecord(poetry?.dependencies);
  for (const [name, requirement] of Object.entries(poetryDependencies ?? {})) {
    if (name.toLowerCase() === 'python') continue;
    const descriptor = asRecord(requirement);
    const version =
      typeof requirement === 'string'
        ? requirement
        : typeof descriptor?.version === 'string'
          ? descriptor.version
          : '*';
    const parsed = parsePythonRequirement(
      `${name}${version === '*' ? '' : version.startsWith('[') ? version : ` ${version}`}`,
      'dependency',
      undefined,
      module
    );
    if (parsed) {
      if (
        descriptor &&
        ['git', 'path', 'url', 'file', 'source'].some(
          (key) => descriptor[key] !== undefined
        )
      ) {
        parsed.nonRegistrySource = true;
        unresolvedSources.add(parsed.name);
      }
      if (typeof descriptor?.markers === 'string')
        parsed.marker = descriptor.markers;
      if (Array.isArray(descriptor?.extras))
        parsed.extras = descriptor.extras
          .filter((extra): extra is string => typeof extra === 'string')
          .map((extra) => extra.toLowerCase().replace(/[-_.]+/gu, '-'))
          .sort();
      output.push(parsed);
    }
  }
  const poetryDev = asRecord(poetry?.['dev-dependencies']);
  for (const [name, requirement] of Object.entries(poetryDev ?? {})) {
    const descriptor = asRecord(requirement);
    const version =
      typeof requirement === 'string'
        ? requirement
        : typeof descriptor?.version === 'string'
          ? descriptor.version
          : '*';
    const parsed = parsePythonRequirement(
      `${name}${version === '*' ? '' : ` ${version}`}`,
      'devDependency',
      undefined,
      module
    );
    if (parsed) {
      if (
        descriptor &&
        ['git', 'path', 'url', 'file', 'source'].some(
          (key) => descriptor[key] !== undefined
        )
      ) {
        parsed.nonRegistrySource = true;
        unresolvedSources.add(parsed.name);
      }
      if (typeof descriptor?.markers === 'string')
        parsed.marker = descriptor.markers;
      if (Array.isArray(descriptor?.extras))
        parsed.extras = descriptor.extras
          .filter((extra): extra is string => typeof extra === 'string')
          .map((extra) => extra.toLowerCase().replace(/[-_.]+/gu, '-'))
          .sort();
      output.push(parsed);
    }
  }
  const poetryGroups = asRecord(poetry?.group);
  for (const [group, rawGroup] of Object.entries(poetryGroups ?? {})) {
    const dependencies = asRecord(asRecord(rawGroup)?.dependencies);
    const section = /^(?:dev|test|lint|type|docs?)(?:[-_]|$)/iu.test(group)
      ? 'devDependency'
      : 'optionalDependency';
    for (const [name, requirement] of Object.entries(dependencies ?? {})) {
      const descriptor = asRecord(requirement);
      const version =
        typeof requirement === 'string'
          ? requirement
          : typeof descriptor?.version === 'string'
            ? descriptor.version
            : '*';
      const parsed = parsePythonRequirement(
        `${name}${version === '*' ? '' : ` ${version}`}`,
        section,
        undefined,
        module
      );
      if (parsed) {
        parsed.dependencyGroup = normalizePythonExtra(group);
        if (
          descriptor &&
          ['git', 'path', 'url', 'file', 'source'].some(
            (key) => descriptor[key] !== undefined
          )
        ) {
          parsed.nonRegistrySource = true;
          unresolvedSources.add(parsed.name);
        }
        if (typeof descriptor?.markers === 'string')
          parsed.marker = descriptor.markers;
        output.push(parsed);
      }
    }
  }
  return output;
}

function pythonPipfileRequirements(
  value: unknown,
  warnings: string[],
  unresolvedSources: Set<string>
): PythonRootRequirement[] {
  const manifest = asRecord(value);
  if (!manifest) return [];
  const output: PythonRootRequirement[] = [];
  const publicSources = new Set<string>();
  const sourceRecords = Array.isArray(manifest.source) ? manifest.source : [];
  for (const source of sourceRecords) {
    const record = asRecord(source);
    if (typeof record?.name === 'string' && isTrustedPipfilePypiSource(record))
      publicSources.add(record.name);
  }
  for (const [table, section] of [
    ['packages', 'dependency'],
    ['dev-packages', 'devDependency']
  ] as const) {
    const rawTable = manifest[table];
    if (rawTable === undefined) continue;
    const entries = asRecord(rawTable);
    if (!entries) {
      warnings.push('pipfile-dependency-table-invalid');
      continue;
    }
    let packageCount = 0;
    for (const name in entries) {
      if (!Object.hasOwn(entries, name)) continue;
      if (packageCount >= maximumPipfileRequirements) {
        warnings.push('pipfile-dependency-budget-exceeded');
        break;
      }
      packageCount += 1;
      const raw = entries[name];
      const spec = asRecord(raw);
      const version = typeof raw === 'string' ? raw : spec?.version;
      const extras = Array.isArray(spec?.extras) ? spec.extras : [];
      const marker =
        typeof spec?.markers === 'string'
          ? spec.markers
          : typeof spec?.marker === 'string'
            ? spec.marker
            : undefined;
      if (
        spec?.index !== undefined &&
        (typeof spec.index !== 'string' || !publicSources.has(spec.index))
      ) {
        warnings.push('pipfile-private-index-requirement-unresolved');
        if (validPythonPackageName(name))
          unresolvedSources.add(canonicalPythonName(name));
        continue;
      }
      if (
        spec &&
        ['git', 'ref', 'path', 'file', 'editable', 'subdirectory'].some(
          (key) => spec[key] !== undefined
        )
      ) {
        warnings.push('pipfile-nonregistry-source-unresolved');
        if (validPythonPackageName(name))
          unresolvedSources.add(canonicalPythonName(name));
        continue;
      }
      if (
        (spec?.version !== undefined && typeof spec.version !== 'string') ||
        (spec?.extras !== undefined && !Array.isArray(spec.extras)) ||
        (spec?.markers !== undefined && typeof spec.markers !== 'string') ||
        (spec?.marker !== undefined && typeof spec.marker !== 'string') ||
        extras.length > 64 ||
        extras.some(
          (extra) =>
            typeof extra !== 'string' ||
            !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(extra)
        )
      ) {
        warnings.push('pipfile-extra-context-invalid');
        continue;
      }
      if (marker && !validPythonMarkerExpression(marker)) {
        warnings.push('pipfile-marker-invalid');
        continue;
      }
      if (typeof raw !== 'string' && !spec) {
        warnings.push('pipfile-package-spec-invalid');
        continue;
      }
      if (
        spec &&
        Object.keys(spec).some(
          (key) =>
            ![
              'version',
              'extras',
              'markers',
              'marker',
              'index',
              'git',
              'ref',
              'editable',
              'path',
              'file',
              'subdirectory'
            ].includes(key)
        )
      ) {
        warnings.push('pipfile-package-spec-unsupported');
        continue;
      }
      const suffix =
        typeof version === 'string' && version.trim() && version.trim() !== '*'
          ? ` ${version.trim()}`
          : '';
      const requestedExtras =
        extras.length > 0 ? `[${(extras as string[]).join(',')}]` : '';
      const requirement = parsePythonRequirement(
        `${name}${requestedExtras}${suffix}${marker ? ` ; ${marker}` : ''}`,
        section
      );
      if (!requirement) {
        warnings.push('pipfile-package-spec-unresolved');
        continue;
      }
      output.push(requirement);
    }
  }
  return output;
}

function pythonProjectName(value: unknown): string | undefined {
  const manifest = asRecord(value);
  const project = asRecord(manifest?.project);
  const poetry = asRecord(asRecord(manifest?.tool)?.poetry);
  const raw = project?.name ?? poetry?.name;
  return typeof raw === 'string' && validPythonPackageName(raw)
    ? canonicalPythonName(raw)
    : undefined;
}

function pythonWorkspacePatterns(
  value: unknown,
  warnings: string[]
): { members: string[]; exclude: string[] } | undefined {
  const workspace = asRecord(asRecord(asRecord(value)?.tool)?.uv);
  const declaration = asRecord(workspace?.workspace);
  if (!declaration) return undefined;
  const readPatterns = (key: 'members' | 'exclude'): string[] => {
    const raw = declaration[key];
    if (raw === undefined && key === 'exclude') return [];
    if (
      !Array.isArray(raw) ||
      raw.length > maximumPythonWorkspaceManifests ||
      raw.some(
        (pattern) =>
          typeof pattern !== 'string' ||
          pattern.length === 0 ||
          pattern.length > 512 ||
          pattern.includes('\\') ||
          pattern.includes('\0') ||
          path.posix.isAbsolute(pattern) ||
          pattern.split('/').some((part) => part === '..')
      )
    ) {
      warnings.push(`python-workspace-${key}-invalid`);
      return [];
    }
    return raw as string[];
  };
  const members = readPatterns('members');
  const exclude = readPatterns('exclude');
  return { members, exclude };
}

function workspacePatternMatches(
  pattern: string,
  directory: string,
  budget: { used: number; exceeded: boolean }
): boolean {
  const tokens: Array<{ value: string; star: boolean; crossSlash: boolean }> =
    [];
  for (let index = 0; index < pattern.length; index++) {
    if (++budget.used > maximumWorkspaceGlobWork) {
      budget.exceeded = true;
      return false;
    }
    const character = pattern[index] ?? '';
    if (character === '*') {
      const crossSlash = pattern[index + 1] === '*';
      if (crossSlash) index++;
      tokens.push({ value: '*', star: true, crossSlash });
    } else {
      tokens.push({ value: character, star: false, crossSlash: false });
    }
  }
  let previous = new Uint8Array(directory.length + 1);
  previous[0] = 1;
  for (const token of tokens) {
    if (budget.exceeded) return false;
    const current = new Uint8Array(directory.length + 1);
    if (token.star) {
      current[0] = previous[0] ?? 0;
      for (let index = 1; index <= directory.length; index++) {
        if (++budget.used > maximumWorkspaceGlobWork) {
          budget.exceeded = true;
          return false;
        }
        const character = directory[index - 1] ?? '';
        current[index] =
          previous[index] === 1 ||
          (current[index - 1] === 1 && (token.crossSlash || character !== '/'))
            ? 1
            : 0;
      }
    } else {
      for (let index = 1; index <= directory.length; index++) {
        if (++budget.used > maximumWorkspaceGlobWork) {
          budget.exceeded = true;
          return false;
        }
        const character = directory[index - 1] ?? '';
        const matches =
          token.value === '?' ? character !== '/' : token.value === character;
        current[index] = previous[index - 1] === 1 && matches ? 1 : 0;
      }
    }
    previous = current;
  }
  return previous[directory.length] === 1;
}

async function pythonWorkspaceManifestPaths(
  root: string,
  fileSource: DependencyFileSource | undefined,
  warnings: string[]
): Promise<string[]> {
  if (fileSource) {
    const paths = fileSource.files
      .filter(
        (file) =>
          path.posix.basename(file) === 'pyproject.toml' &&
          file !== 'pyproject.toml'
      )
      .sort();
    if (paths.length > maximumPythonWorkspaceManifests)
      warnings.push('python-workspace-manifest-budget-exceeded');
    return paths.slice(0, maximumPythonWorkspaceManifests);
  }
  const pending: Array<{ directory: string; depth: number }> = [
    { directory: '', depth: 0 }
  ];
  const paths: string[] = [];
  let entries = 0;
  while (pending.length > 0) {
    const current = pending.pop();
    if (!current) continue;
    if (current.depth > 32) {
      warnings.push('python-workspace-depth-budget-exceeded');
      continue;
    }
    let children: Dirent[];
    try {
      children = await readdir(path.join(root, current.directory), {
        withFileTypes: true
      });
    } catch {
      warnings.push('python-workspace-directory-unavailable');
      continue;
    }
    children.sort((left, right) => left.name.localeCompare(right.name));
    for (const child of children) {
      if (++entries > maximumPythonWorkspaceEntries) {
        warnings.push('python-workspace-entry-budget-exceeded');
        return paths.sort();
      }
      const relative = current.directory
        ? `${current.directory}/${child.name}`
        : child.name;
      if (
        child.isDirectory() &&
        !child.isSymbolicLink() &&
        !['.git', '.venv', 'node_modules', 'vendor', 'dist', 'build'].includes(
          child.name
        )
      ) {
        pending.push({ directory: relative, depth: current.depth + 1 });
      } else if (child.isFile() && child.name === 'pyproject.toml') {
        paths.push(relative);
        if (paths.length >= maximumPythonWorkspaceManifests) {
          warnings.push('python-workspace-manifest-budget-exceeded');
          return paths.sort();
        }
      }
    }
  }
  return paths.sort();
}

function pipRequirementsPackages(
  file: string,
  text: string,
  warnings: string[],
  inheritedSourceKnown = true
): { packages: LockedPackage[]; lockComplete: boolean } {
  const packages: LockedPackage[] = [];
  const logicalLines: string[] = [];
  let current = '';
  let sourceKnown = inheritedSourceKnown;
  const lines = text.split(/\r?\n/u);
  for (const rawLine of lines) {
    let line = rawLine.replace(/\s+#.*$/u, '').trim();
    if (!line || line.startsWith('#')) continue;
    const indexDirective = line.match(
      /^--(?:index-url|extra-index-url)(?:=|\s+)(\S+)/u
    );
    if (indexDirective?.[1]) {
      try {
        const url = new URL(indexDirective[1]);
        if (
          url.protocol !== 'https:' ||
          url.hostname !== 'pypi.org' ||
          !/^\/(?:simple|pypi)(?:\/|$)/u.test(url.pathname) ||
          url.username ||
          url.password ||
          url.search ||
          url.hash ||
          line.startsWith('--extra-index-url')
        )
          sourceKnown = false;
      } catch {
        sourceKnown = false;
      }
      continue;
    }
    if (line.startsWith('-') && !(current && line.startsWith('--hash='))) {
      if (
        /^(?:-r(?:\s|=|\S)|--requirement(?:\s|=)|-c(?:\s|=|\S)|--constraint(?:\s|=))/u.test(
          line
        )
      )
        continue;
      sourceKnown = false;
      warnings.push(`python-requirements-option-unresolved:${file}`);
      continue;
    }
    const continuation = /\\\s*$/u.test(line);
    if (continuation) line = line.replace(/\\\s*$/u, '').trim();
    current = current ? `${current} ${line}` : line;
    if (!continuation) {
      logicalLines.push(current);
      current = '';
    }
  }
  let malformed = false;
  if (current) {
    malformed = true;
    warnings.push(`python-requirements-continuation-incomplete:${file}`);
  }
  const parsedLines: Array<{
    name: string;
    version: string;
    extras: string[];
    marker?: string;
    hashes: string[];
  }> = [];
  for (const logicalLine of logicalLines) {
    const hashMatches = [
      ...logicalLine.matchAll(/--hash=(sha256|sha384|sha512):([A-Fa-f0-9]+)/gu)
    ];
    if (hashMatches.length > 32) {
      malformed = true;
      warnings.push(`python-requirements-hash-budget-exceeded:${file}`);
      continue;
    }
    const hashLengths: Record<string, number> = {
      sha256: 64,
      sha384: 96,
      sha512: 128
    };
    const hashes = hashMatches.map(
      (match) => `${match[1]}:${match[2]?.toLowerCase()}`
    );
    if (
      hashes.some((hash, index) => {
        const algorithm = hash.split(':', 1)[0] ?? '';
        const digest = hash.split(':', 2)[1] ?? '';
        return digest.length !== hashLengths[algorithm] || !hashMatches[index];
      }) ||
      /--hash(?:\s|=)(?!sha(?:256|384|512):)/iu.test(logicalLine)
    ) {
      malformed = true;
      warnings.push(`python-requirements-hash-invalid:${file}`);
      continue;
    }
    const requirement = logicalLine
      .replace(/--hash=(?:sha256|sha384|sha512):[A-Fa-f0-9]+/gu, '')
      .trim();
    const match = requirement.match(
      /^([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[([^\]]+)\])?==([^;\s]+)(?:\s*;\s*(.+))?$/u
    );
    if (!match?.[1] || !match[3] || !exact(match[3])) {
      malformed = true;
      warnings.push(`unresolved-python-requirement:${file}`);
      continue;
    }
    if (
      !validPythonPackageName(match[1]) ||
      pythonVersionSatisfies(match[3], '*') !== true
    ) {
      malformed = true;
      warnings.push(`unresolved-python-requirement:${file}`);
      continue;
    }
    const marker = match[4]?.trim();
    if (marker && marker.length > 1_024) {
      malformed = true;
      warnings.push(`python-requirement-marker-over-budget:${file}`);
      continue;
    }
    const rawExtras = (match[2]?.split(',') ?? []).map((extra) => extra.trim());
    if (
      rawExtras.length > 64 ||
      rawExtras.some(
        (extra) => !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(extra)
      )
    ) {
      malformed = true;
      warnings.push(`python-requirement-extra-invalid:${file}`);
      continue;
    }
    const extras = rawExtras
      .map((extra) => extra.toLowerCase().replace(/[-_.]+/gu, '-'))
      .sort();
    parsedLines.push({
      name: canonicalPythonName(match[1]),
      version: match[3],
      extras: [...new Set(extras)],
      ...(marker ? { marker } : {}),
      hashes: [...new Set(hashes)].sort()
    });
  }
  if (!sourceKnown)
    warnings.push(`python-requirements-source-unverified:${file}`);
  if (parsedLines.some((item) => item.hashes.length === 0))
    warnings.push(`python-requirements-are-declared-pins:${file}`);
  for (const item of parsedLines) {
    const trustedLock = sourceKnown && item.hashes.length > 0;
    const source = !sourceKnown
      ? `${file}:source-unverified:${createHash('sha256').update(logicalLines.join('\n')).digest('hex').slice(0, 16)}`
      : trustedLock
        ? `${file}:pip-compile`
        : `${file}:exact-pin`;
    const context = JSON.stringify({
      ...(item.marker ? { markers: [item.marker] } : {}),
      ...(item.extras.length ? { extras: item.extras } : {}),
      ...(item.hashes.length ? { hashes: item.hashes } : {})
    });
    const hasContext = context !== '{}';
    const variant = hasContext
      ? `:context-${createHash('sha256').update(context).digest('hex').slice(0, 16)}`
      : '';
    packages.push({
      name: item.name,
      version: item.version,
      ecosystem: 'PyPI',
      source,
      resolutionConfidence: !sourceKnown
        ? 'unknown'
        : trustedLock
          ? 'lockfile'
          : 'declared-pin',
      direct: true,
      development: /(?:^|[-_.])(?:dev|test|lint|type|docs?)(?:[-_.]|$)/iu.test(
        file
      ),
      ...(hasContext ? { resolutionContext: context } : {}),
      installPath: `${source}:${item.name}@${item.version}${variant}`
    });
  }
  const lockComplete =
    !malformed &&
    sourceKnown &&
    parsedLines.length === logicalLines.length &&
    parsedLines.every((item) => item.hashes.length > 0);
  return { packages, lockComplete };
}

function pythonRequirementsSourceKnown(text: string): boolean {
  for (const rawLine of text.split(/\r?\n/u)) {
    const line = rawLine.replace(/\s+#.*$/u, '').trim();
    if (!line || line.startsWith('#')) continue;
    const indexDirective = line.match(
      /^--(?:index-url|extra-index-url)(?:=|\s+)(\S+)/u
    );
    if (indexDirective?.[1]) {
      try {
        const url = new URL(indexDirective[1]);
        if (
          url.protocol !== 'https:' ||
          url.hostname !== 'pypi.org' ||
          !/^\/(?:simple|pypi)(?:\/|$)/u.test(url.pathname) ||
          url.username ||
          url.password ||
          url.search ||
          url.hash ||
          line.startsWith('--extra-index-url')
        )
          return false;
      } catch {
        return false;
      }
      continue;
    }
    if (
      line.startsWith('-') &&
      !line.startsWith('--hash=') &&
      requirementInclude(line) === undefined
    )
      return false;
  }
  return true;
}

type PythonRequirementInput = {
  file: string;
  mode: 'requirements' | 'constraints';
  text: string;
};

function requirementInclude(
  line: string
):
  | { path: string; mode: 'requirements' | 'constraints' }
  | 'invalid'
  | undefined {
  const long = line.match(/^(--requirement|--constraint)(?:\s+|=)(\S+)$/u);
  const shortWithSeparator = line.match(/^(-r|-c)(?:\s+|=)(\S+)$/u);
  const shortAttached = line.match(/^(-r|-c)([^\s].*)$/u);
  const match = long ?? shortWithSeparator ?? shortAttached;
  if (!match) {
    return /^(?:-r|--requirement|-c|--constraint)(?:\s|=|$)/u.test(line)
      ? 'invalid'
      : undefined;
  }
  const directive = match[1];
  const relative = match[2]?.replace(/^(?:"([^"]+)"|'([^']+)')$/u, '$1$2');
  if (!directive || !relative) return 'invalid';
  return {
    path: relative,
    mode:
      directive === '-c' || directive === '--constraint'
        ? 'constraints'
        : 'requirements'
  };
}

async function collectPythonRequirementInputs(
  root: string,
  entry: string,
  fileSource: DependencyFileSource | undefined,
  warnings: string[]
): Promise<PythonRequirementInput[]> {
  const rootIsConstraint = /^constraints(?:-|\.)/iu.test(
    path.posix.basename(entry)
  );
  const pending: Array<{
    file: string;
    mode: 'requirements' | 'constraints';
    depth: number;
  }> = [
    {
      file: entry,
      mode: rootIsConstraint ? 'constraints' : 'requirements',
      depth: 0
    }
  ];
  const seen = new Set<string>();
  const output: PythonRequirementInput[] = [];
  let totalBytes = 0;
  for (let cursor = 0; cursor < pending.length; cursor += 1) {
    const item = pending[cursor];
    if (!item) continue;
    if (item.depth > maximumPythonRequirementDepth) {
      warnings.push('python-requirements-include-depth-budget-exceeded');
      continue;
    }
    const key = `${item.mode}\0${item.file}`;
    if (seen.has(key)) continue;
    seen.add(key);
    if (seen.size > maximumPythonRequirementFiles) {
      warnings.push('python-requirements-file-budget-exceeded');
      break;
    }
    let text: string | undefined;
    try {
      text = await readInput(root, item.file, fileSource);
    } catch {
      warnings.push(`python-requirements-include-unavailable:${item.file}`);
      continue;
    }
    if (text === undefined) {
      warnings.push(`python-requirements-include-unavailable:${item.file}`);
      continue;
    }
    totalBytes += Buffer.byteLength(text, 'utf8');
    if (totalBytes > maximumPythonRequirementBytes) {
      warnings.push('python-requirements-byte-budget-exceeded');
      break;
    }
    output.push({ file: item.file, mode: item.mode, text });
    for (const rawLine of text.split(/\r?\n/u)) {
      const line = rawLine.replace(/\s+#.*$/u, '').trim();
      if (!line || line.startsWith('#')) continue;
      const include = requirementInclude(line);
      if (include === undefined) continue;
      if (include === 'invalid') {
        warnings.push(`python-requirements-include-invalid:${item.file}`);
        continue;
      }
      const relative = include.path;
      const normalized = path.posix.normalize(
        path.posix.join(path.posix.dirname(item.file), relative)
      );
      if (
        relative.length > 4_096 ||
        relative.includes('\\') ||
        relative.includes('\0') ||
        /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(relative) ||
        path.posix.isAbsolute(relative) ||
        normalized === '..' ||
        normalized.startsWith('../') ||
        normalized.includes('/../')
      ) {
        warnings.push(`python-requirements-include-outside-root:${item.file}`);
        continue;
      }
      pending.push({
        file: normalized,
        mode: item.mode === 'constraints' ? 'constraints' : include.mode,
        depth: item.depth + 1
      });
    }
  }
  return output.sort(
    (left, right) =>
      left.file.localeCompare(right.file) || left.mode.localeCompare(right.mode)
  );
}

/** Read bounded exact identities and retain failures as explicit incomplete coverage. */
export async function readOtherEcosystemInventoryDetailed(
  root: string,
  fileSource?: DependencyFileSource,
  options: OtherEcosystemInventoryOptions = {}
): Promise<OtherEcosystemInventoryResult> {
  throwIfAborted(options.signal);
  let output: LockedPackage[] = [];
  const warnings: string[] = [];
  let rootDirectoryFiles: string[] = [];
  if (!fileSource) {
    try {
      rootDirectoryFiles = await readdir(root);
    } catch {
      warnings.push('project-root-directory-unavailable');
    }
  }
  let pythonTarget: PythonTargetProfile | undefined;
  let goTarget: GoTargetProfile | undefined;
  const cargoTarget = options.cargoTarget
    ? parseCargoTargetProfile(options.cargoTarget)
    : undefined;
  if (options.cargoTarget && !cargoTarget)
    warnings.push('cargo-target-profile-invalid');
  if (options.pythonTarget) {
    try {
      pythonTarget = parsePythonTargetProfile(options.pythonTarget);
    } catch {
      warnings.push('python-target-profile-invalid');
    }
  }
  if (options.goTarget) {
    try {
      goTarget = parseGoTargetProfile(options.goTarget);
    } catch {
      warnings.push('go-target-profile-invalid');
    }
  }
  let goMvsEdges: DependencyEdge[] = [];
  const loadedLockfiles = new Set<string>();
  let pythonRootRequirements: PythonRootRequirement[] = [];
  let pythonRootManifest: RecordValue | undefined;
  const pythonUnresolvedSourceNames = new Set<string>();
  const pythonWorkspaceFiles = new Set<string>();
  const pythonWorkspaceProjects = new Map<string, string>();
  try {
    const pyproject = await readInput(root, 'pyproject.toml', fileSource);
    if (pyproject !== undefined) {
      pythonRootManifest = parseToml(pyproject, {
        unsafeKeyBehaviour: 'throw'
      }) as RecordValue;
      pythonRootRequirements = pythonManifestRequirements(
        pythonRootManifest,
        undefined,
        pythonUnresolvedSourceNames
      );
    }
  } catch {
    warnings.push('invalid-or-unreadable-manifest:pyproject.toml');
  }
  try {
    const pipfile = await readInput(root, 'Pipfile', fileSource);
    if (pipfile !== undefined) {
      const manifest = parseToml(pipfile, {
        unsafeKeyBehaviour: 'throw'
      }) as RecordValue;
      pythonRootRequirements.push(
        ...pythonPipfileRequirements(
          manifest,
          warnings,
          pythonUnresolvedSourceNames
        )
      );
    }
  } catch {
    warnings.push('invalid-or-unreadable-manifest:Pipfile');
  }
  const workspacePatterns = pythonWorkspacePatterns(
    pythonRootManifest,
    warnings
  );
  if (workspacePatterns) {
    const candidatePaths = await pythonWorkspaceManifestPaths(
      root,
      fileSource,
      warnings
    );
    const matchedPatterns = new Set<string>();
    const patternWork = { used: 0, exceeded: false };
    for (const file of candidatePaths) {
      const module = path.posix.dirname(file);
      let member = false;
      for (const pattern of workspacePatterns.members) {
        if (patternWork.exceeded) break;
        if (workspacePatternMatches(pattern, module, patternWork)) {
          matchedPatterns.add(pattern);
          member = true;
          break;
        }
      }
      if (patternWork.exceeded) break;
      if (!member) continue;
      let excluded = false;
      for (const pattern of workspacePatterns.exclude) {
        if (patternWork.exceeded) break;
        if (workspacePatternMatches(pattern, module, patternWork)) {
          excluded = true;
          break;
        }
      }
      if (patternWork.exceeded) break;
      if (excluded) continue;
      let manifest: RecordValue;
      try {
        const text = await readInput(root, file, fileSource);
        if (text === undefined)
          throw new Error('workspace manifest was not captured');
        manifest = parseToml(text, {
          unsafeKeyBehaviour: 'throw'
        }) as RecordValue;
      } catch {
        warnings.push(`python-workspace-manifest-invalid:${module}`);
        continue;
      }
      const name = pythonProjectName(manifest);
      if (!name) {
        warnings.push(`python-workspace-project-name-unavailable:${module}`);
        continue;
      }
      pythonWorkspaceFiles.add(file);
      pythonWorkspaceProjects.set(module, name);
      pythonRootRequirements.push(
        ...pythonManifestRequirements(
          manifest,
          module,
          pythonUnresolvedSourceNames
        )
      );
    }
    if (patternWork.exceeded)
      warnings.push('python-workspace-pattern-work-budget-exceeded');
    for (const pattern of workspacePatterns.members) {
      if (!matchedPatterns.has(pattern))
        warnings.push(
          `python-workspace-member-pattern-unmatched:${createHash('sha256').update(pattern).digest('hex').slice(0, 16)}`
        );
    }
  }
  const jsonLocks: Array<[string, LockedPackage['ecosystem'], string]> = [
    ['Pipfile.lock', 'PyPI', 'Pipfile.lock'],
    ['composer.lock', 'Packagist', 'composer.lock']
  ];
  let composerLockPlatformOverrides: ComposerPlatformOverrides = {
    known: true,
    values: new Map()
  };
  for (const [file, ecosystem, source] of jsonLocks) {
    try {
      const text = await readInput(root, file, fileSource);
      if (text === undefined) continue;
      loadedLockfiles.add(file);
      const parsed = JSON.parse(text) as unknown;
      if (file === 'composer.lock') {
        const lock = asRecord(parsed);
        composerLockPlatformOverrides = parseComposerPlatformOverrides(
          lock?.['platform-overrides'],
          Boolean(lock && Object.hasOwn(lock, 'platform-overrides')),
          'composer-lock',
          warnings
        );
      }
      const packages = await fromJsonLock(
        parsed,
        ecosystem,
        source,
        warnings,
        options.signal,
        pythonTarget
      );
      for (const item of packages) output.push(item);
      if (file === 'Pipfile.lock' && packages.length > 0)
        warnings.push('pipfile-lock-transitive-edges-unresolved');
      if (packages.length === 0 && file !== 'composer.lock')
        warnings.push(`no-exact-package-records:${file}`);
    } catch {
      throwIfAborted(options.signal);
      warnings.push(`invalid-or-unreadable-lockfile:${file}`);
    }
  }
  const tomlLocks: Array<[string, LockedPackage['ecosystem'], string]> = [
    ['Cargo.lock', 'crates.io', 'Cargo.lock'],
    ['poetry.lock', 'PyPI', 'poetry.lock'],
    ['uv.lock', 'PyPI', 'uv.lock']
  ];
  for (const [file, ecosystem, source] of tomlLocks) {
    try {
      const text = await readInput(
        root,
        file,
        fileSource,
        file === 'Cargo.lock' ? maximumCargoLockBytes : undefined
      );
      if (text === undefined) continue;
      loadedLockfiles.add(file);
      const before = output.length;
      for (const item of fromTomlLock(text, ecosystem, source, warnings))
        output.push(item);
      if (output.length === before)
        warnings.push(`no-exact-package-records:${file}`);
    } catch {
      warnings.push(`invalid-or-unreadable-lockfile:${file}`);
    }
  }
  const composerManifestText = await readInput(
    root,
    'composer.json',
    fileSource
  ).catch(() => {
    warnings.push('invalid-or-unreadable-manifest:composer.json');
    return undefined;
  });
  const composerDirect = new Map<
    string,
    { requirement: string; section: DependencyEdge['section'] }
  >();
  const composerWorkspaceFiles = new Set<string>();
  let composerPathPatterns: string[] = [];
  let composerRegistryProvenanceKnown = false;
  let composerManifestPlatformOverrides: ComposerPlatformOverrides = {
    known: true,
    values: new Map()
  };
  if (composerManifestText !== undefined) {
    try {
      const manifest = asRecord(JSON.parse(composerManifestText));
      if (!manifest) throw new Error('composer-manifest-not-object');
      composerRegistryProvenanceKnown =
        composerRepositoryProvenanceKnown(manifest);
      composerPathPatterns = composerPathRepositoryPatterns(manifest, warnings);
      const rawConfig = manifest.config;
      const config = asRecord(rawConfig);
      if (rawConfig !== undefined && !config) {
        warnings.push('composer-manifest-config-invalid');
        composerManifestPlatformOverrides = {
          known: false,
          values: new Map()
        };
      } else {
        const hasPlatformOverrides = Boolean(
          config && Object.hasOwn(config, 'platform')
        );
        composerManifestPlatformOverrides = parseComposerPlatformOverrides(
          config?.platform,
          hasPlatformOverrides,
          'composer-manifest',
          warnings
        );
      }
      for (const [field, section] of [
        ['require', 'dependency'],
        ['require-dev', 'devDependency']
      ] as const) {
        const rawEntries = manifest[field];
        if (rawEntries === undefined) continue;
        const entries = asRecord(rawEntries);
        if (!entries) {
          warnings.push(`composer-manifest-requirements-invalid:${field}`);
          continue;
        }
        let requirementCount = 0;
        for (const name in entries) {
          if (!Object.hasOwn(entries, name)) continue;
          if (requirementCount >= maximumComposerRootRequirements) {
            warnings.push(
              `composer-manifest-requirement-budget-exceeded:${field}`
            );
            break;
          }
          requirementCount += 1;
          const requirement = entries[name];
          const normalizedName = name.toLowerCase();
          if (isComposerPlatformPackage(normalizedName)) continue;
          if (
            !validComposerPackageName(name) ||
            typeof requirement !== 'string' ||
            requirement.length === 0 ||
            requirement.length > 4_096
          ) {
            warnings.push('composer-manifest-requirement-unresolved');
            continue;
          }
          composerDirect.set(normalizedName, { requirement, section });
        }
      }
    } catch {
      composerManifestPlatformOverrides = {
        known: false,
        values: new Map()
      };
      warnings.push('invalid-manifest:composer.json');
    }
  }
  if (
    !composerPlatformOverridesEqual(
      composerManifestPlatformOverrides,
      composerLockPlatformOverrides
    )
  ) {
    warnings.push('composer-platform-overrides-unverified');
    for (const item of output)
      if (item.ecosystem === 'Packagist' && item.source === 'composer.lock')
        item.resolutionConfidence = 'unknown';
  }
  if (!composerRegistryProvenanceKnown) {
    let affectedPackages = false;
    for (const item of output) {
      if (item.ecosystem !== 'Packagist' || item.source !== 'composer.lock')
        continue;
      item.source = 'composer.lock:repository-unverified';
      item.resolutionConfidence = 'unknown';
      affectedPackages = true;
    }
    if (affectedPackages)
      warnings.push('composer-repository-provenance-unverified');
  }

  const cargoManifestFiles = await cargoManifestPaths(
    root,
    fileSource,
    warnings
  );
  const cargoManifests = new Map<string, RecordValue>();
  for (const file of cargoManifestFiles) {
    try {
      const text = await readInput(root, file, fileSource);
      if (text === undefined) continue;
      const manifest = asRecord(
        parseToml(text, { unsafeKeyBehaviour: 'throw' })
      );
      if (!manifest) throw new Error('cargo-manifest-not-object');
      cargoManifests.set(file, manifest);
    } catch {
      warnings.push(`cargo-manifest-invalid:${file}`);
    }
  }
  const rootCargoManifest = cargoManifests.get('Cargo.toml');
  const cargoWorkspace = asRecord(rootCargoManifest?.workspace);
  const cargoWorkspaceDependencies =
    asRecord(cargoWorkspace?.dependencies) ?? {};
  const cargoMemberPatterns = cargoWorkspacePatterns(
    cargoWorkspace?.members,
    'members',
    warnings
  );
  const cargoExcludedPatterns = cargoWorkspacePatterns(
    cargoWorkspace?.exclude,
    'exclude',
    warnings
  );
  const cargoPatternWork = { used: 0, exceeded: false };
  const cargoWorkspaceVersion = asRecord(cargoWorkspace?.package)?.version;
  const cargoWorkspacePackages: CargoWorkspacePackage[] = [];
  let cargoDeclarationWork = 0;
  let cargoDeclarationWarningAdded = false;
  const cargoWorkspaceLockCandidates = new Map<string, LockedPackage[]>();
  for (const item of output) {
    if (
      item.ecosystem !== 'crates.io' ||
      item.source !== 'Cargo.lock:path-or-workspace-unverified'
    )
      continue;
    const key = JSON.stringify([item.name, item.version.replace(/^v/u, '')]);
    const candidates = cargoWorkspaceLockCandidates.get(key) ?? [];
    candidates.push(item);
    cargoWorkspaceLockCandidates.set(key, candidates);
  }
  for (const [file, manifest] of cargoManifests) {
    const module =
      path.posix.dirname(file) === '.' ? '' : path.posix.dirname(file);
    const packageRecord = asRecord(manifest.package);
    if (!packageRecord) {
      if (file === 'Cargo.toml' && cargoWorkspace) continue;
      if (file !== 'Cargo.toml')
        warnings.push(`cargo-workspace-package-unavailable:${file}`);
      continue;
    }
    const isRoot = file === 'Cargo.toml';
    const included = isRoot
      ? true
      : cargoMemberPatterns.some((pattern) =>
          cargoPatternMatches(pattern, module, cargoPatternWork)
        ) &&
        !cargoExcludedPatterns.some((pattern) =>
          cargoPatternMatches(pattern, module, cargoPatternWork)
        );
    if (cargoPatternWork.exceeded) break;
    if (!included) continue;
    const name =
      typeof packageRecord.name === 'string' ? packageRecord.name : undefined;
    const rawVersion = packageRecord.version;
    const version =
      typeof rawVersion === 'string'
        ? rawVersion
        : asRecord(rawVersion)?.workspace === true &&
            typeof cargoWorkspaceVersion === 'string'
          ? cargoWorkspaceVersion
          : undefined;
    if (
      !name ||
      !validCargoPackageName(name) ||
      !exact(version) ||
      semver.valid(version) === null
    ) {
      warnings.push(`cargo-workspace-identity-unresolved:${file}`);
      continue;
    }
    const declarations = cargoDependencyDeclarations(
      manifest,
      module,
      cargoWorkspaceDependencies,
      warnings,
      file
    );
    const locked =
      cargoWorkspaceLockCandidates.get(
        JSON.stringify([name, version.replace(/^v/u, '')])
      ) ?? [];
    if (locked.length !== 1) {
      warnings.push(`cargo-workspace-package-lock-identity-unresolved:${file}`);
      continue;
    }
    const workspaceItem = locked[0];
    if (!workspaceItem) continue;
    workspaceItem.source = 'Cargo.lock:workspace';
    workspaceItem.resolutionConfidence = 'workspace';
    workspaceItem.module = module || 'root';
    workspaceItem.installPath = `Cargo.lock:workspace:${module || 'root'}:${name}@${version}`;
    workspaceItem.declaredFeatures = Object.keys(
      asRecord(manifest.features) ?? {}
    ).sort();
    const declarationsByName = new Map<string, CargoDependencyDeclaration[]>();
    for (const declaration of declarations) {
      const current = declarationsByName.get(declaration.name) ?? [];
      current.push(declaration);
      declarationsByName.set(declaration.name, current);
    }
    const lockedDependencies = workspaceItem.dependencies ?? [];
    let workspaceDeclarationWork = 0;
    for (const dependency of lockedDependencies) {
      workspaceDeclarationWork +=
        declarationsByName.get(dependency.name)?.length ?? 0;
      if (
        workspaceDeclarationWork + cargoDeclarationWork >
        maximumCargoDeclarationWork
      )
        break;
    }
    if (
      workspaceDeclarationWork + cargoDeclarationWork >
      maximumCargoDeclarationWork
    ) {
      if (!cargoDeclarationWarningAdded) {
        warnings.push('cargo-workspace-declaration-work-budget-exceeded');
        cargoDeclarationWarningAdded = true;
      }
    } else {
      cargoDeclarationWork += workspaceDeclarationWork;
      workspaceItem.dependencies = lockedDependencies.flatMap((dependency) => {
        const declaredContexts = declarationsByName.get(dependency.name) ?? [];
        const requirementContexts = declaredContexts.filter((context) =>
          cargoRequirementMatches(dependency.requirement, context.requirement)
        );
        const contexts = requirementContexts.filter(
          (context) =>
            cargoTargetConditionMatches(context.target, cargoTarget) !== false
        );
        if (requirementContexts.length > 0 && contexts.length === 0) return [];
        if (!contexts.length) {
          if (declaredContexts.length > 0)
            warnings.push(
              `cargo-workspace-dependency-version-unmatched:${file}:${dependency.name}`
            );
          return [dependency];
        }
        return contexts.map((context) => ({
          ...dependency,
          section: context.section,
          ...(context.module !== undefined ? { module: context.module } : {}),
          ...(context.target ? { target: context.target } : {}),
          ...(context.requestedFeatures
            ? { requestedFeatures: context.requestedFeatures }
            : {}),
          ...(context.alias !== context.name ? { alias: context.alias } : {})
        }));
      });
    }
    cargoWorkspacePackages.push({
      name,
      version,
      module,
      file,
      declarations,
      manifest,
      workspaceItem
    });
  }
  const cargoFeatureResolution = resolveCargoWorkspaceFeatures(
    cargoWorkspacePackages,
    cargoTarget,
    warnings
  );
  if (
    cargoTarget &&
    cargoWorkspacePackages.length === 0 &&
    output.some((item) => item.ecosystem === 'crates.io')
  )
    warnings.push('cargo-target-workspace-context-unavailable');
  if (
    output.some(
      (item) =>
        item.ecosystem === 'crates.io' &&
        item.source === 'Cargo.lock:registry:crates.io'
    )
  )
    warnings.push('cargo-registry-feature-resolution-unverified');
  for (const member of cargoWorkspacePackages) {
    const module = member.module || 'root';
    const activeFeatures = cargoFeatureResolution.activeFeatures.get(module);
    if (activeFeatures) member.workspaceItem.activeFeatures = activeFeatures;
    member.workspaceItem.dependencies = (
      member.workspaceItem.dependencies ?? []
    ).filter((dependency) => {
      if (cargoTargetConditionMatches(dependency.target, cargoTarget) === false)
        return false;
      if (dependency.section !== 'optionalDependency') return true;
      // When feature propagation was incomplete, Cargo may have enabled an
      // optional edge that this static analysis did not resolve. Preserve
      // captured lockfile candidates (with incomplete coverage warnings)
      // rather than silently deleting potentially vulnerable dependencies.
      if (cargoFeatureResolution.unresolvedModules.has(module)) return true;
      return (
        cargoFeatureResolution.enabledDependencies
          .get(module)
          ?.has(dependency.alias ?? dependency.name) === true
      );
    });
  }
  if (cargoTarget) {
    for (const item of output) {
      if (item.ecosystem !== 'crates.io') continue;
      item.resolutionTarget = cargoTarget.triple;
      item.installPath = `${item.installPath ?? `Cargo.lock:${item.name}@${item.version}`}#target=${cargoTarget.triple}`;
    }
  }
  if (cargoPatternWork.exceeded)
    warnings.push('cargo-workspace-pattern-work-budget-exceeded');
  if (
    cargoWorkspace &&
    cargoMemberPatterns.length > 0 &&
    cargoWorkspacePackages.length === 0
  )
    warnings.push('cargo-workspace-graph-incomplete');
  for (const pattern of cargoMemberPatterns) {
    if (
      !cargoManifestFiles.some((file) => {
        const module =
          path.posix.dirname(file) === '.' ? '' : path.posix.dirname(file);
        return (
          Boolean(module) &&
          cargoPatternMatches(pattern, module, cargoPatternWork) &&
          !cargoExcludedPatterns.some((excluded) =>
            cargoPatternMatches(excluded, module, cargoPatternWork)
          )
        );
      })
    )
      warnings.push('cargo-workspace-member-pattern-unmatched');
  }
  if (
    cargoPatternWork.exceeded &&
    !warnings.includes('cargo-workspace-pattern-work-budget-exceeded')
  )
    warnings.push('cargo-workspace-pattern-work-budget-exceeded');
  for (const item of output) {
    if (
      item.ecosystem === 'crates.io' &&
      item.source === 'Cargo.lock:path-or-workspace-unverified'
    ) {
      warnings.push('cargo-path-or-workspace-provenance-unverified');
      warnings.push(`cargo-package-provenance-unknown:${item.name}`);
    }
  }

  if (composerPathPatterns.length > 0) {
    const manifests = await composerManifestPaths(root, fileSource, warnings);
    const lockedComposerNames = new Set(
      output
        .filter((item) => item.ecosystem === 'Packagist')
        .map((item) => item.name)
    );
    for (const file of manifests) {
      if (file === 'composer.json') continue;
      const directory = path.posix.dirname(file);
      if (
        !composerPathPatterns.some((pattern) =>
          composerPathMatches(pattern, directory)
        )
      )
        continue;
      composerWorkspaceFiles.add(file);
      try {
        const text = await readInput(root, file, fileSource);
        if (text === undefined) {
          warnings.push(`composer-workspace-manifest-unavailable:${file}`);
          continue;
        }
        const workspace = composerWorkspacePackage(text, file, warnings);
        if (workspace) {
          if (!lockedComposerNames.has(workspace.name)) {
            output.push(workspace);
            lockedComposerNames.add(workspace.name);
          }
        }
      } catch {
        warnings.push(`composer-workspace-manifest-unavailable:${file}`);
      }
    }
  }

  const requirementPattern =
    /^(?:requirements|constraints)(?:-[^/]+)?\.(?:txt|in)$/u;
  const requirementFiles = (
    fileSource
      ? fileSource.files.filter((file) =>
          requirementPattern.test(path.posix.basename(file))
        )
      : rootDirectoryFiles.filter((file) =>
          requirementPattern.test(path.posix.basename(file))
        )
  ).sort();
  if (requirementFiles.length > maximumPythonRequirementFiles)
    warnings.push('python-requirements-file-budget-exceeded');
  const installRequirementFiles = requirementFiles.filter(
    (file) => !/^constraints(?:-|\.)/iu.test(path.posix.basename(file))
  );
  let pipCompileLockAvailable = installRequirementFiles.length > 0;
  const seenPythonRequirementInstances = new Set<string>();
  for (const file of requirementFiles.slice(0, maximumPythonRequirementFiles)) {
    try {
      const inputs = await collectPythonRequirementInputs(
        root,
        file,
        fileSource,
        warnings
      );
      const sourceKnown = inputs.every((input) =>
        pythonRequirementsSourceKnown(input.text)
      );
      for (const input of inputs) {
        const parsed = pipRequirementsPackages(
          input.file,
          input.text,
          warnings,
          sourceKnown
        );
        if (input.mode === 'constraints') {
          warnings.push(
            `python-constraints-not-installed-identities:${input.file}`
          );
          continue;
        }
        for (const item of parsed.packages) {
          const identityKey = [
            item.ecosystem,
            item.source,
            item.installPath,
            item.resolutionContext ?? ''
          ].join('\0');
          if (seenPythonRequirementInstances.has(identityKey)) continue;
          seenPythonRequirementInstances.add(identityKey);
          output.push(item);
        }
        pipCompileLockAvailable &&= parsed.lockComplete;
        if (parsed.packages.length === 0)
          warnings.push(`python-requirements-empty:${input.file}`);
      }
    } catch {
      pipCompileLockAvailable = false;
      warnings.push(`invalid-or-unreadable-lockfile:${file}`);
    }
  }
  if (pipCompileLockAvailable) loadedLockfiles.add('pip-compile-requirements');

  const goWork = await readInput(root, 'go.work', fileSource).catch(() => {
    warnings.push('invalid-or-unreadable-lockfile:go.work');
    return undefined;
  });
  const goWorkspaceReplacements: GoReplacement[] = [];
  const goWorkspaceDirectiveWarnings: string[] = [];
  if (goWork !== undefined && /^\s*replace\b/mu.test(goWork)) {
    // A go.work replacement overrides each member's module replacement.
    parseGoMod(
      goWork,
      'go.work',
      goWorkspaceDirectiveWarnings,
      goWorkspaceReplacements
    );
  }
  const goModulePaths = new Set(['go.mod']);
  if (goWork !== undefined) {
    for (const directory of parseGoWorkspace(goWork, warnings)) {
      const normalized = path.posix.normalize(directory.replace(/^"|"$/gu, ''));
      if (
        !directory ||
        directory.includes('\\') ||
        path.posix.isAbsolute(normalized) ||
        normalized === '..' ||
        normalized.startsWith('../')
      ) {
        warnings.push('go-workspace-path-outside-project');
        continue;
      }
      goModulePaths.add(normalized === '.' ? 'go.mod' : `${normalized}/go.mod`);
    }
  }
  const goModules: Array<{ path: string; text: string }> = [];
  for (const modulePath of goModulePaths) {
    try {
      const text = await readInput(root, modulePath, fileSource);
      if (text !== undefined) goModules.push({ path: modulePath, text });
      else if (modulePath !== 'go.mod')
        warnings.push(`go-workspace-module-unavailable:${modulePath}`);
    } catch {
      warnings.push(`invalid-or-unreadable-lockfile:${modulePath}`);
    }
  }
  const goVendorText = await readInput(
    root,
    'vendor/modules.txt',
    fileSource
  ).catch(() => {
    warnings.push('invalid-or-unreadable-lockfile:vendor/modules.txt');
    return undefined;
  });
  const goVendorChecksums = new Map<string, string>();
  const conflictingGoVendorChecksums = new Set<string>();
  if (goVendorText !== undefined) {
    const sumPaths = new Set(
      goModules.map((module) => {
        const directory = path.posix.dirname(module.path);
        return directory === '.' ? 'go.sum' : `${directory}/go.sum`;
      })
    );
    if (goWork !== undefined) sumPaths.add('go.work.sum');
    for (const sumPath of sumPaths) {
      const sumText = await readInput(root, sumPath, fileSource).catch(() => {
        warnings.push(`invalid-or-unreadable-lockfile:${sumPath}`);
        return undefined;
      });
      if (sumText === undefined) continue;
      for (const [key, checksum] of goSumChecksums(sumText, warnings)) {
        if (conflictingGoVendorChecksums.has(key)) continue;
        const previous = goVendorChecksums.get(key);
        if (previous !== undefined && previous !== checksum) {
          goVendorChecksums.delete(key);
          conflictingGoVendorChecksums.add(key);
          warnings.push('go-checksum-conflict');
          continue;
        }
        goVendorChecksums.set(key, checksum);
      }
    }
  }
  let goVendorPackages: LockedPackage[] = [];
  let goToolGraphApplied = false;
  if (
    goModules.length > 0 &&
    goVendorText === undefined &&
    options.allowGoToolExecution === true &&
    options.offline !== true
  ) {
    try {
      const captured = await captureGoMvsGraph(root, fileSource, {
        signal: options.signal,
        runner: options.goCommandRunner
      });
      const graph = resolveGoToolGraph(captured);
      for (const item of graph.packages) output.push(item);
      goMvsEdges = graph.edges;
      for (const warning of graph.warnings) warnings.push(warning);
      goToolGraphApplied = true;
    } catch {
      // Do not expose subprocess stderr: it can include repository metadata.
      warnings.push('go-tool-module-graph-unavailable');
    }
  } else if (
    goModules.length > 0 &&
    goVendorText === undefined &&
    options.allowGoToolExecution === true &&
    options.offline === true
  ) {
    warnings.push('go-tool-execution-disabled-in-offline-mode');
  }
  if (
    goWork !== undefined &&
    goWorkspaceReplacements.length > 0 &&
    !goToolGraphApplied
  )
    warnings.push('go-work-replace-resolution-incomplete');
  if (!goToolGraphApplied)
    for (const warning of goWorkspaceDirectiveWarnings) warnings.push(warning);
  if (goVendorText !== undefined) {
    const vendorPackages = fromGoVendorModules(goVendorText, warnings);
    for (const item of vendorPackages) {
      if (item.resolutionConfidence === 'unknown') continue;
      const checksum = goVendorChecksums.get(
        `${item.name}@${item.version.replace(/^v/u, '')}`
      );
      if (checksum) {
        item.integrity = checksum;
        item.artifactIntegrityStatus = 'declared-not-verified';
      } else {
        warnings.push(`go-checksum-unavailable:${item.name}@${item.version}`);
      }
    }
    goVendorPackages = vendorPackages;
    if (goTarget) {
      for (const item of vendorPackages) {
        item.resolutionTarget = goTarget.id;
        item.installPath = `${item.installPath ?? `go:vendor:${item.name}@${item.version}`}#target=${goTarget.id}`;
      }
    }
    markGoReplacedPackages(
      vendorPackages,
      goWorkspaceReplacements,
      warnings,
      'go.work'
    );
    for (const item of vendorPackages) output.push(item);
    addGoVendorImportGraph(
      vendorPackages,
      fileSource,
      warnings,
      goTarget,
      goVendorText
    );
    warnings.push('go-vendor-content-integrity-unverified');
  }
  if (goWork === undefined && goModules.length === 0) {
    const goSumOnly = await readInput(root, 'go.sum', fileSource).catch(() => {
      warnings.push('invalid-or-unreadable-lockfile:go.sum');
      return undefined;
    });
    if (goSumOnly !== undefined)
      warnings.push('go.sum-without-go.mod-is-not-an-installed-graph');
  }
  if (goVendorText !== undefined) {
    const declarations: LockedPackage[] = [];
    const moduleReplacements: GoReplacement[] = [];
    const excludedGoVersions = new Set<string>();
    for (const module of goModules) {
      // Vendor mode already provides an exact selected module list. Parse
      // declarations only to reconcile it; do not turn the lower-bound
      // requirements into additional installed identities.
      const declarationWarnings: string[] = [];
      for (const declaration of parseGoMod(
        module.text,
        module.path,
        declarationWarnings,
        moduleReplacements
      ))
        declarations.push(declaration);
      for (const exclusion of parseGoExcludedVersions(module.text, warnings))
        excludedGoVersions.add(exclusion);
      for (const warning of declarationWarnings) {
        // The vendor graph supplies a selected module graph, so these
        // directives do not make version selection unknown by themselves.
        // Replacements are separately applied below and remain unverified.
        if (
          !warning.startsWith('go-exclude-resolution-incomplete:') &&
          !warning.startsWith('go-retract-resolution-incomplete:') &&
          !warning.startsWith('go-replace-resolution-incomplete:')
        )
          warnings.push(warning);
      }
    }
    markGoReplacedPackages(
      goVendorPackages,
      [...goWorkspaceReplacements, ...moduleReplacements],
      warnings,
      goWorkspaceReplacements.length > 0 ? 'go.work' : 'go.mod'
    );
    reconcileGoVendorRequirements(
      goVendorPackages,
      declarations,
      excludedGoVersions,
      warnings
    );
  }
  for (const module of goModules) {
    if (goVendorText !== undefined) {
      continue;
    }
    if (goToolGraphApplied) continue;
    const directory = path.posix.dirname(module.path);
    const sumPath = directory === '.' ? 'go.sum' : `${directory}/go.sum`;
    const goSum = await readInput(root, sumPath, fileSource).catch(() => {
      warnings.push(`invalid-or-unreadable-lockfile:${sumPath}`);
      return undefined;
    });
    const checksums =
      goSum === undefined ? new Map() : goSumChecksums(goSum, warnings);
    const replacements: GoReplacement[] = [...goWorkspaceReplacements];
    const goPackages = parseGoMod(
      module.text,
      module.path,
      warnings,
      replacements
    );
    warnings.push(`go-module-graph-not-resolved:${module.path}`);
    for (const item of goPackages) {
      if (item.resolutionConfidence !== 'unknown') {
        item.source = `${module.path}:mvs-unresolved`;
        item.resolutionConfidence = 'unknown';
      }
      const checksum = checksums.get(
        `${item.name}@${item.version.replace(/^v/u, '')}`
      );
      if (checksum) item.integrity = checksum;
      else
        warnings.push(`go-checksum-unavailable:${item.name}@${item.version}`);
    }
    for (const item of goPackages) output.push(item);
    if (goPackages.length === 0)
      warnings.push(`go.mod-has-no-exact-requirements:${module.path}`);
  }

  let gradleLockAvailable = false;
  const gradleLockPackages: LockedPackage[] = [];
  let gradleLockBytes = 0;
  const gradleWorkspace = await gradleWorkspaceFiles(
    root,
    fileSource,
    warnings
  );
  for (const gradleLockPath of gradleWorkspace.lockfiles) {
    try {
      const gradleText = await readInput(root, gradleLockPath, fileSource);
      if (gradleText === undefined) continue;
      const fileBytes = Buffer.byteLength(gradleText, 'utf8');
      if (fileBytes > maximumGradleLockfileBytes) {
        warnings.push(`gradle-lockfile-byte-budget-exceeded:${gradleLockPath}`);
        continue;
      }
      if (gradleLockBytes + fileBytes > maximumGradleLockBytes) {
        warnings.push('gradle-lockfiles-total-byte-budget-exceeded');
        break;
      }
      gradleLockBytes += fileBytes;
      gradleLockAvailable = true;
      loadedLockfiles.add(gradleLockPath);
      const packages = fromGradleLock(gradleText, gradleLockPath, warnings);
      for (const item of packages) gradleLockPackages.push(item);
      if (packages.length === 0)
        warnings.push(`no-exact-package-records:${gradleLockPath}`);
    } catch {
      warnings.push(`invalid-or-unreadable-lockfile:${gradleLockPath}`);
    }
  }
  let mavenTreeAvailable = false;
  let gradleGraphAvailable = false;
  try {
    const gradleExport = await readInput(
      root,
      'gradle-dependencies.json',
      fileSource
    );
    if (gradleExport !== undefined) {
      loadedLockfiles.add('gradle-dependencies.json');
      const document = JSON.parse(gradleExport) as unknown;
      const verified = await verifyJavaExportSource(
        document,
        'gradle-dependencies.json',
        root,
        fileSource,
        // Exact exported Gradle dependency graph identity also depends on
        // the selected lock graph. A changed nested gradle.lockfile without
        // a correspondingly refreshed source-proof hash invalidates export
        // provenance even when settings.gradle/build.gradle are unchanged.
        [
          ...new Set([
            ...gradleWorkspace.manifests,
            ...gradleWorkspace.lockfiles
          ])
        ].sort(),
        warnings,
        options.sourceRevision ?? fileSource?.sourceRevision,
        options.signal
      );
      const graph = fromJavaDependencyGraph(
        document,
        'Maven',
        'gradle-dependencies.json',
        warnings
      );
      gradleGraphAvailable = true;
      if (!verified)
        for (const item of graph) item.resolutionConfidence = 'unknown';
      for (const item of graph) output.push(item);
    }
  } catch {
    warnings.push('invalid-or-unreadable-lockfile:gradle-dependencies.json');
  }
  try {
    const mavenExport = await readInput(
      root,
      'maven-dependency-tree.json',
      fileSource
    );
    if (mavenExport !== undefined) {
      loadedLockfiles.add('maven-dependency-tree.json');
      const document = JSON.parse(mavenExport) as unknown;
      const mavenManifests = fileSource
        ? [...fileSource.files].filter(
            (file) =>
              /(?:^|\/)pom\.xml$/u.test(file) &&
              !file.split('/').some((part) => part === '.' || part === '..')
          )
        : (await readInput(root, 'pom.xml', fileSource)) !== undefined
          ? ['pom.xml']
          : [];
      const verified = await verifyJavaExportSource(
        document,
        'maven-dependency-tree.json',
        root,
        fileSource,
        mavenManifests,
        warnings,
        options.sourceRevision ?? fileSource?.sourceRevision,
        options.signal
      );
      const graph = fromJavaDependencyGraph(
        document,
        'Maven',
        'maven-dependency-tree.json',
        warnings
      );
      mavenTreeAvailable = true;
      if (!verified)
        for (const item of graph) item.resolutionConfidence = 'unknown';
      for (const item of graph) output.push(item);
    }
  } catch {
    warnings.push('invalid-or-unreadable-lockfile:maven-dependency-tree.json');
  }
  try {
    const mavenTree = await readInput(
      root,
      'maven-dependency-tree.txt',
      fileSource
    );
    if (mavenTree !== undefined && !mavenTreeAvailable) {
      loadedLockfiles.add('maven-dependency-tree.txt');
      mavenTreeAvailable = true;
      const graph = fromMavenDependencyTree(mavenTree, warnings);
      // A plain-text Maven tree contains resolved coordinates but cannot
      // bind them to the captured source revision, parent POM or BOM state.
      // Retain observed candidates for investigation, never promote them to
      // an authoritative exact graph merely because the version is literal.
      if (graph.length > 0) {
        warnings.push(
          'java-export-source-provenance-unverified:maven-dependency-tree.txt'
        );
        for (const item of graph) item.resolutionConfidence = 'unknown';
      }
      for (const item of graph) output.push(item);
      if (graph.length === 0)
        warnings.push('no-exact-package-records:maven-dependency-tree.txt');
    }
  } catch {
    warnings.push('invalid-or-unreadable-lockfile:maven-dependency-tree.txt');
  }
  if (!gradleGraphAvailable)
    for (const item of gradleLockPackages) output.push(item);
  if (gradleLockAvailable && !gradleGraphAvailable)
    warnings.push('gradle-graph-unavailable:gradle.lockfile-has-no-edges');
  const pom = await readInput(root, 'pom.xml', fileSource).catch(() => {
    warnings.push('invalid-or-unreadable-manifest:pom.xml');
    return undefined;
  });
  if (pom !== undefined && !mavenTreeAvailable)
    warnings.push('maven-resolved-graph-unavailable:pom.xml');
  if (
    gradleWorkspace.manifests.length > 0 &&
    !gradleGraphAvailable &&
    !gradleLockAvailable
  )
    warnings.push('gradle-resolved-graph-unavailable');
  const projectFiles = fileSource
    ? [...fileSource.files]
    : [...rootDirectoryFiles, ...gradleWorkspace.manifests];
  const projectFileSet = new Set(projectFiles);
  const hasRoot = (name: string): boolean => projectFileSet.has(name);
  const hasPythonManifest =
    hasRoot('pyproject.toml') ||
    hasRoot('Pipfile') ||
    projectFiles.some((file) =>
      /^(?:requirements|constraints)(?:-[^/]+)?\.(?:txt|in)$/u.test(
        path.posix.basename(file)
      )
    );
  if (
    hasPythonManifest &&
    ![
      'Pipfile.lock',
      'poetry.lock',
      'uv.lock',
      'pip-compile-requirements'
    ].some((file) => loadedLockfiles.has(file))
  )
    warnings.push('python-resolved-lock-graph-unavailable');
  if (hasRoot('Cargo.toml') && !loadedLockfiles.has('Cargo.lock'))
    warnings.push('cargo-lockfile-unavailable');
  if (
    composerManifestText !== undefined &&
    !loadedLockfiles.has('composer.lock')
  )
    warnings.push('composer-lockfile-unavailable');
  if (
    (hasRoot('pom.xml') ||
      projectFiles.some((file) =>
        /^pom\.xml$/u.test(path.posix.basename(file))
      )) &&
    !mavenTreeAvailable
  )
    warnings.push('maven-resolved-graph-unavailable');
  const cargoWorkspaceFiles = new Set(
    cargoWorkspacePackages.map((member) => member.file)
  );
  for (const file of projectFiles) {
    const basename = path.posix.basename(file);
    const nested = file.includes('/');
    if (!nested) continue;
    if (basename === 'pyproject.toml' && pythonWorkspaceFiles.has(file))
      continue;
    if (basename === 'composer.json' && composerWorkspaceFiles.has(file))
      continue;
    if (basename === 'Cargo.toml' && cargoWorkspaceFiles.has(file)) continue;
    if (
      /^(?:Cargo\.toml|composer\.json|pom\.xml|pyproject\.toml|Pipfile|(?:requirements|constraints)(?:-[^/]+)?\.(?:txt|in)|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?)$/u.test(
        basename
      )
    )
      warnings.push('ecosystem-workspace-graph-incomplete');
  }
  output = output.flatMap((item) => {
    if (item.ecosystem !== 'PyPI') return [item];
    let markers: string[] = [];
    let extras: string[] = [];
    let declaredHashes: string[] = [];
    try {
      const context = JSON.parse(item.resolutionContext ?? '{}') as {
        markers?: unknown;
        extras?: unknown;
        hashes?: unknown;
      };
      markers = Array.isArray(context.markers)
        ? context.markers.filter(
            (value): value is string => typeof value === 'string'
          )
        : typeof context.markers === 'string'
          ? [context.markers]
          : [];
      extras = Array.isArray(context.extras)
        ? context.extras.filter(
            (value): value is string => typeof value === 'string'
          )
        : [];
      declaredHashes = Array.isArray(context.hashes)
        ? context.hashes.filter(
            (value): value is string => typeof value === 'string'
          )
        : [];
    } catch {
      item.resolutionConfidence = 'unknown';
      warnings.push(`python-lock-context-invalid:${item.name}`);
    }
    item.artifactIntegrityStatus =
      item.integrity || declaredHashes.length > 0
        ? 'declared-not-verified'
        : 'unavailable';
    if (pythonUnresolvedSourceNames.has(item.name)) {
      item.resolutionConfidence = 'unknown';
      warnings.push('python-root-source-unresolved');
    }
    if (!pythonTarget) {
      if (markers.length > 0) {
        item.resolutionConfidence = 'unknown';
        warnings.push('python-target-profile-required');
      }
      return [item];
    }
    const selectedPythonTarget = pythonTarget;
    const states = markers.map((marker) =>
      evaluatePythonMarkerExpression(
        marker,
        selectedPythonTarget,
        extras.length > 0 ? extras : ['']
      )
    );
    if (states.length > 0 && states.every((state) => state === false))
      return [];
    if (states.some((state) => state === undefined)) {
      item.resolutionConfidence = 'unknown';
      warnings.push(`python-lock-marker-unknown:${item.name}`);
    }
    return [
      {
        ...item,
        resolutionTarget: selectedPythonTarget.id,
        installPath: `${item.installPath ?? `${item.ecosystem}:${item.name}@${item.version}`}#target=${selectedPythonTarget.id}`
      }
    ];
  });
  const unique = new Map<string, DependencyIdentity>();
  const lockRecordById = new Map<
    string,
    { record: LockedPackage; dependencyFingerprint: string }
  >();
  const dependencyFingerprint = (record: LockedPackage): string =>
    (record.dependencies ?? [])
      .map((edge) =>
        JSON.stringify({
          name: edge.name,
          requirement: edge.requirement,
          section: edge.section,
          module: edge.module,
          marker: edge.marker,
          extras: edge.extras ? [...edge.extras].sort() : undefined,
          alias: edge.alias,
          target: edge.target,
          cargoLockSource: edge.cargoLockSource,
          requestedFeatures: edge.requestedFeatures
            ? [...edge.requestedFeatures].sort()
            : undefined
        })
      )
      .sort()
      .join('\0');
  for (const item of output) {
    if (item.source === 'composer.lock:path-unverified')
      warnings.push(`composer-path-source-unverified:${item.name}`);
    if (
      item.ecosystem === 'Packagist' &&
      item.source === 'composer.lock' &&
      item.resolutionConfidence === 'unknown' &&
      semver.valid(item.version) === null
    )
      warnings.push(`composer-branch-version-unverified:${item.name}`);
    const dependency = identity(item);
    const priorRecord = lockRecordById.get(dependency.id);
    if (priorRecord) {
      const currentFingerprint = dependencyFingerprint(item);
      if (
        priorRecord.record.integrity !== item.integrity ||
        priorRecord.dependencyFingerprint !== currentFingerprint ||
        (priorRecord.record.resolutionConfidence ?? 'lockfile') !==
          (item.resolutionConfidence ?? 'lockfile') ||
        priorRecord.record.resolutionContext !== item.resolutionContext ||
        priorRecord.record.resolutionTarget !== item.resolutionTarget ||
        priorRecord.record.cargoLockSource !== item.cargoLockSource ||
        JSON.stringify(
          [...(priorRecord.record.composerAliasVersions ?? [])].sort()
        ) !== JSON.stringify([...(item.composerAliasVersions ?? [])].sort()) ||
        JSON.stringify([...(priorRecord.record.licenses ?? [])].sort()) !==
          JSON.stringify([...(item.licenses ?? [])].sort()) ||
        priorRecord.record.artifactIntegrityStatus !==
          item.artifactIntegrityStatus
      ) {
        warnings.push(
          `ecosystem-lock-identity-conflict:${item.ecosystem}:${item.name}`
        );
        const priorIdentity = unique.get(dependency.id);
        if (priorIdentity) {
          priorIdentity.resolutionConfidence = 'unknown';
          delete priorIdentity.integrity;
        }
        priorRecord.record.resolutionConfidence = 'unknown';
        delete priorRecord.record.integrity;
      }
      continue;
    }
    lockRecordById.set(dependency.id, {
      record: item,
      dependencyFingerprint: dependencyFingerprint(item)
    });
    unique.set(dependency.id, dependency);
  }
  const packages = [...unique.values()].sort((a, b) =>
    a.id.localeCompare(b.id)
  );
  const composerAliasVersionsById = new Map<string, string[]>();
  for (const [id, { record }] of lockRecordById)
    if (record.composerAliasVersions?.length)
      composerAliasVersionsById.set(id, record.composerAliasVersions);
  const byName = new Map<string, DependencyIdentity[]>();
  for (const dependency of packages) {
    const key = `${dependency.ecosystem}\0${dependency.name}`;
    const values = byName.get(key) ?? [];
    values.push(dependency);
    byName.set(key, values);
  }
  const contextByDependency = new WeakMap<
    DependencyIdentity,
    { markers?: Set<string>; extras: Set<string> }
  >();
  const resolutionByName = new Map<
    string,
    {
      candidates: DependencyIdentity[];
      hasMarkerContexts: boolean;
      byMarker: Map<string, DependencyIdentity[]>;
    }
  >();
  for (const [key, candidates] of byName) {
    const index = {
      candidates,
      hasMarkerContexts: false,
      byMarker: new Map<string, DependencyIdentity[]>()
    };
    for (const candidate of candidates) {
      let context: { markers?: Set<string>; extras: Set<string> } = {
        extras: new Set()
      };
      try {
        const parsed = JSON.parse(candidate.resolutionContext ?? '{}') as {
          markers?: unknown;
          extras?: unknown;
        };
        const markers = Array.isArray(parsed.markers)
          ? parsed.markers.filter(
              (value): value is string => typeof value === 'string'
            )
          : typeof parsed.markers === 'string'
            ? [parsed.markers]
            : undefined;
        const extras = Array.isArray(parsed.extras)
          ? parsed.extras.filter(
              (value): value is string => typeof value === 'string'
            )
          : [];
        context = {
          ...(markers ? { markers: new Set(markers) } : {}),
          extras: new Set(extras)
        };
      } catch {
        // Malformed contexts remain unavailable for targeted resolution.
      }
      contextByDependency.set(candidate, context);
      if (context.markers) {
        index.hasMarkerContexts = true;
        for (const marker of context.markers) {
          const matches = index.byMarker.get(marker) ?? [];
          matches.push(candidate);
          index.byMarker.set(marker, matches);
        }
      }
    }
    resolutionByName.set(key, index);
  }
  const pythonPackagesByWorkspaceName = new Map<string, DependencyIdentity[]>();
  for (const item of packages) {
    if (
      item.ecosystem !== 'PyPI' ||
      !item.workspace ||
      item.resolutionConfidence !== 'workspace'
    )
      continue;
    const key = JSON.stringify([item.workspace, item.name]);
    const matches = pythonPackagesByWorkspaceName.get(key) ?? [];
    matches.push(item);
    pythonPackagesByWorkspaceName.set(key, matches);
  }
  const pythonWorkspacePackages = new Map<string, DependencyIdentity>();
  for (const [module, name] of pythonWorkspaceProjects) {
    const matches =
      pythonPackagesByWorkspaceName.get(JSON.stringify([module, name])) ?? [];
    if (matches.length !== 1) {
      warnings.push(`python-workspace-package-unresolved:${module}`);
      continue;
    }
    const workspacePackage = matches[0];
    if (workspacePackage) pythonWorkspacePackages.set(module, workspacePackage);
  }
  const edges: DependencyEdge[] = [...goMvsEdges];
  let ecosystemResolutionWork = 0;
  let ecosystemResolutionWorkExceeded = false;
  const filterCandidates = <T>(
    candidates: readonly T[],
    predicate: (candidate: T) => boolean
  ): T[] => {
    const matches: T[] = [];
    for (const candidate of candidates) {
      if (ecosystemResolutionWork >= maximumEcosystemResolutionWork) {
        ecosystemResolutionWorkExceeded = true;
        break;
      }
      ecosystemResolutionWork += 1;
      if (predicate(candidate)) matches.push(candidate);
    }
    return matches;
  };
  const resolveTarget = (
    ecosystem: DependencyIdentity['ecosystem'],
    name: string,
    requirement: string,
    module?: string,
    marker?: string,
    extras?: readonly string[],
    resolutionTarget?: string,
    cargoLockSource?: string
  ): DependencyIdentity | undefined => {
    const index = resolutionByName.get(`${ecosystem}\0${name}`);
    let candidates = index?.candidates ?? [];
    if (ecosystem === 'PyPI') {
      candidates = candidates.filter(
        (candidate) => candidate.resolutionConfidence !== 'unknown'
      );
      if (resolutionTarget)
        candidates = candidates.filter(
          (candidate) =>
            candidate.resolutionTarget === resolutionTarget &&
            candidate.resolutionConfidence !== 'unknown'
        );
      else if (index?.hasMarkerContexts) return undefined;
    }
    if (ecosystem === 'Packagist') {
      const matches = filterCandidates(
        candidates,
        (candidate) =>
          composerRequirementMatches(candidate.version, requirement) ||
          (composerAliasVersionsById.get(candidate.id) ?? []).some((alias) =>
            composerRequirementMatches(alias, requirement)
          )
      );
      if (ecosystemResolutionWorkExceeded) return undefined;
      return matches.length === 1 ? matches[0] : undefined;
    }
    let markerCandidates: DependencyIdentity[] = [];
    if (marker && !resolutionTarget) {
      markerCandidates = index?.byMarker.get(marker) ?? [];
      if (index?.hasMarkerContexts && markerCandidates.length === 0)
        return undefined;
    }
    let resolutionCandidates =
      markerCandidates.length > 0 ? markerCandidates : candidates;
    if (extras?.length) {
      const withExtraContexts = filterCandidates(
        resolutionCandidates,
        (candidate) => {
          const contextExtras = contextByDependency.get(candidate)?.extras;
          return (
            Boolean(contextExtras?.size) &&
            extras.every((extra) => contextExtras?.has(extra))
          );
        }
      );
      if (ecosystemResolutionWorkExceeded) return undefined;
      if (withExtraContexts.length > 0)
        resolutionCandidates = withExtraContexts;
    }
    if (ecosystem === 'crates.io') {
      const cargoMatches = filterCandidates(
        resolutionCandidates,
        (candidate) => {
          if (
            cargoLockSource !== undefined &&
            lockRecordById.get(candidate.id)?.record.cargoLockSource !==
              cargoLockSource
          )
            return false;
          return cargoRequirementMatches(candidate.version, requirement);
        }
      );
      if (ecosystemResolutionWorkExceeded) return undefined;
      const moduleMatches = module
        ? filterCandidates(
            cargoMatches,
            (candidate) => candidate.workspace === module
          )
        : [];
      if (ecosystemResolutionWorkExceeded) return undefined;
      const matches = moduleMatches.length > 0 ? moduleMatches : cargoMatches;
      return matches.length === 1 ? matches[0] : undefined;
    }
    if (ecosystem === 'PyPI') {
      const matches = filterCandidates(resolutionCandidates, (candidate) =>
        pythonRequirementMatches(candidate.version, requirement)
      );
      if (ecosystemResolutionWorkExceeded) return undefined;
      return matches.length === 1 ? matches[0] : undefined;
    }
    const exactVersion = requirement
      .replace(/^(?:===|==)/u, '')
      .replace(/^v/u, '');
    const allExact = filterCandidates(
      resolutionCandidates,
      (candidate) => candidate.version.replace(/^v/u, '') === exactVersion
    );
    if (ecosystemResolutionWorkExceeded) return undefined;
    const moduleExact = module
      ? filterCandidates(
          allExact,
          (candidate) => candidate.workspace === module
        )
      : [];
    if (ecosystemResolutionWorkExceeded) return undefined;
    const exact = moduleExact.length > 0 ? moduleExact : allExact;
    if (exact.length === 1) return exact[0];
    if (exact.length > 1) return undefined;
    return resolutionCandidates.length === 1
      ? resolutionCandidates[0]
      : undefined;
  };
  resolution: for (const item of output) {
    const parent = identity(item);
    for (const dependency of item.dependencies ?? []) {
      if (item.ecosystem === 'PyPI' && dependency.marker) {
        if (!pythonTarget) {
          warnings.push('python-target-profile-required');
          continue;
        }
        let parentExtras: string[] = [];
        try {
          const context = JSON.parse(item.resolutionContext ?? '{}') as {
            extras?: unknown;
          };
          parentExtras = Array.isArray(context.extras)
            ? context.extras.filter(
                (extra): extra is string => typeof extra === 'string'
              )
            : [];
        } catch {
          warnings.push(`python-lock-context-invalid:${item.name}`);
          continue;
        }
        const markerState = evaluatePythonMarkerExpression(
          dependency.marker,
          pythonTarget,
          parentExtras.length > 0 ? parentExtras : ['']
        );
        if (markerState === false) continue;
        if (markerState === undefined) {
          warnings.push(`python-dependency-marker-unknown:${dependency.name}`);
          continue;
        }
      }
      const target = resolveTarget(
        item.ecosystem,
        dependency.name,
        dependency.requirement,
        dependency.module,
        dependency.marker,
        dependency.extras,
        item.resolutionTarget,
        dependency.cargoLockSource
      );
      if (!target) {
        if (ecosystemResolutionWorkExceeded) {
          warnings.push('ecosystem-resolution-work-budget-exceeded');
          break resolution;
        }
        warnings.push(
          `unresolved-${item.ecosystem}-dependency:${dependency.name}:${item.name}`
        );
        continue;
      }
      edges.push({
        from: parent.id,
        to: target.id,
        name: dependency.name,
        requirement: dependency.requirement,
        section: dependency.section,
        ...(dependency.marker ? { marker: dependency.marker } : {}),
        ...(dependency.extras ? { extras: dependency.extras } : {}),
        ...(dependency.requestedFeatures
          ? { requestedFeatures: dependency.requestedFeatures }
          : {}),
        ...(dependency.alias ? { alias: dependency.alias } : {}),
        ...(dependency.target ? { target: dependency.target } : {}),
        ...(item.resolutionTarget
          ? { resolutionTarget: item.resolutionTarget }
          : {})
      });
    }
  }
  for (const member of cargoWorkspacePackages) {
    const workspaceIdentity = resolveTarget(
      'crates.io',
      member.name,
      member.version,
      member.module || 'root'
    );
    if (!workspaceIdentity) {
      warnings.push(`cargo-workspace-member-unresolved:${member.file}`);
      continue;
    }
    if (member.module) {
      edges.push({
        from: 'root',
        to: workspaceIdentity.id,
        name: member.name,
        requirement: member.version,
        section: 'dependency'
      });
    }
    const lockedDependenciesByIdentity = new Map<
      string,
      NonNullable<LockedPackage['dependencies']>
    >();
    for (const dependency of member.workspaceItem.dependencies ?? []) {
      const key = JSON.stringify([
        dependency.name,
        dependency.alias ?? dependency.name,
        dependency.target ?? null
      ]);
      const matches = lockedDependenciesByIdentity.get(key) ?? [];
      matches.push(dependency);
      lockedDependenciesByIdentity.set(key, matches);
    }
    for (const declaration of member.declarations) {
      if (
        !cargoFeatureResolution.enabledDependencies
          .get(member.module || 'root')
          ?.has(declaration.alias) ||
        cargoTargetConditionMatches(declaration.target, cargoTarget) === false
      )
        continue;
      const lockSources = new Set(
        (
          lockedDependenciesByIdentity.get(
            JSON.stringify([
              declaration.name,
              declaration.alias,
              declaration.target ?? null
            ])
          ) ?? []
        )
          .filter((dependency) =>
            cargoRequirementMatches(
              dependency.requirement,
              declaration.requirement
            )
          )
          .map((dependency) => dependency.cargoLockSource)
          .filter((source): source is string => source !== undefined)
      );
      const cargoLockSource =
        lockSources.size === 1 ? [...lockSources][0] : undefined;
      const target = resolveTarget(
        'crates.io',
        declaration.name,
        declaration.requirement,
        declaration.module,
        undefined,
        undefined,
        member.workspaceItem.resolutionTarget,
        cargoLockSource
      );
      if (!target) {
        warnings.push(
          `unresolved-crates.io-root-dependency:${member.module || 'root'}:${declaration.name}`
        );
        continue;
      }
      target.direct = true;
      if (declaration.section === 'devDependency') target.development = true;
      edges.push({
        from: 'root',
        to: target.id,
        name: declaration.name,
        ...(declaration.alias !== declaration.name
          ? { alias: declaration.alias }
          : {}),
        requirement: declaration.requirement,
        section: declaration.section,
        ...(declaration.target ? { target: declaration.target } : {}),
        ...(declaration.requestedFeatures?.length
          ? { requestedFeatures: declaration.requestedFeatures }
          : {})
      });
    }
  }
  for (const dependency of packages.filter(
    (item) =>
      item.ecosystem === 'Maven' &&
      (item.source === 'maven-dependency-tree.txt' ||
        item.source === 'maven-dependency-tree.json' ||
        item.source === 'gradle-dependencies.json') &&
      item.direct
  ))
    edges.push({
      from: 'root',
      to: dependency.id,
      name: dependency.name,
      requirement: dependency.version,
      section: dependency.optional
        ? 'optionalDependency'
        : dependency.development
          ? 'devDependency'
          : 'dependency'
    });
  for (const [name, spec] of composerDirect) {
    const target = resolveTarget('Packagist', name, spec.requirement);
    if (!target) {
      warnings.push(`unresolved-Packagist-root-dependency:${name}`);
      continue;
    }
    target.direct = true;
    target.development = spec.section === 'devDependency';
    edges.push({
      from: 'root',
      to: target.id,
      name,
      requirement: spec.requirement,
      section: spec.section
    });
  }
  for (const dependency of packages.filter(
    (item) =>
      item.ecosystem === 'PyPI' && item.resolutionConfidence === 'declared-pin'
  ))
    edges.push({
      from: 'root',
      to: dependency.id,
      name: dependency.name,
      requirement: `==${dependency.version}`,
      section: dependency.development ? 'devDependency' : 'dependency',
      ...(dependency.resolutionTarget
        ? { resolutionTarget: dependency.resolutionTarget }
        : {})
    });
  for (const dependency of packages.filter(
    (item) =>
      item.ecosystem === 'PyPI' &&
      /^(?:requirements|constraints)(?:-[^/]+)?\.(?:txt|in):(?:pip-compile|exact-pin|source-unverified)(?::[a-f0-9]{16})?$/u.test(
        item.source
      )
  )) {
    let context: { markers?: unknown; extras?: unknown } = {};
    try {
      context = JSON.parse(
        dependency.resolutionContext ?? '{}'
      ) as typeof context;
    } catch {
      warnings.push(`python-requirement-context-invalid:${dependency.name}`);
    }
    const marker =
      typeof context.markers === 'string'
        ? context.markers
        : Array.isArray(context.markers) &&
            typeof context.markers[0] === 'string'
          ? context.markers[0]
          : undefined;
    const extras = Array.isArray(context.extras)
      ? context.extras.filter(
          (extra): extra is string => typeof extra === 'string'
        )
      : undefined;
    if (marker && !pythonTarget) {
      warnings.push('python-target-profile-required');
      continue;
    }
    if (marker && pythonTarget) {
      const state = evaluatePythonMarkerExpression(
        marker,
        pythonTarget,
        extras?.length ? extras : ['']
      );
      if (state === false) continue;
      if (state === undefined) {
        warnings.push(`python-requirement-marker-unknown:${dependency.name}`);
        continue;
      }
    }
    edges.push({
      from: 'root',
      to: dependency.id,
      name: dependency.name,
      requirement: `==${dependency.version}`,
      section: dependency.development ? 'devDependency' : 'dependency',
      ...(marker ? { marker } : {}),
      ...(extras?.length ? { extras } : {}),
      ...(dependency.resolutionTarget
        ? { resolutionTarget: dependency.resolutionTarget }
        : {})
    });
  }
  for (const requirement of pythonRootRequirements) {
    if (requirement.dependencyGroup) {
      warnings.push('python-dependency-group-selection-unresolved');
      continue;
    }
    if (requirement.nonRegistrySource) {
      warnings.push('python-root-source-unresolved');
      continue;
    }
    if (
      requirement.marker &&
      !validPythonMarkerExpression(requirement.marker)
    ) {
      warnings.push(`python-requirement-marker-invalid:${requirement.name}`);
      continue;
    }
    if (requirement.optionalGroup) {
      if (!pythonTarget) {
        warnings.push('python-target-profile-required');
        continue;
      }
      if (!pythonTarget.extras.includes(requirement.optionalGroup)) continue;
    }
    if (requirement.marker) {
      if (!pythonTarget) {
        warnings.push('python-target-profile-required');
        continue;
      }
      const state = evaluatePythonMarkerExpression(
        requirement.marker,
        pythonTarget,
        pythonTarget.extras
      );
      if (state === false) continue;
      if (state === undefined) {
        warnings.push(`python-requirement-marker-unknown:${requirement.name}`);
        continue;
      }
    }
    const target = resolveTarget(
      'PyPI',
      requirement.name,
      requirement.requirement,
      undefined,
      requirement.marker,
      requirement.extras,
      pythonTarget?.id
    );
    if (!target) {
      warnings.push(`unresolved-PyPI-root-dependency:${requirement.name}`);
      continue;
    }
    const workspacePackage = requirement.module
      ? pythonWorkspacePackages.get(requirement.module)
      : undefined;
    if (requirement.module && !workspacePackage) continue;
    target.direct = true;
    if (requirement.section === 'devDependency') target.development = true;
    edges.push({
      from: workspacePackage?.id ?? 'root',
      to: target.id,
      name: requirement.name,
      requirement: requirement.requirement,
      section: requirement.section,
      ...(requirement.module ? { module: requirement.module } : {}),
      ...(requirement.marker ? { marker: requirement.marker } : {}),
      ...(requirement.extras ? { extras: requirement.extras } : {}),
      ...(pythonTarget ? { resolutionTarget: pythonTarget.id } : {})
    });
  }
  for (const dependency of packages.filter(
    (item) => item.ecosystem === 'Go' && item.direct
  ))
    edges.push({
      from: 'root',
      to: dependency.id,
      name: dependency.name,
      requirement: dependency.version,
      section: 'dependency',
      ...(dependency.resolutionTarget
        ? { resolutionTarget: dependency.resolutionTarget }
        : {})
    });
  if (
    output.some((item) => item.source === 'gradle.lockfile') &&
    !gradleGraphAvailable
  )
    warnings.push('maven-graph-unavailable:gradle.lockfile-has-no-edges');
  const resolvedEdges = [
    ...new Map(
      edges.map((edge) => [
        JSON.stringify({
          from: edge.from,
          to: edge.to,
          name: edge.name,
          alias: edge.alias ?? null,
          requirement: edge.requirement,
          section: edge.section,
          marker: edge.marker ?? null,
          extras: edge.extras ? [...edge.extras].sort() : [],
          requestedFeatures: edge.requestedFeatures
            ? [...edge.requestedFeatures].sort()
            : [],
          target: edge.target ?? null,
          resolutionTarget: edge.resolutionTarget ?? null
        }),
        edge
      ])
    ).values()
  ].sort((a, b) => `${a.from}:${a.to}`.localeCompare(`${b.from}:${b.to}`));
  let resolvedPackages = packages;
  let finalEdges = resolvedEdges;
  const cargoSelectionUncertain = warnings.some(
    (warning) =>
      warning.startsWith('cargo-workspace-') ||
      warning.startsWith('cargo-manifest-') ||
      warning.startsWith('cargo-feature-') ||
      warning.startsWith('cargo-dependency-identity-invalid:') ||
      warning.startsWith('unresolved-crates.io-') ||
      warning.startsWith('unresolved-crates.io:') ||
      warning.startsWith('ecosystem-lock-identity-conflict:')
  );
  if (
    cargoTarget &&
    cargoWorkspacePackages.length > 0 &&
    !cargoSelectionUncertain
  ) {
    const cargoIds = new Set(
      packages
        .filter((item) => item.ecosystem === 'crates.io')
        .map((item) => item.id)
    );
    const reachableCargoIds = new Set<string>();
    const pendingCargoIds = resolvedEdges
      .filter((edge) => edge.from === 'root' && cargoIds.has(edge.to))
      .map((edge) => edge.to);
    pendingCargoIds.push(
      ...packages
        .filter(
          (item) =>
            item.ecosystem === 'crates.io' &&
            item.resolutionConfidence === 'workspace' &&
            item.workspace === 'root'
        )
        .map((item) => item.id)
    );
    const edgesBySource = new Map<string, string[]>();
    for (const edge of resolvedEdges) {
      if (!cargoIds.has(edge.from) || !cargoIds.has(edge.to)) continue;
      const targets = edgesBySource.get(edge.from) ?? [];
      targets.push(edge.to);
      edgesBySource.set(edge.from, targets);
    }
    while (pendingCargoIds.length > 0) {
      const id = pendingCargoIds.pop();
      if (!id || reachableCargoIds.has(id)) continue;
      reachableCargoIds.add(id);
      for (const target of edgesBySource.get(id) ?? [])
        pendingCargoIds.push(target);
    }
    resolvedPackages = packages.filter(
      (item) => item.ecosystem !== 'crates.io' || reachableCargoIds.has(item.id)
    );
    finalEdges = resolvedEdges.filter(
      (edge) =>
        (!cargoIds.has(edge.from) || reachableCargoIds.has(edge.from)) &&
        (!cargoIds.has(edge.to) || reachableCargoIds.has(edge.to))
    );
  }
  if (
    packages.some(
      (item) =>
        item.ecosystem === 'PyPI' &&
        item.artifactIntegrityStatus === 'declared-not-verified'
    )
  )
    warnings.push('python-artifact-integrity-unverified');
  return {
    packages: resolvedPackages,
    edges: finalEdges,
    warnings: [...new Set(warnings)].sort(),
    complete: warnings.length === 0
  };
}

function reconcileGoVendorRequirements(
  vendorPackages: LockedPackage[],
  declarations: readonly LockedPackage[],
  excludedVersions: ReadonlySet<string>,
  warnings: string[]
): void {
  const vendorByName = new Map<string, LockedPackage[]>();
  for (const item of vendorPackages) {
    const entries = vendorByName.get(item.name) ?? [];
    entries.push(item);
    vendorByName.set(item.name, entries);
  }
  const ambiguousNames = new Set<string>();
  for (const [name, entries] of vendorByName) {
    if (entries.length < 2) continue;
    ambiguousNames.add(name);
    for (const item of entries) {
      item.resolutionConfidence = 'unknown';
      delete item.integrity;
    }
    warnings.push('go-vendor-module-identity-ambiguous');
  }
  const declarationsByName = new Map<string, LockedPackage[]>();
  for (const declaration of declarations) {
    const entries = declarationsByName.get(declaration.name) ?? [];
    entries.push(declaration);
    declarationsByName.set(declaration.name, entries);
  }
  for (const [name, requirements] of declarationsByName) {
    const candidates = vendorByName.get(name) ?? [];
    if (candidates.length !== 1) {
      warnings.push(
        candidates.length === 0
          ? 'go-vendor-required-module-missing'
          : 'go-vendor-module-identity-ambiguous'
      );
      continue;
    }
    const selected = candidates[0];
    if (!selected || selected.resolutionConfidence === 'unknown') continue;
    selected.direct ||= requirements.some((item) => item.direct === true);
    const selectedExcluded = excludedVersions.has(
      `${name}@${selected.version}`
    );
    const selectedVersion = semver.valid(selected.version);
    const requirementsValid = requirements.every((requirement) =>
      Boolean(
        selectedVersion &&
        semver.valid(requirement.version) &&
        semver.gte(selectedVersion, requirement.version)
      )
    );
    if (!requirementsValid || selectedExcluded) {
      selected.resolutionConfidence = 'unknown';
      delete selected.integrity;
      warnings.push(
        selectedExcluded
          ? 'go-vendor-selected-excluded-version'
          : 'go-vendor-requirement-version-mismatch'
      );
    }
  }
  // A duplicate module path is ambiguous even if one version happens to
  // satisfy every declaration; the vendor manifest cannot represent two
  // selected versions for one module path.
  if (ambiguousNames.size > 0)
    warnings.push('go-vendor-content-integrity-unverified');
}

function canonicalPythonName(value: string): string {
  return value.toLowerCase().replace(/[-_.]+/gu, '-');
}

function safeComposerRelativePath(value: string): string | undefined {
  if (value.length === 0 || value.length > 4_096 || /[\p{Cc}\0]/u.test(value))
    return undefined;
  const normalizedSeparators = value.replaceAll('\\', '/');
  if (
    normalizedSeparators.startsWith('//') ||
    path.posix.isAbsolute(normalizedSeparators) ||
    /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(normalizedSeparators)
  )
    return undefined;
  const normalized = path.posix.normalize(
    normalizedSeparators.replace(/^\.\//u, '')
  );
  if (
    normalized === '.' ||
    normalized === '..' ||
    normalized.startsWith('../') ||
    normalized.includes('\0')
  )
    return undefined;
  return normalized;
}

function composerPathRepositoryPatterns(
  manifest: RecordValue,
  warnings: string[]
): string[] {
  if (manifest.repositories === undefined) return [];
  if (!Array.isArray(manifest.repositories)) {
    warnings.push('composer-path-repositories-invalid');
    return [];
  }
  const patterns = new Set<string>();
  for (const repository of manifest.repositories) {
    const entry = asRecord(repository);
    if (entry?.type !== 'path') continue;
    if (typeof entry.url !== 'string' || entry.url.length > 512) {
      warnings.push('composer-path-repository-url-invalid');
      continue;
    }
    const url = entry.url.replaceAll('\\', '/');
    const normalized = path.posix.normalize(url.replace(/^\.\//u, ''));
    if (
      !normalized ||
      /^[A-Za-z][A-Za-z0-9+.-]*:/u.test(url) ||
      url.startsWith('//') ||
      path.posix.isAbsolute(url) ||
      normalized === '..' ||
      normalized.startsWith('../') ||
      normalized.includes('\0') ||
      ['?', '[', ']', '{', '}'].some((character) =>
        normalized.includes(character)
      )
    ) {
      warnings.push('composer-path-repository-outside-or-unsupported');
      continue;
    }
    if (patterns.has(normalized)) continue;
    if (patterns.size >= maximumComposerPathRepositories) {
      warnings.push('composer-path-repository-budget-exceeded');
      break;
    }
    patterns.add(normalized);
  }
  return [...patterns].sort();
}

function composerRepositoryProvenanceKnown(manifest: RecordValue): boolean {
  const repositories = manifest.repositories;
  if (repositories === undefined) return true;
  if (
    !Array.isArray(repositories) ||
    repositories.length > maximumComposerPathRepositories
  )
    return false;
  for (const rawRepository of repositories) {
    const repository = asRecord(rawRepository);
    if (repository?.type === 'path') continue;
    if (repository?.type === 'composer' && typeof repository.url === 'string') {
      try {
        const url = new URL(repository.url);
        if (
          url.protocol === 'https:' &&
          url.hostname === 'repo.packagist.org' &&
          (url.pathname === '/' || url.pathname === '') &&
          !url.username &&
          !url.password &&
          !url.search &&
          !url.hash
        )
          continue;
      } catch {
        // Unknown repository origins stay outside public registry trust.
      }
    }
    return false;
  }
  return true;
}

function composerPathMatches(pattern: string, directory: string): boolean {
  let expression = '^';
  for (let index = 0; index < pattern.length; index++) {
    const character = pattern[index] ?? '';
    if (character === '*' && pattern[index + 1] === '*') {
      expression += '.*';
      index++;
    } else if (character === '*') {
      expression += '[^/]*';
    } else {
      expression += character.replace(/[|\\{}()[\]^$+?.]/gu, '\\$&');
    }
  }
  expression += '$';
  return new RegExp(expression, 'u').test(directory);
}

async function composerManifestPaths(
  root: string,
  fileSource: DependencyFileSource | undefined,
  warnings: string[]
): Promise<string[]> {
  if (fileSource) {
    const paths = fileSource.files
      .filter((file) => path.posix.basename(file) === 'composer.json')
      .sort();
    if (paths.length > maximumComposerWorkspaceManifests)
      warnings.push('composer-workspace-manifest-budget-exceeded');
    return paths.slice(0, maximumComposerWorkspaceManifests);
  }
  const paths: string[] = [];
  const pending: Array<{ directory: string; depth: number }> = [
    { directory: '', depth: 0 }
  ];
  let entries = 0;
  while (pending.length > 0) {
    const current = pending.pop();
    if (!current) continue;
    if (current.depth > 32) {
      warnings.push('composer-workspace-depth-budget-exceeded');
      continue;
    }
    let children: Dirent[];
    try {
      children = await readdir(path.join(root, current.directory), {
        withFileTypes: true
      });
    } catch {
      warnings.push('composer-workspace-directory-unavailable');
      continue;
    }
    children.sort((left, right) => left.name.localeCompare(right.name));
    for (const child of children) {
      if (++entries > maximumComposerWorkspaceEntries) {
        warnings.push('composer-workspace-entry-budget-exceeded');
        return paths.sort();
      }
      const relative = current.directory
        ? `${current.directory}/${child.name}`
        : child.name;
      if (
        child.isDirectory() &&
        !child.isSymbolicLink() &&
        !['.git', 'node_modules', 'vendor', 'dist', 'build'].includes(
          child.name
        )
      ) {
        pending.push({ directory: relative, depth: current.depth + 1 });
      } else if (child.isFile() && child.name === 'composer.json') {
        paths.push(relative);
        if (paths.length >= maximumComposerWorkspaceManifests) {
          warnings.push('composer-workspace-manifest-budget-exceeded');
          return paths.sort();
        }
      }
    }
  }
  return paths.sort();
}

function composerWorkspacePackage(
  manifestText: string,
  file: string,
  warnings: string[]
): LockedPackage | undefined {
  let manifest: RecordValue | undefined;
  try {
    manifest = asRecord(JSON.parse(manifestText));
  } catch {
    warnings.push(`composer-workspace-manifest-invalid:${file}`);
    return undefined;
  }
  if (
    !manifest ||
    typeof manifest.name !== 'string' ||
    !validComposerPackageName(manifest.name) ||
    typeof manifest.version !== 'string' ||
    !exact(manifest.version)
  ) {
    warnings.push(`composer-workspace-identity-unresolved:${file}`);
    return undefined;
  }
  const module = path.posix.dirname(file);
  const dependencies: NonNullable<LockedPackage['dependencies']> = [];
  for (const [field, section] of [
    ['require', 'dependency'],
    ['require-dev', 'devDependency']
  ] as const) {
    const rawRequirements = manifest[field];
    if (rawRequirements === undefined) continue;
    const requirements = asRecord(rawRequirements);
    if (!requirements) {
      warnings.push(`composer-workspace-requirements-invalid:${file}`);
      continue;
    }
    let requirementCount = 0;
    for (const name in requirements) {
      if (!Object.hasOwn(requirements, name)) continue;
      if (requirementCount >= maximumComposerRequirementsPerPackage) {
        warnings.push(`composer-workspace-requirement-budget-exceeded:${file}`);
        break;
      }
      requirementCount += 1;
      const requirement = requirements[name];
      const normalizedName = name.toLowerCase();
      if (isComposerPlatformPackage(normalizedName)) continue;
      if (
        !validComposerPackageName(name) ||
        typeof requirement !== 'string' ||
        requirement.length === 0 ||
        requirement.length > 4_096
      ) {
        warnings.push(`composer-workspace-requirement-unresolved:${file}`);
        continue;
      }
      dependencies.push({
        name: normalizedName,
        requirement,
        section
      });
    }
  }
  const name = manifest.name.toLowerCase();
  const version = manifest.version.replace(/^v/u, '');
  const licenses = composerLicenseValues(manifest, name, warnings);
  const isStableVersion = semver.valid(version) !== null;
  if (!isStableVersion)
    warnings.push(`composer-workspace-version-unverified:${file}`);
  return {
    name,
    version,
    ecosystem: 'Packagist',
    source: 'composer.json:path-repository',
    resolutionConfidence: isStableVersion ? 'workspace' : 'unknown',
    module,
    installPath: `composer-path:${module}:${name}@${version}`,
    ...(licenses ? { licenses } : {}),
    dependencies
  };
}

function composerRequirementMatches(
  version: string,
  requirement: string
): boolean {
  let clean = requirement.trim().replace(/@[A-Za-z]+$/u, '');
  const inlineAlias = /^(\S+)\s+as\s+(\S+)$/iu.exec(clean);
  if (inlineAlias) {
    const requestedVersion = inlineAlias[1];
    const aliasVersion = inlineAlias[2];
    if (!requestedVersion || !aliasVersion) return false;
    if (
      version === requestedVersion ||
      version.replace(/^v/u, '') === requestedVersion.replace(/^v/u, '')
    )
      return true;
    clean = aliasVersion;
  }
  if (!clean || clean === '*') return true;
  if (version === clean || version === clean.replace(/^v/u, '')) return true;
  const normalizedVersion = version.replace(/^v/u, '');
  const normalizedRange = clean.replaceAll(',', ' ');
  if (!semver.valid(normalizedVersion) || !semver.validRange(normalizedRange))
    return false;
  return semver.satisfies(normalizedVersion, normalizedRange, {
    includePrerelease: true
  });
}

export async function readOtherEcosystemInventory(
  root: string,
  fileSource?: DependencyFileSource,
  options: OtherEcosystemInventoryOptions = {}
): Promise<DependencyIdentity[]> {
  return (await readOtherEcosystemInventoryDetailed(root, fileSource, options))
    .packages;
}
