import { setTimeout as delay } from 'node:timers/promises';
import type { AdvisorySnapshotCache } from './snapshot-cache.js';
import { optionalJson, record } from '../../core/optional-http.js';
import { ToolipError } from '../../errors/toolip-error.js';
import { redactSensitiveText } from '../../core/safe-output.js';

const cvePattern = /^CVE-[0-9]{4}-[0-9]{4,12}$/u;
const ghsaPattern = /^GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/u;
type Source = 'GHSA' | 'NVD';
export type SourceResult = {
  source: Source;
  status:
    'available' | 'unavailable' | 'offline' | 'not-applicable' | 'incomplete';
  records: Array<Record<string, unknown>>;
  fetchedAt?: string;
  origin?: 'live' | 'signed-snapshot';
};
const safe = (value: unknown, size = 256): string | undefined =>
  typeof value === 'string' && value.length <= 64 * 1024
    ? redactSensitiveText(value).slice(0, size)
    : undefined;
const array = (value: unknown): unknown[] =>
  Array.isArray(value) ? value : [];
function exactRange(value: unknown): string | undefined {
  return typeof value === 'string' &&
    value.length <= 1024 &&
    redactSensitiveText(value) === value
    ? value
    : undefined;
}

function ghsaRecord(
  value: unknown,
  requested: string
): Record<string, unknown> {
  const item = record(value);
  if (
    typeof item.ghsa_id !== 'string' ||
    !ghsaPattern.test(item.ghsa_id) ||
    (cvePattern.test(requested)
      ? item.cve_id !== requested
      : item.ghsa_id !== requested)
  )
    throw new ToolipError('Advisory identity mismatch.');
  if (!Array.isArray(item.vulnerabilities))
    throw new ToolipError('Advisory package claim array is invalid.');
  const claims = item.vulnerabilities;
  if (claims.length > 200)
    throw new ToolipError('Advisory claim budget exceeded.');
  return {
    id: item.ghsa_id,
    cve: safe(item.cve_id),
    type: safe(item.type),
    severity: safe(item.severity),
    published: safe(item.published_at),
    updated: safe(item.updated_at),
    withdrawn: safe(item.withdrawn_at),
    packageClaims: claims.map((entry) => {
      const claim = record(entry);
      const pkg = record(claim.package);
      return {
        ecosystem: safe(pkg.ecosystem),
        package: safe(pkg.name),
        range: exactRange(claim.vulnerable_version_range),
        firstPatchedVersion: safe(claim.first_patched_version)
      };
    })
  };
}

function nvdRecord(value: unknown, requested: string): Record<string, unknown> {
  const response = record(value);
  const entries = array(response.vulnerabilities);
  if (response.totalResults !== 1 || entries.length !== 1)
    throw new ToolipError('NVD identity coverage incomplete.');
  const cve = record(record(entries[0]).cve);
  if (cve.id !== requested) throw new ToolipError('NVD identity mismatch.');
  const metrics = record(cve.metrics ?? {});
  const scores = [
    'cvssMetricV40',
    'cvssMetricV31',
    'cvssMetricV30',
    'cvssMetricV2'
  ].flatMap((key) =>
    array(metrics[key])
      .slice(0, 16)
      .map((entry) => {
        const metric = record(entry);
        const data = record(metric.cvssData);
        return {
          version: safe(data.version),
          vector: safe(data.vectorString),
          source: safe(metric.source),
          score:
            typeof data.baseScore === 'number' &&
            data.baseScore >= 0 &&
            data.baseScore <= 10
              ? data.baseScore
              : undefined
        };
      })
  );
  const references = array(cve.references)
    .slice(0, 32)
    .flatMap((entry) => {
      const url = record(entry).url;
      if (typeof url !== 'string' || url.length > 2048) return [];
      try {
        const parsed = new URL(url);
        return parsed.protocol === 'https:' &&
          !parsed.username &&
          !parsed.password
          ? [redactSensitiveText(url)]
          : [];
      } catch {
        return [];
      }
    });
  return {
    id: requested,
    status: safe(cve.vulnStatus),
    published: safe(cve.published),
    updated: safe(cve.lastModified),
    scores,
    references,
    weaknesses: array(cve.weaknesses)
      .slice(0, 32)
      .flatMap((item) =>
        array(record(item).description)
          .slice(0, 8)
          .map((description) => safe(record(description).value))
          .filter(
            (value) => typeof value === 'string' && /^CWE-[0-9]+$/u.test(value)
          )
      ),
    packageMatch: 'not-asserted'
  };
}

/** Metadata-only enrichment. Exact OSV/package matches remain authoritative and unchanged. */
export async function enrichAdvisories(
  ids: readonly string[],
  options: {
    online?: boolean;
    offline?: boolean;
    signal?: AbortSignal;
    fetchImplementation?: typeof fetch;
    cache?: AdvisorySnapshotCache;
    maxAgeMs?: number;
    partialOnAbort?: boolean;
  } = {}
) {
  if (
    ids.length < 1 ||
    ids.length > 16 ||
    ids.some((id) => !cvePattern.test(id) && !ghsaPattern.test(id))
  )
    throw new ToolipError('Provide 1–16 valid public CVE or GHSA identifiers.');
  const deadline = AbortSignal.timeout(120_000);
  const signal = options.signal
    ? AbortSignal.any([options.signal, deadline])
    : deadline;
  const output: Array<{ id: string; sources: SourceResult[] }> = [];
  let snapshotWriteFailed = false;
  let lastNvdRequest = 0;
  const unique = [...new Set(ids)];
  for (const id of unique) {
    if (signal.aborted && options.partialOnAbort) break;
    signal.throwIfAborted();
    const sources: SourceResult[] = [];
    for (const source of ['GHSA', 'NVD'] as const) {
      if (signal.aborted && options.partialOnAbort) break;
      signal.throwIfAborted();
      if (source === 'NVD' && !cvePattern.test(id)) {
        sources.push({ source, status: 'not-applicable', records: [] });
        continue;
      }
      const cacheKey = 'advisory-enrichment:v1:' + source + ':' + id;
      const maxAge = options.maxAgeMs ?? 7 * 24 * 60 * 60 * 1000;
      if (!Number.isSafeInteger(maxAge) || maxAge < 0)
        throw new ToolipError('Invalid advisory freshness limit.');
      if (!options.online || options.offline) {
        const cached = await options.cache?.getVerified<SourceResult>(
          cacheKey,
          maxAge
        );
        if (
          cached &&
          cached.source === source &&
          cached.status === 'available' &&
          Array.isArray(cached.records) &&
          cached.records.length <= 30 &&
          cached.records.every(
            (item) =>
              item &&
              typeof item === 'object' &&
              (source === 'NVD'
                ? item.id === id
                : ghsaPattern.test(String(item.id)) &&
                  (cvePattern.test(id) ? item.cve === id : item.id === id))
          )
        )
          sources.push({ ...cached, origin: 'signed-snapshot' });
        else sources.push({ source, status: 'offline', records: [] });
        continue;
      }
      try {
        const url =
          source === 'NVD'
            ? new URL('https://services.nvd.nist.gov/rest/json/cves/2.0')
            : new URL(
                ghsaPattern.test(id)
                  ? 'https://api.github.com/advisories/' + id
                  : 'https://api.github.com/advisories'
              );
        if (source === 'NVD') url.searchParams.set('cveId', id);
        else if (cvePattern.test(id)) {
          url.searchParams.set('cve_id', id);
          url.searchParams.set('per_page', '30');
        }
        if (source === 'NVD') {
          const wait = 6100 - (Date.now() - lastNvdRequest);
          if (wait > 0) await delay(wait, undefined, { signal });
          lastNvdRequest = Date.now();
        }
        const data = await optionalJson(url, {
          allowed: true,
          signal,
          fetchImplementation: options.fetchImplementation,
          maxBytes: 2 * 1024 * 1024,
          retryRead: source !== 'NVD',
          headers: { accept: 'application/json', 'user-agent': 'toolip' }
        });
        if (source === 'NVD')
          sources.push({
            source,
            status: 'available',
            records: [nvdRecord(data, id)]
          });
        else {
          if (cvePattern.test(id) && !Array.isArray(data))
            throw new ToolipError('Invalid GHSA listing.');
          const entries = cvePattern.test(id) ? array(data) : [data];
          if (entries.length > 30)
            throw new ToolipError('GHSA record budget exceeded.');
          sources.push({
            source,
            status: entries.length === 30 ? 'incomplete' : 'available',
            records: entries.map((item) => ghsaRecord(item, id))
          });
        }
        const latest = sources.at(-1);
        if (latest?.source === source) {
          latest.origin = 'live';
          latest.fetchedAt = new Date().toISOString();
          if (latest.status === 'available' && options.cache) {
            try {
              await options.cache.set(
                cacheKey,
                JSON.parse(JSON.stringify(latest))
              );
            } catch {
              snapshotWriteFailed = true;
            }
          }
        }
      } catch {
        if (signal.aborted && options.partialOnAbort) break;
        signal.throwIfAborted();
        if (sources.at(-1)?.source === source) sources.pop();
        sources.push({ source, status: 'unavailable', records: [] });
      }
    }
    if (sources.length) output.push({ id, sources });
  }
  return {
    scope: 'metadata-only' as const,
    packageMatch: 'not-asserted' as const,
    state:
      output.length === unique.length &&
      output.every(
        (item) =>
          item.sources.length === 2 &&
          item.sources.every(
            (source) =>
              source.status === 'available' ||
              source.status === 'not-applicable'
          )
      )
        ? 'complete'
        : 'incomplete',
    advisories: output,
    ...(snapshotWriteFailed ? { snapshotWriteFailed: true } : {})
  };
}

const providerEcosystems: Readonly<Record<string, string>> = Object.freeze({
  npm: 'npm',
  'crates.io': 'rust',
  Go: 'go',
  PyPI: 'pip',
  Maven: 'maven',
  Packagist: 'composer'
});
function normalizePackageName(
  ecosystem: string,
  name: string
): string | undefined {
  if (!name || name.length > 214) return undefined;
  if (ecosystem === 'PyPI') {
    if (!/^[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?$/u.test(name))
      return undefined;
    return name.toLowerCase().replace(/[-_.]+/gu, '-');
  }
  if (ecosystem === 'Packagist') {
    if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u.test(name)) return undefined;
    return name.toLowerCase();
  }
  return name;
}

/** Numeric stable releases only. Do not approximate qualifiers, epochs, build
 * metadata, pseudo-versions, PEP440 local versions or Maven qualifier order.
 * For npm/Go/Rust use exactly three components; other ecosystems allow
 * the common numeric release subset with zero padding. */
function numericRelease(ecosystem: string, raw: string): number[] | undefined {
  if (raw.length > 64) return undefined;
  const value =
    ecosystem === 'Go' || ecosystem === 'Packagist'
      ? raw.replace(/^v/u, '')
      : raw;
  if (!/^(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){0,3}$/u.test(value))
    return undefined;
  const parts = value.split('.').map(Number);
  if (['npm', 'Go', 'crates.io'].includes(ecosystem) && parts.length !== 3)
    return undefined;
  if (ecosystem === 'Maven' && parts.length > 3) return undefined;
  while (parts.length < 4) parts.push(0);
  return parts;
}
function compareNumeric(left: number[], right: number[]): number {
  for (let i = 0; i < 4; i++) {
    const difference = (left[i] ?? 0) - (right[i] ?? 0);
    if (difference) return Math.sign(difference);
  }
  return 0;
}
function numericRange(
  ecosystem: string,
  version: number[],
  raw: string
): boolean | undefined {
  if (raw.length > 1024) return undefined;
  const terms = raw.split(',').map((term) => term.trim());
  if (!terms.length || terms.length > 16) return undefined;
  let matched = true;
  for (const term of terms) {
    const parsed = /^(<=|>=|==|<|>|=)?\s*([v0-9][v0-9.]*)$/u.exec(term);
    if (!parsed?.[2]) return undefined;
    if (parsed[1] === '==' && ecosystem !== 'PyPI') return undefined;
    const bound = numericRelease(ecosystem, parsed[2]);
    if (!bound) return undefined;
    const order = compareNumeric(version, bound);
    switch (parsed[1] ?? '=') {
      case '<':
        matched = matched && order < 0;
        break;
      case '<=':
        matched = matched && order <= 0;
        break;
      case '>':
        matched = matched && order > 0;
        break;
      case '>=':
        matched = matched && order >= 0;
        break;
      default:
        matched = matched && order === 0;
    }
  }
  return matched;
}

/** Independently match supported numeric comparator intervals only. Neither
 * unavailable/unsupported evidence nor absence of an affected claim means safe.
 * NVD product metadata is never treated as a package match. */
export function matchAdvisoryClaims(
  sources: readonly SourceResult[],
  identity: { ecosystem: string; name: string; version: string }
) {
  const ecosystem = Object.hasOwn(providerEcosystems, identity.ecosystem)
    ? providerEcosystems[identity.ecosystem]
    : undefined;
  const name = normalizePackageName(identity.ecosystem, identity.name);
  const version = numericRelease(identity.ecosystem, identity.version);
  if (!ecosystem || !name || !version) return { status: 'unknown', claims: [] };
  const claims: Array<{
    id: string;
    state: 'affected' | 'outside-range' | 'unknown' | 'withdrawn';
  }> = [];
  for (const source of sources) {
    if (source.source !== 'GHSA' || source.status !== 'available') continue;
    for (const item of source.records) {
      if (typeof item.id !== 'string' || !ghsaPattern.test(item.id)) continue;
      for (const raw of array(item.packageClaims)) {
        const claim = record(raw);
        if (
          claim.ecosystem !== ecosystem ||
          typeof claim.package !== 'string' ||
          normalizePackageName(identity.ecosystem, claim.package) !== name
        )
          continue;
        const id = item.id;
        if (item.withdrawn) {
          claims.push({ id, state: 'withdrawn' });
          continue;
        }
        const matched =
          item.type === 'reviewed' && typeof claim.range === 'string'
            ? numericRange(identity.ecosystem, version, claim.range)
            : undefined;
        claims.push({
          id,
          state:
            matched === undefined
              ? 'unknown'
              : matched
                ? 'affected'
                : 'outside-range'
        });
      }
    }
  }
  const byId = new Map<string, Set<string>>();
  for (const claim of claims) {
    const states = byId.get(claim.id) ?? new Set<string>();
    states.add(claim.state);
    byId.set(claim.id, states);
  }
  return {
    status: claims.some((claim) => claim.state === 'affected')
      ? 'affected'
      : 'unknown',
    conflict: [...byId.values()].some(
      (states) => states.has('affected') && states.has('withdrawn')
    ),
    claims
  };
}

export type AdvisoryEvidenceBundle = {
  state: 'complete' | 'incomplete';
  requested: number;
  omitted: number;
  advisories: Awaited<ReturnType<typeof enrichAdvisories>>['advisories'];
};
export function canonicalPublicAdvisoryId(
  id: string,
  aliases: readonly string[] = []
): string | undefined {
  const candidates = [id, ...aliases.slice(0, 64)];
  return (
    candidates.find((value) => cvePattern.test(value)) ??
    candidates.find((value) => ghsaPattern.test(value))
  );
}
export async function enrichOsvEvidence(
  vulnerabilities: readonly { id: string; aliases?: string[] }[],
  options: Parameters<typeof enrichAdvisories>[1],
  provider: typeof enrichAdvisories = enrichAdvisories
): Promise<AdvisoryEvidenceBundle> {
  const ids = new Set<string>();
  let omitted = 0;
  for (const vulnerability of vulnerabilities) {
    const id = canonicalPublicAdvisoryId(
      vulnerability.id,
      vulnerability.aliases
    );
    if (!id) {
      omitted++;
      continue;
    }
    if (ids.has(id)) continue;
    if (ids.size >= 16) {
      omitted++;
      continue;
    }
    ids.add(id);
  }
  if (!ids.size)
    return {
      state: omitted ? 'incomplete' : 'complete',
      requested: 0,
      omitted,
      advisories: []
    };
  try {
    const result = await provider([...ids], options);
    const returned = new Set(result.advisories.map((item) => item.id));
    const complete =
      result.state === 'complete' &&
      returned.size === ids.size &&
      result.advisories.length === ids.size &&
      [...ids].every((id) => returned.has(id));
    return {
      state: complete && !omitted ? 'complete' : 'incomplete',
      requested: ids.size,
      omitted,
      advisories: result.advisories.filter((item) => ids.has(item.id))
    };
  } catch {
    options?.signal?.throwIfAborted();
    return {
      state: 'incomplete',
      requested: ids.size,
      omitted,
      advisories: []
    };
  }
}
