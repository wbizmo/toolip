import semver from 'semver';
import {
  createScanBudget,
  ProviderError,
  type ScanBudget,
  withBudget
} from './scan-budget.js';

export type NpmPackageManifest = {
  name?: string;
  version?: string;
  deprecated?: string | boolean;
  maintainers?: Array<unknown>;
  time?: Record<string, string>;
};

const REGISTRY = 'https://registry.npmjs.org/';
const MAX_BYTES = 16 * 1024 * 1024;
const MAX_CHUNKS = 16384;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function validName(name: string): boolean {
  const segments = name.split('/');
  const first = segments[0] ?? '';
  const second = segments[1] ?? '';
  const validSegment = (segment: string): boolean =>
    /^[A-Za-z0-9._~-]+$/u.test(segment) &&
    segment !== '.' &&
    segment !== '..';
  return (
    name.length <= 214 &&
    (segments.length === 1
      ? validSegment(first)
      : segments.length === 2 &&
        first.startsWith('@') &&
        validSegment(first.slice(1)) &&
        validSegment(second))
  );
}

function invalidMetadata(): ProviderError {
  return new ProviderError('failed', 'Registry returned invalid or mismatched package metadata.');
}

async function readPackument(response: Response, signal: AbortSignal): Promise<unknown> {
  if (!response.ok) {
    void response.body?.cancel().catch(() => undefined);
    throw Object.assign(new Error('Registry request failed.'), {
      statusCode: response.status,
      headers: response.headers
    });
  }
  if (Number(response.headers.get('content-length')) > MAX_BYTES || !response.body) {
    void response.body?.cancel().catch(() => undefined);
    throw invalidMetadata();
  }
  const reader = response.body.getReader();
  const cancel = (): void => { void reader.cancel().catch(() => undefined); };
  signal.addEventListener('abort', cancel, { once: true });
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    for (;;) {
      signal.throwIfAborted();
      const { done, value } = await reader.read();
      if (done) break;
      bytes += value.byteLength;
      if (bytes > MAX_BYTES || chunks.length >= MAX_CHUNKS) throw invalidMetadata();
      chunks.push(value);
    }
    signal.throwIfAborted();
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks, bytes))) as unknown;
  } finally {
    signal.removeEventListener('abort', cancel);
    cancel();
    reader.releaseLock();
  }
}

function validate(name: string, packument: unknown): NpmPackageManifest {
  if (!isRecord(packument) || packument.name !== name ||
      !isRecord(packument['dist-tags']) || !isRecord(packument.versions)) throw invalidMetadata();
  const version = packument['dist-tags'].latest;
  if (typeof version !== 'string' || !semver.valid(version) ||
      !Object.hasOwn(packument.versions, version)) throw invalidMetadata();
  const manifest = packument.versions[version];
  if (!isRecord(manifest) || manifest.name !== name || manifest.version !== version) throw invalidMetadata();
  const time = isRecord(packument.time) ? packument.time[version] : undefined;
  return {
    name,
    version,
    ...(typeof manifest.deprecated === 'string' || typeof manifest.deprecated === 'boolean'
      ? { deprecated: manifest.deprecated } : {}),
    ...(Array.isArray(manifest.maintainers) ? { maintainers: manifest.maintainers } : {}),
    ...(typeof time === 'string' && Number.isFinite(Date.parse(time)) ? { time: { [version]: time } } : {})
  };
}

/** Metadata only: fixed registry, no redirects, bounded body and shared deadline.
 * Callers retain the existing explicit public-scope consent and offline gates.
 */
export async function fetchPackageManifest(
  packageName: string,
  budget?: ScanBudget
): Promise<NpmPackageManifest> {
  if (!validName(packageName)) throw new ProviderError('failed', 'Unsupported npm package name.');
  const owned = budget ? undefined : createScanBudget({ totalMs: 20_000, requestTimeoutMs: 15_000 });
  const activeBudget = budget ?? owned?.budget;
  if (!activeBudget) throw new ProviderError('failed', 'Registry budget unavailable.');
  try {
    return await withBudget(async (signal) => {
      signal.throwIfAborted();
      let response: Response;
      try {
        response = await fetch(REGISTRY + encodeURIComponent(packageName), {
          signal,
          redirect: 'error',
          headers: { accept: 'application/json' }
        });
      } catch {
        throw Object.assign(new Error('Registry request failed.'), { code: 'FETCH_ERROR' });
      }
      return validate(packageName, await readPackument(response, signal));
    }, activeBudget);
  } finally {
    owned?.dispose();
  }
}
