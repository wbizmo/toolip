import semver from 'semver';

export type NpmPackageManifest = {
  name?: string;
  version?: string;
  deprecated?: string | boolean;
  maintainers?: Array<unknown>;
  time?: Record<string, string>;
};

const LIMIT = 16 * 1024 * 1024;
const isRecord = (v: unknown): v is Record<string, unknown> =>
  typeof v === 'object' && v !== null && !Array.isArray(v);

/** Metadata only. Fixed HTTPS origin, no credentials, no redirect, bounded body and deadline. */
export async function fetchPackageManifest(packageName: string): Promise<NpmPackageManifest> {
  const segments = packageName.split('/');
  const validSegment = (part: string) => /^[a-z0-9._~-]+$/iu.test(part) && part !== '.' && part !== '..';
  const validName = segments.length === 1
    ? validSegment(segments[0]!)
    : segments.length === 2 && segments[0]!.startsWith('@') &&
      validSegment(segments[0]!.slice(1)) && validSegment(segments[1]!);
  if (packageName.length > 214 || !validName) {
    throw new Error('Unsupported npm package name.');
  }
  const signal = AbortSignal.timeout(20_000);
  const response = await fetch('https://registry.npmjs.org/' + encodeURIComponent(packageName), {
    signal, redirect: 'error', headers: {accept:'application/json'}
  });
  if (!response.ok || !response.body || Number(response.headers.get('content-length')) > LIMIT) {
    await response.body?.cancel();
    throw new Error('npm metadata unavailable or too large.');
  }
  const reader = response.body.getReader();
  const decoder = new TextDecoder('utf-8', {fatal:true});
  const parts: string[] = [];
  let total = 0;
  try {
    for (;;) {
      signal.throwIfAborted();
      const {done, value} = await reader.read();
      if (done) break;
      total += value.byteLength;
      if (total > LIMIT) throw new Error('npm metadata exceeds byte limit.');
      parts.push(decoder.decode(value,{stream:true}));
    }
    parts.push(decoder.decode());
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  const data: unknown = JSON.parse(parts.join(''));
  if (!isRecord(data) || data.name !== packageName || !isRecord(data['dist-tags']) ||
      !isRecord(data.versions)) throw new Error('Malformed npm metadata.');
  const version = data['dist-tags'].latest;
  if (typeof version !== 'string' || !semver.valid(version) || !Object.hasOwn(data.versions,version))
    throw new Error('Missing valid latest npm version.');
  const manifest = data.versions[version];
  if (!isRecord(manifest) || manifest.name !== packageName || manifest.version !== version)
    throw new Error('Mismatched npm manifest.');
  const time = isRecord(data.time) ? data.time[version] : undefined;
  return {name:packageName,version,
    ...(typeof manifest.deprecated === 'string' || typeof manifest.deprecated === 'boolean' ? {deprecated:manifest.deprecated} : {}),
    ...(Array.isArray(manifest.maintainers) ? {maintainers:manifest.maintainers} : {}),
    ...(typeof time === 'string' && Number.isFinite(Date.parse(time)) ? {time:{[version]:time}} : {})};
}
