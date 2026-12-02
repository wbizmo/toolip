import type { OsvBatchResponse, OsvQuery, OsvVulnerability } from './types.js';

export type OsvQueryResult = {
  query: OsvQuery;
  vulnerabilities: NonNullable<OsvBatchResponse['results'][number]['vulns']>;
};

/** Official querybatch responses contain IDs and modification timestamps only. */
export function isOsvAdvisoryStub(vulnerability: OsvVulnerability): boolean {
  return (
    !vulnerability ||
    typeof vulnerability !== 'object' ||
    Object.keys(vulnerability).every(
      (key) => key === 'id' || key === 'modified'
    )
  );
}

export class OsvClient {
  constructor(
    private readonly options: {
      endpoint?: string;
      timeoutMs?: number;
      fetchImplementation?: typeof fetch;
      batchSize?: number;
      maxResponseBytes?: number;
      maxTotalResponseBytes?: number;
    } = {}
  ) {}

  async queryBatch(
    queries: OsvQuery[],
    signal?: AbortSignal
  ): Promise<OsvQueryResult[]> {
    const endpoint =
      this.options.endpoint ?? 'https://api.osv.dev/v1/querybatch';
    const timeoutMs = this.options.timeoutMs ?? 20000;
    const fetchImplementation =
      this.options.fetchImplementation ?? globalThis.fetch;
    const requestedBatchSize = this.options.batchSize ?? 500;
    const batchSize = Number.isSafeInteger(requestedBatchSize)
      ? Math.max(1, Math.min(requestedBatchSize, 500))
      : 500;
    const requestedMaximum = this.options.maxResponseBytes ?? 16 * 1024 * 1024;
    const maxResponseBytes = Number.isSafeInteger(requestedMaximum)
      ? Math.max(1_024, Math.min(requestedMaximum, 64 * 1024 * 1024))
      : 16 * 1024 * 1024;
    const requestedTotalMaximum =
      this.options.maxTotalResponseBytes ?? 64 * 1024 * 1024;
    const maxTotalResponseBytes = Number.isSafeInteger(requestedTotalMaximum)
      ? Math.max(1_024, Math.min(requestedTotalMaximum, 256 * 1024 * 1024))
      : 64 * 1024 * 1024;
    const results: OsvQueryResult[] = [];
    let totalResponseBytes = 0;

    for (let start = 0; start < queries.length; start += batchSize) {
      if (signal?.aborted)
        throw new Error('OSV vulnerability lookup timed out or was cancelled.');
      const remainingResponseBytes = maxTotalResponseBytes - totalResponseBytes;
      if (remainingResponseBytes <= 0)
        throw new Error('OSV aggregate response exceeds its byte budget.');
      const batch = queries.slice(start, start + batchSize);
      const controller = new AbortController();
      const timeout = setTimeout(() => controller.abort(), timeoutMs);
      const abortFromOuter = (): void => controller.abort();
      signal?.addEventListener('abort', abortFromOuter, { once: true });
      if (signal?.aborted) abortFromOuter();

      try {
        const response = await fetchImplementation(endpoint, {
          method: 'POST',
          redirect: 'error',
          headers: {
            'content-type': 'application/json',
            'user-agent': 'toolip'
          },
          body: JSON.stringify({ queries: batch }),
          signal: controller.signal
        });

        if (!response.ok)
          throw new Error(`OSV request failed with HTTP ${response.status}.`);
        const responseBytes = await boundedResponseBytes(
          response,
          Math.min(maxResponseBytes, remainingResponseBytes),
          remainingResponseBytes < maxResponseBytes
            ? 'OSV aggregate response exceeds its byte budget.'
            : 'OSV response exceeds its byte budget.'
        );
        totalResponseBytes += responseBytes.byteLength;
        let payload: OsvBatchResponse;
        try {
          payload = JSON.parse(
            new TextDecoder('utf-8', { fatal: true }).decode(responseBytes)
          ) as OsvBatchResponse;
        } catch {
          throw new Error('OSV returned a malformed response body.');
        }
        if (
          !payload ||
          typeof payload !== 'object' ||
          !Array.isArray(payload.results)
        )
          throw new Error('OSV returned a malformed response.');
        if (payload.results.length !== batch.length) {
          throw new Error(
            `OSV returned ${payload.results.length} results for ${batch.length} queries.`
          );
        }

        batch.forEach((query, index) => {
          const record = payload.results[index];
          if (
            !record ||
            typeof record !== 'object' ||
            (record.vulns !== undefined && !Array.isArray(record.vulns))
          )
            throw new Error('OSV returned a malformed query result.');
          if (
            record.next_page_token !== undefined &&
            record.next_page_token !== ''
          )
            throw new Error(
              'OSV query result is paginated; complete advisory coverage could not be established.'
            );
          const vulnerabilities = record.vulns ?? [];
          if (
            vulnerabilities.some(
              (vulnerability) =>
                !vulnerability ||
                typeof vulnerability !== 'object' ||
                typeof vulnerability.id !== 'string' ||
                !vulnerability.id.trim() ||
                (vulnerability.aliases !== undefined &&
                  (!Array.isArray(vulnerability.aliases) ||
                    vulnerability.aliases.some(
                      (alias) => typeof alias !== 'string'
                    )))
            )
          )
            throw new Error('OSV returned a malformed vulnerability record.');
          results.push({ query, vulnerabilities });
        });
      } catch (error) {
        if (error instanceof Error && error.name === 'AbortError') {
          throw new Error(
            'OSV vulnerability lookup timed out or was cancelled.'
          );
        }
        throw error;
      } finally {
        clearTimeout(timeout);
        signal?.removeEventListener('abort', abortFromOuter);
      }
    }

    // Hydrate each distinct advisory once. Keep detail responses inside the
    // original aggregate byte budget, caller cancellation and a bounded
    // request count/deadline. Never return an ID-only result as complete.
    const details = new Map<string, OsvVulnerability>();
    const ids = new Set<string>();
    for (const result of results) {
      for (const vulnerability of result.vulnerabilities) {
        if (!isOsvAdvisoryStub(vulnerability)) continue;
        if (!/^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/u.test(vulnerability.id))
          throw new Error('OSV advisory detail identifier is invalid.');
        ids.add(vulnerability.id);
        if (ids.size > 2048)
          throw new Error('OSV advisory detail request budget exceeded.');
      }
    }
    if (ids.size === 0) return results;
    const detailBase = new URL(endpoint);
    if (!detailBase.pathname.endsWith('/querybatch'))
      throw new Error('OSV advisory detail endpoint cannot be derived.');
    detailBase.pathname = detailBase.pathname.replace(
      /\/querybatch$/u,
      '/vulns/'
    );
    detailBase.search = '';
    detailBase.hash = '';
    const detailDeadline =
      Date.now() + Math.min(120_000, Math.max(timeoutMs, 60_000));
    for (const id of ids) {
      const remainingTime = detailDeadline - Date.now();
      if (signal?.aborted || remainingTime <= 0)
        throw new Error(
          'OSV advisory detail lookup timed out or was cancelled.'
        );
      const remainingBytes = maxTotalResponseBytes - totalResponseBytes;
      if (remainingBytes <= 0)
        throw new Error('OSV aggregate response exceeds its byte budget.');
      const controller = new AbortController();
      const timeout = setTimeout(
        () => controller.abort(),
        Math.min(timeoutMs, remainingTime)
      );
      const abortFromOuter = (): void => controller.abort();
      signal?.addEventListener('abort', abortFromOuter, { once: true });
      if (signal?.aborted) abortFromOuter();
      try {
        const response = await fetchImplementation(
          new URL(encodeURIComponent(id), detailBase),
          {
            method: 'GET',
            redirect: 'error',
            headers: { 'user-agent': 'toolip' },
            signal: controller.signal
          }
        );
        if (!response.ok)
          throw new Error(
            'OSV advisory detail request failed with HTTP ' +
              response.status +
              '.'
          );
        const bytes = await boundedResponseBytes(
          response,
          Math.min(maxResponseBytes, remainingBytes),
          remainingBytes < maxResponseBytes
            ? 'OSV aggregate response exceeds its byte budget.'
            : 'OSV advisory detail response exceeds its byte budget.'
        );
        totalResponseBytes += bytes.byteLength;
        let detail: OsvVulnerability;
        try {
          detail = JSON.parse(
            new TextDecoder('utf-8', { fatal: true }).decode(bytes)
          ) as OsvVulnerability;
        } catch {
          throw new Error(
            'OSV advisory detail returned a malformed response body.'
          );
        }
        if (
          !detail ||
          typeof detail !== 'object' ||
          detail.id !== id ||
          !Array.isArray(detail.affected) ||
          detail.affected.length === 0 ||
          (detail.aliases !== undefined &&
            (!Array.isArray(detail.aliases) ||
              detail.aliases.some((alias) => typeof alias !== 'string')))
        )
          throw new Error(
            'OSV advisory detail identity or affected records could not be verified.'
          );
        details.set(id, detail);
      } catch (error) {
        if (error instanceof Error && error.name === 'AbortError')
          throw new Error(
            'OSV advisory detail lookup timed out or was cancelled.'
          );
        throw error;
      } finally {
        clearTimeout(timeout);
        signal?.removeEventListener('abort', abortFromOuter);
      }
    }
    return results.map((result) => ({
      query: result.query,
      vulnerabilities: result.vulnerabilities.map((vulnerability) => {
        if (!isOsvAdvisoryStub(vulnerability)) return vulnerability;
        const detail = details.get(vulnerability.id);
        if (!detail) throw new Error('OSV advisory detail is missing.');
        return detail;
      })
    }));
  }
}

async function boundedResponseBytes(
  response: Response,
  maximum: number,
  exceededMessage: string
): Promise<Uint8Array> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > maximum)
    throw new Error(exceededMessage);
  if (!response.body) throw new Error('OSV response body is unavailable.');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    while (true) {
      const next = await reader.read();
      if (next.done) break;
      size += next.value.byteLength;
      if (size > maximum) throw new Error(exceededMessage);
      chunks.push(next.value);
    }
  } catch (error) {
    await reader.cancel().catch(() => undefined);
    throw error;
  } finally {
    reader.releaseLock();
  }
  const output = new Uint8Array(size);
  let offset = 0;
  for (const chunk of chunks) {
    output.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return output;
}
