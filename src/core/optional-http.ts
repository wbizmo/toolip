import { createScanBudget, withBudget } from './scan-budget.js';
import { ToolipError } from '../errors/toolip-error.js';

export type OptionalHttpOptions = {
  allowed: boolean;
  offline?: boolean;
  signal?: AbortSignal;
  fetchImplementation?: typeof fetch;
  method?: 'GET' | 'POST' | 'HEAD' | 'PATCH';
  headers?: Record<string, string>;
  body?: string;
  maxBytes?: number;
  timeoutMs?: number;
  retryRead?: boolean;
  /** Only a semantically read-only POST may opt into retry. */
  retryReadPost?: boolean;
  credentialDeadlineAt?: number;
  onDispatch?: () => void;
  onHttpFailure?: (status: number) => void;
  acceptEmptyList404?: boolean;
};

/** Only trusted callers choose destinations. Never follow provider redirects. */
export async function optionalJson(
  url: URL,
  options: OptionalHttpOptions
): Promise<unknown> {
  if (!options.allowed || options.offline)
    throw new ToolipError('Network access was not authorized.', {
      code: 'NETWORK_CONSENT_REQUIRED'
    });
  if (
    url.username ||
    url.password ||
    url.hash ||
    (url.protocol !== 'https:' &&
      !(url.protocol === 'http:' && url.hostname === '127.0.0.1'))
  )
    throw new ToolipError('Invalid provider destination.', {
      code: 'PROVIDER_DESTINATION_INVALID'
    });
  const maxBytes = options.maxBytes ?? 1024 * 1024;
  if (
    !Number.isSafeInteger(maxBytes) ||
    maxBytes < 1 ||
    maxBytes > 8 * 1024 * 1024 ||
    (options.body !== undefined && Buffer.byteLength(options.body) > 256 * 1024)
  )
    throw new ToolipError('Provider byte budget exceeded.', {
      code: 'PROVIDER_BUDGET_EXCEEDED'
    });
  const remaining =
    options.credentialDeadlineAt === undefined
      ? Infinity
      : options.credentialDeadlineAt - Date.now();
  if (remaining <= 0)
    throw new ToolipError('Provider credential expired before request.');
  const timeoutMs = Math.min(options.timeoutMs ?? 15_000, remaining);
  const { budget, dispose } = createScanBudget({
    totalMs: timeoutMs,
    requestTimeoutMs: timeoutMs,
    maxConcurrentRequests: 1,
    signal: options.signal
  });
  try {
    return await withBudget(
      async (signal) => {
        signal.throwIfAborted();
        if (
          options.credentialDeadlineAt !== undefined &&
          Date.now() >= options.credentialDeadlineAt
        )
          throw new ToolipError('Provider credential expired before request.');
        let response: Response;
        try {
          options.onDispatch?.();
          response = await (options.fetchImplementation ?? globalThis.fetch)(
            url,
            {
              method: options.method ?? 'GET',
              headers: options.headers,
              body: options.body,
              redirect: 'error',
              signal
            }
          );
        } catch {
          throw Object.assign(new Error('Provider request failed.'), {
            code: 'FETCH_ERROR'
          });
        }
        if (
          !response.ok &&
          !(options.acceptEmptyList404 && response.status === 404)
        ) {
          options.onHttpFailure?.(response.status);
          void response.body?.cancel().catch(() => undefined);
          throw Object.assign(
            new Error('Provider returned HTTP ' + response.status + '.'),
            { statusCode: response.status, headers: response.headers }
          );
        }
        const reader = response.body?.getReader();
        if (!reader)
          throw new ToolipError('Provider response is empty.', {
            code: 'PROVIDER_RESPONSE_INVALID'
          });
        const cancelReader = () => {
          void reader.cancel().catch(() => undefined);
        };
        signal.addEventListener('abort', cancelReader, { once: true });
        const chunks: Uint8Array[] = [];
        let bytes = 0;
        try {
          while (true) {
            signal.throwIfAborted();
            const next = await reader.read();
            if (next.done) break;
            bytes += next.value.byteLength;
            if (bytes > maxBytes || chunks.length >= 16384)
              throw new ToolipError('Provider response exceeded its budget.', {
                code: 'PROVIDER_BUDGET_EXCEEDED'
              });
            chunks.push(next.value);
          }
          signal.throwIfAborted();
          const value = JSON.parse(
            new TextDecoder('utf-8', { fatal: true }).decode(
              Buffer.concat(chunks)
            )
          ) as unknown;
          if (!response.ok) {
            const data = record(value);
            if (
              Object.keys(data).length !== 1 ||
              !Array.isArray(data.errors) ||
              data.errors.length !== 0
            )
              throw new ToolipError('Invalid empty list response.');
            return { data: { keys: [] } };
          }
          return value;
        } catch {
          throw new ToolipError(
            'Provider response was invalid, cancelled or over budget.',
            { code: 'PROVIDER_RESPONSE_INVALID' }
          );
        } finally {
          signal.removeEventListener('abort', cancelReader);
          void reader.cancel().catch(() => undefined);
          reader.releaseLock();
        }
      },
      budget,
      {
        retries:
          options.retryRead &&
          (options.method === undefined ||
            options.method === 'GET' ||
            options.method === 'HEAD' ||
            (options.method === 'POST' && options.retryReadPost === true))
            ? 2
            : 0
      }
    );
  } finally {
    dispose();
  }
}

export function record(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new ToolipError('Provider data has an invalid shape.', {
      code: 'PROVIDER_RESPONSE_INVALID'
    });
  return value as Record<string, unknown>;
}
