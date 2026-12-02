import { createHmac, createHash } from 'node:crypto';
import { request } from 'node:https';
import { mkdir, open, lstat, realpath } from 'node:fs/promises';
import path from 'node:path';

type Kind =
  | 'critical-introduced'
  | 'kev-update'
  | 'sla-breach'
  | 'incomplete-scan'
  | 'signed-release';
export type NotificationEvent = {
  schema: 'toolip.dev/notification/v1';
  id: string;
  kind: Kind;
  createdAt: string;
  count: number;
};
export type NotificationProvider = 'slack' | 'teams' | 'webhook';
type SigningKey = { key: Buffer; keyId: string };
const idPattern = /^[a-f0-9]{64}$/u;
const keyPattern = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const labels: Record<Kind, string> = {
  'critical-introduced': 'newly introduced critical findings',
  'kev-update': 'known-exploited advisory updates',
  'sla-breach': 'security remediation deadline breaches',
  'incomplete-scan': 'incomplete scans',
  'signed-release': 'signed release status events'
};

export function buildNotification(
  event: NotificationEvent,
  provider: NotificationProvider,
  signing?: SigningKey
) {
  if (
    event.schema !== 'toolip.dev/notification/v1' ||
    !idPattern.test(event.id) ||
    !Object.hasOwn(labels, event.kind) ||
    !Number.isSafeInteger(event.count) ||
    event.count < 0 ||
    event.count > 1000000 ||
    !Number.isFinite(Date.parse(event.createdAt)) ||
    new Date(event.createdAt).toISOString() !== event.createdAt
  )
    throw new TypeError('Invalid notification event');
  const summary = `Toolip: ${event.count} ${labels[event.kind]}.`;
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    'idempotency-key': event.id
  };
  let body: string;
  if (provider === 'slack') body = JSON.stringify({ text: summary });
  else if (provider === 'teams')
    body = JSON.stringify({
      type: 'message',
      attachments: [
        {
          contentType: 'application/vnd.microsoft.card.adaptive',
          content: {
            type: 'AdaptiveCard',
            version: '1.2',
            body: [{ type: 'TextBlock', text: summary, wrap: true }]
          }
        }
      ]
    });
  else if (provider === 'webhook') {
    if (
      !signing ||
      signing.key.length < 32 ||
      signing.key.length > 128 ||
      !keyPattern.test(signing.keyId)
    )
      throw new TypeError('Invalid webhook signing key');
    body = JSON.stringify({
      schema: event.schema,
      id: event.id,
      kind: event.kind,
      createdAt: event.createdAt,
      count: event.count
    });
    const mac = createHmac('sha256', signing.key)
      .update([event.createdAt, event.id, signing.keyId, body].join('\n'))
      .digest('hex');
    headers['x-toolip-key-id'] = signing.keyId;
    headers['x-toolip-timestamp'] = event.createdAt;
    headers['x-toolip-signature'] = `sha256=${mac}`;
  } else throw new TypeError('Unknown notification provider');
  return { body, headers };
}

/** Targets are administrator supplied, never derived from findings or project files. */
export function validateNotificationTarget(
  provider: NotificationProvider,
  raw: string,
  allowedHosts: readonly string[]
): URL {
  if (
    typeof raw !== 'string' ||
    raw.length > 4096 ||
    allowedHosts.length === 0 ||
    allowedHosts.length > 64 ||
    [...raw].some((char) => {
      const n = char.charCodeAt(0);
      return n <= 32 || n === 127;
    })
  )
    throw new TypeError('Invalid notification target');
  const url = new URL(raw);
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.hash ||
    (url.port && url.port !== '443') ||
    !allowedHosts.includes(url.hostname) ||
    !/^[a-z0-9][a-z0-9.-]*[a-z0-9]$/u.test(url.hostname) ||
    url.hostname.includes('..')
  )
    throw new TypeError('Notification target is outside explicit HTTPS policy');
  if (
    provider === 'slack' &&
    !['hooks.slack.com', 'hooks.slack-gov.com'].includes(url.hostname)
  )
    throw new TypeError('Unexpected Slack target');
  if (!['slack', 'teams', 'webhook'].includes(provider))
    throw new TypeError('Unknown notification provider');
  return url;
}

export type NotificationDelivery =
  'delivered' | 'duplicate-or-uncertain' | 'denied' | 'rejected' | 'uncertain';
/** Explicit delivery only. A persistent claim prevents replay after ambiguous delivery.
 * No automatic redirect or retry: exactly-once requires recipient cooperation.
 * The operator-controlled ledger directory must be outside scanned projects.
 */
export async function deliverNotification(input: {
  event: NotificationEvent;
  provider: NotificationProvider;
  target: string;
  allowedHosts: readonly string[];
  allowedKinds: readonly Kind[];
  ledgerDirectory: string;
  projectRoot: string;
  targetId: string;
  signing?: SigningKey;
  signal?: AbortSignal;
  timeoutMs?: number;
}): Promise<NotificationDelivery> {
  const payload = buildNotification(input.event, input.provider, input.signing);
  if (!input.allowedKinds.includes(input.event.kind)) return 'denied';
  if (!keyPattern.test(input.targetId) || input.signal?.aborted)
    return 'denied';
  const target = validateNotificationTarget(
    input.provider,
    input.target,
    input.allowedHosts
  );
  const timeout = input.timeoutMs ?? 10000;
  if (!Number.isSafeInteger(timeout) || timeout < 100 || timeout > 60000)
    throw new TypeError('Invalid notification timeout');
  const root = await realpath(input.projectRoot);
  const requested = path.resolve(input.ledgerDirectory);
  const parent = await realpath(path.dirname(requested));
  const directory = path.join(parent, path.basename(requested));
  const relative = path.relative(root, directory);
  if (
    !path.isAbsolute(relative) &&
    relative !== '..' &&
    !relative.startsWith(`..${path.sep}`)
  )
    throw new TypeError('Notification ledger must be outside project');
  await mkdir(directory, { mode: 0o700, recursive: false }).catch((error) => {
    if (error.code !== 'EEXIST') throw error;
  });
  const info = await lstat(directory);
  if (
    !info.isDirectory() ||
    info.isSymbolicLink() ||
    (await realpath(directory)) !== directory ||
    (process.platform !== 'win32' && (info.mode & 0o077) !== 0)
  )
    throw new TypeError('Unsafe notification ledger');
  const claim = createHash('sha256')
    .update(input.targetId)
    .update('\0')
    .update(input.event.id)
    .digest('hex');
  try {
    const handle = await open(path.join(directory, claim), 'wx', 0o600);
    try {
      await handle.writeFile('claimed\n');
      await handle.sync();
    } finally {
      await handle.close();
    }
  } catch (error) {
    if (
      error &&
      typeof error === 'object' &&
      'code' in error &&
      error.code === 'EEXIST'
    )
      return 'duplicate-or-uncertain';
    throw error;
  }
  if (input.signal?.aborted) return 'uncertain';
  return await new Promise<NotificationDelivery>((resolve) => {
    let settled = false;
    const done = (result: NotificationDelivery) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(result);
    };
    const req = request(
      target,
      {
        method: 'POST',
        headers: {
          ...payload.headers,
          'content-length': Buffer.byteLength(payload.body)
        },
        signal: input.signal,
        agent: false
      },
      (res) => {
        const status = res.statusCode ?? 0;
        res.destroy(); // Never read, log or follow a provider-controlled response.
        done(
          status >= 200 && status < 300
            ? 'delivered'
            : status >= 300 && status < 500
              ? 'rejected'
              : 'uncertain'
        );
      }
    );
    const timer = setTimeout(() => {
      req.destroy();
      done('uncertain');
    }, timeout);
    timer.unref();
    req.on('error', () => done('uncertain'));
    req.end(payload.body);
  });
}
