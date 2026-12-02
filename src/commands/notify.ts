import type { Command } from 'commander';
import path from 'node:path';
import { lstat, realpath } from 'node:fs/promises';
import { z } from 'zod';
import { readBoundedUtf8File } from '../core/bounded-file.js';
import { readHmacKeyFile } from '../core/secure-key-file.js';
import {
  buildNotification,
  deliverNotification,
  validateNotificationTarget
} from '../core/notifications.js';
import { ToolipError } from '../errors/toolip-error.js';

const kind = z.enum([
  'critical-introduced',
  'kev-update',
  'sla-breach',
  'incomplete-scan',
  'signed-release'
]);
const eventSchema = z
  .object({
    schema: z.literal('toolip.dev/notification/v1'),
    id: z.string(),
    kind,
    createdAt: z.string(),
    count: z.number()
  })
  .strict();
const configSchema = z
  .object({
    version: z.literal(1),
    provider: z.enum(['slack', 'teams', 'webhook']),
    target: z.string().max(4096),
    targetId: z.string(),
    allowedHosts: z.array(z.string()).min(1).max(64),
    allowedKinds: z.array(kind).min(1).max(5),
    ledgerDirectory: z.string(),
    signingKey: z.string().optional(),
    signingKeyId: z.string().optional()
  })
  .strict();

async function operatorFile(
  file: string,
  root: string,
  secret = false
): Promise<string> {
  if (!path.isAbsolute(file))
    throw new Error('Operator files must use absolute paths.');
  const info = await lstat(file);
  if (
    !info.isFile() ||
    info.isSymbolicLink() ||
    (secret && process.platform !== 'win32' && (info.mode & 0o077) !== 0)
  )
    throw new Error('Invalid operator file.');
  const canonical = await realpath(file);
  const relative = path.relative(root, canonical);
  if (
    !path.isAbsolute(relative) &&
    relative !== '..' &&
    !relative.startsWith(`..${path.sep}`)
  )
    throw new Error('Operator files must remain outside the target.');
  return canonical;
}

export function registerNotifyCommand(program: Command): void {
  const notify = program
    .command('notify')
    .description('Explicitly send summary-only developer-owned notifications.');
  notify
    .command('send <event>')
    .requiredOption(
      '--config <file>',
      'External owner-only target configuration JSON.'
    )
    .option('--path <path>', 'Target project path.', process.cwd())
    .option(
      '--send',
      'Explicitly authorize network delivery; otherwise validate only.'
    )
    .action(
      async (
        eventPath: string,
        options: { config: string; path: string; send?: boolean }
      ) => {
        try {
          const root = await realpath(options.path);
          const config = configSchema.parse(
            JSON.parse(
              await readBoundedUtf8File(
                await operatorFile(options.config, root, true),
                16384
              )
            )
          );
          const event = eventSchema.parse(
            JSON.parse(
              await readBoundedUtf8File(
                await operatorFile(eventPath, root),
                4096
              )
            )
          );
          let signing: { key: Buffer; keyId: string } | undefined;
          if (config.provider === 'webhook') {
            if (!config.signingKey || !config.signingKeyId)
              throw new Error('Signing key required.');
            const key = await readHmacKeyFile(
              await operatorFile(config.signingKey, root, true)
            );
            signing = { key: key.key, keyId: config.signingKeyId };
          }
          buildNotification(event, config.provider, signing);
          validateNotificationTarget(
            config.provider,
            config.target,
            config.allowedHosts
          );
          if (!options.send) {
            console.log(
              'Toolip notification validated; no network request sent.'
            );
            return;
          }
          const result = await deliverNotification({
            ...config,
            event,
            signing,
            projectRoot: root
          });
          console.log(`Toolip notification: ${result}`);
          if (result !== 'delivered') process.exitCode = 1;
        } catch {
          throw new ToolipError(
            'Notification configuration or delivery failed. Check external target configuration and ledger.',
            { code: 'NOTIFICATION_FAILED', exitCode: 1 }
          );
        }
      }
    );
}
