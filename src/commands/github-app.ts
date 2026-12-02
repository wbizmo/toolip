import type { Command } from 'commander';
import path from 'node:path';
import os from 'node:os';
import { createHash } from 'node:crypto';
import { mkdir, lstat, open, realpath, unlink } from 'node:fs/promises';
import { runGitChecked } from '../core/git/safe-git.js';
import { scanPullRequestDiff } from '../core/diff/pr-scan.js';
import { buildPullRequestReview } from '../core/github/pr-review.js';
import { z } from 'zod';
import { readBoundedRegularFile } from '../core/bounded-file.js';
import {
  createGitHubAppScorecardScanner,
  GitHubAppWebhookService
} from '../core/github/app-webhook.js';
import { GitHubAppApiClient } from '../core/github/app-api.js';

const configurationSchema = z
  .object({
    version: z.literal(1),
    repositories: z
      .array(
        z
          .object({
            name: z
              .string()
              .regex(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u)
              .refine((name) =>
                name.split('/').every((part) => part !== '.' && part !== '..')
              ),
            installationId: z.number().int().positive().safe(),
            repositoryId: z.number().int().positive().safe(),
            root: z.string().min(1).max(4_096),
            pullRequestReview: z.boolean().optional()
          })
          .strict()
      )
      .min(1)
      .max(100)
  })
  .strict();

export type GitHubAppConfiguration = z.infer<typeof configurationSchema>;

/** Loads a bounded, no-follow local allowlist without exposing its contents. */
export async function loadGitHubAppConfiguration(
  filePath: string
): Promise<GitHubAppConfiguration> {
  const maximumBytes = 256 * 1024;
  const absolutePath = path.resolve(filePath);
  let bytes: Buffer;
  try {
    bytes = await readBoundedRegularFile(absolutePath, maximumBytes);
  } catch {
    throw new Error('GitHub App configuration must be a bounded regular file.');
  }
  let document: unknown;
  try {
    document = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    );
  } catch {
    throw new Error('GitHub App configuration is not valid UTF-8 JSON.');
  }
  const parsed = configurationSchema.safeParse(document);
  if (
    !parsed.success ||
    parsed.data.repositories.some((repo) => !path.isAbsolute(repo.root))
  )
    throw new Error(
      'GitHub App configuration does not match the supported schema.'
    );
  if (
    new Set(parsed.data.repositories.map((repo) => repo.name.toLowerCase()))
      .size !== parsed.data.repositories.length
  )
    throw new Error(
      'GitHub App configuration contains duplicate repositories.'
    );
  return parsed.data;
}

/** Resolve a missing checkout through its nearest existing ancestor; recheck at use time. */
async function canonicalPossiblyMissing(file: string): Promise<string> {
  const missing: string[] = [];
  let current = path.resolve(file);
  while (true) {
    try {
      return path.join(await realpath(current), ...missing.reverse());
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
      const parent = path.dirname(current);
      if (parent === current) throw error;
      missing.push(path.basename(current));
      current = parent;
    }
  }
}

export async function assertReviewLedgerSeparation(
  root: string,
  ledger: string
): Promise<void> {
  const canonicalLedger = await canonicalPossiblyMissing(ledger);
  for (const candidate of [
    path.resolve(root),
    await canonicalPossiblyMissing(root)
  ]) {
    for (const destination of [path.resolve(ledger), canonicalLedger]) {
      const relative = path.relative(candidate, destination);
      if (
        !path.isAbsolute(relative) &&
        relative !== '..' &&
        !relative.startsWith('..' + path.sep)
      )
        throw new Error('Review ledger must be outside target repositories');
    }
  }
}

/** GitHub PR diffs use the common ancestor; ambiguous criss-cross bases fail closed. */
export async function resolveReviewComparisonBase(
  root: string,
  base: string,
  head: string,
  signal: AbortSignal
): Promise<string> {
  const sha = /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/u;
  if (!sha.test(base) || !sha.test(head))
    throw new Error('Invalid PR revision');
  const result = await runGitChecked(
    [
      '--no-replace-objects',
      '-c',
      'protocol.allow=never',
      'merge-base',
      '--all',
      base,
      head
    ],
    {
      cwd: root,
      signal,
      timeoutMs: 30000,
      maxBuffer: 8192
    }
  );
  const common = result.toString('utf8').trim().split(/\r?\n/u);
  if (common.length !== 1 || !sha.test(common[0] ?? ''))
    throw new Error('PR comparison base unavailable or ambiguous');
  return common[0] ?? '';
}

type ServeOptions = {
  config: string;
  host: string;
  port: string;
  scheduleHours: string;
  stateFile: string;
  offline?: boolean;
};

async function serve(options: ServeOptions): Promise<void> {
  const secret = process.env.TOOLIP_GITHUB_APP_WEBHOOK_SECRET;
  const appId = process.env.TOOLIP_GITHUB_APP_ID;
  const privateKey = process.env.TOOLIP_GITHUB_APP_PRIVATE_KEY;
  if (!secret || !appId || !privateKey)
    throw new Error(
      'Set TOOLIP_GITHUB_APP_WEBHOOK_SECRET, TOOLIP_GITHUB_APP_ID, and TOOLIP_GITHUB_APP_PRIVATE_KEY before starting the webhook service.'
    );
  const port = Number(options.port);
  const scheduleHours = Number(options.scheduleHours);
  if (!Number.isSafeInteger(port) || port < 0 || port > 65_535)
    throw new Error('--port must be between 0 and 65535.');
  if (
    !Number.isFinite(scheduleHours) ||
    scheduleHours < 0 ||
    scheduleHours > 168
  )
    throw new Error('--schedule-hours must be between 0 and 168.');
  const configuration = await loadGitHubAppConfiguration(options.config);
  const api = new GitHubAppApiClient({ appId, privateKey });
  const scan = createGitHubAppScorecardScanner({
    offline: options.offline ?? true
  });
  const reviewLedger = path.resolve(options.stateFile + '.reviews');
  if (configuration.repositories.some((r) => r.pullRequestReview)) {
    const parent = path.dirname(reviewLedger);
    await mkdir(parent, { recursive: true, mode: 0o700 });
    if ((await realpath(parent)) !== parent)
      throw new Error('Review ledger parent must not resolve through links');
    for (const repository of configuration.repositories)
      await assertReviewLedgerSeparation(repository.root, reviewLedger);
    await mkdir(reviewLedger, { mode: 0o700 }).catch(
      (error: NodeJS.ErrnoException) => {
        if (error.code !== 'EEXIST') throw error;
      }
    );
    const info = await lstat(reviewLedger);
    if (
      !info.isDirectory() ||
      info.isSymbolicLink() ||
      (process.platform !== 'win32' && (info.mode & 0o077) !== 0)
    )
      throw new Error('Review ledger must be private');
  }
  const service = new GitHubAppWebhookService({
    webhookSecret: secret,
    repositories: configuration.repositories,
    stateFile: options.stateFile,
    verifyPullRequestEvent: (work, repository, signal) =>
      api.isPullRequestEventCurrent(work, repository, signal),
    scan: async (work, repository, signal) => {
      if (work.kind !== 'pull-request') return scan(work, repository, signal);
      if (
        !repository.pullRequestReview ||
        !work.baseRevision ||
        !work.revision ||
        !work.pullRequestNumber ||
        signal.aborted
      )
        return {
          status: 'incomplete',
          findingCount: 0,
          reason: 'pr-review-unavailable'
        };
      await assertReviewLedgerSeparation(repository.root, reviewLedger);
      const comparisonBase = await resolveReviewComparisonBase(
        repository.root,
        work.baseRevision,
        work.revision,
        signal
      );
      const result = await scanPullRequestDiff(
        repository.root,
        comparisonBase,
        work.revision,
        signal,
        { onlineAdvisories: options.offline === false }
      );
      if (signal.aborted)
        return {
          status: 'incomplete',
          findingCount: 0,
          reason: 'pr-review-cancelled'
        };
      const review = buildPullRequestReview(
        result,
        comparisonBase,
        work.revision
      );
      const identity = createHash('sha256')
        .update(
          JSON.stringify([
            work.installationId,
            work.repositoryId,
            work.pullRequestNumber,
            work.baseRevision,
            work.revision
          ])
        )
        .digest('hex');
      const state = await api.publishPullRequestReview(
        work,
        repository,
        review,
        async () => {
          if (signal.aborted) return false;
          try {
            const handle = await open(
              path.join(reviewLedger, identity),
              'wx',
              0o600
            );
            try {
              await handle.writeFile('claimed\n');
              await handle.sync();
            } finally {
              await handle.close();
            }
            return true;
          } catch (error) {
            if ((error as NodeJS.ErrnoException).code === 'EEXIST')
              return false;
            throw error;
          }
        },
        signal,
        async () => {
          await unlink(path.join(reviewLedger, identity));
        }
      );
      return {
        status: 'incomplete',
        findingCount: result.introduced.length,
        revision: work.revision,
        reason:
          state === 'published'
            ? 'pr-diff-only'
            : state === 'duplicate'
              ? 'pr-review-already-claimed'
              : 'pr-review-stale'
      };
    },
    publishResult: (work, repository, summary, signal) =>
      work.kind === 'pull-request'
        ? Promise.resolve()
        : api.createSecurityCheck(work, repository, summary, signal),
    audit(entry) {
      process.stderr.write(`${JSON.stringify(entry)}\n`);
    }
  });
  const listener = await service.listen(port, options.host);
  const address = listener.address();
  const interval =
    scheduleHours > 0
      ? setInterval(
          () => service.scheduleAll(),
          scheduleHours * 60 * 60 * 1_000
        )
      : undefined;
  process.stdout.write(
    `${JSON.stringify({ event: 'github-app-webhook-listening', host: options.host, address, scheduledRepositories: scheduleHours > 0 ? configuration.repositories.length : 0 })}\n`
  );
  await new Promise<void>((resolve) => {
    const stop = (): void => resolve();
    process.once('SIGINT', stop);
    process.once('SIGTERM', stop);
  });
  if (interval) clearInterval(interval);
  await service.close();
}

/** Registers the opt-in, read-only GitHub App webhook and schedule runner. */
export function registerGitHubAppCommand(program: Command): void {
  const command = program
    .command('github-app')
    .description('Run an opt-in read-only GitHub App webhook scanner.');
  command
    .command('serve')
    .description(
      'Start a signed-webhook server for allowlisted local checkouts.'
    )
    .option(
      '--config <file>',
      'Local JSON repository allowlist.',
      'toolip.github-app.json'
    )
    .option(
      '--host <host>',
      'Bind address; use a TLS-terminating reverse proxy for public webhooks.',
      '127.0.0.1'
    )
    .option('--port <port>', 'HTTP listen port.', '8787')
    .option(
      '--state-file <file>',
      'Private durable webhook replay/suspension journal.',
      path.join(os.homedir(), '.toolip-github-app-state', 'deliveries.json')
    )
    .option(
      '--schedule-hours <hours>',
      'Run allowlisted scheduled scans at this interval; zero disables scheduling.',
      '24'
    )
    .option(
      '--online',
      'Allow public advisory-provider requests; scoped package names remain withheld.'
    )
    .action(
      async (options: Omit<ServeOptions, 'offline'> & { online?: boolean }) => {
        try {
          await serve({ ...options, offline: options.online !== true });
        } catch (error) {
          const message =
            error instanceof Error
              ? error.message
              : 'GitHub App service failed.';
          process.stderr.write(
            `${JSON.stringify({ event: 'github-app-start-failed', reason: message.slice(0, 300) })}\n`
          );
          process.exitCode = 1;
        }
      }
    );
}
