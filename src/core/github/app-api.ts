import { createPrivateKey, createSign } from 'node:crypto';
import type {
  GitHubAppAnnotation,
  GitHubAppRepository,
  GitHubAppScanSummary,
  GitHubAppScanWork
} from './app-webhook.js';
import type { PullRequestReview } from './pr-review.js';
import { redactSensitiveText } from '../safe-output.js';

const API_ORIGIN = 'https://api.github.com';
const API_VERSION = '2022-11-28';
const TOKEN_SAFETY_WINDOW_MS = 60_000;
const MAX_RESPONSE_BYTES = 64 * 1024;
const REPOSITORY_NAME = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/u;
const SHA = /^[a-f0-9]{40,64}$/iu;

type InstallationToken = { value: string; expiresAt: number };

export type GitHubAppApiClientOptions = {
  appId: string;
  privateKey: string | Buffer;
  fetchImplementation?: typeof fetch;
  now?: () => number;
  requestTimeoutMs?: number;
};

function base64Url(value: string | Buffer): string {
  return Buffer.from(value).toString('base64url');
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value && typeof value === 'object' && !Array.isArray(value));
}

function isRepositoryName(value: string): boolean {
  return (
    REPOSITORY_NAME.test(value) &&
    value.split('/').every((part) => part !== '.' && part !== '..')
  );
}

function checkAnnotations(value: unknown): Array<Record<string, unknown>> {
  if (!Array.isArray(value)) return [];
  const allowedSeverities = new Set([
    'critical',
    'high',
    'medium',
    'low',
    'info'
  ]);
  const output: Array<Record<string, unknown>> = [];
  for (const candidate of value) {
    if (!isRecord(candidate)) continue;
    const annotation = candidate as Partial<GitHubAppAnnotation>;
    const path = annotation.path;
    const ruleId = annotation.ruleId;
    const line = annotation.line;
    const severity = annotation.severity;
    if (
      typeof path !== 'string' ||
      path.length < 1 ||
      path.length > 4_096 ||
      path.includes('\\') ||
      path.includes('\0') ||
      path.startsWith('/') ||
      /^[A-Za-z]:/u.test(path) ||
      path.split('/').some((part) => !part || part === '.' || part === '..') ||
      redactSensitiveText(path) !== path ||
      !Number.isSafeInteger(line) ||
      (line as number) < 1 ||
      (line as number) > 2_147_483_647 ||
      typeof severity !== 'string' ||
      !allowedSeverities.has(severity) ||
      typeof ruleId !== 'string' ||
      !/^[A-Za-z0-9_.:-]{1,128}$/u.test(ruleId) ||
      redactSensitiveText(ruleId) !== ruleId
    )
      continue;
    const level =
      severity === 'critical' || severity === 'high'
        ? 'failure'
        : severity === 'medium'
          ? 'warning'
          : 'notice';
    output.push({
      path,
      start_line: line,
      end_line: line,
      annotation_level: level,
      message: `Toolip reported ${severity} finding ${ruleId}. Review the commit for details.`
    });
  }
  return output.slice(0, 50);
}

async function readJson(
  response: Response,
  limit = MAX_RESPONSE_BYTES
): Promise<unknown> {
  const reader = response.body?.getReader();
  if (!reader) throw new Error('github-api-empty-response');
  const chunks: Uint8Array[] = [];
  let bytes = 0;
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      bytes += part.value.byteLength;
      if (bytes > limit) {
        await reader.cancel();
        throw new Error('github-api-response-too-large');
      }
      chunks.push(part.value);
    }
  } finally {
    reader.releaseLock();
  }
  return JSON.parse(
    new TextDecoder('utf-8', { fatal: true }).decode(
      Buffer.concat(
        chunks.map((item) => Buffer.from(item)),
        bytes
      )
    )
  ) as unknown;
}

/** GitHub App API client restricted to one allowlisted repository and checks:write. */
export class GitHubAppApiClient {
  private readonly appId: string;
  private readonly privateKey: ReturnType<typeof createPrivateKey>;
  private readonly fetchImplementation: typeof fetch;
  private readonly now: () => number;
  private readonly requestTimeoutMs: number;
  private readonly tokens = new Map<string, InstallationToken>();

  constructor(options: GitHubAppApiClientOptions) {
    if (!/^[1-9][0-9]{0,19}$/u.test(options.appId))
      throw new Error('GitHub App ID is invalid.');
    this.appId = options.appId;
    this.privateKey = createPrivateKey(options.privateKey);
    const modulusLength = this.privateKey.asymmetricKeyDetails?.modulusLength;
    if (
      this.privateKey.asymmetricKeyType !== 'rsa' ||
      !Number.isSafeInteger(modulusLength) ||
      (modulusLength ?? 0) < 2_048
    )
      throw new Error(
        'GitHub App private key must use RSA with at least 2048 bits.'
      );
    this.fetchImplementation = options.fetchImplementation ?? globalThis.fetch;
    this.now = options.now ?? Date.now;
    this.requestTimeoutMs = options.requestTimeoutMs ?? 10_000;
    if (
      !Number.isSafeInteger(this.requestTimeoutMs) ||
      this.requestTimeoutMs < 1_000 ||
      this.requestTimeoutMs > 60_000
    )
      throw new RangeError(
        'GitHub API timeout must be between 1000 and 60000.'
      );
  }

  /** Creates a minimal checks:write installation token limited to one repository ID. */
  async createSecurityCheck(
    work: GitHubAppScanWork,
    repository: GitHubAppRepository,
    summary: GitHubAppScanSummary,
    signal?: AbortSignal
  ): Promise<void> {
    if (
      work.installationId !== repository.installationId ||
      work.repository !== repository.name.toLowerCase() ||
      work.repositoryId !== repository.repositoryId ||
      !isRepositoryName(repository.name) ||
      !/^[A-Za-z0-9-]{1,128}$/u.test(work.deliveryId) ||
      !['complete', 'incomplete', 'failed'].includes(summary.status) ||
      !Number.isSafeInteger(summary.findingCount) ||
      summary.findingCount < 0
    )
      throw new Error('github-check-identity-mismatch');
    if (work.revision && !summary.revision)
      throw new Error('github-check-revision-unavailable');
    const headSha = summary.revision ?? work.revision;
    if (!headSha || !SHA.test(headSha))
      throw new Error('github-check-revision-unavailable');
    if (
      work.revision &&
      summary.revision &&
      summary.revision.toLowerCase() !== work.revision.toLowerCase()
    )
      throw new Error('github-check-revision-mismatch');
    const [owner, name] = repository.name.split('/');
    if (!owner || !name) throw new Error('github-check-repository-invalid');
    const token = await this.installationToken(repository, signal);
    const conclusion =
      summary.status === 'complete' && summary.findingCount === 0
        ? 'success'
        : 'failure';
    const title =
      summary.status === 'complete'
        ? summary.findingCount === 0
          ? 'Toolip scan completed with no findings'
          : `Toolip found ${Math.min(summary.findingCount, 1_000_000)} issue(s)`
        : `Toolip scan ${summary.status}`;
    const body = {
      name: 'Toolip Security',
      head_sha: headSha.toLowerCase(),
      external_id: work.deliveryId.slice(0, 128),
      status: 'completed',
      conclusion,
      completed_at: new Date(this.now()).toISOString(),
      details_url: 'https://www.zivoralabs.xyz/open-source/toolip/',
      output: {
        title,
        summary:
          summary.status === 'complete'
            ? `Analysis completed. Finding count: ${Math.min(summary.findingCount, 1_000_000)}.`
            : 'Analysis coverage was incomplete or failed. Review the protected runner audit log; this check fails closed.',
        annotations: checkAnnotations(summary.annotations)
      }
    };
    await this.apiRequest(
      `/repos/${encodeURIComponent(owner)}/${encodeURIComponent(name)}/check-runs`,
      token,
      { method: 'POST', body: JSON.stringify(body) },
      signal,
      async (response) => {
        if (response.status !== 201) {
          await response.body?.cancel();
          throw new Error('github-check-run-publication-failed');
        }
        await response.body?.cancel();
      }
    );
  }

  /** Verify an authenticated webhook against current GitHub PR state before queue mutation. */
  async isPullRequestEventCurrent(
    work: GitHubAppScanWork,
    repository: GitHubAppRepository,
    signal?: AbortSignal
  ): Promise<boolean> {
    if (
      !repository.pullRequestReview ||
      work.kind !== 'pull-request' ||
      work.repository !== repository.name.toLowerCase() ||
      work.repositoryId !== repository.repositoryId ||
      work.installationId !== repository.installationId ||
      !isRepositoryName(repository.name) ||
      !Number.isSafeInteger(work.pullRequestNumber) ||
      (work.pullRequestNumber ?? 0) < 1 ||
      !work.baseRevision ||
      !SHA.test(work.baseRevision) ||
      !work.revision ||
      !SHA.test(work.revision)
    )
      return false;
    const token = await this.installationToken(
      repository,
      signal,
      'pull_requests'
    );
    const [owner, name] = repository.name.split('/');
    if (!owner || !name) return false;
    const pr = await this.apiRequest(
      '/repos/' +
        encodeURIComponent(owner) +
        '/' +
        encodeURIComponent(name) +
        '/pulls/' +
        work.pullRequestNumber,
      token,
      { method: 'GET' },
      signal,
      async (response) => {
        if (response.status !== 200) {
          await response.body?.cancel();
          throw new Error('github-review-read-failed');
        }
        return readJson(response);
      }
    );
    return (
      isRecord(pr) &&
      pr.number === work.pullRequestNumber &&
      isRecord(pr.base) &&
      pr.base.sha === work.baseRevision &&
      isRecord(pr.base.repo) &&
      pr.base.repo.id === repository.repositoryId &&
      isRecord(pr.head) &&
      pr.head.sha === work.revision &&
      isRecord(pr.head.repo) &&
      pr.head.repo.id === work.headRepositoryId &&
      (work.closed
        ? pr.state === 'closed' || (pr.state === 'open' && pr.draft === true)
        : pr.state === 'open' && pr.draft === false)
    );
  }

  /** A separate PR-write token is issued only for an explicitly opted-in repository. */
  async publishPullRequestReview(
    work: GitHubAppScanWork,
    repository: GitHubAppRepository,
    review: PullRequestReview,
    claim: () => Promise<boolean>,
    signal?: AbortSignal,
    releaseUnwrittenClaim?: () => Promise<void>
  ): Promise<'published' | 'stale' | 'duplicate'> {
    if (
      !repository.pullRequestReview ||
      work.kind !== 'pull-request' ||
      work.repository !== repository.name.toLowerCase() ||
      work.installationId !== repository.installationId ||
      work.repositoryId !== repository.repositoryId ||
      !isRepositoryName(repository.name) ||
      !Number.isSafeInteger(work.pullRequestNumber) ||
      (work.pullRequestNumber ?? 0) < 1 ||
      !Number.isSafeInteger(work.headRepositoryId) ||
      (work.headRepositoryId ?? 0) < 1 ||
      !work.baseRevision ||
      !SHA.test(work.baseRevision) ||
      !work.revision ||
      !SHA.test(work.revision) ||
      review.commit_id !== work.revision ||
      review.event !== 'COMMENT' ||
      review.comments.length > 25 ||
      signal?.aborted
    )
      throw new Error('github-review-identity-mismatch');
    if (
      review.reconcileAbsent === true &&
      (!Array.isArray(review.activeFindingKeys) ||
        review.activeFindingKeys.length > 20_000 ||
        !review.activeFindingKeys.every((key) => /^[a-f0-9]{64}$/u.test(key)))
    )
      throw new Error('github-review-reconciliation-metadata-invalid');
    if (
      review.resolvedFindingKeys !== undefined &&
      (!Array.isArray(review.resolvedFindingKeys) ||
        review.resolvedFindingKeys.length > 20_000 ||
        !review.resolvedFindingKeys.every((key) => /^[a-f0-9]{64}$/u.test(key)))
    )
      throw new Error('github-review-reconciliation-metadata-invalid');
    const token = await this.installationToken(
      repository,
      signal,
      'pull_requests'
    );
    const [owner, name] = repository.name.split('/');
    if (!owner || !name) throw new Error('github-review-repository-invalid');
    const endpoint =
      '/repos/' +
      encodeURIComponent(owner) +
      '/' +
      encodeURIComponent(name) +
      '/pulls/' +
      work.pullRequestNumber;
    const current = async (): Promise<boolean> => {
      const pr = await this.apiRequest(
        endpoint,
        token,
        { method: 'GET' },
        signal,
        async (response) => {
          if (response.status !== 200) {
            await response.body?.cancel();
            throw new Error('github-review-read-failed');
          }
          return readJson(response);
        }
      );
      return (
        isRecord(pr) &&
        pr.number === work.pullRequestNumber &&
        pr.state === 'open' &&
        pr.draft === false &&
        isRecord(pr.base) &&
        pr.base.sha === work.baseRevision &&
        isRecord(pr.base.repo) &&
        pr.base.repo.id === repository.repositoryId &&
        isRecord(pr.head) &&
        pr.head.sha === work.revision &&
        isRecord(pr.head.repo) &&
        pr.head.repo.id === work.headRepositoryId
      );
    };
    if (!(await current()) || signal?.aborted) return 'stale';
    // The authenticated App identity, not a marker alone, determines ownership.
    const app = await this.apiRequest(
      '/app',
      'Bearer ' + this.createJwt(),
      { method: 'GET' },
      signal,
      async (response) => {
        if (response.status !== 200) {
          await response.body?.cancel();
          throw new Error('github-review-app-identity-unavailable');
        }
        return readJson(response);
      }
    );
    if (
      !isRecord(app) ||
      String(app.id) !== this.appId ||
      typeof app.slug !== 'string' ||
      !/^[a-z0-9-]{1,100}$/u.test(app.slug)
    )
      throw new Error('github-review-app-identity-invalid');
    const login = app.slug + '[bot]';
    const marker = /<!-- toolip-finding:(v2:)?([a-f0-9]{64}) -->$/u;
    const existing = new Map<
      string,
      { id: number; body: string; path: string }
    >();
    const repliedTo = new Set<number>();
    for (let page = 1; page <= 8; page++) {
      const list = await this.apiRequest(
        endpoint + '/comments?per_page=25&page=' + page,
        token,
        { method: 'GET' },
        signal,
        async (response) => {
          if (response.status !== 200) {
            await response.body?.cancel();
            throw new Error('github-review-comments-unavailable');
          }
          return readJson(response, 4 * 1024 * 1024);
        }
      );
      if (!Array.isArray(list) || list.length > 25)
        throw new Error('github-review-comments-invalid');
      for (const item of list) {
        if (!isRecord(item)) continue;
        if (
          Number.isSafeInteger(item.in_reply_to_id) &&
          (item.in_reply_to_id as number) > 0
        )
          repliedTo.add(item.in_reply_to_id as number);
        if (
          !Number.isSafeInteger(item.id) ||
          (item.id as number) < 1 ||
          !isRecord(item.user) ||
          item.user.login !== login ||
          item.user.type !== 'Bot' ||
          typeof item.body !== 'string' ||
          typeof item.path !== 'string'
        )
          continue;
        const match = marker.exec(item.body);
        const identity = match?.[2]
          ? (match[1] ? 'v2:' : 'legacy:') + match[2]
          : undefined;
        if (identity && !existing.has(identity))
          existing.set(identity, {
            id: item.id as number,
            body: item.body,
            path: item.path
          });
      }
      if (list.length < 25) break;
      if (page === 8) throw new Error('github-review-pagination-incomplete');
    }
    const protectedIdentities = new Set<string>();
    for (const [identity, comment] of existing) {
      if (repliedTo.has(comment.id)) {
        protectedIdentities.add(identity);
        existing.delete(identity);
      }
    }
    if (!(await claim())) return 'duplicate';
    let writeAttempted = false;
    try {
      if (!(await current()) || signal?.aborted) return 'stale';
      const pending: PullRequestReview['comments'] = [];
      const reconciledIdentities = new Set<string>();
      let reconciled = 0;
      for (const comment of review.comments) {
        const match = marker.exec(comment.body);
        const identity = match?.[2]
          ? (match[1] ? 'v2:' : 'legacy:') + match[2]
          : undefined;
        if (!identity) throw new Error('github-review-fingerprint-invalid');
        if (protectedIdentities.has(identity)) continue;
        const prior = existing.get(identity);
        if (!prior || prior.path !== comment.path) {
          pending.push(comment);
          continue;
        }
        reconciledIdentities.add(identity);
        if (!(await current()) || signal?.aborted) return 'stale';
        const body = comment.body.replace(
          marker,
          'Current reviewed head: ' +
            work.revision +
            '; current verified line: ' +
            comment.line +
            '. The original GitHub thread may refer to an earlier revision.\n\n<!-- toolip-finding:' +
            (match?.[1] ? 'v2:' : '') +
            (match?.[2] ?? '') +
            ' -->'
        );
        if (prior.body !== body) {
          writeAttempted = true;
          await this.apiRequest(
            '/repos/' +
              encodeURIComponent(owner) +
              '/' +
              encodeURIComponent(name) +
              '/pulls/comments/' +
              prior.id,
            token,
            { method: 'PATCH', body: JSON.stringify({ body }) },
            signal,
            async (response) => {
              if (response.status !== 200) {
                await response.body?.cancel();
                throw new Error('github-review-reconciliation-failed');
              }
              await response.body?.cancel();
            }
          );
        }
        reconciled++;
      }
      let resolved = 0;
      let restored = 0;
      let resolutionEdits = 0;
      let resolutionOmitted = 0;
      let resolutionLimitReached = false;
      if (
        review.reconcileAbsent === true ||
        (review.activeFindingKeys?.length ?? 0) > 0 ||
        (review.resolvedFindingKeys?.length ?? 0) > 0
      ) {
        const active = new Set(review.activeFindingKeys ?? []);
        const explicitlyResolved = new Set(review.resolvedFindingKeys ?? []);
        for (const [identity, prior] of existing) {
          if (!identity.startsWith('v2:')) continue;
          const fingerprint = identity.slice(3);
          const restore = active.has(fingerprint);
          const fixedByDependencyEvidence = explicitlyResolved.has(fingerprint);
          const mayResolve = review.reconcileAbsent === true || fixedByDependencyEvidence;
          const resolvedText = prior.body.includes('<!-- toolip-resolved-at:');
          if (reconciledIdentities.has(identity)) continue;
          if (reconciledIdentities.has(identity)) continue;
          if (!restore && !mayResolve) continue;
          if (restore !== resolvedText) continue;
          if (resolutionEdits >= 25) {
            resolutionLimitReached = true;
            resolutionOmitted++;
            continue;
          }
          if (!(await current()) || signal?.aborted) return 'stale';
          const body = restore
            ? 'Toolip detected this finding in the current PR diff at reviewed head: ' +
              work.revision +
              '. No safe inline anchor is available in this review; the existing thread location is retained. The finding remains active in the diff only.\n\n<!-- toolip-finding:v2:' +
              fingerprint +
              ' -->'
            : fixedByDependencyEvidence
              ? 'Toolip verified this dependency advisory is fixed at the exact current PR head: ' +
                work.revision +
                '. Complete base/head dependency inventories and OSV comparison support this specific dependency-instance resolution; this does not assert that the repository or its full security policy is clean.\n\n<!-- toolip-resolved-at:' +
                work.revision +
                ' -->\n\n<!-- toolip-finding:v2:' +
                fingerprint +
                ' -->'
              : 'Toolip no longer detects this finding in the complete current PR diff at reviewed head: ' +
                work.revision +
                '. This statement covers the PR diff only; it does not assert that the repository is vulnerability-free or that the full policy scan passed.\n\n<!-- toolip-resolved-at:' +
                work.revision +
                ' -->\n\n<!-- toolip-finding:v2:' +
                fingerprint +
                ' -->';
          if (prior.body !== body) {
            resolutionEdits++;
            writeAttempted = true;
            await this.apiRequest(
              '/repos/' +
                encodeURIComponent(owner) +
                '/' +
                encodeURIComponent(name) +
                '/pulls/comments/' +
                prior.id,
              token,
              { method: 'PATCH', body: JSON.stringify({ body }) },
              signal,
              async (response) => {
                if (response.status !== 200) {
                  await response.body?.cancel();
                  throw new Error(
                    restore
                      ? 'github-review-restoration-failed'
                      : 'github-review-resolution-failed'
                  );
                }
                await response.body?.cancel();
              }
            );
            if (restore) restored++;
            else resolved++;
          }
        }
      }
      if (!(await current()) || signal?.aborted) return 'stale';
      const resolutionSummary =
        (review.resolvedFindingKeys?.length ?? 0) > 0 &&
        review.reconcileAbsent !== true
          ? ' Verified and resolved matching dependency advisory thread(s): ' +
            resolved +
            '; resolution requires complete base/head dependency inventories and OSV comparison. No unrelated absent finding was resolved.' +
            (resolutionLimitReached
              ? ' The per-delivery limit of 25 edits was reached.'
              : '') +
            ' Additional eligible thread updates omitted by the limit: ' +
            resolutionOmitted +
            '.'
          : review.reconcileAbsent === true
          ? ' Newly resolved absent App-owned threads: ' +
            resolved +
            '; previously resolved active threads restored: ' +
            restored +
            '; reconciliation was limited to complete evidence for the exact current PR diff' +
            (resolutionLimitReached
              ? ' and the per-delivery limit of 25 edits.'
              : '.') +
            ' Additional eligible thread updates omitted by the limit: ' +
            resolutionOmitted +
            '.'
          : ' Absent findings remain unresolved because the current diff scan did not qualify for complete-scope reconciliation. Previously resolved active threads restored: ' +
            restored +
            '; additional eligible thread updates omitted by the limit: ' +
            resolutionOmitted +
            '.';
      const publication = {
        commit_id: review.commit_id,
        event: review.event,
        comments: pending,
        body:
          review.body +
          ' Reconciled existing App-owned inline threads: ' +
          reconciled +
          '; new inline comments: ' +
          pending.length +
          '.' +
          resolutionSummary
      };
      writeAttempted = true;
      await this.apiRequest(
        endpoint + '/reviews',
        token,
        { method: 'POST', body: JSON.stringify(publication) },
        signal,
        async (response) => {
          if (response.status !== 200 && response.status !== 201) {
            await response.body?.cancel();
            throw new Error('github-review-publication-failed');
          }
          await response.body?.cancel();
        }
      );
      return 'published';    } finally {
      if (!writeAttempted) await releaseUnwrittenClaim?.();
    }
  }

  private async installationToken(
    repository: GitHubAppRepository,
    signal?: AbortSignal,
    permission: 'checks' | 'pull_requests' = 'checks'
  ): Promise<string> {
    const key =
      permission +
      ':' +
      `${repository.installationId}:${repository.repositoryId}`;
    const cached = this.tokens.get(key);
    if (cached && cached.expiresAt > this.now() + TOKEN_SAFETY_WINDOW_MS)
      return cached.value;
    this.tokens.delete(key);
    const jwt = this.createJwt();
    const document = await this.apiRequest(
      `/app/installations/${repository.installationId}/access_tokens`,
      `Bearer ${jwt}`,
      {
        method: 'POST',
        body: JSON.stringify({
          repository_ids: [repository.repositoryId],
          permissions: { [permission]: 'write' }
        })
      },
      signal,
      async (response, requestSignal) => {
        if (response.status !== 201) {
          await response.body?.cancel();
          throw new Error('github-installation-token-request-failed');
        }
        try {
          return await readJson(response);
        } catch {
          if (requestSignal.aborted)
            throw new Error('github-api-request-aborted');
          throw new Error('github-installation-token-response-invalid');
        }
      }
    );
    if (
      !isRecord(document) ||
      typeof document.token !== 'string' ||
      document.token.length < 20 ||
      document.token.length > 4_096 ||
      typeof document.expires_at !== 'string' ||
      document.repository_selection !== 'selected' ||
      !Array.isArray(document.repositories) ||
      document.repositories.length !== 1 ||
      !isRecord(document.repositories[0]) ||
      document.repositories[0].id !== repository.repositoryId ||
      !isRecord(document.permissions) ||
      document.permissions[permission] !== 'write' ||
      Object.entries(document.permissions).some(
        ([name, granted]) =>
          name !== permission && !(name === 'metadata' && granted === 'read')
      )
    )
      throw new Error('github-installation-token-response-invalid');
    const expiresAt = Date.parse(document.expires_at);
    if (
      !Number.isFinite(expiresAt) ||
      expiresAt <= this.now() + TOKEN_SAFETY_WINDOW_MS
    )
      throw new Error('github-installation-token-expiry-invalid');
    this.tokens.set(key, { value: document.token, expiresAt });
    return document.token;
  }

  private createJwt(): string {
    const nowSeconds = Math.floor(this.now() / 1_000);
    const header = base64Url(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
    const payload = base64Url(
      JSON.stringify({
        iss: this.appId,
        iat: nowSeconds - 30,
        exp: nowSeconds + 8 * 60
      })
    );
    const input = `${header}.${payload}`;
    const signer = createSign('RSA-SHA256');
    signer.update(input);
    signer.end();
    return `${input}.${signer.sign(this.privateKey).toString('base64url')}`;
  }

  private async apiRequest<T>(
    endpoint: string,
    bearer: string,
    request: { method: 'POST' | 'GET' | 'PATCH'; body?: string },
    signal: AbortSignal | undefined,
    consume: (response: Response, signal: AbortSignal) => Promise<T> | T
  ): Promise<T> {
    const controller = new AbortController();
    const onAbort = (): void => controller.abort(signal?.reason);
    let rejectAborted: ((error: Error) => void) | undefined;
    const aborted = new Promise<never>((_resolve, reject) => {
      rejectAborted = reject;
    });
    const onRequestAbort = (): void => {
      rejectAborted?.(new Error('github-api-request-aborted'));
    };
    controller.signal.addEventListener('abort', onRequestAbort, { once: true });
    if (signal?.aborted) onAbort();
    else signal?.addEventListener('abort', onAbort, { once: true });
    const timeout = setTimeout(
      () => controller.abort(new Error('github-api-timeout')),
      this.requestTimeoutMs
    );
    try {
      const operation = (async (): Promise<T> => {
        const response = await this.fetchImplementation(
          `${API_ORIGIN}${endpoint}`,
          {
            method: request.method,
            body: request.body,
            redirect: 'error',
            signal: controller.signal,
            headers: {
              accept: 'application/vnd.github+json',
              authorization: bearer.startsWith('Bearer ')
                ? bearer
                : `Bearer ${bearer}`,
              'content-type': 'application/json',
              'user-agent': 'toolip-github-app',
              'x-github-api-version': API_VERSION
            }
          }
        );
        if (response.url && new URL(response.url).origin !== API_ORIGIN) {
          await response.body?.cancel();
          throw new Error('github-api-origin-invalid');
        }
        return await consume(response, controller.signal);
      })();
      return await Promise.race([operation, aborted]);
    } finally {
      clearTimeout(timeout);
      signal?.removeEventListener('abort', onAbort);
      controller.signal.removeEventListener('abort', onRequestAbort);
    }
  }
}
