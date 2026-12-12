import { createHash, createHmac } from 'node:crypto';
import { optionalJson, record } from '../../core/optional-http.js';
import { ToolipError } from '../../errors/toolip-error.js';

export type ExternalVaultProvider = 'aws' | 'vault' | '1password';
export type VaultScope = Readonly<{ project: string; environment: string }>;
export type VaultCapabilities = Readonly<{
  get: boolean;
  list: boolean;
  set: boolean;
  rotate: boolean;
}>;
export const externalCapabilities: VaultCapabilities = Object.freeze({
  get: true,
  list: false,
  set: false,
  rotate: false
});
export type VaultConfig =
  | {
      provider: 'aws';
      region: string;
      account: string;
      accessKey: string;
      signingKey: string;
      sessionCredential: string;
      secretArn?: string;
    }
  | { provider: 'vault'; origin: string; mount: string; credential: string }
  | {
      provider: '1password';
      origin: string;
      vaultId: string;
      fieldId: string;
      credential: string;
    };

const invalid = () =>
  new ToolipError('External vault configuration or scope is invalid.', {
    code: 'VAULT_EXTERNAL_CONFIG_INVALID'
  });
const slug = (value: string): string => {
  if (!/^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u.test(value)) throw invalid();
  return value;
};
function origin(value: string): URL {
  const url = new URL(value);
  if (
    url.protocol !== 'https:' ||
    url.username ||
    url.password ||
    url.pathname !== '/' ||
    url.search ||
    url.hash
  )
    throw invalid();
  return url;
}
function credential(value: string): string {
  if (
    !value ||
    value.length > 8192 ||
    [...value].some(
      (char) => char.charCodeAt(0) < 33 || char.charCodeAt(0) === 127
    )
  )
    throw invalid();
  return value;
}
function digest(value: string): string {
  return createHash('sha256').update(value).digest('hex');
}
function mac(key: string | Buffer, value: string): Buffer {
  return createHmac('sha256', key).update(value).digest();
}

/** SigV4 for the fixed Secrets Manager GetSecretValue JSON endpoint only. */
function awsRequest(
  config: Extract<VaultConfig, { provider: 'aws' }>,
  name: string,
  now: Date,
  operation:
    'GetSecretValue' | 'PutSecretValue' | 'RotateSecret' = 'GetSecretValue',
  parameters?: Record<string, unknown>
) {
  if (
    !/^[a-z]{2}-[a-z]+-[0-9]$/u.test(config.region) ||
    config.region.startsWith('cn-') ||
    config.region.startsWith('us-iso') ||
    !/^[0-9]{12}$/u.test(config.account) ||
    !/^[A-Z0-9]{16,128}$/u.test(config.accessKey)
  )
    throw invalid();
  const key = credential(config.signingKey);
  const session = credential(config.sessionCredential);
  const date = now
    .toISOString()
    .replace(/[:-]/gu, '')
    .replace(/\.[0-9]{3}Z$/u, 'Z');
  const day = date.slice(0, 8);
  const host = 'secretsmanager.' + config.region + '.amazonaws.com';
  const body = JSON.stringify(
    parameters ?? { SecretId: name, VersionStage: 'AWSCURRENT' }
  );
  const headers: Record<string, string> = {
    'content-type': 'application/x-amz-json-1.1',
    host,
    'x-amz-date': date,
    'x-amz-security-token': session,
    'x-amz-target': 'secretsmanager.' + operation
  };
  const names = Object.keys(headers).sort();
  const signed = names.join(';');
  const canonical = [
    'POST',
    '/',
    '',
    names.map((header) => header + ':' + headers[header]).join('\n') + '\n',
    signed,
    digest(body)
  ].join('\n');
  const scope = day + '/' + config.region + '/secretsmanager/aws4_request';
  const signing = mac(
    mac(mac(mac('AWS4' + key, day), config.region), 'secretsmanager'),
    'aws4_request'
  );
  const signature = mac(
    signing,
    ['AWS4-HMAC-SHA256', date, scope, digest(canonical)].join('\n')
  ).toString('hex');
  headers.authorization =
    'AWS4-HMAC-SHA256 Credential=' +
    config.accessKey +
    '/' +
    scope +
    ', SignedHeaders=' +
    signed +
    ', Signature=' +
    signature;
  return { url: new URL('https://' + host + '/'), headers, body };
}

/** Explicit read only. No cached credentials or cross-provider fallback. */
export type VaultAuditEvent = Readonly<{
  provider: ExternalVaultProvider;
  operation: 'get' | 'list' | 'set' | 'rotate';
  outcome: 'success' | 'failed' | 'unknown';
  at: string;
}>;
export type VaultOptions = {
  consent: boolean;
  signal?: AbortSignal;
  fetchImplementation?: typeof fetch;
  now?: Date;
  audit?: (event: VaultAuditEvent) => void;
  expiresAt?: string;
  warn?: (message: string) => void;
};
function credentialDeadline(options: VaultOptions): number | undefined {
  if (!options.expiresAt) return undefined;
  return (
    Date.now() +
    Date.parse(options.expiresAt) -
    (options.now ?? new Date()).getTime()
  );
}
async function audited<T>(
  config: VaultConfig,
  operation: VaultAuditEvent['operation'],
  options: VaultOptions,
  run: () => Promise<T>,
  unknownOutcome?: () => boolean
): Promise<T> {
  let result: T;
  const event = (outcome: VaultAuditEvent['outcome']) => {
    try {
      options.audit?.({
        provider: config.provider,
        operation,
        outcome,
        at: new Date().toISOString()
      });
    } catch {
      /* Audit sink failure cannot change an acknowledged provider outcome. */
    }
  };
  try {
    options.signal?.throwIfAborted();
    if (
      !options.consent ||
      (options.expiresAt !== undefined &&
        (!Number.isFinite(Date.parse(options.expiresAt)) ||
          Date.parse(options.expiresAt) <=
            (options.now ?? new Date()).getTime() ||
          Date.parse(options.expiresAt) >
            (options.now ?? new Date()).getTime() + 24 * 60 * 60 * 1000))
    )
      throw invalid();
    result = await run();
  } catch {
    const unknown = unknownOutcome?.() === true;
    event(unknown ? 'unknown' : 'failed');
    throw new ToolipError(
      unknown
        ? 'External vault mutation outcome unknown; no automatic retry or fallback attempted.'
        : 'External vault operation failed; no secret was returned. No fallback attempted.',
      { code: 'VAULT_EXTERNAL_OPERATION_FAILED' }
    );
  }
  event('success');
  return result;
}

export async function getExternalSecret(
  config: VaultConfig,
  scope: VaultScope,
  authorizedScope: VaultScope,
  name: string,
  options: VaultOptions
): Promise<string> {
  return audited(config, 'get', options, () =>
    readExternalSecret(config, scope, authorizedScope, name, options)
  );
}

async function readExternalSecret(
  config: VaultConfig,
  scope: VaultScope,
  authorizedScope: VaultScope,
  name: string,
  options: VaultOptions
): Promise<string> {
  if (
    !options.consent ||
    slug(scope.project) !== slug(authorizedScope.project) ||
    slug(scope.environment) !== slug(authorizedScope.environment)
  )
    throw invalid();
  const key = slug(name);
  const scopedName = scope.project + '/' + scope.environment + '/' + key;
  const common = {
    allowed: true,
    signal: options.signal,
    credentialDeadlineAt: credentialDeadline(options),
    fetchImplementation: options.fetchImplementation,
    maxBytes: 256 * 1024,
    retryRead: true
  };
  let value: unknown;
  try {
    if (config.provider === 'aws') {
      const request = awsRequest(config, scopedName, options.now ?? new Date());
      const result = record(
        await optionalJson(request.url, {
          ...common,
          method: 'POST',
          retryReadPost: true,
          headers: request.headers,
          body: request.body
        })
      );
      if (
        result.Name !== scopedName ||
        typeof result.ARN !== 'string' ||
        !result.ARN.startsWith(
          'arn:aws:secretsmanager:' +
            config.region +
            ':' +
            config.account +
            ':secret:' +
            scopedName +
            '-'
        )
      )
        throw invalid();
      value = result.SecretString;
    } else if (config.provider === 'vault') {
      const url = new URL(
        '/v1/' + slug(config.mount) + '/data/' + scopedName,
        origin(config.origin)
      );
      const result = record(
        await optionalJson(url, {
          ...common,
          headers: { 'x-vault-token': credential(config.credential) }
        })
      );
      value = record(record(result.data).data).value;
    } else {
      const vaultId = slug(config.vaultId);
      const url = new URL(
        '/v1/vaults/' + vaultId + '/items/' + key,
        origin(config.origin)
      );
      const result = record(
        await optionalJson(url, {
          ...common,
          headers: { authorization: 'Bearer ' + credential(config.credential) }
        })
      );
      if (
        result.id !== key ||
        typeof result.title !== 'string' ||
        !result.title.startsWith(
          scope.project + '/' + scope.environment + '/'
        ) ||
        record(result.vault).id !== vaultId ||
        !Array.isArray(result.fields) ||
        result.fields.length > 256
      )
        throw invalid();
      const fields = result.fields
        .map(record)
        .filter((field) => field.id === slug(config.fieldId));
      if (fields.length !== 1) throw invalid();
      value = fields[0]?.value;
    }
    options.signal?.throwIfAborted();
    if (typeof value !== 'string' || Buffer.byteLength(value) > 64 * 1024)
      throw invalid();
    return value;
  } catch {
    throw new ToolipError(
      'External vault read failed; no secret was returned.',
      { code: 'VAULT_EXTERNAL_READ_FAILED' }
    );
  }
}

export function externalConfig(
  provider: string,
  env: NodeJS.ProcessEnv = process.env
): { config: VaultConfig; authorizedScope: VaultScope } {
  const authorizedScope = {
    project: env.TOOLIP_VAULT_PROJECT ?? '',
    environment: env.TOOLIP_VAULT_ENVIRONMENT ?? ''
  };
  let config: VaultConfig;
  if (provider === 'aws')
    config = {
      provider,
      region: env.AWS_REGION ?? '',
      account: env.TOOLIP_AWS_ACCOUNT ?? '',
      accessKey: env.AWS_ACCESS_KEY_ID ?? '',
      signingKey: env.AWS_SECRET_ACCESS_KEY ?? '',
      sessionCredential: env.AWS_SESSION_TOKEN ?? '',
      secretArn: env.TOOLIP_AWS_SECRET_ARN
    };
  else if (provider === 'vault')
    config = {
      provider,
      origin: env.VAULT_ADDR ?? '',
      mount: env.TOOLIP_VAULT_MOUNT ?? '',
      credential: env.VAULT_TOKEN ?? ''
    };
  else if (provider === '1password')
    config = {
      provider,
      origin: env.OP_CONNECT_HOST ?? '',
      vaultId: env.TOOLIP_OP_VAULT_ID ?? '',
      fieldId: env.TOOLIP_OP_FIELD_ID ?? '',
      credential: env.OP_CONNECT_TOKEN ?? ''
    };
  else throw invalid();
  return { config, authorizedScope };
}

export function providerCapabilities(
  provider: ExternalVaultProvider
): VaultCapabilities {
  return {
    get: true,
    list: provider === 'vault' || provider === '1password',
    set: provider === 'vault' || provider === 'aws',
    rotate: provider === 'aws'
  };
}
function scopedPrefix(scope: VaultScope, authorized: VaultScope): string {
  if (
    slug(scope.project) !== slug(authorized.project) ||
    slug(scope.environment) !== slug(authorized.environment)
  )
    throw invalid();
  return scope.project + '/' + scope.environment + '/';
}
export async function listExternalSecrets(
  config: VaultConfig,
  scope: VaultScope,
  authorized: VaultScope,
  options: VaultOptions
): Promise<string[]> {
  return audited(config, 'list', options, async () => {
    const prefix = scopedPrefix(scope, authorized);
    const common = {
      allowed: true,
      signal: options.signal,
      credentialDeadlineAt: credentialDeadline(options),
      fetchImplementation: options.fetchImplementation,
      maxBytes: 256 * 1024,
      retryRead: true
    };
    let names: unknown[];
    if (config.provider === 'vault') {
      const url = new URL(
        '/v1/' + slug(config.mount) + '/metadata/' + prefix,
        origin(config.origin)
      );
      url.searchParams.set('list', 'true');
      const response = record(
        await optionalJson(url, {
          ...common,
          headers: { 'x-vault-token': credential(config.credential) },
          acceptEmptyList404: true
        })
      );
      const keys = record(response.data).keys;
      if (
        !Array.isArray(keys) ||
        keys.length > 512 ||
        keys.some(
          (key) =>
            typeof key !== 'string' ||
            key.length > 1024 ||
            !key ||
            [...key].some(
              (char) => char.charCodeAt(0) < 32 || char.charCodeAt(0) === 127
            )
        )
      )
        throw invalid();
      const leaves = keys.filter((key: string) => !key.endsWith('/'));
      names = leaves.filter((key: string) =>
        /^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$/u.test(key)
      );
      if (leaves.length !== names.length) {
        try {
          options.warn?.(
            'Unsupported Vault leaf names omitted: ' +
              (leaves.length - names.length)
          );
        } catch {
          /* warning sink cannot change a provider outcome */
        }
      }
    } else if (config.provider === '1password') {
      const vaultId = slug(config.vaultId);
      const response = await optionalJson(
        new URL('/v1/vaults/' + vaultId + '/items', origin(config.origin)),
        {
          ...common,
          headers: { authorization: 'Bearer ' + credential(config.credential) }
        }
      );
      if (!Array.isArray(response) || response.length > 512) throw invalid();
      names = response
        .map((raw) => {
          const item = record(raw);
          if (record(item.vault).id !== vaultId) throw invalid();
          return item;
        })
        .filter(
          (item) =>
            typeof item.title === 'string' && item.title.startsWith(prefix)
        )
        .map((item) => item.id);
    } else throw invalid();
    if (names.length > 512) throw invalid();
    return [
      ...new Set(
        names.map((name) => {
          if (typeof name !== 'string') throw invalid();
          return slug(name);
        })
      )
    ].sort();
  });
}

/** Explicit mutation of existing scoped records. No blind retry after ambiguity.
 * Vault requires CAS; AWS uses a caller-pinned exact ARN and idempotency token.
 * A rotation request is accepted, not proof that the external credential rotated. */
export async function mutateExternalSecret(
  config: VaultConfig,
  scope: VaultScope,
  authorized: VaultScope,
  name: string,
  input:
    | { operation: 'set'; value: string; cas?: number; requestId?: string }
    | { operation: 'rotate'; requestId?: string },
  options: VaultOptions
): Promise<{
  state: 'updated' | 'rotation-requested' | 'version-not-current';
}> {
  if (
    input.operation === 'set' &&
    Buffer.byteLength(JSON.stringify(input.value)) > 250 * 1024
  )
    throw new ToolipError(
      'Encoded secret exceeds request budget; no request was sent.'
    );
  let dispatched = false;
  let definitiveFailure = false;
  return audited(
    config,
    input.operation,
    options,
    async () => {
      const scopedName = scopedPrefix(scope, authorized) + slug(name);
      const common = {
        allowed: true,
        signal: options.signal,
        credentialDeadlineAt: credentialDeadline(options),
        fetchImplementation: options.fetchImplementation,
        maxBytes: 256 * 1024,
        method: 'POST' as const,
        onDispatch: () => {
          dispatched = true;
        },
        onHttpFailure: (status: number) => {
          definitiveFailure =
            status >= 400 && status < 500 && status !== 408 && status !== 429;
        }
      };
      if (
        input.operation === 'set' &&
        (!input.value || Buffer.byteLength(input.value) > 64 * 1024)
      )
        throw invalid();
      if (config.provider === 'vault' && input.operation === 'set') {
        if (
          !Number.isSafeInteger(input.cas) ||
          input.cas === undefined ||
          input.cas < 1 ||
          input.cas >= Number.MAX_SAFE_INTEGER
        )
          throw invalid();
        const response = record(
          await optionalJson(
            new URL(
              '/v1/' + slug(config.mount) + '/data/' + scopedName,
              origin(config.origin)
            ),
            {
              ...common,
              method: 'PATCH',
              headers: {
                'x-vault-token': credential(config.credential),
                'content-type': 'application/merge-patch+json'
              },
              body: JSON.stringify({
                options: { cas: input.cas },
                data: { value: input.value }
              })
            }
          )
        );
        if (record(response.data).version !== input.cas + 1) throw invalid();
        return { state: 'updated' };
      }
      if (config.provider !== 'aws') throw invalid();
      const prefix =
        'arn:aws:secretsmanager:' +
        config.region +
        ':' +
        config.account +
        ':secret:' +
        scopedName +
        '-';
      const arn = config.secretArn;
      if (
        !arn?.startsWith(prefix) ||
        !/^[A-Za-z0-9]{6}$/u.test(arn.slice(prefix.length))
      )
        throw invalid();
      const requestId = input.requestId;
      if (requestId === undefined) throw invalid();
      if (!/^[A-Za-z0-9-]{32,64}$/u.test(requestId)) throw invalid();
      const operation =
        input.operation === 'set' ? 'PutSecretValue' : 'RotateSecret';
      const parameters = {
        SecretId: arn,
        ClientRequestToken: requestId,
        ...(input.operation === 'set' ? { SecretString: input.value } : {})
      };
      const request = awsRequest(
        config,
        scopedName,
        options.now ?? new Date(),
        operation,
        parameters
      );
      const result = record(
        await optionalJson(request.url, {
          ...common,
          headers: request.headers,
          body: request.body
        })
      );
      if (result.ARN !== arn || result.VersionId !== requestId) throw invalid();
      if (input.operation === 'set') {
        if (
          !Array.isArray(result.VersionStages) ||
          result.VersionStages.some((stage) => typeof stage !== 'string')
        )
          throw invalid();
        return {
          state: result.VersionStages.includes('AWSCURRENT')
            ? 'updated'
            : 'version-not-current'
        };
      }
      return { state: 'rotation-requested' };
    },
    () => dispatched && !definitiveFailure
  );
}
