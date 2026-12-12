import type { Command } from 'commander';
import {
  advise,
  loadAdviceEvidence,
  loadPatchContext,
  localModel
} from '../assistant/advice.js';
import {
  enrichAdvisories,
  matchAdvisoryClaims
} from '../providers/intelligence/advisory-enrichment.js';
import {
  externalConfig,
  getExternalSecret,
  listExternalSecrets,
  mutateExternalSecret,
  providerCapabilities,
  type VaultAuditEvent
} from '../vault/providers/external.js';
import { AdvisorySnapshotCache } from '../providers/intelligence/snapshot-cache.js';
import { readPemKeyFile } from '../core/secure-key-file.js';
import { ToolipError } from '../errors/toolip-error.js';
import { serializeJsonOutputBounded } from '../core/report-writer.js';

export function registerBatch18Commands(program: Command): void {
  for (const intent of ['explain', 'suggest-fix'] as const) {
    const command = program
      .command(intent + ' <finding>')
      .description(
        'Read-only advice from a local Toolip JSON report; model use is opt-in.'
      )
      .requiredOption('--report <file>', 'Local Toolip JSON report.')
      .requiredOption('--project-root <path>', 'Explicit project scope.')
      .option(
        '--finding-file <path>',
        'Exact report file to disambiguate a finding ID.'
      )
      .option(
        '--report-root-base <absolute-path>',
        'Original working directory for legacy relative report roots.'
      )
      .option(
        '--local-model <name>',
        'Optional operator-run network-isolated Ollama model (cloud disabled; TOOLIP_LOCAL_MODEL_NETWORK_ISOLATED=1).'
      )
      .option(
        '--allow-local-model',
        'Consent to loopback model access for this selected project.'
      )
      .option('--offline', 'Disable even optional loopback access.')
      .option('--dry-run', 'Print advice only, never modify files.')
      .option(
        '--source-line <line>',
        'Explicitly authorize one selected source line to the loopback model. Review it for sensitive data first.'
      );
    command.action(
      async (
        finding: string,
        opts: {
          report: string;
          projectRoot: string;
          localModel?: string;
          allowLocalModel?: boolean;
          offline?: boolean;
          dryRun?: boolean;
          sourceLine?: string;
          findingFile?: string;
          reportRootBase?: string;
        }
      ) => {
        if (intent === 'suggest-fix' && !opts.dryRun)
          throw new ToolipError('suggest-fix requires --dry-run.');
        if (opts.localModel && (!opts.allowLocalModel || opts.offline))
          throw new ToolipError(
            'Local model access requires explicit consent and cannot run offline.'
          );
        if (
          opts.localModel &&
          process.env.TOOLIP_LOCAL_MODEL_NETWORK_ISOLATED !== '1'
        )
          throw new ToolipError(
            'Local model requires TOOLIP_LOCAL_MODEL_NETWORK_ISOLATED=1 after verifying cloud is disabled and the daemon is network-isolated.'
          );
        const evidence = await loadAdviceEvidence(
          opts.report,
          finding,
          opts.projectRoot,
          { file: opts.findingFile, reportRootBase: opts.reportRootBase }
        );
        if (
          opts.sourceLine &&
          (intent !== 'suggest-fix' ||
            !opts.localModel ||
            !opts.allowLocalModel ||
            !evidence.location)
        )
          throw new ToolipError(
            'Source context requires explicit local-model consent, dry-run and a finding location.'
          );
        const patchContext =
          opts.sourceLine && evidence.location
            ? await loadPatchContext(
                opts.projectRoot,
                evidence.location,
                Number(opts.sourceLine)
              )
            : undefined;
        const result = await advise(evidence, intent, {
          provider: opts.localModel ? localModel(opts.localModel) : undefined,
          consent: opts.allowLocalModel,
          patchContext
        });
        console.log(serializeJsonOutputBounded(result));
        if (result.status === 'model-unavailable') process.exitCode = 3;
      }
    );
  }

  program
    .command('advisory-enrich <ids...>')
    .description(
      'Read public CVE/GHSA metadata without asserting package matches.'
    )
    .option(
      '--online',
      'Consent to disclose public advisory identifiers to GitHub and NVD.'
    )
    .option('--offline', 'Do not contact advisory providers.')
    .option('--snapshot <file>', 'Local signed advisory snapshot.')
    .option('--snapshot-public-key <file>', 'Trusted Ed25519 public key.')
    .option('--snapshot-key-id <id>', 'Expected trusted signer ID.')
    .option(
      '--snapshot-signing-key <file>',
      'Owner-only Ed25519 signing key for online refresh.'
    )
    .option('--package <name>', 'Exact local package name; never transmitted.')
    .option('--ecosystem <ecosystem>', 'Exact local ecosystem.')
    .option('--package-version <version>', 'Exact local resolved version.')
    .action(
      async (
        ids: string[],
        opts: {
          online?: boolean;
          offline?: boolean;
          snapshot?: string;
          snapshotPublicKey?: string;
          snapshotKeyId?: string;
          snapshotSigningKey?: string;
          package?: string;
          ecosystem?: string;
          packageVersion?: string;
        }
      ) => {
        const refreshing = opts.online === true && !opts.offline;
        const localIdentity =
          opts.package && opts.ecosystem && opts.packageVersion
            ? {
                name: opts.package,
                ecosystem: opts.ecosystem,
                version: opts.packageVersion
              }
            : undefined;
        if (
          (opts.package || opts.ecosystem || opts.packageVersion) &&
          !localIdentity
        )
          throw new ToolipError(
            'All three exact local identity fields are required.'
          );
        if (
          (opts.snapshotPublicKey ||
            opts.snapshotKeyId ||
            opts.snapshotSigningKey) &&
          !opts.snapshot
        )
          throw new ToolipError('Snapshot key options require a snapshot.');
        if (
          opts.snapshot &&
          (!opts.snapshotKeyId ||
            (refreshing ? !opts.snapshotSigningKey : !opts.snapshotPublicKey))
        )
          throw new ToolipError(
            'Snapshot refresh requires a signing key and ID; offline read requires a trusted public key and ID.'
          );
        const cache = opts.snapshot
          ? await AdvisorySnapshotCache.open(opts.snapshot, {
              trustedPublicKeyPem: opts.snapshotPublicKey
                ? await readPemKeyFile(opts.snapshotPublicKey)
                : undefined,
              trustedKeyId: opts.snapshotKeyId,
              signingPrivateKeyPem:
                refreshing && opts.snapshotSigningKey
                  ? await readPemKeyFile(opts.snapshotSigningKey, {
                      privateKey: true
                    })
                  : undefined,
              signingKeyId: refreshing ? opts.snapshotKeyId : undefined,
              requireSignature: !refreshing
            })
          : undefined;
        const result = await enrichAdvisories(ids, { ...opts, cache });
        let snapshotWriteFailed = false;
        if (refreshing) {
          try {
            await cache?.flush();
          } catch {
            snapshotWriteFailed = true;
          }
        }
        console.log(
          serializeJsonOutputBounded({
            ...result,
            ...(snapshotWriteFailed ? { snapshotWriteFailed: true } : {}),
            ...(localIdentity
              ? {
                  packageMatches: result.advisories.map((item) => ({
                    id: item.id,
                    ...matchAdvisoryClaims(item.sources, localIdentity)
                  }))
                }
              : {})
          })
        );
        if (
          result.state !== 'complete' ||
          snapshotWriteFailed ||
          result.snapshotWriteFailed
        )
          process.exitCode = 3;
      }
    );

  const external = program
    .command('external-vault')
    .description(
      'Explicit scoped provider operations; local vault remains independent.'
    );
  external.command('capabilities').action(() =>
    console.log(
      serializeJsonOutputBounded({
        aws: providerCapabilities('aws'),
        vault: providerCapabilities('vault'),
        '1password': providerCapabilities('1password')
      })
    )
  );
  type ExternalOptions = {
    provider: string;
    project: string;
    env: string;
    allowNetwork?: boolean;
    confirm?: boolean;
    cas?: string;
    requestId?: string;
  };
  function scoped(command: Command) {
    return command
      .requiredOption('--provider <provider>', 'aws, vault or 1password.')
      .requiredOption('--project <project>', 'Project scope.')
      .requiredOption('--env <env>', 'Environment scope.')
      .option(
        '--allow-network',
        'Explicit consent for the scoped external operation.'
      );
  }
  function inputs(opts: ExternalOptions) {
    if (!opts.allowNetwork)
      throw new ToolipError('External vault requires explicit consent.');
    const expiresAt = process.env.TOOLIP_VAULT_CREDENTIAL_EXPIRES_AT;
    if (!expiresAt)
      throw new ToolipError('Set the operator credential expiry timestamp.');
    const { config, authorizedScope } = externalConfig(opts.provider);
    return {
      config,
      authorizedScope,
      scope: { project: opts.project, environment: opts.env },
      options: {
        consent: true,
        expiresAt,
        warn: (message: string) => console.error(message),
        audit: (event: VaultAuditEvent) =>
          console.error(serializeJsonOutputBounded(event))
      }
    };
  }
  scoped(external.command('get <name>')).action(
    async (name: string, opts: ExternalOptions) => {
      const ctx = inputs(opts);
      const value = await getExternalSecret(
        ctx.config,
        ctx.scope,
        ctx.authorizedScope,
        name,
        ctx.options
      );
      process.stdout.write(value + '\n');
    }
  );
  scoped(external.command('list')).action(async (opts: ExternalOptions) => {
    const ctx = inputs(opts);
    console.log(
      serializeJsonOutputBounded(
        await listExternalSecrets(
          ctx.config,
          ctx.scope,
          ctx.authorizedScope,
          ctx.options
        )
      )
    );
  });
  scoped(external.command('set <name>'))
    .option(
      '--confirm',
      'Confirm the explicit mutation. Reads bounded secret bytes from stdin, never argv.'
    )
    .option('--cas <version>', 'Required expected Vault KV v2 version.')
    .option(
      '--request-id <id>',
      'AWS idempotency token (required for AWS writes).'
    )
    .action(async (name: string, opts: ExternalOptions) => {
      if (!opts.confirm || process.stdin.isTTY)
        throw new ToolipError(
          'Mutation requires --confirm and piped secret input.'
        );
      const ctx = inputs(opts);
      let length = 0;
      const chunks: Buffer[] = [];
      for await (const chunk of process.stdin) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        length += bytes.length;
        if (length > 64 * 1024)
          throw new ToolipError('Secret input exceeded its byte budget.');
        chunks.push(bytes);
      }
      const value = new TextDecoder('utf-8', {
        fatal: true,
        ignoreBOM: true
      }).decode(Buffer.concat(chunks));
      console.log(
        serializeJsonOutputBounded(
          await mutateExternalSecret(
            ctx.config,
            ctx.scope,
            ctx.authorizedScope,
            name,
            {
              operation: 'set',
              value,
              cas: opts.cas === undefined ? undefined : Number(opts.cas),
              requestId: opts.requestId
            },
            ctx.options
          )
        )
      );
    });
  scoped(external.command('rotate <name>'))
    .option('--confirm', 'Confirm native provider rotation request.')
    .option('--request-id <id>', 'AWS idempotency token.')
    .action(async (name: string, opts: ExternalOptions) => {
      if (!opts.confirm) throw new ToolipError('Rotation requires --confirm.');
      const ctx = inputs(opts);
      console.log(
        serializeJsonOutputBounded(
          await mutateExternalSecret(
            ctx.config,
            ctx.scope,
            ctx.authorizedScope,
            name,
            { operation: 'rotate', requestId: opts.requestId },
            ctx.options
          )
        )
      );
    });

  program
    .command('privacy')
    .description('Describe egress boundaries.')
    .command('explain')
    .description(
      'Print the local capability and optional-provider egress contract.'
    )
    .action(() =>
      console.log(
        serializeJsonOutputBounded({
          schema: 'toolip.dev/egress/v1',
          offline:
            'Provider-level controls; not an operating-system network sandbox.',
          providers: [
            {
              feature: 'OSV',
              destination: 'api.osv.dev',
              data: 'resolved package name, ecosystem and version; npm private-origin and scope filtering applies'
            },
            {
              feature: 'EPSS and KEV',
              destination:
                'api.first.org, www.cisa.gov, raw.githubusercontent.com',
              data: 'public CVE identifiers and public catalog'
            },
            {
              feature: 'npm and deps.dev',
              destination: 'registry.npmjs.org, api.deps.dev',
              data: 'package metadata; offline-capable commands disable lookups'
            },
            {
              feature: 'dependency-confusion',
              destination: 'registry.npmjs.org',
              data: 'internal-looking package names; --allow-private-name-lookup required, --offline takes precedence'
            },
            {
              feature: 'advisory-enrich',
              destination: 'api.github.com, services.nvd.nist.gov',
              data: 'public advisory IDs only; --online required'
            },
            {
              feature: 'explain and suggest-fix',
              destination: '127.0.0.1:11434',
              data: 'controlled severity/category/intent; optionally one explicitly authorized local source line; explicit project and local-model consent; operator-verified network-isolated daemon with cloud disabled required'
            },
            {
              feature: 'external-vault',
              destination: 'selected operator-configured HTTPS provider',
              data: 'authorized scoped secret identity and credentials; set sends the piped secret value to the selected provider; get returns the value locally'
            },
            {
              feature: 'GitHub integrations',
              destination: 'GitHub API',
              data: 'explicit command-specific repository and review metadata'
            }
          ],
          excluded: [
            'installation and updates',
            'explicit Git and package-manager operations',
            'managed GitHub App',
            'operator-configured external tooling'
          ],
          coverage: 'partial-inventory'
        })
      )
    );
}
