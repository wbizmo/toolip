import type { Command } from 'commander';
import { createStatusBadge, renderStatusBadge } from '../core/status-badge.js';
import { ToolipError } from '../errors/toolip-error.js';
import { readPemKeyFile } from '../core/secure-key-file.js';
import type { ToolipReport } from '../core/report.js';
import { verifyReportEvidence } from '../core/report-signature.js';
import {
  readEvidenceTrustStore,
  resolveEvidenceTrust
} from '../core/evidence-trust-store.js';
import { readBoundedRegularFile } from '../core/bounded-file.js';
import { serializeJsonOutputBounded } from '../core/report-writer.js';

const maxReportBytes = 64 * 1024 * 1024;

async function readReport(filePath: string): Promise<ToolipReport> {
  try {
    const bytes = await readBoundedRegularFile(filePath, maxReportBytes);
    const report = JSON.parse(
      new TextDecoder('utf-8', { fatal: true }).decode(bytes)
    ) as unknown;
    if (
      !report ||
      typeof report !== 'object' ||
      Array.isArray(report) ||
      (report as Record<string, unknown>).tool !== 'toolip' ||
      !Array.isArray((report as Record<string, unknown>).findings) ||
      !(report as Record<string, unknown>).summary
    )
      throw new ToolipError('File does not contain a Toolip JSON report.', {
        code: 'REPORT_INPUT_INVALID',
        exitCode: 1
      });
    return report as ToolipReport;
  } catch (error) {
    if (error instanceof ToolipError) throw error;
    throw new ToolipError(
      'Report is malformed, unreadable, or over the input limit.',
      {
        code: 'REPORT_INPUT_INVALID',
        exitCode: 1
      }
    );
  }
}

export function registerReportCommand(program: Command): void {
  const report = program
    .command('report')
    .description('Verify signed Toolip scan evidence.');
  report
    .command('verify <file>')
    .description(
      'Verify report integrity, project identity, trusted key and signature age.'
    )
    .option('--public-key <file>', 'Trusted Ed25519 public key PEM file.')
    .requiredOption('--key-id <id>', 'Expected key identifier.')
    .option('--project-id <id>', 'Expected stable project identifier.')
    .option(
      '--project-root <path>',
      'Verified project root used to keep the trust store outside project-controlled files.',
      process.cwd()
    )
    .option(
      '--trust-store <file>',
      'External versioned trust store with active, expired and revoked key IDs.'
    )
    .option(
      '--scanner-artifact-sha256 <digest>',
      'Require this exact trusted Toolip runtime artifact digest.'
    )
    .option(
      '--source-tree-sha256 <digest>',
      'Require this exact captured project source-tree digest to reject stale or replayed evidence.'
    )
    .option(
      '--max-age-days <days>',
      'Maximum accepted signature age (direct-key mode).'
    )
    .action(
      async (
        file: string,
        options: {
          publicKey?: string;
          keyId: string;
          projectId?: string;
          projectRoot: string;
          trustStore?: string;
          scannerArtifactSha256?: string;
          sourceTreeSha256?: string;
          maxAgeDays?: string;
        }
      ) => {
        let publicKeyPem: string;
        let projectId: string;
        let maxAgeDays = options.maxAgeDays ? Number(options.maxAgeDays) : 90;
        if (options.trustStore) {
          if (options.publicKey || options.projectId || options.maxAgeDays)
            throw new ToolipError(
              '--trust-store cannot be combined with --public-key, --project-id, or --max-age-days.',
              { code: 'REPORT_TRUST_OPTIONS_INVALID', exitCode: 1 }
            );
          const store = await readEvidenceTrustStore(
            options.trustStore,
            options.projectRoot
          );
          const trust = resolveEvidenceTrust(store, options.keyId);
          publicKeyPem = trust.publicKeyPem;
          projectId = trust.expectedProjectId;
          maxAgeDays = store.maxAgeDays;
        } else {
          if (!options.publicKey || !options.projectId)
            throw new ToolipError(
              'Direct-key verification requires --public-key, --key-id, and --project-id; use --trust-store for managed key lifecycle.',
              { code: 'REPORT_TRUST_OPTIONS_INVALID', exitCode: 1 }
            );
          publicKeyPem = await readPemKeyFile(options.publicKey);
          projectId = options.projectId;
        }
        if (!Number.isFinite(maxAgeDays) || maxAgeDays < 0 || maxAgeDays > 365)
          throw new ToolipError('--max-age-days must be between 0 and 365.', {
            code: 'REPORT_MAX_AGE_INVALID',
            exitCode: 1
          });
        const scanReport = await readReport(file);
        const result = verifyReportEvidence(scanReport, {
          publicKeyPem,
          trustedKeyId: options.keyId,
          expectedProjectId: projectId,
          expectedScannerArtifactSha256: options.scannerArtifactSha256,
          expectedSourceTreeSha256: options.sourceTreeSha256,
          maxAgeMs: maxAgeDays * 24 * 60 * 60 * 1000
        });
        console.log(serializeJsonOutputBounded(result));
        if (result.status !== 'verified') process.exitCode = 2;
      }
    );

  report
    .command('badge <file>')
    .description(
      'Generate an offline badge from independently pinned signed policy evidence.'
    )
    .requiredOption(
      '--trust-store <file>',
      'Operator-controlled evidence trust store.'
    )
    .requiredOption('--key-id <id>', 'Expected trusted signer.')
    .requiredOption('--commit <sha>', 'Expected full Git commit.')
    .requiredOption(
      '--policy-sha256 <digest>',
      'Expected trusted policy decision digest.'
    )
    .requiredOption(
      '--scanner-artifact-sha256 <digest>',
      'Expected reviewed scanner artifact digest.'
    )
    .requiredOption(
      '--source-tree-sha256 <digest>',
      'Expected captured source-tree digest.'
    )
    .option('--project-root <path>', 'Scanned project root.', process.cwd())
    .option('--format <format>', 'svg or json', 'svg')
    .action(
      async (
        file: string,
        options: {
          trustStore: string;
          keyId: string;
          commit: string;
          policySha256: string;
          scannerArtifactSha256: string;
          sourceTreeSha256: string;
          projectRoot: string;
          format: string;
        }
      ) => {
        if (options.format !== 'svg' && options.format !== 'json')
          throw new ToolipError('Badge format must be svg or json.', {
            code: 'BADGE_FORMAT_INVALID',
            exitCode: 1
          });
        const now = Date.now();
        const store = await readEvidenceTrustStore(
          options.trustStore,
          options.projectRoot
        );
        const trust = resolveEvidenceTrust(store, options.keyId, now);
        const badge = createStatusBadge(await readReport(file), {
          ...trust,
          now,
          maxAgeMs: Math.min(trust.maxAgeMs, 90 * 86400000),
          expectedCommit: options.commit,
          expectedPolicySha256: options.policySha256,
          expectedScannerArtifactSha256: options.scannerArtifactSha256,
          expectedSourceTreeSha256: options.sourceTreeSha256
        });
        process.stdout.write(
          options.format === 'svg'
            ? renderStatusBadge(badge)
            : `${serializeJsonOutputBounded(badge)}\n`
        );
        if (badge.state !== 'policy-passing')
          process.exitCode =
            badge.state === 'findings'
              ? 2
              : badge.state === 'incomplete'
                ? 3
                : 1;
      }
    );
}
