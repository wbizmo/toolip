import type { Command } from 'commander';
import { AdvisorySnapshotCache } from '../providers/intelligence/snapshot-cache.js';
import { mkdir, realpath, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { buildSecurityScorecard } from '../application/security-scorecard.js';
import { createProjectSnapshot } from '../application/project-snapshot.js';
import {
  loadTrustedOrganizationPolicy,
  parsePolicyAsCode,
  evaluatePolicyAsCode,
  mergePolicyLayers
} from '../core/policy-as-code.js';
import { sanitizeOutput } from '../core/safe-output.js';
import { createGitLabReports } from '../core/gitlab-report.js';
import { createReport } from '../core/report.js';
import { readPemKeyFile } from '../core/secure-key-file.js';
import {
  scannerArtifactDigest,
  signReportEvidence
} from '../core/report-signature.js';
import {
  serializeJsonOutputBounded,
  writeSarifReport
} from '../core/report-writer.js';
import { TOOLIP_VERSION } from '../config/version.js';
import type { FindingSeverity } from '../contracts/finding.js';

type PolicyCommandOptions = {
  path: string;
  file: string;
  organizationPolicy?: string;
  organizationPolicyPublicKey?: string;
  organizationPolicyKeyId?: string;
  organizationPolicyIssuer?: string;
  requireOrganizationPolicy?: boolean;
  offline?: boolean;
  advisoryEnrichment?: boolean;
  dataSnapshot?: string;
  snapshotPublicKey?: string;
  snapshotPublicKeyId?: string;
  allowPublicScope?: boolean;
  sarif?: string;
  gitlabOutputDir?: string;
  evidenceOutput?: string;
  evidenceSigningKey?: string;
  evidenceSigningKeyId?: string;
  evidenceProjectId?: string;
  failOn?: string;
  timeoutMs?: string;
};

function registerEvaluation(command: Command, explain: boolean): void {
  command
    .option('-p, --path <path>', 'Project path to evaluate.', process.cwd())
    .option(
      '-f, --file <file>',
      'Versioned YAML/JSON policy file.',
      '.toolip/policy.yaml'
    )
    .option(
      '--organization-policy <file>',
      'Optional signed organization policy envelope, stored outside the project.'
    )
    .option(
      '--organization-policy-public-key <file>',
      'Operator-configured Ed25519 public key for the organization policy signer.'
    )
    .option(
      '--organization-policy-key-id <id>',
      'Expected organization policy signing key ID.'
    )
    .option(
      '--organization-policy-issuer <issuer>',
      'Expected organization policy issuer identity.'
    )
    .option(
      '--require-organization-policy',
      'Fail closed if a trusted organization policy is not configured.'
    )
    .option('--offline', 'Disable registry and advisory network requests.')
    .option(
      '--advisory-enrichment',
      'Require bounded public-ID GHSA/NVD metadata coverage, signed snapshot only offline.'
    )
    .option(
      '--data-snapshot <file>',
      'Read an external signed provider snapshot in offline mode.'
    )
    .option(
      '--snapshot-public-key <file>',
      'Operator-owned trusted Ed25519 snapshot key.'
    )
    .option(
      '--snapshot-public-key-id <id>',
      'Required expected snapshot signer ID.'
    )
    .option(
      '--fail-on <severity>',
      'Override the policy threshold: critical, high, medium, low, info.'
    )
    .option(
      '--timeout-ms <milliseconds>',
      'Bound the complete scorecard execution time.',
      '120000'
    )
    .option(
      '--allow-public-scope',
      'Consent to sending scoped npm package names to public providers.'
    )
    .option(
      '--sarif <file>',
      'Write policy findings and decision as SARIF 2.1.0.'
    )
    .option(
      '--gitlab-output-dir <directory>',
      'Create native GitLab reports in a new directory outside the scanned project.'
    )
    .option(
      '--evidence-output <file>',
      'Write a new signed policy evidence JSON file.'
    )
    .option(
      '--evidence-signing-key <file>',
      'External owner-only Ed25519 private key.'
    )
    .option('--evidence-signing-key-id <id>', 'Policy evidence signer key ID.')
    .option(
      '--evidence-project-id <id>',
      'Stable project identity for evidence.'
    )
    .action(async (options: PolicyCommandOptions) => {
      const startedAt = new Date().toISOString();
      let failureDecision: 'incomplete' | 'misconfigured' | 'error' =
        'misconfigured';
      try {
        const signingOptions = [
          options.evidenceOutput,
          options.evidenceSigningKey,
          options.evidenceSigningKeyId,
          options.evidenceProjectId
        ];
        if (
          signingOptions.some(Boolean) &&
          (!signingOptions.every(Boolean) || explain)
        )
          throw new Error(
            'Signed policy evidence requires all four options on policy check.'
          );
        const allowedSeverities = new Set<FindingSeverity>([
          'critical',
          'high',
          'medium',
          'low',
          'info'
        ]);
        if (
          options.failOn &&
          !allowedSeverities.has(options.failOn as FindingSeverity)
        )
          throw new Error(
            '--fail-on must be critical, high, medium, low or info'
          );
        const timeoutMs = Number(options.timeoutMs ?? '120000');
        if (
          !Number.isSafeInteger(timeoutMs) ||
          timeoutMs < 1_000 ||
          timeoutMs > 600_000
        )
          throw new Error('--timeout-ms must be between 1000 and 600000');
        const projectSnapshot = await createProjectSnapshot(options.path);
        failureDecision = 'incomplete';
        const root = projectSnapshot.root;
        const policyPath = path.resolve(root, options.file);
        const canonicalPolicyPath = await realpath(policyPath);
        const policyRelative = path.relative(root, canonicalPolicyPath);
        if (
          path.isAbsolute(policyRelative) ||
          policyRelative === '..' ||
          policyRelative.startsWith(`..${path.sep}`)
        ) {
          throw new Error(
            'repository policy must stay inside the project root'
          );
        }
        const snapshotPolicyPath = policyRelative.split(path.sep).join('/');
        const policyFile = projectSnapshot.files.find(
          (file) => file.path === snapshotPolicyPath
        );
        if (policyFile?.content === undefined)
          throw new Error(
            'repository policy was not captured as bounded text in the project snapshot'
          );
        failureDecision = 'misconfigured';
        const loaded = parsePolicyAsCode(policyFile.content);
        const hasOrganizationTrustOption = Boolean(
          options.organizationPolicyPublicKey ||
          options.organizationPolicyKeyId ||
          options.organizationPolicyIssuer
        );
        if (options.requireOrganizationPolicy && !options.organizationPolicy)
          throw new Error(
            '--require-organization-policy requires --organization-policy'
          );
        let organization:
          Awaited<ReturnType<typeof loadTrustedOrganizationPolicy>> | undefined;
        if (options.organizationPolicy) {
          if (
            !options.organizationPolicyPublicKey ||
            !options.organizationPolicyKeyId ||
            !options.organizationPolicyIssuer
          )
            throw new Error(
              'organization policy requires an independently configured public key, key ID and issuer'
            );
          const organizationPath = await realpath(
            path.resolve(options.organizationPolicy)
          );
          const organizationRelative = path.relative(root, organizationPath);
          if (
            !path.isAbsolute(organizationRelative) &&
            (organizationRelative === '' ||
              (organizationRelative !== '..' &&
                !organizationRelative.startsWith(`..${path.sep}`)))
          ) {
            throw new Error(
              'organization policy must resolve outside the scanned project root'
            );
          }
          const publicKeyPath = await realpath(
            path.resolve(options.organizationPolicyPublicKey)
          );
          const keyRelative = path.relative(root, publicKeyPath);
          if (
            !path.isAbsolute(keyRelative) &&
            (keyRelative === '' ||
              (keyRelative !== '..' &&
                !keyRelative.startsWith(`..${path.sep}`)))
          ) {
            throw new Error(
              'organization policy trust key must resolve outside the scanned project root'
            );
          }
          organization = await loadTrustedOrganizationPolicy({
            filePath: organizationPath,
            publicKeyPath: options.organizationPolicyPublicKey,
            trustedKeyId: options.organizationPolicyKeyId,
            trustedIssuer: options.organizationPolicyIssuer
          });
        } else if (hasOrganizationTrustOption) {
          throw new Error(
            'organization policy trust options require --organization-policy'
          );
        }
        let providerSnapshot: AdvisorySnapshotCache | undefined;
        if (
          options.dataSnapshot ||
          options.snapshotPublicKey ||
          options.snapshotPublicKeyId
        ) {
          if (
            !options.offline ||
            !options.dataSnapshot ||
            !options.snapshotPublicKey ||
            !options.snapshotPublicKeyId
          )
            throw new Error(
              'Offline provider snapshot requires all three options and --offline'
            );
          const external = async (file: string) => {
            const canonical = await realpath(path.resolve(file));
            const relative = path.relative(root, canonical);
            if (
              !path.isAbsolute(relative) &&
              relative !== '..' &&
              !relative.startsWith('..' + path.sep)
            )
              throw new Error(
                'Provider snapshot and trust key must resolve outside the scanned project'
              );
            return canonical;
          };
          providerSnapshot = await AdvisorySnapshotCache.open(
            await external(options.dataSnapshot),
            {
              trustedPublicKeyPem: await readPemKeyFile(
                await external(options.snapshotPublicKey)
              ),
              trustedKeyId: options.snapshotPublicKeyId,
              requireSignature: true
            }
          );
        }
        const effective = mergePolicyLayers(
          loaded.policy,
          organization
            ? {
                policy: organization.policy,
                trust: {
                  trusted: true,
                  source: 'signed',
                  identity: organization.identity
                }
              }
            : undefined
        );
        failureDecision = 'error';
        const scan = await buildSecurityScorecard(
          root,
          {},
          {
            projectSnapshot,
            cache: providerSnapshot,
            offline: options.offline,
            advisoryEnrichment: options.advisoryEnrichment,
            allowPublicScope: options.allowPublicScope,
            budget: { totalMs: timeoutMs }
          }
        );
        const evaluation = evaluatePolicyAsCode({
          policy: effective.policy,
          trust: effective.trust,
          findings: scan.findings,
          analysisState: scan.analysis.state,
          minimumSeverity: options.failOn as FindingSeverity | undefined,
          coverage: {
            eligible: scan.coverage.eligible,
            scanned: scan.coverage.scanned
          }
        });
        if (options.sarif)
          await writeSarifReport(options.sarif, {
            findings: scan.findings,
            analysisState: scan.analysis.state,
            toolVersion: TOOLIP_VERSION,
            policy: {
              decision: evaluation.decision,
              policySha256: evaluation.policySha256,
              reasons: evaluation.reasons
            }
          });
        let gitlabExport:
          ReturnType<typeof createGitLabReports>['coverage'] | undefined;
        if (options.gitlabOutputDir) {
          const requested = path.resolve(options.gitlabOutputDir);
          const directory = path.join(
            await realpath(path.dirname(requested)),
            path.basename(requested)
          );
          const relative = path.relative(root, directory);
          if (
            !path.isAbsolute(relative) &&
            (relative === '' ||
              (relative !== '..' && !relative.startsWith(`..${path.sep}`)))
          )
            throw new Error(
              'GitLab output directory must be outside the scanned project'
            );
          const reports = createGitLabReports({
            findings: scan.findings,
            analysisState: scan.analysis.state,
            toolVersion: TOOLIP_VERSION,
            startedAt,
            endedAt: new Date().toISOString(),
            capturedFiles: new Set(
              projectSnapshot.files
                .filter((file) => file.content !== undefined)
                .map((file) => file.path)
            )
          });
          await mkdir(directory, { mode: 0o700 });
          await writeFile(
            path.join(directory, 'gl-sast-report.json'),
            serializeJsonOutputBounded(reports.sast),
            { flag: 'wx', mode: 0o600 }
          );
          await writeFile(
            path.join(directory, 'gl-dependency-scanning-report.json'),
            serializeJsonOutputBounded(reports.dependencyScanning),
            { flag: 'wx', mode: 0o600 }
          );
          gitlabExport = reports.coverage;
        }
        if (
          options.evidenceOutput &&
          options.evidenceSigningKey &&
          options.evidenceSigningKeyId &&
          options.evidenceProjectId
        ) {
          const privateKeyPath = await realpath(options.evidenceSigningKey);
          const keyRelative = path.relative(root, privateKeyPath);
          if (
            !path.isAbsolute(keyRelative) &&
            (keyRelative === '' ||
              (keyRelative !== '..' &&
                !keyRelative.startsWith(`..${path.sep}`)))
          )
            throw new Error(
              'Policy evidence signing key must be outside the scanned project'
            );
          const report = createReport({
            version: TOOLIP_VERSION,
            command: 'policy check',
            root,
            findings: scan.findings,
            advisoryEnrichment: scan.advisoryEnrichment,
            analysis: {
              state: scan.analysis.state,
              reasons: scan.analysis.reasons,
              coverage: scan.coverage
            }
          });
          report.policyEvidence = {
            schema: 'toolip.dev/policy-evidence/v1',
            decision: evaluation.decision,
            policySha256: evaluation.policySha256,
            scope: 'captured-project',
            organizationTrusted: effective.trust.trusted,
            ruleSets: effective.policy.ruleSets ?? ['all'],
            suppressed: evaluation.suppressed.length
          };
          const signed = signReportEvidence(report, {
            privateKeyPem: await readPemKeyFile(privateKeyPath, {
              privateKey: true
            }),
            keyId: options.evidenceSigningKeyId,
            projectId: options.evidenceProjectId,
            scannerArtifactSha256: await scannerArtifactDigest(),
            subject: scan.evidenceSubject
          });
          await writeFile(
            options.evidenceOutput,
            serializeJsonOutputBounded(signed),
            { flag: 'wx', mode: 0o600 }
          );
        }
        const output = {
          decision: evaluation.decision,
          decisionSha256: evaluation.policySha256,
          ...(gitlabExport ? { gitlabExport } : {}),
          policy: {
            version: effective.policy.version,
            sourceSha256: loaded.sha256,
            organizationSha256: organization?.sha256,
            organizationIssuer: organization?.issuer,
            organizationKeyId: organization?.keyId,
            organizationIdentity: organization?.identity,
            organizationTrusted: effective.trust.trusted,
            ruleSets: effective.policy.ruleSets ?? ['all'],
            minimumCoverage: effective.policy.minimumCoverage
          },
          analysis: {
            state: scan.analysis.state,
            coverage: scan.coverage,
            reasons: scan.analysis.reasons
          },
          reasons: evaluation.reasons,
          ...(scan.advisoryEnrichment
            ? { advisoryEnrichment: sanitizeOutput(scan.advisoryEnrichment) }
            : {}),
          findings: sanitizeOutput(
            (explain ? scan.findings : evaluation.findings).map((finding) => ({
              id: finding.id,
              ruleId: finding.ruleId,
              title: finding.title,
              severity: finding.severity,
              confidence: finding.confidence,
              message: finding.message,
              location: finding.location,
              ...(typeof finding.metadata?.advisoryEnrichmentId === 'string'
                ? {
                    advisoryEnrichmentId: finding.metadata.advisoryEnrichmentId
                  }
                : {})
            }))
          )
        };
        process.stdout.write(`${serializeJsonOutputBounded(output)}\n`);
        process.exitCode =
          evaluation.decision === 'pass'
            ? 0
            : evaluation.decision === 'fail'
              ? 2
              : evaluation.decision === 'incomplete'
                ? 3
                : 1;
      } catch (error) {
        const message =
          error instanceof Error && error.message.length < 256
            ? error.message
            : 'policy evaluation failed';
        process.stdout.write(
          `${serializeJsonOutputBounded({ decision: failureDecision, reasons: [message] })}\n`
        );
        process.exitCode = failureDecision === 'incomplete' ? 3 : 1;
      }
    });
}

/** Registers deterministic, read-only policy check and explanation commands. */
export function registerPolicyCommand(program: Command): void {
  const policy = program
    .command('policy')
    .description('Validate, evaluate or explain versioned local scan policy.');
  registerEvaluation(
    policy
      .command('check')
      .description('Run a scan and evaluate the policy gate.'),
    false
  );
  registerEvaluation(
    policy
      .command('explain')
      .description('Explain policy decisions and all findings.'),
    true
  );
}
