import path from 'node:path';
import type { Finding } from '../contracts/finding.js';
import { ToolipError } from '../errors/toolip-error.js';
import { runGitAudit } from './git-audit.js';
import { listStagedEntries, readBlobs } from './git/staged-index.js';
import { createScannerContext, type ScannerContext } from './scanner-context.js';
import { runSecurityDoctor, shouldScanSecrets } from './security-doctor.js';
import { defaultTextFileBudget, type TextFileReadResult } from './text-file-reader.js';

export type PreCommitOptions = { full?: boolean };
export type PreCommitResult = {
  passed: boolean;
  findings: Finding[];
  scope: 'staged' | 'full';
  filesConsidered: number;
  incomplete: boolean;
  warnings: string[];
  summary: { critical: number; high: number; blocking: number };
};

export async function runPreCommit(root: string, options: PreCommitOptions = {}): Promise<PreCommitResult> {
  if (options.full) {
    const context = await createScannerContext(root);
    const [doctor, audit] = await Promise.all([runSecurityDoctor(context), runGitAudit(context)]);
    return summarize([...doctor.findings, ...audit.findings], 'full', context.files.length,
      doctor.summary.filesScanned !== doctor.summary.filesEligible, doctor.warnings ?? []);
  }
  const absoluteRoot = path.resolve(root);
  const snapshot = await listStagedEntries(absoluteRoot);
  const files: ScannerContext['files'] = snapshot.entries.map(entry => ({
    absolutePath: path.join(absoluteRoot, entry.path),
    relativePath: entry.path,
    extension: path.extname(entry.path).slice(1).toLowerCase()
  }));
  const byPath = new Map(snapshot.entries.map(entry => [entry.path, entry.oid]));
  const stagedPaths = new Set(byPath.keys());
  const context = { root: absoluteRoot, files };
  const eligible = files.filter(file => shouldScanSecrets(file.relativePath, file.extension) || file.relativePath === '.gitignore');
  if (eligible.length > defaultTextFileBudget.maxFiles) {
    throw new ToolipError('Staged input count exceeds the analysis budget.', { code: 'ANALYSIS_INCOMPLETE', exitCode: 1 });
  }
  const blobs = await readBlobs(absoluteRoot, eligible.map(file => {
    const oid = byPath.get(file.relativePath);
    if (!oid) throw new ToolipError('Missing staged object ID.', { code: 'GIT_INDEX_READ_FAILED', exitCode: 1 });
    return oid;
  }));
  let scannedBytes = 0;
  const provider = async (file: ScannerContext['files'][number]): Promise<TextFileReadResult> => {
    const oid = byPath.get(file.relativePath);
    const blob = oid ? blobs.get(oid) : undefined;
    if (!blob) throw new ToolipError('Missing staged content.', { code: 'GIT_INDEX_READ_FAILED', exitCode: 1 });
    if (blob.status === 'ok') {
      if (blob.bytes > defaultTextFileBudget.maxTotalBytes - scannedBytes) return { status: 'budget-exceeded', bytes: blob.bytes };
      scannedBytes += blob.bytes;
    }
    return blob;
  };
  const ignoreOid = byPath.get('.gitignore');
  const ignoreBlob = ignoreOid ? blobs.get(ignoreOid) : undefined;
  const [doctor, audit] = await Promise.all([
    runSecurityDoctor(context, { contentProvider: provider }),
    runGitAudit(context, { content: ignoreBlob?.status === 'ok' ? ignoreBlob.content : null })
  ]);
  const findings = [...doctor.findings, ...audit.findings].filter(finding => finding.location?.file
    ? stagedPaths.has(finding.location.file)
    : finding.category === 'git-security' && stagedPaths.has('.gitignore'));
  const warnings = [...(doctor.warnings ?? []), ...snapshot.skipped.map(skip => `${skip.path}: not content-scanned (${skip.reason})`)];
  const incomplete = doctor.summary.filesScanned !== doctor.summary.filesEligible ||
    snapshot.skipped.length > 0 || (ignoreOid !== undefined && ignoreBlob?.status !== 'ok');
  if (ignoreOid && ignoreBlob?.status !== 'ok') warnings.push('Staged .gitignore could not be scanned.');
  // Fail closed if the index changed while immutable blob content was being analyzed.
  const end = await listStagedEntries(absoluteRoot);
  if (JSON.stringify(end) !== JSON.stringify(snapshot)) {
    throw new ToolipError('The staged index changed during analysis; retry the commit.', { code: 'GIT_INDEX_CHANGED', exitCode: 1 });
  }
  return summarize(findings, 'staged', files.length, incomplete, warnings);
}

function summarize(findings: Finding[], scope: 'staged' | 'full', filesConsidered: number, incomplete: boolean, warnings: string[]): PreCommitResult {
  const critical = findings.filter(finding => finding.severity === 'critical').length;
  const high = findings.filter(finding => finding.severity === 'high').length;
  const blocking = critical + high;
  return { passed: blocking === 0 && !incomplete, findings, scope, filesConsidered, incomplete, warnings, summary: { critical, high, blocking } };
}
