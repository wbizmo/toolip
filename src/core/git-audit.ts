import ignore from 'ignore';
import { runGit } from './git/safe-git.js';
import { access, readFile } from 'node:fs/promises';
import path from 'node:path';
import type { Finding } from '../contracts/finding.js';
import {
  createScannerContext,
  type ScannerContext
} from './scanner-context.js';

export type GitAuditResult = {
  findings: Finding[];
  summary: {
    filesChecked: number;
    dangerousFiles: number;
    gitignorePresent: boolean;
    envIgnored: boolean;
    pemIgnored: boolean;
    ignoreStatus?: 'observed' | 'staged-policy-only' | 'unknown';
    trackedSensitiveFiles?: number;
  };
};

const dangerousFilePatterns = [
  {
    id: 'ENV-FILE',
    regex: /(^|\/)\.env(\.|$|\/)?/i,
    title: '.env file present',
    severity: 'high' as const,
    message: 'A .env-style file exists in the project tree.',
    recommendation: 'Keep .env files local, ensure they are ignored, and never commit real secrets.'
  },
  {
    id: 'PEM-FILE',
    regex: /\.pem$/i,
    title: 'PEM file present',
    severity: 'critical' as const,
    message: 'A PEM key file exists in the project tree.',
    recommendation: 'Remove private key files from the repository and rotate affected credentials.'
  },
  {
    id: 'KEY-FILE',
    regex: /\.(key|p12|pfx)$/i,
    title: 'Key/certificate file present',
    severity: 'critical' as const,
    message: 'A key or certificate-like file exists in the project tree.',
    recommendation: 'Do not store key material in source repositories.'
  }
];

export async function runGitAudit(
  rootOrContext: string | Pick<ScannerContext, 'root' | 'files'>,
  stagedGitignore?: { content: string | null }
): Promise<GitAuditResult> {
  const context = typeof rootOrContext === 'string'
    ? await createScannerContext(rootOrContext)
    : rootOrContext;
  const relativePaths = context.files.map((file) => file.relativePath);
  const gitignorePath = path.join(context.root, '.gitignore');
  const gitignorePresent = stagedGitignore ? stagedGitignore.content !== null : await exists(gitignorePath);
  const gitignoreContent = stagedGitignore ? stagedGitignore.content ?? '' : gitignorePresent ? await readFile(gitignorePath, 'utf8') : '';
  const findings: Finding[] = [];

  for (const file of relativePaths) {
    for (const pattern of dangerousFilePatterns) {
      if (!pattern.regex.test(file)) continue;

      findings.push({
        id: `TOOLIP-GIT-${pattern.id}-${file.toUpperCase().replaceAll(/[^A-Z0-9]/g, '-')}`,
        ruleId: `TOOLIP-GIT-${pattern.id}`,
        title: pattern.title,
        severity: pattern.severity,
        confidence: 'high',
        category: 'git-security',
        message: pattern.message,
        source: 'git-audit',
        location: { file },
        remediation: { summary: pattern.recommendation }
      });
    }
  }

  const envProbes = ['.env', '.env.local', '.env.production'];
  const pemProbes = ['server.pem', 'private.key'];
  let envIgnored = false;
  let pemIgnored = false;
  let trackedSensitiveFiles = 0;
  let ignoreStatus: 'observed' | 'staged-policy-only' | 'unknown' = 'unknown';
  if (stagedGitignore) {
    if (stagedGitignore.content !== null) {
      const matcher = ignore().add(stagedGitignore.content);
      envIgnored = envProbes.every(probe => matcher.ignores(probe));
      pemIgnored = pemProbes.every(probe => matcher.ignores(probe));
      ignoreStatus = 'staged-policy-only';
    }
  } else {
    const observation = await observeGit(context.root, [...envProbes, ...pemProbes]);
    if (observation) {
      ignoreStatus = 'observed';
      envIgnored = envProbes.every(probe => observation.ignored.has(probe));
      pemIgnored = pemProbes.every(probe => observation.ignored.has(probe));
      for (const file of observation.tracked) {
        if (/(^|\\/)\\.env\\.(example|sample|template|dist|defaults)$/i.test(file)) continue;
        for (const pattern of dangerousFilePatterns) {
          if (!pattern.regex.test(file)) continue;
          trackedSensitiveFiles++;
          findings.push({
            ...gitFinding(`TOOLIP-GIT-TRACKED-${pattern.id}-${file.toUpperCase().replaceAll(/[^A-Z0-9]/g, '-')}`,
              'Sensitive file is tracked by Git', pattern.severity,
              'The path is in the Git index; ignore rules do not protect tracked files.',
              'Remove the file from the index and rotate any exposed credentials.'),
            ruleId: `TOOLIP-GIT-TRACKED-${pattern.id}`,
            location: { file }
          });
        }
      }
    } else {
      findings.push(gitFinding('TOOLIP-GIT-STATUS-UNKNOWN', 'Git status unknown', 'low',
        'Git ignore and tracked-file status could not be verified; no protection is assumed.',
        'Run the audit in a Git working tree.'));
    }
  }

  if (!gitignorePresent) {
    findings.push(gitFinding(
      'TOOLIP-GIT-MISSING-GITIGNORE',
      'Missing .gitignore',
      'medium',
      'No .gitignore file was found.',
      'Add a .gitignore file that excludes secrets, build output, dependencies, and local machine files.'
    ));
  }

  if (gitignorePresent && !envIgnored) {
    findings.push(gitFinding(
      'TOOLIP-GIT-ENV-NOT-IGNORED',
      '.env files may not be ignored',
      'high',
      '.gitignore does not appear to ignore .env files.',
      'Add .env and .env.* to .gitignore while allowing a safe .env.example.'
    ));
  }

  if (gitignorePresent && !pemIgnored) {
    findings.push(gitFinding(
      'TOOLIP-GIT-PEM-NOT-IGNORED',
      'PEM files may not be ignored',
      'medium',
      '.gitignore does not appear to ignore PEM files.',
      'Add *.pem and other key material patterns to .gitignore.'
    ));
  }

  return {
    findings,
    summary: {
      filesChecked: context.files.length,
      dangerousFiles: findings.filter((finding) => finding.location?.file).length,
      gitignorePresent,
      envIgnored,
      pemIgnored,
      ignoreStatus,
      trackedSensitiveFiles
    }
  };
}

function gitFinding(
  id: string,
  title: string,
  severity: Finding['severity'],
  message: string,
  recommendation: string
): Finding {
  return {
    id,
    ruleId: id,
    title,
    severity,
    confidence: 'high',
    category: 'git-security',
    message,
    source: 'git-audit',
    remediation: { summary: recommendation }
  };
}

async function exists(filePath: string): Promise<boolean> {
  try {
    await access(filePath);
    return true;
  } catch {
    return false;
  }
}

async function observeGit(root: string, probes: string[]): Promise<{ ignored: Set<string>; tracked: string[] } | undefined> {
  try {
    const check = await runGit(['check-ignore', '--no-index', '-v', '-n', '-z', '--stdin'], {
      cwd: root, timeoutMs: 15000, maxBuffer: 16 * 1024 * 1024, input: probes.join('\0') + '\0'
    });
    if (check.code !== 0 && check.code !== 1) return undefined;
    const parts = new TextDecoder('utf-8', { fatal: true }).decode(check.stdout).split('\0');
    if (parts.pop() !== '' || parts.length !== probes.length * 4) return undefined;
    const seen = new Set<string>();
    const ignored = new Set<string>();
    for (let i = 0; i < parts.length; i += 4) {
      const [source, , pattern, pathname] = parts.slice(i, i + 4);
      if (!pathname || !probes.includes(pathname) || seen.has(pathname)) return undefined;
      seen.add(pathname);
      if (source && pattern && !pattern.startsWith('!')) ignored.add(pathname);
    }
    const ls = await runGit(['ls-files', '-z', '--'], { cwd: root, maxBuffer: 64 * 1024 * 1024 });
    if (ls.code !== 0) return undefined;
    const tracked = new TextDecoder('utf-8', { fatal: true }).decode(ls.stdout).split('\0');
    if (tracked.pop() !== '') return undefined;
    return { ignored, tracked };
  } catch { return undefined; }
}
