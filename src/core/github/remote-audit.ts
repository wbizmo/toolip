import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import os from 'node:os';
import path from 'node:path';
import { runSecurityDoctor } from '../security-doctor.js';

const execFileAsync = promisify(execFile);

export async function auditRemoteRepository(url: string): Promise<{
  repository: string;
  report: Awaited<ReturnType<typeof runSecurityDoctor>>;
}> {
  const match = /^https:\/\/github\.com\/([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/u.exec(url);
  if (!match || match[1] === '.' || match[1] === '..' ||
      match[2] === '.' || match[2] === '..') {
    throw new Error('Only public GitHub repository URLs are supported.');
  }

  const canonicalUrl = `https://github.com/${match[1]}/${match[2]}.git`;
  const temporaryRoot = await mkdtemp(path.join(os.tmpdir(), 'toolip-remote-audit-'));
  const target = path.join(temporaryRoot, 'repository');

  try {
    const gitConfig = path.join(temporaryRoot, 'empty.gitconfig');
    await writeFile(gitConfig, '', { flag: 'wx', mode: 0o600 });
    const env: NodeJS.ProcessEnv = {
      PATH: process.env.PATH ?? '',
      HOME: temporaryRoot,
      USERPROFILE: temporaryRoot,
      GIT_CONFIG_GLOBAL: gitConfig,
      GIT_CONFIG_NOSYSTEM: '1',
      GIT_TERMINAL_PROMPT: '0',
      GIT_ALLOW_PROTOCOL: 'https',
      GIT_LFS_SKIP_SMUDGE: '1',
      GIT_NO_REPLACE_OBJECTS: '1',
      GIT_OPTIONAL_LOCKS: '0',
      ...(process.env.SystemRoot ? { SystemRoot: process.env.SystemRoot } : {}),
      ...(process.env.WINDIR ? { WINDIR: process.env.WINDIR } : {}),
      ...(process.env.TEMP ? { TEMP: process.env.TEMP } : {}),
      ...(process.env.TMP ? { TMP: process.env.TMP } : {})
    };

    await execFileAsync(
      'git',
      [
        '-c',
        'protocol.allow=never',
        '-c',
        'protocol.https.allow=always',
        'clone',
        '--depth=1',
        '--single-branch',
        '--no-tags',
        '--no-recurse-submodules',
        '--',
        canonicalUrl,
        target
      ],
      {
        cwd: temporaryRoot,
        env,
        encoding: 'utf8',
        timeout: 120_000,
        maxBuffer: 8 * 1024 * 1024,
        killSignal: 'SIGTERM',
        shell: false,
        windowsHide: true
      }
    );

    const report = await runSecurityDoctor(target);

    return {
      repository: canonicalUrl,
      report
    };
  } finally {
    await rm(temporaryRoot, { recursive: true, force: true });
  }
}
