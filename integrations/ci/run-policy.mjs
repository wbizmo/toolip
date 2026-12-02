/** Operator-controlled CI adapter. Never run this file from the scanned checkout. */
import { spawnSync } from 'node:child_process';
import {
  constants,
  closeSync,
  fstatSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  readSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync
} from 'node:fs';
import path from 'node:path';

const MAX_BYTES = 16 * 1024 * 1024;
const validDigest = /^[a-f0-9]{64}$/u;
const states = new Set(['complete', 'partial', 'failed']);
const codes = new Map([
  ['pass', 0],
  ['fail', 2],
  ['incomplete', 3],
  ['misconfigured', 1],
  ['error', 1]
]);

function inside(parent, child) {
  const relative = path.relative(parent, child);
  return (
    relative === '' ||
    (!path.isAbsolute(relative) &&
      relative !== '..' &&
      !relative.startsWith(`..${path.sep}`))
  );
}

const organizationOptions = new Set([
  '--organization-policy',
  '--organization-policy-public-key',
  '--organization-policy-key-id',
  '--organization-policy-issuer',
  '--organization-policy-sha256'
]);

function trustedFile(file, target, output) {
  if (!path.isAbsolute(file) || !lstatSync(file).isFile())
    throw new Error('invalid trust file');
  const canonical = realpathSync(file);
  if (inside(target, canonical) || inside(output, canonical))
    throw new Error('repository-owned trust file');
  return canonical;
}

function organizationConfiguration(args, target, output) {
  if (!args.length) return undefined;
  const fields = new Map();
  for (let i = 0; i < args.length; i += 2) {
    const key = args[i];
    const value = args[i + 1];
    if (!organizationOptions.has(key) || fields.has(key) || !value)
      throw new Error('invalid organization policy option');
    fields.set(key, value);
  }
  if (fields.size !== organizationOptions.size)
    throw new Error('incomplete organization configuration');
  const keyId = fields.get('--organization-policy-key-id');
  const issuer = fields.get('--organization-policy-issuer');
  const digest = fields.get('--organization-policy-sha256');
  if (
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u.test(keyId) ||
    !/^[A-Za-z0-9][A-Za-z0-9._:/-]{0,255}$/u.test(issuer) ||
    !validDigest.test(digest)
  )
    throw new Error('invalid organization identity');
  return {
    keyId,
    issuer,
    digest,
    policyPath: trustedFile(
      fields.get('--organization-policy'),
      target,
      output
    ),
    keyPath: trustedFile(
      fields.get('--organization-policy-public-key'),
      target,
      output
    )
  };
}

function readBoundedFile(file) {
  const fd = openSync(
    file,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
  );
  try {
    const stat = fstatSync(fd);
    if (!stat.isFile() || stat.size < 1 || stat.size > MAX_BYTES)
      throw new Error('invalid report file');
    const bytes = Buffer.alloc(stat.size + 1);
    let used = 0;
    while (used < bytes.length) {
      const count = readSync(fd, bytes, used, bytes.length - used, null);
      if (!count) break;
      used += count;
    }
    if (used !== stat.size) throw new Error('report file changed');
    return bytes.subarray(0, used);
  } finally {
    closeSync(fd);
  }
}

function atomicWrite(directory, name, value) {
  const temp = path.join(directory, `.${name}.tmp`);
  writeFileSync(temp, value, { flag: 'wx', mode: 0o600 });
  renameSync(temp, path.join(directory, name));
}

function status(
  directory,
  decision,
  reason,
  analysisState = 'unknown',
  organizationPolicy = 'not-requested',
  gitlabExport
) {
  atomicWrite(
    directory,
    'status.json',
    `${JSON.stringify({ schema: 'toolip.dev/ci-status/v1', decision, analysisState, reason, organizationPolicy, ...(gitlabExport ? { gitlabExport } : {}) })}\n`
  );
  process.stdout.write(`Toolip CI: ${decision} (${reason})\n`);
  return codes.get(decision) ?? 1;
}

function execute() {
  const [cliArg, targetArg, outputArg, timeoutArg = '120000', ...extra] =
    process.argv.slice(2);
  if (
    process.platform === 'win32' ||
    !cliArg ||
    !targetArg ||
    !outputArg ||
    ![cliArg, targetArg, outputArg].every(path.isAbsolute)
  )
    return 1;
  const timeout = Number(timeoutArg);
  if (
    !/^\d+$/u.test(timeoutArg) ||
    !Number.isSafeInteger(timeout) ||
    timeout < 1000 ||
    timeout > 600000
  )
    return 1;
  const target = realpathSync(targetArg);
  const cli = realpathSync(cliArg);
  const parent = realpathSync(path.dirname(outputArg));
  const output = path.join(parent, path.basename(outputArg));
  if (
    !statSync(target).isDirectory() ||
    !statSync(cli).isFile() ||
    inside(target, cli) ||
    inside(target, output) ||
    inside(output, target)
  )
    return 1;
  const native = extra[0] === '--gitlab-native';
  if (native) extra.shift();
  const org = organizationConfiguration(extra, target, output);
  // These variables belong to the independently provisioned protected runner, not the target checkout.
  const snapshotValues = [
    process.env.TOOLIP_DATA_SNAPSHOT,
    process.env.TOOLIP_SNAPSHOT_PUBLIC_KEY,
    process.env.TOOLIP_SNAPSHOT_PUBLIC_KEY_ID
  ];
  let snapshotArgs = [];
  if (snapshotValues.some(Boolean)) {
    if (
      !snapshotValues.every(Boolean) ||
      !/^[A-Za-z0-9._-]{1,128}$/u.test(snapshotValues[2])
    )
      throw new Error('incomplete trusted provider snapshot configuration');
    snapshotArgs = [
      '--data-snapshot',
      trustedFile(snapshotValues[0], target, output),
      '--snapshot-public-key',
      trustedFile(snapshotValues[1], target, output),
      '--snapshot-public-key-id',
      snapshotValues[2]
    ];
  }
  // Exclusive creation: do not reuse previous reports or follow an existing link.
  mkdirSync(output, { mode: 0o700 });
  let scratch;
  try {
    scratch = mkdtempSync(path.join(parent, '.toolip-ci-'));
    const sarifPath = path.join(scratch, 'toolip.sarif');
    const args = [
      cli,
      'policy',
      'check',
      '--path',
      target,
      '--file',
      '.toolip/policy.yaml',
      '--offline',
      '--fail-on',
      'high',
      '--timeout-ms',
      String(timeout),
      '--sarif',
      sarifPath,
      ...snapshotArgs
    ];
    if (org)
      args.push(
        '--organization-policy',
        org.policyPath,
        '--organization-policy-public-key',
        org.keyPath,
        '--organization-policy-key-id',
        org.keyId,
        '--organization-policy-issuer',
        org.issuer,
        '--require-organization-policy'
      );
    const nativeDir = path.join(scratch, 'gitlab');
    if (native) args.push('--gitlab-output-dir', nativeDir);
    const result = spawnSync(process.execPath, args, {
      cwd: path.dirname(cli),
      env: {
        PATH: '/usr/bin:/bin',
        HOME: scratch,
        TMPDIR: scratch,
        LANG: 'C.UTF-8'
      },
      encoding: 'utf8',
      timeout: timeout + 1000,
      killSignal: 'SIGKILL',
      maxBuffer: MAX_BYTES,
      stdio: ['ignore', 'pipe', 'pipe'],
      shell: false
    });
    if (result.error || result.signal || result.status === null)
      return status(output, 'incomplete', 'execution-interrupted');
    let report;
    try {
      report = JSON.parse(result.stdout);
    } catch {
      return status(output, 'error', 'invalid-policy-output');
    }
    const decision = report?.decision;
    if (!codes.has(decision) || codes.get(decision) !== result.status)
      return status(output, 'error', 'exit-decision-mismatch');
    if (decision === 'error' || decision === 'misconfigured')
      return status(output, decision, 'policy-unavailable');
    const analysisState = report.analysis?.state;
    if (
      !states.has(analysisState) ||
      typeof report.decisionSha256 !== 'string' ||
      !validDigest.test(report.decisionSha256)
    )
      return status(
        output,
        decision === 'incomplete' ? 'incomplete' : 'error',
        'missing-policy-evidence'
      );
    if (
      org &&
      (report.policy?.organizationTrusted !== true ||
        report.policy.organizationKeyId !== org.keyId ||
        report.policy.organizationIssuer !== org.issuer ||
        report.policy.organizationSha256 !== org.digest)
    )
      return status(
        output,
        'error',
        'organization-evidence-mismatch',
        analysisState,
        'unverified'
      );
    if (decision === 'pass' && analysisState !== 'complete')
      return status(output, 'incomplete', 'partial-policy-pass', analysisState);
    let raw, sarif;
    try {
      raw = readBoundedFile(sarifPath);
      sarif = JSON.parse(raw.toString('utf8'));
    } catch {
      return status(
        output,
        decision === 'incomplete' ? 'incomplete' : 'error',
        'invalid-sarif',
        analysisState
      );
    }
    const run = sarif?.runs?.[0];
    const invocation = run?.invocations?.[0];
    if (
      sarif?.version !== '2.1.0' ||
      !Array.isArray(sarif.runs) ||
      sarif.runs.length !== 1 ||
      run?.tool?.driver?.name !== 'Toolip' ||
      !Array.isArray(run.results) ||
      !Array.isArray(run.invocations) ||
      run.invocations.length !== 1 ||
      invocation?.properties?.policyDecision !== decision ||
      invocation.properties.policySha256 !== report.decisionSha256 ||
      invocation.properties.analysisState !== analysisState ||
      invocation.executionSuccessful !== (analysisState === 'complete')
    )
      return status(
        output,
        decision === 'incomplete' ? 'incomplete' : 'error',
        'sarif-evidence-mismatch',
        analysisState
      );
    // Only the scanner's redacted SARIF and a fixed status vocabulary are exported.
    // Never publish arbitrary stdout/stderr or provider secrets as CI logs/artifacts.
    let gitlabExport;
    if (native) {
      const coverage = report.gitlabExport;
      if (
        !coverage ||
        coverage.analysisState !== analysisState ||
        !Number.isSafeInteger(coverage.omitted) ||
        coverage.omitted < 0 ||
        !Number.isSafeInteger(coverage.mapped) ||
        coverage.mapped < 0
      )
        return status(
          output,
          'error',
          'native-evidence-missing',
          analysisState
        );
      const expectedStatus =
        analysisState === 'complete' && coverage.omitted === 0
          ? 'success'
          : 'failure';
      const nativeReports = [];
      let mapped = 0;
      for (const [name, type] of [
        ['gl-sast-report.json', 'sast'],
        ['gl-dependency-scanning-report.json', 'dependency_scanning']
      ]) {
        const bytes = readBoundedFile(path.join(nativeDir, name));
        const parsed = JSON.parse(bytes.toString('utf8'));
        if (
          parsed.version !== '15.2.5' ||
          parsed.scan?.type !== type ||
          parsed.scan.scanner?.id !== 'toolip' ||
          parsed.scan.status !== expectedStatus ||
          !Array.isArray(parsed.vulnerabilities)
        )
          return status(
            output,
            'error',
            'native-evidence-mismatch',
            analysisState
          );
        mapped += parsed.vulnerabilities.length;
        nativeReports.push([name, bytes]);
      }
      if (mapped !== coverage.mapped)
        return status(output, 'error', 'native-count-mismatch', analysisState);
      for (const [name, bytes] of nativeReports)
        atomicWrite(output, name, bytes);
      gitlabExport = {
        state: expectedStatus === 'success' ? 'complete' : 'incomplete',
        mapped,
        omitted: coverage.omitted
      };
    }
    atomicWrite(output, 'toolip.sarif', raw);
    return status(
      output,
      decision,
      'policy-evaluated',
      analysisState,
      org ? 'verified' : 'not-requested',
      gitlabExport
    );
  } catch {
    return status(output, 'error', 'adapter-failed');
  } finally {
    if (scratch) rmSync(scratch, { recursive: true, force: true });
  }
}

try {
  process.exitCode = execute();
} catch {
  process.stderr.write('Toolip CI: unsafe or unavailable configuration\n');
  process.exitCode = 1;
}
