import { constants, openSync, closeSync, fstatSync, readSync } from 'node:fs';
import path from 'node:path';

/** Read the trusted producer's bounded status artifact, not scanned project data. */
function main() {
  const [mode, file, ...extra] = process.argv.slice(2);
  if (
    !['gate', 'gitlab-export'].includes(mode) ||
    !file ||
    extra.length ||
    !path.isAbsolute(file)
  )
    return 1;
  const fd = openSync(
    file,
    constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK
  );
  let report;
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size < 1 || info.size > 8192) return 1;
    const buf = Buffer.alloc(info.size + 1);
    let total = 0;
    while (total < buf.length) {
      const count = readSync(fd, buf, total, buf.length - total, null);
      if (!count) break;
      total += count;
    }
    if (total !== info.size) return 1;
    report = JSON.parse(buf.subarray(0, total).toString('utf8'));
  } finally {
    closeSync(fd);
  }
  if (report?.schema !== 'toolip.dev/ci-status/v1') return 1;
  if (report.organizationPolicy !== 'verified') return 1;
  const native = report.gitlabExport;
  if (mode === 'gitlab-export' || native !== undefined) {
    if (
      !native ||
      !Number.isSafeInteger(native.mapped) ||
      native.mapped < 0 ||
      !Number.isSafeInteger(native.omitted) ||
      native.omitted !== 0 ||
      native.state !== 'complete'
    )
      return 3;
  }
  if (
    report.decision === 'incomplete' ||
    report.analysisState === 'partial' ||
    report.analysisState === 'failed'
  )
    return 3;
  if (report.analysisState !== 'complete') return 1;
  if (report.reason !== 'policy-evaluated') return 1;
  if (report.decision === 'pass') return 0;
  if (report.decision === 'fail') return mode === 'gitlab-export' ? 0 : 2;
  return 1;
}
try {
  process.exitCode = main();
} catch {
  process.stderr.write('Toolip CI: invalid trusted artifact\n');
  process.exitCode = 1;
}
