// GitHub Code Scanning requires at least one physical file location per result.
// Keep the original SARIF, including locationless findings, as the authoritative report.
import { open, writeFile } from 'node:fs/promises';
import { constants } from 'node:fs';
const [input, output] = process.argv.slice(2);
if (!input || !output || input === output)
  throw new Error('Expected distinct input and output paths.');
const limit = 64 * 1024 * 1024;
const file = await open(input, constants.O_RDONLY | constants.O_NOFOLLOW);
let report;
try {
  const info = await file.stat();
  if (!info.isFile() || info.size > limit)
    throw new Error('Invalid SARIF input.');
  const data = Buffer.alloc(info.size + 1);
  let offset = 0;
  while (offset < data.length) {
    const { bytesRead } = await file.read(
      data,
      offset,
      data.length - offset,
      offset
    );
    if (!bytesRead) break;
    offset += bytesRead;
  }
  if (offset !== info.size)
    throw new Error('SARIF input changed while reading.');
  report = JSON.parse(
    new TextDecoder('utf-8', { fatal: true }).decode(data.subarray(0, offset))
  );
} finally {
  await file.close();
}
if (
  report.version !== '2.1.0' ||
  !Array.isArray(report.runs) ||
  !report.runs.length
)
  throw new Error('Invalid SARIF document.');
let omitted = 0,
  retained = 0;
for (const run of report.runs) {
  if (!Array.isArray(run.results)) throw new Error('Invalid SARIF results.');
  const original = run.results.length;
  run.results = run.results.filter(
    (result) =>
      Array.isArray(result.locations) &&
      result.locations.length > 0 &&
      typeof result.locations[0]?.physicalLocation?.artifactLocation?.uri ===
        'string'
  );
  const missing = original - run.results.length;
  retained += run.results.length;
  omitted += missing;
  if (missing) {
    if (!Array.isArray(run.invocations) || !run.invocations.length)
      throw new Error('Missing SARIF invocation metadata.');
    for (const invocation of run.invocations) {
      // Preserve the actual analysis outcome; upload coverage is recorded separately.
      invocation.properties = {
        ...invocation.properties,
        githubLocationlessResultsOmitted: missing
      };
    }
  }
}
const result = JSON.stringify(report) + '\n';
if (Buffer.byteLength(result) > limit)
  throw new Error('SARIF upload exceeds size limit.');
await writeFile(output, result, { flag: 'wx', mode: 0o600 });
console.log(
  'TOOLIP_GITHUB_SARIF ' +
    JSON.stringify({ retained, omitted, completeUpload: omitted === 0 })
);
if (omitted)
  console.log(
    '::warning::Locationless findings remain in the full Toolip report and are not uploaded to Code Scanning.'
  );
