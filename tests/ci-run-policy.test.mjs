import assert from 'node:assert/strict';
import {
  mkdtempSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
  rmSync,
  symlinkSync,
  existsSync
} from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';

const adapter = fileURLToPath(
  new URL('../integrations/ci/run-policy.mjs', import.meta.url)
);
const fake = `import { mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
const args = process.argv.slice(2);
const get = (name) => args[args.indexOf(name) + 1];
const mode = readFileSync(path.join(get('--path'), 'mode'), 'utf8');
const digest = 'a'.repeat(64);
if (!args.includes('--offline') || process.env.TEST_CREDENTIAL || process.env.NODE_OPTIONS) process.exit(99);
if (mode === 'timeout') setInterval(() => {}, 1000);
else {
  const decision = mode === 'incomplete' ? 'incomplete' : mode === 'fail' ? 'fail' : 'pass';
  const state = mode === 'incomplete' || mode === 'partial-pass' ? 'partial' : 'complete';
  const code = decision === 'pass' ? 0 : decision === 'fail' ? 2 : 3;
  console.error('sensitive stderr must not be published');
  const out = { decision, decisionSha256: digest, analysis: { state }, findings: [] };
  if (mode.startsWith('org-')) {
    if (!args.includes('--require-organization-policy') || get('--organization-policy-key-id') !== 'org-key' || get('--organization-policy-issuer') !== 'example/org' || !readFileSync(get('--organization-policy'), 'utf8') || !readFileSync(get('--organization-policy-public-key'), 'utf8')) process.exit(98);
    out.policy = { organizationTrusted: mode !== 'org-untrusted', organizationKeyId: mode === 'org-wrong-key' ? 'other-key' : 'org-key', organizationIssuer: mode === 'org-wrong-issuer' ? 'other/org' : 'example/org', organizationSha256: mode === 'org-wrong-digest' ? 'c'.repeat(64) : 'b'.repeat(64) };
  }
  if (args.includes('--gitlab-output-dir')) {
    const dir = get('--gitlab-output-dir'); mkdirSync(dir);
    const omitted = mode==='native-omitted'?1:0;
    out.gitlabExport={analysisState:state,mapped:0,omitted};
    for(const [name,type] of [['gl-sast-report.json','sast'],['gl-dependency-scanning-report.json','dependency_scanning']])
      writeFileSync(path.join(dir,name),JSON.stringify({version:'15.2.5',scan:{type,scanner:{id:'toolip'},status:omitted||state!=='complete'?'failure':'success'},vulnerabilities:mode==='native-mismatch'?[{}]:[]}));
  }
  if (mode === 'malformed') console.log('not JSON');
  else console.log(JSON.stringify(out));
  if (mode !== 'missing-sarif') writeFileSync(get('--sarif'), JSON.stringify({ version:'2.1.0', runs:[{ tool:{driver:{name:'Toolip'}}, results:[], invocations:[{executionSuccessful:state==='complete' && mode!=='invalid-sarif',properties:{analysisState:state,policyDecision:decision,policySha256:mode==='digest-mismatch'?'b'.repeat(64):digest}}]}] }));
  process.exit(mode === 'exit-mismatch' ? 2 : code);
}`;

function setup(t, mode) {
  const root = mkdtempSync(path.join(tmpdir(), 'toolip-adapter-test-'));
  t.after(() => rmSync(root, { recursive: true, force: true }));
  const source = path.join(root, 'source');
  const trusted = path.join(root, 'trusted');
  mkdirSync(source);
  mkdirSync(trusted);
  writeFileSync(path.join(source, 'mode'), mode);
  const cli = path.join(trusted, 'index.mjs');
  writeFileSync(cli, fake);
  const artifacts = path.join(root, 'artifacts');
  return { root, source, cli, artifacts };
}
function run(x, extra = []) {
  return spawnSync(
    process.execPath,
    [adapter, x.cli, x.source, x.artifacts, ...extra],
    {
      encoding: 'utf8',
      env: { ...process.env, TEST_CREDENTIAL: 'do-not-inherit' },
      timeout: 10000
    }
  );
}
function summary(x) {
  return JSON.parse(
    readFileSync(path.join(x.artifacts, 'status.json'), 'utf8')
  );
}

for (const [mode, code, decision] of [
  ['pass', 0, 'pass'],
  ['fail', 2, 'fail'],
  ['incomplete', 3, 'incomplete']
]) {
  test(`preserves ${mode} and authoritative exit code`, (t) => {
    const x = setup(t, mode);
    const r = run(x);
    assert.equal(r.status, code, r.stderr);
    assert.equal(summary(x).decision, decision);
    assert.equal(existsSync(path.join(x.artifacts, 'toolip.sarif')), true);
    assert.doesNotMatch(r.stdout + r.stderr, /sensitive stderr|do-not-inherit/);
  });
}
for (const mode of [
  'malformed',
  'missing-sarif',
  'digest-mismatch',
  'exit-mismatch',
  'invalid-sarif',
  'partial-pass'
]) {
  test(`does not pass on ${mode}`, (t) => {
    const x = setup(t, mode);
    const r = run(x);
    assert.notEqual(r.status, 0);
    assert.notEqual(summary(x).decision, 'pass');
    assert.equal(existsSync(path.join(x.artifacts, 'toolip.sarif')), false);
  });
}
test('times out and emits incomplete status without raw logs', (t) => {
  const x = setup(t, 'timeout');
  const r = run(x, ['1000']);
  assert.equal(r.status, 3);
  assert.equal(summary(x).decision, 'incomplete');
});
test('refuses an artifact directory inside scanned source', (t) => {
  const x = setup(t, 'pass');
  x.artifacts = path.join(x.source, 'out');
  assert.equal(run(x).status, 1);
  assert.equal(existsSync(x.artifacts), false);
});
test('refuses a symlinked artifact parent into scanned source', (t) => {
  const x = setup(t, 'pass');
  const link = path.join(x.root, 'alias');
  symlinkSync(x.source, link, 'dir');
  x.artifacts = path.join(link, 'out');
  assert.equal(run(x).status, 1);
  assert.equal(existsSync(path.join(x.source, 'out')), false);
});
test('refuses CLI stored inside the scanned source', (t) => {
  const x = setup(t, 'pass');
  x.cli = path.join(x.source, 'index.mjs');
  writeFileSync(x.cli, fake);
  assert.equal(run(x).status, 1);
  assert.equal(existsSync(x.artifacts), false);
});
test('refuses existing output, preserving previous evidence', (t) => {
  const x = setup(t, 'pass');
  mkdirSync(x.artifacts);
  writeFileSync(path.join(x.artifacts, 'status.json'), 'old');
  assert.equal(run(x).status, 1);
  assert.equal(
    readFileSync(path.join(x.artifacts, 'status.json'), 'utf8'),
    'old'
  );
});

function orgArgs(
  x,
  {
    policyPath = path.join(x.root, 'trusted', 'org.json'),
    keyPath = path.join(x.root, 'trusted', 'org.pub')
  } = {}
) {
  writeFileSync(policyPath, 'fixture policy');
  writeFileSync(keyPath, 'fixture key');
  return [
    '120000',
    '--organization-policy',
    policyPath,
    '--organization-policy-public-key',
    keyPath,
    '--organization-policy-key-id',
    'org-key',
    '--organization-policy-issuer',
    'example/org',
    '--organization-policy-sha256',
    'b'.repeat(64)
  ];
}
test('requires and verifies independently pinned organization evidence', (t) => {
  const x = setup(t, 'org-valid');
  const r = run(x, orgArgs(x));
  assert.equal(r.status, 0, r.stderr);
  assert.equal(summary(x).decision, 'pass');
  assert.equal(summary(x).organizationPolicy, 'verified');
});
for (const mode of [
  'org-untrusted',
  'org-wrong-key',
  'org-wrong-issuer',
  'org-wrong-digest',
  'pass'
]) {
  test(`fails closed on missing or mismatched organization evidence: ${mode}`, (t) => {
    const x = setup(t, mode);
    const r = run(x, orgArgs(x));
    assert.equal(r.status, 1);
    assert.equal(summary(x).decision, 'error');
    assert.equal(existsSync(path.join(x.artifacts, 'toolip.sarif')), false);
  });
}
test('rejects repository-owned policy material before invoking the scanner', (t) => {
  const x = setup(t, 'org-valid');
  const r = run(x, orgArgs(x, { policyPath: path.join(x.source, 'org.json') }));
  assert.equal(r.status, 1);
  assert.equal(existsSync(x.artifacts), false);
});
test('rejects repository-owned trust key before invoking the scanner', (t) => {
  const x = setup(t, 'org-valid');
  const r = run(x, orgArgs(x, { keyPath: path.join(x.source, 'org.pub') }));
  assert.equal(r.status, 1);
  assert.equal(existsSync(x.artifacts), false);
});
test('rejects partial organization configuration', (t) => {
  const x = setup(t, 'org-valid');
  const r = run(x, orgArgs(x).slice(0, -2));
  assert.equal(r.status, 1);
  assert.equal(existsSync(x.artifacts), false);
});
test('rejects duplicate or unknown policy options', (t) => {
  const x = setup(t, 'org-valid');
  const args = orgArgs(x);
  for (const extra of [
    ['--organization-policy-key-id', 'org-key'],
    ['--unknown', 'value']
  ]) {
    assert.equal(run(x, [...args, ...extra]).status, 1);
    assert.equal(existsSync(x.artifacts), false);
  }
});

test('exports consistent native GitLab reports and coverage when explicitly requested', (t) => {
  const x = setup(t, 'pass');
  const r = run(x, ['120000', '--gitlab-native']);
  assert.equal(r.status, 0);
  assert.equal(summary(x).gitlabExport.state, 'complete');
  assert.equal(existsSync(path.join(x.artifacts, 'gl-sast-report.json')), true);
  assert.equal(
    existsSync(path.join(x.artifacts, 'gl-dependency-scanning-report.json')),
    true
  );
});
test('preserves policy result while recording omitted native coverage separately', (t) => {
  const x = setup(t, 'native-omitted');
  const r = run(x, ['120000', '--gitlab-native']);
  assert.equal(r.status, 0);
  assert.deepEqual(summary(x).gitlabExport, {
    state: 'incomplete',
    mapped: 0,
    omitted: 1
  });
});
test('fails closed when native reports disagree with coverage', (t) => {
  const x = setup(t, 'native-mismatch');
  const r = run(x, ['120000', '--gitlab-native']);
  assert.equal(r.status, 1);
  assert.equal(
    existsSync(path.join(x.artifacts, 'gl-sast-report.json')),
    false
  );
});
