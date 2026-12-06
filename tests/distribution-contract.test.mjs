import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { renderFormula } from '../integrations/distribution/homebrew-formula.mjs';
const assets = ['darwin-x64', 'darwin-arm64', 'linux-x64', 'linux-arm64'].map(
  (platform, i) => ({ platform, sha256: String(i + 1).repeat(64) })
);
test('formula pins four immutable platform archives and checksums', () => {
  const formula = renderFormula('3.2.1', assets);
  for (const a of assets) {
    assert.ok(
      formula.includes(
        'https://github.com/wbizmo/toolip/releases/download/v3.2.1/toolip-3.2.1-' +
          a.platform +
          '.tar.gz'
      )
    );
    assert.ok(formula.includes(a.sha256));
  }
  assert.match(formula, /license "PolyForm-Noncommercial-1\.0\.0"/);
  assert.match(formula, /libexec\.install/);
});
test('refuses missing platforms, unsafe versions and duplicate checksums', () => {
  for (const v of ['latest', '3.2.1"', 'v3.2.1'])
    assert.throws(() => renderFormula(v, assets));
  assert.throws(() => renderFormula('3.2.1', assets.slice(0, 3)));
  assert.throws(() =>
    renderFormula(
      '3.2.1',
      assets.map((a) => ({ ...a, sha256: '0'.repeat(64) }))
    )
  );
});
test('OCI pins a base digest and defaults to non-root immutable runtime', () => {
  const file = readFileSync('integrations/distribution/Dockerfile', 'utf8');
  assert.match(file, /FROM buildpack-deps:bookworm-scm@sha256:[a-f0-9]{64}/);
  assert.match(file, /org\.opencontainers\.image\.licenses="PolyForm-Noncommercial-1\.0\.0"/);
  assert.match(file, /USER 65532:65532/);
  assert.match(file, /ENTRYPOINT \["\/opt\/toolip\/toolip"\]/);
  assert.doesNotMatch(file, /\bRUN\b.*(?:curl|wget|npm install)/);
});

test('distributions carry a single current license and scoped historical notices', () => {
  const license = readFileSync('LICENSE', 'utf8');
  const historical = readFileSync('docs/legal/HISTORICAL-MIT.md', 'utf8');
  assert.match(license, /PolyForm Noncommercial License 1\.0\.0/);
  assert.doesNotMatch(license, /MIT License/);
  assert.match(historical, /not an alternative license/);
  assert.match(historical, /MIT License\n\nCopyright \(c\) 2026 Ashibuogwu Williams/);
  for (const directory of [
    'integrations/vscode/',
    'integrations/jetbrains/src/main/resources/META-INF/'
  ]) {
    assert.equal(readFileSync(directory + 'LICENSE', 'utf8'), license);
    assert.equal(readFileSync(directory + 'HISTORICAL-MIT.md', 'utf8'), historical);
    assert.equal(existsSync(directory + 'LICENSE.md'), false);
    assert.equal(existsSync(directory + 'LICENSE-MIT'), false);
  }
  for (const obsolete of ['LICENSE.md', 'LICENSE-MIT']) {
    assert.equal(existsSync(obsolete), false);
  }
  const manifest = JSON.parse(readFileSync('package.json', 'utf8'));
  assert.equal(manifest.license, 'PolyForm-Noncommercial-1.0.0');
  assert.ok(manifest.files.includes('LICENSE'));
  assert.ok(manifest.files.includes('docs/legal/HISTORICAL-MIT.md'));
  assert.ok(!manifest.files.includes('LICENSE-MIT'));
  assert.ok(!manifest.files.includes('LICENSE.md'));
});
