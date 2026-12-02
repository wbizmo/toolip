import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
const installer = path.resolve('integrations/distribution/install.sh');
function run(t, mode) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'toolip-install-fixture-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const archive = path.join(dir, 'candidate.tar.gz');
  const script =
    "import tarfile,io,sys\nwith tarfile.open(sys.argv[1],'w:gz') as t:\n for n,b,m in [('toolip',b'#!/bin/sh\\necho fixture\\n',0o755),('runtime/node',b'fixture',0o755),('app/package.json',b'{\"name\":\"toolip\",\"version\":\"2.2.1\"}',0o644),('manifest.json',b'{}',0o644)]:\n  i=tarfile.TarInfo(n);i.size=len(b);i.mode=m;t.addfile(i,io.BytesIO(b))\n if sys.argv[2]=='traversal':\n  b=b'bad';i=tarfile.TarInfo('../escape');i.size=len(b);t.addfile(i,io.BytesIO(b))\n if sys.argv[2]=='symlink':\n  i=tarfile.TarInfo('app/link');i.type=tarfile.SYMTYPE;i.linkname='/etc/passwd';t.addfile(i)\n";
  assert.equal(spawnSync('python3', ['-c', script, archive, mode]).status, 0);
  const digest =
    mode === 'tamper'
      ? '0'.repeat(64)
      : createHash('sha256').update(fs.readFileSync(archive)).digest('hex');
  const dest = path.join(dir, 'destination');
  const result = spawnSync('sh', [installer, archive, digest, '2.2.1', dest], {
    encoding: 'utf8',
    timeout: 15000
  });
  return { result, dest, dir };
}
test('installs a locally authenticated fixture in a new user directory without execution', (t) => {
  const x = run(t, 'clean');
  assert.equal(x.result.status, 0, x.result.stderr);
  assert.ok(fs.existsSync(path.join(x.dest, 'toolip')));
});
for (const mode of ['tamper', 'traversal', 'symlink'])
  test('rejects ' + mode + ' without installing', (t) => {
    const x = run(t, mode);
    assert.notEqual(x.result.status, 0);
    assert.equal(fs.existsSync(x.dest), false);
    assert.equal(fs.existsSync(path.join(x.dir, 'escape')), false);
  });
