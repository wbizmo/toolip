import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { installPreCommitHook } from '../src/core/hooks.js';
import { runGitAudit } from '../src/core/git-audit.js';
import { runPreCommit } from '../src/core/pre-commit.js';

async function fixture(fn: (root:string, git:(...args:string[])=>string)=>Promise<void>) {
  const root=await mkdtemp(path.join(os.tmpdir(),'toolip-maintenance-git-'));
  const git=(...args:string[])=>execFileSync('git',args,{cwd:root,encoding:'utf8'}).trim();
  try {git('init','-q');await fn(root,git);} finally {await rm(root,{recursive:true,force:true});}
}
describe('maintenance Git semantics (#41/#42)',()=>{
  it('installs in the effective hooks path and puts checks before existing exit',async()=>{
    await fixture(async(root,git)=>{
      git('config','core.hooksPath','.custom-hooks');
      const dir=path.join(root,'.custom-hooks');await mkdir(dir);
      const file=path.join(dir,'pre-commit');await writeFile(file,'#!/bin/sh\nexit 0\n');
      expect(await realpath(await installPreCommitHook(root))).toBe(await realpath(file));
      await installPreCommitHook(root);
      const text=await readFile(file,'utf8');
      expect(text.indexOf('>>> toolip managed')).toBeLessThan(text.indexOf('exit 0'));
      expect(text.match(/>>> toolip managed/g)).toHaveLength(1);
      expect(text).toContain('command -v toolip');
    });
  });
  it('does not accept negated ignore patterns as protection',async()=>{
    await fixture(async(root)=>{
      await writeFile(path.join(root,'.gitignore'),'.env\n.env.*\n!.env\n*.pem\n*.key\n');
      expect((await runGitAudit(root)).summary.envIgnored).toBe(false);
    });
  });
  it('detects already-tracked sensitive paths excluded from the worktree scan',async()=>{
    await fixture(async(root,git)=>{
      await writeFile(path.join(root,'.gitignore'),'.env\n.env.*\n*.pem\n*.key\n');
      await writeFile(path.join(root,'.toolipignore'),'.env\n');
      await writeFile(path.join(root,'.env'),'SYNTHETIC=value');
      git('add','-f','--','.env');
      const result=await runGitAudit(root);
      expect(result.findings.some(f=>f.ruleId==='TOOLIP-GIT-TRACKED-ENV-FILE')).toBe(true);
    });
  });
  it('uses staged ignore bytes rather than a corrected working-tree ignore policy',async()=>{
    await fixture(async(root,git)=>{
      const file=path.join(root,'.gitignore');
      await writeFile(file,'.env\n.env.*\n!.env\n*.pem\n*.key\n');
      git('add','--','.gitignore');
      await writeFile(file,'.env\n.env.*\n*.pem\n*.key\n');
      expect((await runPreCommit(root)).passed).toBe(false);
    });
  });
});
