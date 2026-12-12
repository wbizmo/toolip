import { execFileSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, realpath, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { installPreCommitHook, installPreCommitHookDetailed, uninstallPreCommitHook, placeManagedBlock } from '../src/core/hooks.js';
import { runGitAudit } from '../src/core/git-audit.js';
import { runPreCommit } from '../src/core/pre-commit.js';
import { AnalyzerRunner } from '../src/application/analyzer-runner.js';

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

describe('maintenance fail-closed branches',()=>{
  it.each([
    ['concurrency',0],['concurrency',1000],['concurrency',1.5],
    ['timeoutMs',0],['timeoutMs',600001],['timeoutMs',1.5],
    ['graceMs',-1],['graceMs',10001],['graceMs',1.5],
    ['workerMaxOldGenerationMb',15],['workerMaxOldGenerationMb',1025],['workerMaxOldGenerationMb',16.5]
  ])('rejects invalid analyzer budget %s=%s',(key,value)=>{
    expect(()=>new AnalyzerRunner({[key]:value})).toThrow(RangeError);
  });
  it('rejects a missing Git repository',async()=>{
    const root=await mkdtemp(path.join(os.tmpdir(),'toolip-no-git-'));
    try { await expect(installPreCommitHook(root)).rejects.toMatchObject({code:'HOOK_GIT_REQUIRED'}); }
    finally { await rm(root,{recursive:true,force:true}); }
  });
  it('installs a fresh default hook and uninstalls only the managed block',async()=>{
    await fixture(async(root)=>{
      const result=await installPreCommitHookDetailed(root);
      expect(result.source).toBe('git-path');
      expect(await readFile(result.hookPath,'utf8')).toContain('#!/bin/sh');
      expect((await uninstallPreCommitHook(root)).removed).toBe(true);
      expect((await uninstallPreCommitHook(root)).removed).toBe(false);
      await rm(result.hookPath);
      expect((await uninstallPreCommitHook(root)).removed).toBe(false);
    });
  });
  it('refuses to overwrite an existing non-shell hook',async()=>{
    await fixture(async(root)=>{
      const file=path.join(root,'.git','hooks','pre-commit');
      const original='#!/usr/bin/env python3\nprint("keep")\n';
      await mkdir(path.dirname(file),{recursive:true});
      await writeFile(file,original);
      await expect(installPreCommitHook(root)).rejects.toMatchObject({code:'HOOK_UNSUPPORTED_INTERPRETER'});
      expect(await readFile(file,'utf8')).toBe(original);
    });
  });
  it('refuses a missing Husky dispatcher',async()=>{
    await fixture(async(root,git)=>{
      git('config','core.hooksPath','.husky/_');
      await expect(installPreCommitHook(root)).rejects.toMatchObject({code:'HOOK_HUSKY_DISPATCHER_MISSING'});
    });
  });
  it('warns about managed hooks and preserves custom content during uninstall',async()=>{
    await fixture(async(root)=>{
      const file=path.join(root,'.git','hooks','pre-commit');
      const original='#!/bin/sh\n# lefthook integration\necho keep\n';
      await mkdir(path.dirname(file),{recursive:true});
      await writeFile(file,original);
      expect((await installPreCommitHookDetailed(root)).warnings.join(' ')).toContain('lefthook');
      expect((await uninstallPreCommitHook(root)).removed).toBe(true);
      expect(await readFile(file,'utf8')).toBe(original);
    });
  });
  it('rejects corrupt and spoofed managed hook markers',()=>{
    const start='# >>> toolip managed pre-commit >>>';
    const end='# <<< toolip managed pre-commit <<<';
    for(const broken of [start,end,start+'\n'+start+'\n'+end+'\n'+end,end+'\n'+start,'echo '+start+'\n'+end,start+'\n'+end+' trailing']){
      expect(()=>placeManagedBlock(broken)).toThrow();
    }
    expect(placeManagedBlock('#!/bin/sh')).toContain('#!/bin/sh\n'+start);
    expect(placeManagedBlock(start+'\r\n'+end+'\r\necho keep')).toContain('echo keep');
    expect(placeManagedBlock(start+'\n'+end)).toContain(start);
  });
});
