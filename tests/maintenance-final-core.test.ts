import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { AnalyzerRunner } from '../src/application/analyzer-runner.js';
import type { Analyzer } from '../src/contracts/analyzer.js';
import { ReachabilityAnalyzer } from '../src/analyzers/reachability/reachability-analyzer.js';
import { analyzeAstSource } from '../src/analyzers/ast/source-analysis.js';
import { buildDependencyTree } from '../src/core/dependency-tree.js';

async function fixture(fn:(root:string)=>Promise<void>) {
  const root=await mkdtemp(path.join(os.tmpdir(),'toolip-maintenance-core-'));
  try {await fn(root);} finally {await rm(root,{recursive:true,force:true});}
}

describe('maintenance analyzer and graph safety (#34/#36/#39/#40)',()=>{
  it('never starts an already cancelled analyzer',async()=>{
    let ran=false;
    const controller=new AbortController();controller.abort();
    const analyzer:Analyzer={id:'cancelled',version:'1',async analyze(){ran=true;return {analyzer:'cancelled',durationMs:0,findings:[]};}};
    const [result]=await new AnalyzerRunner().run([analyzer],{root:process.cwd(),signal:controller.signal});
    expect(result?.status).toBe('cancelled');expect(ran).toBe(false);
  });
  it('terminates an isolated CPU-bound analyzer at the deadline',async()=>{
    const module=new URL('./helpers/maintenance-cpu-analyzer.ts',import.meta.url).href;
    const analyzer={id:'cpu',version:'1',isolation:{module,exportName:'MaintenanceCpuAnalyzer'},async analyze(){
      const end=Date.now()+750;while(Date.now()<end) { /* synthetic CPU work */ }
      return {analyzer:'cpu',durationMs:0,findings:[]};
    }};
    const [result]=await new AnalyzerRunner({timeoutMs:100,concurrency:1}).run([analyzer],{root:process.cwd()});
    expect(result?.status).toBe('timed_out');
  });
  it('binds a root import to the exact resolved lockfile instance, not every duplicate version',async()=>{
    await fixture(async root=>{
      await writeFile(path.join(root,'package-lock.json'),JSON.stringify({lockfileVersion:3,packages:{'':{dependencies:{sample:'1.0.0',parent:'1.0.0'}},'node_modules/sample':{version:'1.0.0'},'node_modules/parent':{version:'1.0.0',dependencies:{sample:'2.0.0'}},'node_modules/parent/node_modules/sample':{version:'2.0.0'}}}));
      await writeFile(path.join(root,'entry.ts'),"import sample from 'sample';");
      const result=await new ReachabilityAnalyzer().analyze({root});
      const items=result.metadata?.packages as Array<{packageName:string;version?:string;installPath?:string;state:string}>;
      const observed=items.filter(i=>i.packageName==='sample'&&i.state==='reachable');
      expect(observed).toHaveLength(1);
      expect(observed[0]?.version).toBe('1.0.0');expect(observed[0]?.installPath).toBe('node_modules/sample');
    });
  });
  it('distinguishes shadowed identifiers from global eval and imported exec',()=>{
    const findings=analyzeAstSource('entry.ts', "import {exec} from 'node:child_process';\nfunction safe(exec: (x:string)=>void, eval: (x:string)=>void){exec('x');eval('x');}\nexec(userInput);\neval(userInput);");
    expect(findings).toHaveLength(2);
    expect(findings.map(f=>f.location?.line).sort()).toEqual([3,4]);
  });
  it('expands shared graph nodes once and preserves unique reachability counts',async()=>{
    await fixture(async root=>{
      const packages:Record<string,unknown>={'':{dependencies:{a:'1.0.0',b:'1.0.0'}}};
      packages['node_modules/a']={version:'1.0.0',dependencies:{shared:'1.0.0'}};
      packages['node_modules/b']={version:'1.0.0',dependencies:{shared:'1.0.0'}};
      packages['node_modules/shared']={version:'1.0.0',dependencies:{leaf:'1.0.0'}};
      packages['node_modules/leaf']={version:'1.0.0'};
      await writeFile(path.join(root,'package-lock.json'),JSON.stringify({lockfileVersion:3,packages}));
      const tree=await buildDependencyTree(root);
      expect(tree.summary).toEqual({direct:2,transitive:2,maxDepth:3});
      expect(tree.dependencies.flatMap(n=>n.children).filter(n=>n.children.length>0)).toHaveLength(1);
    });
  });
});
