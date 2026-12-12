import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { describe, expect, it, vi } from 'vitest';
import { generateSbom } from '../src/core/sbom/generate.js';
import { analyzeLicenses } from '../src/core/license-analysis.js';
import { DepsDevClient } from '../src/providers/depsdev/client.js';
import { scanDependencies } from '../src/core/dependency-scan.js';

async function fixture(fn: (root: string) => Promise<void>) {
  const root = await mkdtemp(path.join(os.tmpdir(), 'toolip-maintenance-deps-'));
  try { await fn(root); } finally { await rm(root, { recursive: true, force: true }); }
}

describe('maintenance dependency integrity (#37, #38, #43)', () => {
  it('uses canonical scoped package URLs in both SBOM formats', async () => {
    await fixture(async root => {
      await writeFile(path.join(root,'package.json'),JSON.stringify({name:'sample',version:'1.0.0'}));
      await writeFile(path.join(root,'package-lock.json'),JSON.stringify({lockfileVersion:3,packages:{'':{dependencies:{alias:'npm:@scope/pkg@1.2.3'}},'node_modules/alias':{name:'@scope/pkg',version:'1.2.3'}}}));
      for (const format of ['cyclonedx','spdx'] as const) {
        const result = JSON.stringify(await generateSbom(root,format));
        expect(result).toContain('pkg:npm/%40scope/pkg@1.2.3');
        expect(result).not.toContain('%40scope%2Fpkg');
      }
    });
  });
  it('bounds parallel license lookups and deduplicates identical package versions', async () => {
    await fixture(async root => {
      const dependencies = Object.fromEntries(Array.from({length:20},(_,i)=>['alias'+i,'npm:sample'+Math.floor(i/2)+'@1.0.0']));
      const packages = Object.fromEntries(Object.keys(dependencies).map((k,i)=>['node_modules/'+k,{name:'sample'+Math.floor(i/2),version:'1.0.0'}]));
      await writeFile(path.join(root,'package-lock.json'),JSON.stringify({lockfileVersion:3,packages:{'':{dependencies},...packages}}));
      let active=0,peak=0,calls=0;
      const result=await analyzeLicenses(root,{async getVersion(){
        calls++;active++;peak=Math.max(active,peak);await delay(10);active--;return {licenses:['MIT']};
      }});
      expect(result.summary.total).toBe(20);
      expect(peak).toBeLessThanOrEqual(4);
      expect(calls).toBe(10);
    });
  });
  it('honors cancellation before a provider request', async () => {
    const fetcher=vi.fn(async()=>new Response('{}',{status:200}));
    const controller=new AbortController();controller.abort();
    await expect(new DepsDevClient({fetchImplementation:fetcher as typeof fetch}).getVersion('sample','1.0.0',controller.signal)).rejects.toThrow();
    expect(fetcher).not.toHaveBeenCalled();
  });
  it('retries a bounded retry-after throttle', async () => {
    const fetcher=vi.fn().mockResolvedValueOnce(new Response('',{status:429,headers:{'retry-after':'0'}})).mockResolvedValueOnce(new Response('{"licenses":["MIT"]}',{status:200}));
    const result=await new DepsDevClient({fetchImplementation:fetcher as typeof fetch}).getVersion('sample','1.0.0');
    expect(result.licenses).toEqual(['MIT']);expect(fetcher).toHaveBeenCalledTimes(2);
  });
  it('does not represent an unresolved manifest range as an installed version', async () => {
    await fixture(async root => {
      await writeFile(path.join(root,'package.json'),JSON.stringify({dependencies:{sample:'^1.0.0'}}));
      const spy=vi.spyOn(globalThis,'fetch').mockImplementation(async()=>new Response(JSON.stringify({name:'sample','dist-tags':{latest:'2.0.0'},versions:{'2.0.0':{name:'sample',version:'2.0.0',maintainers:[{}]}}}),{status:200}));
      try {
        const result=await scanDependencies(root);
        expect(result.packages[0]?.installedVersion).toBe('unknown');
        expect(result.packages[0]?.outdated).toBe(false);
      } finally { spy.mockRestore(); }
    });
  });
});
