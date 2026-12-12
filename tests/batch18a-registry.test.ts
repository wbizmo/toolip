import { afterEach, describe, expect, it, vi } from 'vitest';
import { fetchPackageManifest } from '../src/core/npm-registry.js';
afterEach(() => vi.unstubAllGlobals());
describe('bounded npm metadata lookup', () => {
  it('rejects non-registry specs before dispatch', async () => {
    const mock = vi.fn(); vi.stubGlobal('fetch', mock);
    await expect(fetchPackageManifest('https://example.invalid/archive.tgz')).rejects.toThrow();
    expect(mock).not.toHaveBeenCalled();
  });
  it('returns validated latest package metadata and publication time', async () => {
    const mock=vi.fn(async () => new Response(JSON.stringify({name:'@scope/example','dist-tags':{latest:'1.2.3'},versions:{'1.2.3':{name:'@scope/example',version:'1.2.3',maintainers:[{}],deprecated:'notice'}},time:{'1.2.3':'2026-01-01T00:00:00Z'}})));
    vi.stubGlobal('fetch',mock);
    await expect(fetchPackageManifest('@scope/example')).resolves.toMatchObject({name:'@scope/example',version:'1.2.3',deprecated:'notice',maintainers:[{}],time:{'1.2.3':'2026-01-01T00:00:00Z'}});
    expect(mock).toHaveBeenCalledWith('https://registry.npmjs.org/%40scope%2Fexample',expect.objectContaining({redirect:'error',signal:expect.any(AbortSignal)}));
  });
  it('rejects mismatched package metadata and missing tags', async () => {
    for(const body of [{name:'other','dist-tags':{latest:'1.0.0'},versions:{'1.0.0':{name:'other',version:'1.0.0'}}},{name:'example',versions:{}}]){
      vi.stubGlobal('fetch',vi.fn(async()=>new Response(JSON.stringify(body))));
      await expect(fetchPackageManifest('example')).rejects.toThrow();
    }
  });
  it('rejects oversized bodies and HTTP failures', async () => {
    vi.stubGlobal('fetch',vi.fn(async()=>new Response('{}',{headers:{'content-length':'99999999'}})));
    await expect(fetchPackageManifest('example')).rejects.toThrow();
    vi.stubGlobal('fetch',vi.fn(async()=>new Response('',{status:503})));
    await expect(fetchPackageManifest('example')).rejects.toThrow();
  });
});
