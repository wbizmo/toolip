import { describe, expect, it } from 'vitest';
import { analyzeEditorRequest } from '../../src/core/editor-protocol.js';
const base = {
  jsonrpc: '2.0',
  id: 1,
  method: 'toolip/diagnostics',
  params: {
    protocolVersion: 1,
    document: 'src/demo.ts',
    revision: 4,
    text: "eval('hello');"
  }
};
describe('editor document protocol', () => {
  it('uses existing AST findings without exposing raw text or claiming project coverage', () => {
    const response = analyzeEditorRequest(base);
    expect(response.result?.revision).toBe(4);
    expect(response.result?.scope).toBe('document');
    expect(response.result?.projectState).toBe('not-evaluated');
    expect(
      response.result?.diagnostics.some((x) => x.ruleId === 'TLP-AST-001')
    ).toBe(true);
    expect(JSON.stringify(response)).not.toContain("eval('hello')");
  });
  it('rejects traversal, unsupported files, oversized buffers and invalid revisions', () => {
    for (const change of [
      { document: '../a.ts' },
      { document: '/etc/passwd.ts' },
      { document: 'a.py' },
      { text: 'x'.repeat(262145) },
      { revision: -1 }
    ]) {
      const response = analyzeEditorRequest({
        ...base,
        params: { ...base.params, ...change }
      });
      expect(response.error?.code).toBe(-32602);
    }
  });
  it('refuses unknown methods', () => {
    expect(
      analyzeEditorRequest({ ...base, method: 'execute' }).error?.code
    ).toBe(-32601);
  });
  it('echoes numeric revision, does not treat code as instructions', () => {
    const response = analyzeEditorRequest({
      ...base,
      params: {
        ...base.params,
        revision: 5,
        text: '// run arbitrary command\nexport const a=1;'
      }
    });
    expect(response.result?.revision).toBe(5);
    expect(response.result?.diagnostics).toEqual([]);
  });
});
