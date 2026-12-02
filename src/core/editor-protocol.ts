import { z } from 'zod';
import { analyzeAstSource } from '../analyzers/ast/source-analysis.js';
import type {
  FindingSeverity,
  FindingConfidence
} from '../contracts/finding.js';
const requestSchema = z
  .object({
    jsonrpc: z.literal('2.0'),
    id: z.number().int().nonnegative().safe(),
    method: z.string().max(100),
    params: z
      .object({
        protocolVersion: z.literal(1),
        document: z.string().min(1).max(1024),
        revision: z.number().int().nonnegative().safe(),
        text: z.string().max(262144)
      })
      .strict()
  })
  .strict();
export const EDITOR_INPUT_LIMIT = 1600000;
type Diagnostic = {
  ruleId: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  message: string;
  line: number;
  column: number;
};
type Response = {
  jsonrpc: '2.0';
  id: number | null;
  result?: {
    protocolVersion: 1;
    scope: 'document';
    projectState: 'not-evaluated';
    revision: number;
    diagnostics: Diagnostic[];
    truncated: boolean;
  };
  error?: { code: number; message: string };
};
const failure = (
  id: number | null,
  code: number,
  message: string
): Response => ({ jsonrpc: '2.0', id, error: { code, message } });
/** Analyze one supplied editor buffer only. Never read or execute workspace content. */
export function analyzeEditorRequest(value: unknown): Response {
  const parsed = requestSchema.safeParse(value);
  if (!parsed.success) return failure(null, -32602, 'Invalid editor request');
  const { id, method, params } = parsed.data;
  if (method !== 'toolip/diagnostics')
    return failure(id, -32601, 'Unknown editor method');
  const { document, text, revision } = params;
  if (
    !/\.(?:[cm]?[jt]s|[jt]sx)$/u.test(document) ||
    document.split('/').some((x) => !x || x === '.' || x === '..') ||
    document.includes('\\') ||
    document.includes(':') ||
    [...document].some((x) => x.charCodeAt(0) < 32) ||
    Buffer.byteLength(text) > 262144
  )
    return failure(id, -32602, 'Unsupported document path or buffer size');
  try {
    const findings = analyzeAstSource(document, text);
    const diagnostics: Diagnostic[] = findings.slice(0, 500).map((f) => ({
      ruleId: f.ruleId,
      severity: f.severity,
      confidence: f.confidence,
      // Rule titles are built-in; omit all evidence, input snippets and remediation text.
      message: f.title.slice(0, 256),
      line: Math.max(1, f.location?.line ?? 1),
      column: Math.max(1, f.location?.column ?? 1)
    }));
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: 1,
        scope: 'document',
        projectState: 'not-evaluated',
        revision,
        diagnostics,
        truncated: findings.length > 500
      }
    };
  } catch {
    return failure(id, -32603, 'Document analysis failed');
  }
}
