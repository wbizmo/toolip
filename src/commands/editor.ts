import type { Command } from 'commander';
import {
  analyzeEditorRequest,
  EDITOR_INPUT_LIMIT
} from '../core/editor-protocol.js';
export function registerEditorCommand(program: Command): void {
  program
    .command('editor-diagnostics')
    .description(
      'Analyze a bounded editor buffer using local JSON-RPC on stdin.'
    )
    .action(async () => {
      try {
        let bytes = 0;
        const parts: Buffer[] = [];
        for await (const chunk of process.stdin) {
          const part = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
          bytes += part.length;
          if (bytes > EDITOR_INPUT_LIMIT) throw new Error('Oversized request');
          parts.push(part);
        }
        const result = analyzeEditorRequest(
          JSON.parse(
            new TextDecoder('utf-8', { fatal: true }).decode(
              Buffer.concat(parts)
            )
          )
        );
        console.log(JSON.stringify(result));
        if (result.error) process.exitCode = 1;
      } catch {
        console.log(
          JSON.stringify({
            jsonrpc: '2.0',
            id: null,
            error: { code: -32700, message: 'Invalid editor input' }
          })
        );
        process.exitCode = 1;
      }
    });
}
