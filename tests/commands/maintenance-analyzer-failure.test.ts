import { Command } from 'commander';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AnalyzerRunner, type AnalyzerExecutionStatus } from '../../src/application/analyzer-runner.js';
import { registerAstScanCommand } from '../../src/commands/ast-scan.js';
import { registerInstallScriptsCommand } from '../../src/commands/install-scripts.js';
import { registerReachabilityCommand } from '../../src/commands/reachability.js';

const commands = [
  ['ast-scan', registerAstScanCommand],
  ['install-scripts', registerInstallScriptsCommand],
  ['reachability', registerReachabilityCommand]
] as const;

afterEach(() => {
  vi.restoreAllMocks();
  process.exitCode = undefined;
});

describe('maintenance analyzer failure is never clean (#35)', () => {
  for (const [name, register] of commands) {
    for (const status of ['failed', 'timed_out', 'cancelled'] as const satisfies readonly AnalyzerExecutionStatus[]) {
      for (const json of [false, true]) {
        it(`${name} rejects ${status} (${json ? 'JSON' : 'human'})`, async () => {
          const log = vi.spyOn(console, 'log').mockImplementation(() => {});
          vi.spyOn(AnalyzerRunner.prototype, 'run').mockResolvedValue([
            { analyzer: name, status, durationMs: 1, findings: [], error: 'internal error' }
          ]);
          const program = new Command().exitOverride();
          register(program);
          await expect(program.parseAsync([name, ...(json ? ['--json'] : [])], { from: 'user' }))
            .rejects.toThrow(/incomplete/i);
          expect(log).not.toHaveBeenCalled();
        });
      }
    }
    it(`${name} preserves successful JSON output`, async () => {
      const log = vi.spyOn(console, 'log').mockImplementation(() => {});
      vi.spyOn(AnalyzerRunner.prototype, 'run').mockResolvedValue([
        { analyzer: name, status: 'ok', durationMs: 1, findings: [] }
      ]);
      const program = new Command().exitOverride();
      register(program);
      await program.parseAsync([name, '--json'], { from: 'user' });
      expect(log).toHaveBeenCalledOnce();
      expect(JSON.parse(String(log.mock.calls[0]?.[0])).analyzer).toBe(name);
    });
  }
});
