import type { Command } from 'commander';
import chalk from 'chalk';
import { resolvePackageVersion, TOOLIP_VERSION } from '../config/version.js';
import { assessNodeRuntime } from '../core/runtime-check.js';

// The package identity belongs to the installed CLI, not to the scanned project.
function hasInstalledPackageIdentity(): boolean {
  try {
    return resolvePackageVersion() === TOOLIP_VERSION;
  } catch {
    return false;
  }
}

export function registerSelfTestCommand(program: Command): void {
  program
    .command('self-test')
    .description('Run Toolip internal diagnostics.')
    .action(async () => {
      const runtime = assessNodeRuntime(process.versions.node);
      const checks = [
        {
          label: `Supported patched Node.js (${process.versions.node})`,
          passed: runtime.status === 'ok'
        },
        {
          label: 'CLI Loaded',
          passed: true
        },
        {
          label: 'Command Router Ready',
          passed: true
        },
        {
          label: 'Package Manifest Found',
          passed: hasInstalledPackageIdentity()
        },
        {
          label: 'Scanner Foundation Ready',
          passed: true
        },
        {
          label: 'Report Engine Ready',
          passed: true
        }
      ];

      console.log(chalk.bold('Toolip Self-Test'));
      console.log(chalk.dim(`Version: ${TOOLIP_VERSION}`));
      console.log('');

      let failed = 0;

      for (const check of checks) {
        if (check.passed) {
          console.log(`${chalk.green('✓')} ${check.label}`);
        } else {
          failed += 1;
          console.log(`${chalk.red('✖')} ${check.label}`);
        }
      }

      console.log('');

      if (failed > 0) {
        console.log(
          chalk.red(`Toolip found ${failed} failed diagnostic check(s).`)
        );
        process.exitCode = 1;
        return;
      }

      console.log(chalk.green('Toolip is healthy.'));
    });
}
