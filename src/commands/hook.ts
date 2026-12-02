import type { Command } from 'commander';
import chalk from 'chalk';
import {
  installPreCommitHookDetailed,
  uninstallPreCommitHook
} from '../core/hooks.js';

export function registerHookCommand(program: Command): void {
  const hook = program
    .command('hook')
    .description('Install or remove Toolip Git hooks.');

  hook
    .command('install')
    .description('Install Toolip pre-commit hook.')
    .option('-p, --path <path>', 'Project path.', process.cwd())
    .action(async (options: { path: string }) => {
      const result = await installPreCommitHookDetailed(options.path);
      console.log(
        `${chalk.green('✓')} Installed pre-commit hook at ${result.hookPath}`
      );
      for (const warning of result.warnings) {
        console.log(`${chalk.yellow('!')} ${warning}`);
      }
    });

  hook
    .command('uninstall')
    .description('Remove only the Toolip-managed pre-commit block.')
    .option('-p, --path <path>', 'Project path.', process.cwd())
    .action(async (options: { path: string }) => {
      const result = await uninstallPreCommitHook(options.path);
      console.log(
        result.removed
          ? 'Removed Toolip-managed pre-commit block.'
          : 'No Toolip-managed block found.'
      );
    });
}
