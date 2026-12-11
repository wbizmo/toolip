import type { Command } from 'commander';
import chalk from 'chalk';
import { buildSecurityScorecard } from '../application/security-scorecard.js';
import { serializeJsonOutputBounded } from '../core/report-writer.js';
import type { ScoreDimension } from '../core/score.js';

export function registerScoreCommand(program: Command): void {
  program
    .command('score')
    .description(
      'Calculate a Toolip security scorecard from executed security checks.'
    )
    .option('-p, --path <path>', 'Project path to score.', process.cwd())
    .option('--json', 'Print structured JSON output.')
    .option('--licenses', 'Include deps.dev license analysis.')
    .option('--offline', 'Disable registry and advisory network requests.')
    .option(
      '--advisory-enrichment',
      'Require bounded public-ID GHSA/NVD metadata coverage.'
    )
    .option(
      '--allow-public-scope',
      'Consent to sending scoped npm package names to public providers.'
    )
    .action(
      async (options: {
        path: string;
        json?: boolean;
        licenses?: boolean;
        offline?: boolean;
        advisoryEnrichment?: boolean;
        allowPublicScope?: boolean;
      }) => {
        const scorecard = await buildSecurityScorecard(
          options.path,
          {},
          {
            includeLicenseAnalysis: options.licenses,
            offline: options.offline,
            advisoryEnrichment: options.advisoryEnrichment,
            allowPublicScope: options.allowPublicScope
          }
        );

        if (options.json) {
          console.log(serializeJsonOutputBounded(scorecard));
          return;
        }

        console.log(chalk.bold('Toolip Security Scorecard'));
        console.log('');
        printDimension(
          'Dependency Health ....',
          scorecard.score.dimensions.dependencyHealth
        );
        printDimension(
          'Secret Hygiene .......',
          scorecard.score.dimensions.secretHygiene
        );
        printDimension(
          'Configuration ........',
          scorecard.score.dimensions.configurationSecurity
        );
        printDimension(
          'Git Safety ...........',
          scorecard.score.dimensions.gitSafety
        );
        console.log('');
        console.log(
          `${chalk.dim('Overall Score ........')} ${
            scorecard.score.overall ?? 'N/A (incomplete)'
          }`
        );
        console.log(
          `${chalk.dim('Grade ................')} ${
            scorecard.score.grade ?? 'N/A'
          }`
        );

        if (scorecard.dependencyHealth) {
          console.log('');
          console.log(chalk.dim('Dependency score breakdown'));
          console.log(
            `${chalk.dim('Vulnerability penalty')} ${scorecard.dependencyHealth.vulnerabilityPenalty}`
          );
          console.log(
            `${chalk.dim('Deprecation penalty ..')} ${scorecard.dependencyHealth.deprecationPenalty}`
          );
          console.log(
            `${chalk.dim('Maintenance penalty ..')} ${scorecard.dependencyHealth.maintenancePenalty}`
          );
          console.log(
            `${chalk.dim('Freshness penalty ....')} ${scorecard.dependencyHealth.freshnessPenalty}`
          );
        }

        if (scorecard.warnings.length > 0) {
          console.log('');
          console.log(chalk.yellow('Incomplete/partial analysis:'));
          for (const warning of scorecard.warnings) {
            console.log(`- ${warning}`);
          }
        }
      }
    );
}

function printDimension(label: string, dimension: ScoreDimension): void {
  const value = dimension.score ?? 'N/A';
  const status =
    dimension.status === 'measured' ? '' : ` (${dimension.status})`;
  console.log(`${chalk.dim(label)} ${value}${status}`);
  if (dimension.reason) {
    console.log(`  ${chalk.dim(dimension.reason)}`);
  }
}
