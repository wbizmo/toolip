import type { Command } from 'commander';
import { AnalyzerRunner } from '../application/analyzer-runner.js';
import { DependencyConfusionAnalyzer } from '../analyzers/dependency-confusion/analyzer.js';
import {
  assessExecution,
  assessmentJson,
  finishAnalysis
} from '../application/analysis-status.js';
import { serializeJsonOutputBounded } from '../core/report-writer.js';

export function registerDependencyConfusionCommand(program: Command): void {
  program
    .command('dependency-confusion')
    .description(
      'Check internal-looking dependency names against the public npm registry.'
    )
    .option('-p, --path <path>', 'Project path.', process.cwd())
    .option('--json', 'Print JSON.')
    .option('--offline', 'Never query the registry.')
    .option(
      '--allow-private-name-lookup',
      'Explicit consent to disclose internal-looking dependency names to registry.npmjs.org for this invocation.'
    )
    .action(
      async (options: {
        path: string;
        json?: boolean;
        offline?: boolean;
        allowPrivateNameLookup?: boolean;
      }) => {
        const [result] = await new AnalyzerRunner({
          concurrency: 1,
          timeoutMs: 60_000
        }).run([new DependencyConfusionAnalyzer()], {
          root: options.path,
          options: {
            offline: options.offline === true,
            allowPrivateNameLookup: options.allowPrivateNameLookup === true
          }
        });

        if (!result) {
          throw new Error('Dependency-confusion analyzer returned no result.');
        }

        const assessment = assessExecution(result);
        if (options.json) {
          console.log(
            serializeJsonOutputBounded({
              ...result,
              analysis: assessmentJson(assessment)
            })
          );
          finishAnalysis({
            assessment,
            findings: result.findings,
            quiet: true
          });
          return;
        }

        console.log('Toolip Dependency Confusion Audit');
        console.log('');
        console.log(`Candidates: ${result.metadata?.candidates ?? 0}`);
        console.log(`Observed public collisions: ${result.findings.length}`);
        console.log('');

        for (const finding of result.findings) {
          console.log(`[${finding.severity.toUpperCase()}] ${finding.title}`);
          console.log(finding.message);
          console.log('');
        }
        for (const warning of result.warnings ?? []) {
          if (warning === 'private-name-lookup-consent-required')
            console.log(
              'Lookup withheld: --allow-private-name-lookup authorizes disclosure of internal-looking names.'
            );
          else if (warning === 'private-name-lookup-offline')
            console.log(
              'Lookup withheld: offline mode takes precedence over consent.'
            );
        }
        finishAnalysis({ assessment, findings: result.findings });
      }
    );
}
