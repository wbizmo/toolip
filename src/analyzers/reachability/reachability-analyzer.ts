import path from 'node:path';
import type {
  Analyzer,
  AnalyzerContext,
  AnalyzerResult
} from '../../contracts/analyzer.js';
import type { Finding } from '../../contracts/finding.js';
import { createScannerContext } from '../../core/scanner-context.js';
import { TextFileReader } from '../../core/text-file-reader.js';
import { readNpmDependencyInventory } from '../../core/dependencies/inventory.js';
import {
  extractPackageImports,
  type ImportReference
} from './import-graph.js';

const codeExtensions = new Set([
  'js',
  'jsx',
  'ts',
  'tsx',
  'mjs',
  'cjs'
]);

export type PackageReachability = {
  packageName: string;
  version: string;
  installPath: string;
  state:
    | 'reachable'
    | 'possibly-reachable'
    | 'not-observed';
  direct: boolean;
  development: boolean;
  references: Array<
    ImportReference & {
      file: string;
    }
  >;
};

export class ReachabilityAnalyzer implements Analyzer {
  readonly isolation = { module: import.meta.url, exportName: 'ReachabilityAnalyzer' };
  readonly id = 'package-reachability';
  readonly version = '1.0.0';

  async analyze(
    context: AnalyzerContext
  ): Promise<AnalyzerResult> {
    const startedAt = performance.now();
    const dependencies =
      await readNpmDependencyInventory(context.root);
    const scannerContext =
      await createScannerContext(context.root);
    const reader = new TextFileReader();
    const warnings: string[] = [];

    const byInstallPath = new Map(dependencies.map(dependency => [dependency.installPath, dependency]));
    const references = new Map<
      string,
      PackageReachability['references']
    >();

    for (const file of scannerContext.files) {
      if (
        !codeExtensions.has(file.extension) ||
        file.relativePath.endsWith('.d.ts') ||
        file.relativePath.startsWith('dist/')
      ) {
        continue;
      }

      const read = await reader.read(
        file.absolutePath,
        context.signal
      );

      if (read.status !== 'ok') {
        warnings.push(
          `${file.relativePath}: skipped (${read.status})`
        );
        if (read.status === 'cancelled') break;
        continue;
      }

      for (const reference of extractPackageImports(
        file.relativePath,
        read.content
      )) {
        // Resolve static imports to the nearest exact npm lockfile instance.
        // This is lockfile-model evidence, not proof of runtime resolution.
        let cursor = path.posix.dirname(file.relativePath);
        let instance: (typeof dependencies)[number] | undefined;
        while (true) {
          const candidate = cursor === '.' ? `node_modules/${reference.packageName}` : `${cursor}/node_modules/${reference.packageName}`;
          instance = byInstallPath.get(candidate);
          if (instance || cursor === '.') break;
          cursor = path.posix.dirname(cursor);
        }
        if (!instance) continue;
        const current = references.get(instance.id) ?? [];

        current.push({
          ...reference,
          file: file.relativePath
        });

        references.set(instance.id, current);
      }
    }

    const packageStates = dependencies.map(
      (dependency): PackageReachability => {
        const packageReferences =
          references.get(dependency.id) ?? [];

        return {
          packageName: dependency.name,
          version: dependency.version,
          installPath: dependency.installPath,
          state:
            packageReferences.length > 0
              ? 'reachable'
              : dependency.direct
                ? 'possibly-reachable'
                : 'not-observed',
          direct: dependency.direct,
          development: dependency.development,
          references: packageReferences
        };
      }
    );

    const findings: Finding[] = packageStates
      .filter((item) => item.state === 'reachable')
      .map((item) => ({
        id: `TLP-REACH-${item.installPath
          .toUpperCase()
          .replaceAll(/[^A-Z0-9]/g, '-')}`,
        ruleId: 'TLP-REACH-001',
        title: `Package usage observed: ${item.packageName}`,
        category: 'reachability',
        severity: 'info',
        confidence: 'high',
        message:
          `${item.packageName}@${item.version} is the lockfile instance selected by observed static imports; runtime resolution may differ.`,
        source: 'typescript-ast',
        evidence: item.references.slice(0, 20).map(
          (reference) => ({
            summary:
              `${reference.file}:${reference.line}:${reference.column} ` +
              `${reference.kind} import`,
            fingerprint:
              `${item.packageName}:${reference.file}:` +
              `${reference.line}:${reference.column}`
          })
        ),
        metadata: {
          package: item.packageName,
          installedVersion: item.version,
          installPath: item.installPath,
          resolution: 'lockfile-static',
          state: item.state,
          direct: item.direct,
          development: item.development,
          references: item.references
        }
      }));

    return {
      analyzer: this.id,
      durationMs: Math.round(
        performance.now() - startedAt
      ),
      findings,
      warnings: warnings.length > 0 ? warnings : undefined,
      metadata: {
        dependencies: packageStates.length,
        bytesAnalyzed: reader.usage.bytesRead,
        reachable: packageStates.filter(
          (item) => item.state === 'reachable'
        ).length,
        possiblyReachable: packageStates.filter(
          (item) =>
            item.state === 'possibly-reachable'
        ).length,
        notObserved: packageStates.filter(
          (item) => item.state === 'not-observed'
        ).length,
        packages: packageStates
      }
    };
  }
}
