import { createHash } from 'node:crypto';
import { canonicalJson } from '../canonical-json.js';
import type {
  DependencyEdge,
  DependencyIdentity,
  UnresolvedDependencyEdge
} from './inventory.js';

// Allow the million-instance npm graph while preserving fixed byte and item
// ceilings. Encode, sort and hash one section at a time instead of retaining
// canonical strings for every section concurrently. The v1 digest is unchanged.
const maximumGraphDigestBytes = 768 * 1024 * 1024;
const maximumGraphDigestItems = 3_000_000;
type DigestBudget = { bytes: number; items: number };

export type DependencyGraphDigestInput = Readonly<{
  manager?: string;
  complete: boolean;
  packages: readonly DependencyIdentity[];
  edges: readonly DependencyEdge[];
  unresolvedDependencies?: readonly UnresolvedDependencyEdge[];
  warnings: readonly string[];
}>;

function reserveBytes(budget: DigestBudget, bytes: number): void {
  budget.bytes += bytes;
  if (budget.bytes > maximumGraphDigestBytes)
    throw new RangeError('Dependency graph digest exceeds its byte limit.');
}

function reserve(budget: DigestBudget, text: string): void {
  reserveBytes(budget, Buffer.byteLength(text, 'utf8'));
}

function canonicalItems<T>(
  values: readonly T[],
  normalize: (value: T) => unknown,
  budget: DigestBudget
): string[] {
  if (values.length > maximumGraphDigestItems - budget.items)
    throw new RangeError('Dependency graph digest exceeds its item limit.');
  budget.items += values.length;
  reserve(budget, '[]');
  const result: string[] = [];
  for (const value of values) {
    const encoded = canonicalJson(normalize(value));
    reserve(budget, encoded);
    result.push(encoded);
  }
  reserveBytes(budget, Math.max(0, result.length - 1));
  result.sort();
  return result;
}

function writeCanonicalArray(
  hash: ReturnType<typeof createHash>,
  values: readonly string[]
): void {
  hash.update('[');
  for (let index = 0; index < values.length; index += 1) {
    if (index > 0) hash.update(',');
    hash.update(values[index] ?? 'null');
  }
  hash.update(']');
}

/** Stable digest of resolved identities, graph edges, unresolved declarations and warnings. */
export function digestDependencyGraph(
  graph: DependencyGraphDigestInput
): string {
  const budget: DigestBudget = { bytes: 0, items: 0 };
  const unresolved = graph.unresolvedDependencies ?? [];
  const itemCount =
    graph.packages.length +
    graph.edges.length +
    unresolved.length +
    graph.warnings.length;
  if (itemCount > maximumGraphDigestItems)
    throw new RangeError('Dependency graph digest exceeds its item limit.');

  const manager = canonicalJson(graph.manager ?? null);
  const complete = canonicalJson(graph.complete);
  const schema = canonicalJson('toolip.dependency-graph/v1');
  const hash = createHash('sha256').update('toolip-dependency-graph-v1\0');
  const write = (text: string): void => {
    reserve(budget, text);
    hash.update(text);
  };

  write(`{"complete":${complete},"edges":`);
  writeCanonicalArray(
    hash,
    canonicalItems(
      graph.edges,
      (edge) => ({
        ...edge,
        ...(edge.extras ? { extras: [...edge.extras].sort() } : {}),
        ...(edge.requestedFeatures
          ? { requestedFeatures: [...edge.requestedFeatures].sort() }
          : {})
      }),
      budget
    )
  );
  write(`,"manager":${manager},"packages":`);
  writeCanonicalArray(
    hash,
    canonicalItems(
      graph.packages,
      (pkg) => ({
        ...pkg,
        ...(pkg.os ? { os: [...pkg.os].sort() } : {}),
        ...(pkg.cpu ? { cpu: [...pkg.cpu].sort() } : {}),
        ...(pkg.libc ? { libc: [...pkg.libc].sort() } : {}),
        ...(pkg.declaredFeatures
          ? { declaredFeatures: [...pkg.declaredFeatures].sort() }
          : {}),
        ...(pkg.activeFeatures
          ? { activeFeatures: [...pkg.activeFeatures].sort() }
          : {})
      }),
      budget
    )
  );
  write(`,"schema":${schema},"unresolvedDependencies":`);
  writeCanonicalArray(
    hash,
    canonicalItems(unresolved, (value) => value, budget)
  );
  write(',"warnings":');
  budget.items += graph.warnings.length;
  write('[');
  const warnings = [...graph.warnings].sort();
  for (let index = 0; index < warnings.length; index += 1) {
    if (index > 0) write(',');
    write(canonicalJson(warnings[index]));
  }
  write(']}');
  return hash.digest('hex');
}
