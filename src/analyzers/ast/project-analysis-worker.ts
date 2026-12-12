import { parentPort, workerData } from 'node:worker_threads';
import {
  analyzeAstProjectByComponents,
  planAstProjectComponents,
  partitionIndependentAstInputs,
  type AstProjectInput
} from './source-analysis.js';

if (!parentPort) throw new Error('AST project worker needs a parent port.');
const request =
  !Array.isArray(workerData) && workerData && typeof workerData === 'object'
    ? (workerData as {
        mode?: unknown;
        inputs?: unknown;
        requireIndependent?: unknown;
      })
    : undefined;
const planOnly = request?.mode === 'plan';
const rawInputs = Array.isArray(workerData)
  ? workerData
  : (planOnly || request?.mode === 'analysis') && Array.isArray(request?.inputs)
    ? request.inputs
    : undefined;
if (!rawInputs) throw new TypeError('AST project worker input is invalid.');

type AstWorkerMemoryStage =
  'inputs-received' | 'component-plan-complete' | 'component-analysis-complete';

function reportMemory(stage: AstWorkerMemoryStage): void {
  if (process.env.TOOLIP_BENCHMARK_AST_MEMORY !== 'true') return;
  const memory = process.memoryUsage();
  parentPort?.postMessage({
    type: 'memory',
    stage,
    heapUsedBytes: memory.heapUsed,
    externalBytes: memory.external,
    arrayBuffersBytes: memory.arrayBuffers,
    rssBytes: memory.rss
  });
}

const inputs = rawInputs as AstProjectInput[];
parentPort.postMessage({ type: 'started' });
reportMemory('inputs-received');
if (
  request?.requireIndependent === true &&
  !(await partitionIndependentAstInputs(inputs, 50_000))
)
  throw new Error(
    'AST project planning input budget exceeded: connected or global inputs cannot be partitioned'
  );
if (planOnly) {
  const plan = planAstProjectComponents(inputs);
  reportMemory('component-plan-complete');
  parentPort.postMessage({
    type: 'plan',
    components: plan.components,
    componentDigests: [...plan.componentDigests],
    dependencyDigests: [...plan.dependencyDigests],
    projectWide: plan.projectWide
  });
  parentPort.close();
} else {
  const analysis = analyzeAstProjectByComponents(inputs);
  reportMemory('component-analysis-complete');
  parentPort.postMessage({
    type: 'complete',
    findingsByPath: [...analysis.findingsByPath],
    componentDigests: [...analysis.componentDigests],
    dependencyDigests: [...analysis.dependencyDigests]
  });
  parentPort.close();
}
