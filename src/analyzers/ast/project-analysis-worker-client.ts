import { isMainThread, Worker } from 'node:worker_threads';
import type { Finding } from '../../contracts/finding.js';
import type {
  AstProjectComponentPlan,
  AstProjectInput
} from './source-analysis.js';

export type AstProjectWorkerResult = Readonly<{
  findingsByPath: ReadonlyMap<string, readonly Finding[]>;
  componentDigests: ReadonlyMap<string, string>;
  dependencyDigests: ReadonlyMap<string, string>;
}>;

type WorkerMessage =
  | { type: 'started' }
  | {
      type: 'plan';
      components: string[][];
      componentDigests: Array<[string, string]>;
      dependencyDigests: Array<[string, string]>;
      projectWide: boolean;
    }
  | {
      type: 'memory';
      stage:
        | 'inputs-received'
        | 'component-plan-complete'
        | 'component-analysis-complete';
      heapUsedBytes: number;
      externalBytes: number;
      arrayBuffersBytes: number;
      rssBytes: number;
    }
  | {
      type: 'complete';
      findingsByPath: Array<[string, Finding[]]>;
      componentDigests: Array<[string, string]>;
      dependencyDigests: Array<[string, string]>;
    };

function abortError(message: string): Error {
  const error = new Error(message);
  error.name = 'AbortError';
  return error;
}

function timeoutError(message: string): Error {
  const error = new Error(message);
  error.name = 'TimeoutError';
  return error;
}

const maximumConcurrentAstWorkers = 1;
const maximumQueuedAstWorkers = 1;
const maximumAstWorkerOldGenerationMb = 512;
let activeAstWorkers = 0;
type AstWorkerWaiter = {
  signal?: AbortSignal;
  resolve: (release: () => void) => void;
  reject: (error: Error) => void;
  onAbort?: () => void;
  timeout?: ReturnType<typeof setTimeout>;
};
const astWorkerQueue: AstWorkerWaiter[] = [];

function createAstWorkerRelease(): () => void {
  let released = false;
  return () => {
    if (released) return;
    released = true;
    const next = astWorkerQueue.shift();
    if (next) {
      if (next.timeout) clearTimeout(next.timeout);
      if (next.onAbort) next.signal?.removeEventListener('abort', next.onAbort);
      next.resolve(createAstWorkerRelease());
      return;
    }
    activeAstWorkers--;
  };
}

async function acquireAstWorkerSlot(
  signal: AbortSignal | undefined,
  timeoutMs: number
): Promise<() => void> {
  if (signal?.aborted)
    throw abortError('AST project analysis was cancelled while queued.');
  if (activeAstWorkers < maximumConcurrentAstWorkers) {
    activeAstWorkers++;
    return createAstWorkerRelease();
  }
  if (astWorkerQueue.length >= maximumQueuedAstWorkers) {
    const error = new Error(
      'AST worker queue is full; retry after analysis completes.'
    );
    error.name = 'CapacityError';
    throw error;
  }
  return await new Promise<() => void>((resolve, reject) => {
    const waiter: AstWorkerWaiter = { signal, resolve, reject };
    const remove = (): void => {
      const index = astWorkerQueue.indexOf(waiter);
      if (index >= 0) astWorkerQueue.splice(index, 1);
      if (waiter.timeout) clearTimeout(waiter.timeout);
      if (waiter.onAbort) signal?.removeEventListener('abort', waiter.onAbort);
    };
    waiter.onAbort = () => {
      remove();
      reject(abortError('AST project analysis was cancelled while queued.'));
    };
    waiter.timeout = setTimeout(() => {
      remove();
      reject(timeoutError('AST worker queue wait exceeded its time budget.'));
    }, timeoutMs);
    signal?.addEventListener('abort', waiter.onAbort, { once: true });
    astWorkerQueue.push(waiter);
    if (signal?.aborted) waiter.onAbort();
  });
}

/** Process-wide AST resource guard, also used by focused concurrency tests. */
export function getAstWorkerQueueMetrics(): Readonly<{
  active: number;
  queued: number;
  maxActive: number;
  maxQueued: number;
}> {
  return Object.freeze({
    active: activeAstWorkers,
    queued: astWorkerQueue.length,
    maxActive: maximumConcurrentAstWorkers,
    maxQueued: maximumQueuedAstWorkers
  });
}

function analyzeInline(
  inputs: readonly AstProjectInput[]
): Promise<AstProjectWorkerResult> {
  return import('./source-analysis.js').then(
    ({ analyzeAstProjectByComponents }) => {
      const analysis = analyzeAstProjectByComponents(inputs);
      return {
        findingsByPath: analysis.findingsByPath,
        componentDigests: analysis.componentDigests,
        dependencyDigests: analysis.dependencyDigests
      };
    }
  );
}

function isCompleteMessage(
  value: unknown
): value is Extract<WorkerMessage, { type: 'complete' }> {
  if (!value || typeof value !== 'object') return false;
  const message = value as Partial<
    Extract<WorkerMessage, { type: 'complete' }>
  >;
  return (
    message.type === 'complete' &&
    Array.isArray(message.findingsByPath) &&
    Array.isArray(message.componentDigests) &&
    Array.isArray(message.dependencyDigests)
  );
}

function isPlanMessage(
  value: unknown
): value is Extract<WorkerMessage, { type: 'plan' }> {
  if (!value || typeof value !== 'object') return false;
  const message = value as Partial<Extract<WorkerMessage, { type: 'plan' }>>;
  return (
    message.type === 'plan' &&
    Array.isArray(message.components) &&
    Array.isArray(message.componentDigests) &&
    Array.isArray(message.dependencyDigests) &&
    typeof message.projectWide === 'boolean'
  );
}

const maximumSingleAstProjectInputs = 250_000;

type AstWorkerOptions = {
  signal?: AbortSignal;
  timeoutMs?: number;
  onWorkerStarted?: () => void;
};

async function largeIndependentBatches(
  inputs: readonly AstProjectInput[],
  options: AstWorkerOptions
): Promise<{ batches: AstProjectInput[][]; remaining: () => number }> {
  const timeoutMs = options.timeoutMs ?? 60_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600_000)
    throw new RangeError(
      'AST project worker timeout is outside the supported range.'
    );
  const deadline = Date.now() + timeoutMs;
  const remaining = (): number => {
    if (options.signal?.aborted)
      throw abortError('AST independent project analysis was cancelled.');
    const milliseconds = deadline - Date.now();
    if (milliseconds <= 0)
      throw timeoutError(
        'AST independent project analysis exceeded its time budget.'
      );
    return milliseconds;
  };
  const { partitionAstInputMetadata } = await import('./source-analysis.js');
  const batches = await partitionAstInputMetadata(inputs, 50_000, {
    signal: options.signal,
    deadline
  });
  if (!batches)
    throw new Error(
      'AST project planning input budget exceeded: connected or global inputs cannot be partitioned'
    );
  remaining();
  return { batches, remaining };
}

/** Stable bounded-run merge sort; each checkpoint yields before checking the deadline. */
export async function orderAstComponentsWithinBudget(
  components: string[][],
  remaining: () => number
): Promise<string[][]> {
  const chunkSize = 2048;
  const compare = (left: string[], right: string[]) =>
    (left[0] ?? '').localeCompare(right[0] ?? '');
  const checkpoint = async (): Promise<void> => {
    remaining();
    await new Promise<void>((resolve) => setImmediate(resolve));
    remaining();
  };
  for (let start = 0; start < components.length; start += chunkSize) {
    await checkpoint();
    const end = Math.min(start + chunkSize, components.length);
    const run = components.slice(start, end).sort(compare);
    for (const [index, component] of run.entries())
      components[start + index] = component;
  }
  let source = components;
  let target = new Array<string[]>(components.length);
  for (let width = chunkSize; width < source.length; width *= 2) {
    for (let start = 0; start < source.length; start += 2 * width) {
      let left = start;
      const middle = Math.min(start + width, source.length);
      let right = middle;
      const end = Math.min(start + 2 * width, source.length);
      for (let out = start; out < end; out++) {
        if (out % chunkSize === 0) await checkpoint();
        const leftComponent = left < middle ? source[left] : undefined;
        const rightComponent = right < end ? source[right] : undefined;
        if (
          leftComponent &&
          (!rightComponent || compare(leftComponent, rightComponent) <= 0)
        ) {
          target[out] = leftComponent;
          left++;
        } else if (rightComponent) {
          target[out] = rightComponent;
          right++;
        } else {
          throw new Error('Missing AST component during final ordering.');
        }
      }
    }
    [source, target] = [target, source];
  }
  remaining();
  return source;
}

/** Build a bounded import-component plan in a killable worker. */
export async function planAstProjectInWorker(
  inputs: readonly AstProjectInput[],
  options: AstWorkerOptions = {},
  requireIndependent = false
): Promise<AstProjectComponentPlan> {
  if (options.signal?.aborted)
    throw abortError('AST project planning was cancelled.');
  if (inputs.length > maximumSingleAstProjectInputs) {
    const { batches, remaining } = await largeIndependentBatches(
      inputs,
      options
    );
    const components: string[][] = [];
    const componentDigests = new Map<string, string>();
    const dependencyDigests = new Map<string, string>();
    for (const batch of batches) {
      const plan = await planAstProjectInWorker(
        batch,
        {
          ...options,
          timeoutMs: remaining()
        },
        true
      );
      if (
        plan.projectWide ||
        plan.components.some((component) => component.length !== 1)
      )
        throw new Error(
          'AST independent component proof disagrees with worker plan'
        );
      for (const component of plan.components) components.push(component);
      for (const [key, value] of plan.componentDigests)
        componentDigests.set(key, value);
      for (const [key, value] of plan.dependencyDigests)
        dependencyDigests.set(key, value);
    }
    const ordered = await orderAstComponentsWithinBudget(components, remaining);
    remaining();
    return {
      components: ordered,
      componentDigests,
      dependencyDigests,
      projectWide: false
    };
  }
  if (!isMainThread) {
    const { planAstProjectComponents, partitionIndependentAstInputs } =
      await import('./source-analysis.js');
    if (
      requireIndependent &&
      !(await partitionIndependentAstInputs(inputs, 50_000, {
        signal: options.signal,
        deadline: Date.now() + (options.timeoutMs ?? 60_000)
      }))
    )
      throw new Error(
        'AST project planning input budget exceeded: connected or global inputs cannot be partitioned'
      );
    const plan = planAstProjectComponents(inputs);
    if (options.signal?.aborted)
      throw abortError('AST project planning was cancelled.');
    return plan;
  }
  const timeoutMs = options.timeoutMs ?? 60_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600_000)
    throw new RangeError(
      'AST project worker timeout is outside the supported range.'
    );
  const workerDeadline = Date.now() + timeoutMs;
  const releaseWorkerSlot = await acquireAstWorkerSlot(
    options.signal,
    timeoutMs
  );
  if (options.signal?.aborted) {
    releaseWorkerSlot();
    throw abortError('AST project planning was cancelled.');
  }
  const remainingTimeoutMs = workerDeadline - Date.now();
  if (remainingTimeoutMs <= 0) {
    releaseWorkerSlot();
    throw timeoutError('AST project planning exceeded its time budget.');
  }
  const extension = import.meta.url.endsWith('.ts') ? 'ts' : 'js';
  let worker: Worker;
  try {
    worker = new Worker(
      new URL(
        extension === 'ts'
          ? './project-analysis-worker-bootstrap.mjs'
          : `./project-analysis-worker.${extension}`,
        import.meta.url
      ),
      {
        workerData: { mode: 'plan', inputs, requireIndependent },
        ...(extension === 'ts' ? { execArgv: [] } : {}),
        resourceLimits: {
          maxOldGenerationSizeMb: maximumAstWorkerOldGenerationMb,
          maxYoungGenerationSizeMb: 128,
          stackSizeMb: 16
        }
      }
    );
  } catch (error) {
    releaseWorkerSlot();
    throw error;
  }
  return new Promise<AstProjectComponentPlan>((resolve, reject) => {
    let settled = false;
    const timeout = setTimeout(() => {
      stop(timeoutError('AST project planning exceeded its time budget.'));
    }, remainingTimeoutMs);
    const cleanup = (): void => {
      clearTimeout(timeout);
      options.signal?.removeEventListener('abort', onAbort);
      worker.removeAllListeners();
    };
    const stop = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      void worker.terminate().then(
        () => reject(error),
        () => reject(error)
      );
    };
    const onAbort = (): void => {
      stop(abortError('AST project planning was cancelled.'));
    };
    worker.on('message', (message: WorkerMessage | unknown) => {
      if (settled) return;
      if (
        message &&
        typeof message === 'object' &&
        (message as { type?: unknown }).type === 'started'
      ) {
        options.onWorkerStarted?.();
        return;
      }
      if (
        message &&
        typeof message === 'object' &&
        (message as { type?: unknown }).type === 'memory'
      ) {
        const sample = message as Extract<WorkerMessage, { type: 'memory' }>;
        if (
          process.env.TOOLIP_BENCHMARK_AST_MEMORY === 'true' &&
          Number.isSafeInteger(sample.heapUsedBytes) &&
          Number.isSafeInteger(sample.externalBytes) &&
          Number.isSafeInteger(sample.arrayBuffersBytes) &&
          Number.isSafeInteger(sample.rssBytes)
        )
          process.stderr.write(`TOOLIP_AST_MEMORY ${JSON.stringify(sample)}\n`);
        return;
      }
      if (!isPlanMessage(message)) {
        stop(
          new Error('AST project worker returned an invalid component plan.')
        );
        return;
      }
      const expectedPaths = new Set(inputs.map((input) => input.filePath));
      const seenPaths = new Set<string>();
      let valid = true;
      for (const component of message.components) {
        if (!Array.isArray(component) || component.length === 0) {
          valid = false;
          break;
        }
        for (const filePath of component) {
          if (
            typeof filePath !== 'string' ||
            !expectedPaths.has(filePath) ||
            seenPaths.has(filePath)
          ) {
            valid = false;
            break;
          }
          seenPaths.add(filePath);
        }
      }
      const toDigestMap = (
        entries: Array<[string, string]>
      ): Map<string, string> | undefined => {
        const result = new Map<string, string>();
        for (const entry of entries) {
          if (
            !Array.isArray(entry) ||
            entry.length !== 2 ||
            typeof entry[0] !== 'string' ||
            !expectedPaths.has(entry[0]) ||
            result.has(entry[0]) ||
            typeof entry[1] !== 'string' ||
            !/^[a-f0-9]{64}$/u.test(entry[1])
          )
            return undefined;
          result.set(entry[0], entry[1]);
        }
        return result.size === expectedPaths.size ? result : undefined;
      };
      const componentDigests = toDigestMap(message.componentDigests);
      const dependencyDigests = toDigestMap(message.dependencyDigests);
      if (
        !valid ||
        seenPaths.size !== expectedPaths.size ||
        !componentDigests ||
        !dependencyDigests
      ) {
        stop(
          new Error('AST project worker returned inconsistent component data.')
        );
        return;
      }
      settled = true;
      cleanup();
      resolve({
        components: message.components,
        componentDigests,
        dependencyDigests,
        projectWide: message.projectWide
      });
    });
    worker.once('error', (error) => stop(error));
    worker.once('exit', (code) => {
      if (!settled)
        stop(
          new Error(`AST project worker exited before planning (code ${code}).`)
        );
    });
    options.signal?.addEventListener('abort', onAbort, { once: true });
    if (options.signal?.aborted) onAbort();
  }).finally(releaseWorkerSlot);
}

/** Run synchronous TypeScript analysis in a killable, memory-bounded worker. */
export async function analyzeAstProjectInWorker(
  inputs: readonly AstProjectInput[],
  options: AstWorkerOptions = {},
  requireIndependent = false
): Promise<AstProjectWorkerResult> {
  if (options.signal?.aborted)
    throw abortError('AST project analysis was cancelled.');
  if (inputs.length > maximumSingleAstProjectInputs) {
    const { batches, remaining } = await largeIndependentBatches(
      inputs,
      options
    );
    const findingsByPath = new Map<string, readonly Finding[]>();
    const componentDigests = new Map<string, string>();
    const dependencyDigests = new Map<string, string>();
    for (const batch of batches) {
      const result = await analyzeAstProjectInWorker(
        batch,
        {
          ...options,
          timeoutMs: remaining()
        },
        true
      );
      for (const [key, value] of result.findingsByPath)
        findingsByPath.set(key, value);
      for (const [key, value] of result.componentDigests)
        componentDigests.set(key, value);
      for (const [key, value] of result.dependencyDigests)
        dependencyDigests.set(key, value);
    }
    remaining();
    if (
      findingsByPath.size !== inputs.length ||
      componentDigests.size !== inputs.length ||
      dependencyDigests.size !== inputs.length
    )
      throw new Error('AST partition worker omitted files from its result.');
    return { findingsByPath, componentDigests, dependencyDigests };
  }
  if (!isMainThread) {
    // AnalyzerRunner already owns this analyzer's killable worker. Avoid
    // creating a nested worker that could outlive the analyzer boundary.
    if (requireIndependent) {
      const { partitionIndependentAstInputs } =
        await import('./source-analysis.js');
      if (
        !(await partitionIndependentAstInputs(inputs, 50_000, {
          signal: options.signal,
          deadline: Date.now() + (options.timeoutMs ?? 60_000)
        }))
      )
        throw new Error(
          'AST project planning input budget exceeded: connected or global inputs cannot be partitioned'
        );
    }
    const result = await analyzeInline(inputs);
    if (options.signal?.aborted)
      throw abortError('AST project analysis was cancelled.');
    return result;
  }

  const timeoutMs = options.timeoutMs ?? 60_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 600_000)
    throw new RangeError(
      'AST project worker timeout is outside the supported range.'
    );
  const workerDeadline = Date.now() + timeoutMs;
  const releaseWorkerSlot = await acquireAstWorkerSlot(
    options.signal,
    timeoutMs
  );
  if (options.signal?.aborted) {
    releaseWorkerSlot();
    throw abortError('AST project analysis was cancelled.');
  }
  const remainingTimeoutMs = workerDeadline - Date.now();
  if (remainingTimeoutMs <= 0) {
    releaseWorkerSlot();
    throw timeoutError('AST project analysis exceeded its time budget.');
  }
  const extension = import.meta.url.endsWith('.ts') ? 'ts' : 'js';
  let worker: Worker;
  try {
    worker = new Worker(
      new URL(
        extension === 'ts'
          ? './project-analysis-worker-bootstrap.mjs'
          : `./project-analysis-worker.${extension}`,
        import.meta.url
      ),
      {
        workerData: { mode: 'analysis', inputs, requireIndependent },
        ...(extension === 'ts' ? { execArgv: [] } : {}),
        resourceLimits: {
          maxOldGenerationSizeMb: maximumAstWorkerOldGenerationMb,
          maxYoungGenerationSizeMb: 128,
          stackSizeMb: 16
        }
      }
    );
  } catch (error) {
    releaseWorkerSlot();
    throw error;
  }

  return new Promise<AstProjectWorkerResult>((resolve, reject) => {
    let settled = false;
    const timeout = setTimeout(() => {
      stop(timeoutError('AST project analysis exceeded its time budget.'));
    }, remainingTimeoutMs);
    const cleanup = (): void => {
      clearTimeout(timeout);
      options.signal?.removeEventListener('abort', onAbort);
      worker.removeAllListeners();
    };
    const stop = (error: Error): void => {
      if (settled) return;
      settled = true;
      cleanup();
      void worker.terminate().then(
        () => reject(error),
        () => reject(error)
      );
    };
    const onAbort = (): void => {
      stop(abortError('AST project analysis was cancelled.'));
    };
    worker.on('message', (message: WorkerMessage | unknown) => {
      if (settled) return;
      if (
        message &&
        typeof message === 'object' &&
        (message as { type?: unknown }).type === 'started'
      ) {
        options.onWorkerStarted?.();
        return;
      }
      if (
        message &&
        typeof message === 'object' &&
        (message as { type?: unknown }).type === 'memory'
      ) {
        const sample = message as Extract<WorkerMessage, { type: 'memory' }>;
        if (
          process.env.TOOLIP_BENCHMARK_AST_MEMORY === 'true' &&
          Number.isSafeInteger(sample.heapUsedBytes) &&
          Number.isSafeInteger(sample.externalBytes) &&
          Number.isSafeInteger(sample.arrayBuffersBytes) &&
          Number.isSafeInteger(sample.rssBytes)
        )
          process.stderr.write(`TOOLIP_AST_MEMORY ${JSON.stringify(sample)}\n`);
        return;
      }
      if (!isCompleteMessage(message)) {
        stop(new Error('AST project worker returned an invalid result.'));
        return;
      }
      const expectedPaths = new Set(inputs.map((input) => input.filePath));
      const findingsByPath = new Map<string, readonly Finding[]>();
      for (const entry of message.findingsByPath) {
        if (
          !Array.isArray(entry) ||
          typeof entry[0] !== 'string' ||
          !expectedPaths.has(entry[0]) ||
          findingsByPath.has(entry[0]) ||
          !Array.isArray(entry[1])
        ) {
          stop(
            new Error('AST project worker returned inconsistent file results.')
          );
          return;
        }
        findingsByPath.set(entry[0], entry[1]);
      }
      const dependencyDigests = new Map<string, string>();
      const componentDigests = new Map<string, string>();
      for (const entry of message.componentDigests) {
        if (
          !Array.isArray(entry) ||
          entry.length !== 2 ||
          typeof entry[0] !== 'string' ||
          !expectedPaths.has(entry[0]) ||
          componentDigests.has(entry[0]) ||
          typeof entry[1] !== 'string' ||
          !/^[a-f0-9]{64}$/u.test(entry[1])
        ) {
          stop(
            new Error('AST project worker returned invalid component digests.')
          );
          return;
        }
        componentDigests.set(entry[0], entry[1]);
      }
      for (const entry of message.dependencyDigests) {
        if (
          !Array.isArray(entry) ||
          typeof entry[0] !== 'string' ||
          !expectedPaths.has(entry[0]) ||
          dependencyDigests.has(entry[0]) ||
          typeof entry[1] !== 'string' ||
          !/^[a-f0-9]{64}$/u.test(entry[1])
        ) {
          stop(
            new Error('AST project worker returned invalid dependency digests.')
          );
          return;
        }
        dependencyDigests.set(entry[0], entry[1]);
      }
      if (
        findingsByPath.size !== expectedPaths.size ||
        componentDigests.size !== expectedPaths.size ||
        dependencyDigests.size !== expectedPaths.size
      ) {
        stop(new Error('AST project worker omitted files from its result.'));
        return;
      }
      settled = true;
      cleanup();
      resolve({ findingsByPath, componentDigests, dependencyDigests });
    });
    worker.once('error', (error) => stop(error));
    worker.once('exit', (code) => {
      if (!settled)
        stop(
          new Error(`AST project worker exited before results (code ${code}).`)
        );
    });
    options.signal?.addEventListener('abort', onAbort, { once: true });
    if (options.signal?.aborted) onAbort();
  }).finally(releaseWorkerSlot);
}
