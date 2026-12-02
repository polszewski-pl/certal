import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';
import { Worker } from 'node:worker_threads';
import { InMemoryReferenceAdapter } from '../adapters/index.ts';
import { computeScopeHash, hashCanonical } from '../kernel/index.ts';
import type { AuthContext, KernelEvent, StepResult } from '../kernel/index.ts';
import { SQLiteStore, CertalRuntime } from '../runtime/index.ts';

/**
 * Benchmark of the human path (human priority lane) under load.
 *
 * The background load is real agent work cycles in separate scopes:
 * AcquireLease → OpenAttempt → SubmitBatch → WitnessVerdict → FinalizeBatch,
 * plus worker threads that saturate the CPU. The benchmark measures the confirmation time of `HumanEdit`.
 *
 * Sample size: CERTAL_BENCH_HUMAN_OPS (default 500). For n samples, p99
 * is the value at rank ceil(0.99 * n), so for n >= 200 it differs from the maximum.
 */

const HUMAN_OPS = Number(process.env['CERTAL_BENCH_HUMAN_OPS'] ?? 500);
const AGENT_COUNT = 4;
const WORKER_COUNT = 4;
const THRESHOLD_P95_MS = 15;
const THRESHOLD_P99_MS = 50;

function percentile(sorted: readonly number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.ceil((p / 100) * sorted.length) - 1);
  return sorted[idx]!;
}

/** A worker thread saturates the CPU until the stop flag in the shared buffer is set. */
const WORKER_SCRIPT = `
  const { createHash } = require('node:crypto');
  const { parentPort, workerData } = require('node:worker_threads');
  const stop = new Int32Array(workerData.stopFlag);
  let hashes = 0;
  while (Atomics.load(stop, 0) === 0) {
    for (let i = 0; i < 200; i += 1) {
      createHash('sha256').update('certal-load-' + hashes).digest('hex');
      hashes += 1;
    }
  }
  parentPort.postMessage({ hashes });
`;

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, ms);
  });
}

async function runBenchmark(): Promise<void> {
  assert.ok(Number.isSafeInteger(HUMAN_OPS) && HUMAN_OPS >= 200, 'CERTAL_BENCH_HUMAN_OPS must be an integer >= 200');
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-bench-'));
  const dbPath = path.join(tmpDir, 'bench.db');
  const tBootStart = performance.now();

  const adapter = new InMemoryReferenceAdapter();
  const store = new SQLiteStore(dbPath);
  const runtime = new CertalRuntime({
    store,
    hooks: adapter.hooks,
    policyOverrides: {
      enforceAutonomyLadder: false,
      requiredWitnessStages: ['L0'],
      maxAttempts: 10_000_000,
      maxFailStreak: 10_000_000,
      maxConflictStreak: 10_000_000,
      maxCpuMs: 1_000_000_000,
      maxCostMicroUnits: 1_000_000_000,
      maxConcurrentPerScope: 4,
      resourcePoolCapacity: { inferenceSlots: 64, witnessSlots: 64, mutationSlots: 64 },
    },
  });
  const bootMs = performance.now() - tBootStart;

  const stopFlag = new SharedArrayBuffer(4);
  const stopView = new Int32Array(stopFlag);
  const workers = Array.from({ length: WORKER_COUNT }, () => new Worker(WORKER_SCRIPT, { eval: true, workerData: { stopFlag } }));
  const workerPromises = workers.map(
    (w) =>
      new Promise<number>((resolve, reject) => {
        w.once('message', (msg: { hashes: number }) => resolve(msg.hashes));
        w.once('error', reject);
      }),
  );

  try {
    const humanAuth: AuthContext = {
      origin: { kind: 'Human', actorId: 'pawel' },
      roles: ['operator'],
      authMethod: 'session',
    };
    const witnessAuth: AuthContext = {
      origin: { kind: 'System', actorId: 'witness' },
      roles: ['witness'],
      authMethod: 'internal',
    };

    const cpuStart = process.cpuUsage();
    const wallStart = performance.now();

    let ioOps = 0;
    let stopAgents = false;
    let agentEvents = 0;
    let agentCycles = 0;
    let agentFinalized = 0;
    const agentRejections = new Map<string, number>();

    /** One full agent work cycle in the agent's own scope. Returns true when the batch was finalized. */
    const agentCycle = async (agentNo: number, cycleNo: number): Promise<boolean> => {
      const scopeId = `bench-agent-${agentNo}`;
      const executorId = `exec-${agentNo}`;
      const attemptId = `a${agentNo}-c${cycleNo}`;
      const leaseId = `lease-${attemptId}`;
      const auth: AuthContext = {
        origin: { kind: 'Agent', actorId: executorId, taskId: 'bench', attemptId },
        roles: ['executor'],
        authMethod: 'sdk',
      };
      let opNo = 0;
      const nextOpNo = (): number => {
        opNo += 1;
        return opNo;
      };
      const send = async (who: AuthContext, event: KernelEvent): Promise<StepResult> => {
        agentEvents += 1;
        const res = await runtime.submit(`${attemptId}-${nextOpNo()}`, who, event);
        if (res.logEntry) ioOps += 1;
        if (res.decision.code !== 'ALLOW') {
          const reason = res.decision.reason.replace(/^(FAIL_STREAK_EXCEEDED|CONTENTION_LIMIT):/, '');
          agentRejections.set(reason, (agentRejections.get(reason) ?? 0) + 1);
        }
        return res;
      };

      let res = await send(auth, {
        kind: 'AcquireLease',
        leaseId,
        scopeId,
        classId: 'style',
        attemptId,
        units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 },
      });
      if (res.decision.code !== 'ALLOW') return false;
      const lease = res.state.leases.find((l) => l.leaseId === leaseId);
      const leaseEpoch = lease?.leaseEpoch ?? 0;

      const scopeHash = computeScopeHash(runtime.getState(), scopeId, 'style');
      res = await send(auth, {
        kind: 'OpenAttempt',
        attemptId,
        taskId: 'bench',
        toolId: 'bench-tool',
        clusterId: `cluster-${agentNo}-${cycleNo}`,
        executorId,
        scopeId,
        classId: 'style',
        expectedScopeHash: scopeHash,
      });
      if (res.decision.code !== 'ALLOW') {
        await send(auth, { kind: 'ReleaseLease', leaseId, leaseEpoch });
        return false;
      }
      const abandon = async (): Promise<boolean> => {
        await send(auth, { kind: 'CancelAttempt', attemptId, reason: 'bench-stale' });
        return false;
      };

      const slot = runtime.getState().slots[`${scopeId}\0style\0node\0x`];
      res = await send(auth, {
        kind: 'SubmitBatch',
        attemptId,
        executorId,
        leaseId,
        leaseEpoch,
        expectedScopeHash: scopeHash,
        ops: [
          {
            opIndex: 0,
            objectId: 'node',
            classId: 'style',
            field: 'x',
            expectedBeforeRev: slot?.rev ?? 0,
            beforeValue: slot?.value ?? null,
            afterValue: cycleNo,
            reversibility: 'REVERSIBLE',
          },
        ],
        snapshot: {
          schemaVersion: 1,
          dataRef: 'mem://bench',
          hash: hashCanonical('snap', 1, attemptId),
          capturedAtMs: 0,
          confidence: 'exact',
        },
      });
      if (res.decision.code !== 'ALLOW') return abandon();
      const verify = res.intents.find((i) => i.kind === 'Verify');
      if (!verify || verify.kind !== 'Verify') return abandon();
      const pending = res.state.activeAttempts.find((a) => a.attemptId === attemptId)?.pendingVerify;

      res = await send(witnessAuth, {
        kind: 'WitnessVerdict',
        attemptId,
        verifyId: verify.verifyId,
        stage: verify.stage,
        epoch: pending?.epoch ?? 0,
        scopeHash: verify.binding.scopeHash,
        inputSnapshotHash: verify.binding.inputSnapshotHash,
        verdict: 'PASS',
        cpuMs: 1,
        nearMissPassed: true,
      });
      if (res.decision.code !== 'ALLOW') return abandon();

      res = await send(auth, { kind: 'FinalizeBatch', attemptId });
      if (res.decision.code !== 'ALLOW') return abandon();
      return true;
    };

    const agentStreams = Array.from({ length: AGENT_COUNT }, (_, agentNo) =>
      (async () => {
        for (let cycleNo = 0; !stopAgents; cycleNo += 1) {
          agentCycles += 1;
          if (await agentCycle(agentNo, cycleNo)) agentFinalized += 1;
        }
      })(),
    );

    const humanLatencies: number[] = [];
    for (let i = 0; i < HUMAN_OPS; i += 1) {
      const t0 = performance.now();
      const res = await runtime.submit(`human-op-${i}`, humanAuth, {
        kind: 'HumanEdit',
        scopeId: 'bench-human',
        classId: 'layout',
        objectId: `node-${i % 10}`,
        field: 'x',
        value: i * 2,
        autoPinTtlMs: 1,
      });
      humanLatencies.push(performance.now() - t0);
      assert.equal(res.decision.code, 'ALLOW');
      if (res.logEntry) ioOps += 1;
      await sleepMs(1);
    }

    stopAgents = true;
    await Promise.all(agentStreams);
    Atomics.store(stopView, 0, 1);
    const workerHashes = await Promise.all(workerPromises);

    const wallMs = performance.now() - wallStart;
    const cpuDiff = process.cpuUsage(cpuStart);
    const cpuMs = (cpuDiff.user + cpuDiff.system) / 1000;

    const sorted = [...humanLatencies].sort((a, b) => a - b);
    const p50 = percentile(sorted, 50);
    const p95 = percentile(sorted, 95);
    const p99 = percentile(sorted, 99);
    const maxMs = sorted[sorted.length - 1] ?? 0;
    const rejections: Record<string, number> = {};
    for (const [reason, count] of [...agentRejections.entries()].sort((a, b) => b[1] - a[1])) rejections[reason] = count;

    const report = {
      platform: process.platform,
      nodeVersion: process.version,
      bootMs: Number(bootMs.toFixed(2)),
      cpuMs: Number(cpuMs.toFixed(2)),
      wallMs: Number(wallMs.toFixed(2)),
      ioOps,
      humanOps: HUMAN_OPS,
      samplesAboveP99: sorted.filter((v) => v > p99).length,
      agentStreams: AGENT_COUNT,
      agentEvents,
      agentCycles,
      agentFinalized,
      agentRejections: rejections,
      workerThreads: WORKER_COUNT,
      workerHashesTotal: workerHashes.reduce((a, b) => a + b, 0),
      p50Ms: Number(p50.toFixed(2)),
      p95Ms: Number(p95.toFixed(2)),
      p99Ms: Number(p99.toFixed(2)),
      maxMs: Number(maxMs.toFixed(2)),
      thresholdP95Ms: THRESHOLD_P95_MS,
      thresholdP99Ms: THRESHOLD_P99_MS,
    };

    console.log(JSON.stringify(report, null, 2));
    assert.ok(agentEvents > HUMAN_OPS, 'agent background load is too weak for a meaningful measurement');
    assert.ok(p95 <= THRESHOLD_P95_MS, `p95 above the ${THRESHOLD_P95_MS} ms threshold: measured ${p95.toFixed(2)} ms`);
    assert.ok(p99 <= THRESHOLD_P99_MS, `p99 above the ${THRESHOLD_P99_MS} ms threshold: measured ${p99.toFixed(2)} ms`);
  } finally {
    Atomics.store(stopView, 0, 1);
    runtime.close();
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {
      // Windows may release the temporary directory late
    }
  }
}

runBenchmark().catch((err) => {
  console.error(err);
  process.exit(1);
});
