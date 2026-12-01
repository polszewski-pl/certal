import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { InMemoryReferenceAdapter } from '../adapters/index.ts';
import { computeScopeHash, hashCanonical, pendingVerifyEpoch } from '../kernel/index.ts';
import { InMemoryStore, OutboxWorker, SQLiteStore, CertalRuntime } from '../runtime/index.ts';

test('SQLiteStore WAL: no secrets in envelope_json, buffered per-field offload, crash-window recovery and replay from a checkpoint', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-sqlite-'));
  const dbPath = path.join(tmpDir, 'certal.db');

  try {
    let clockMs = 10_000;
    const adapter = new InMemoryReferenceAdapter();
    const store1 = new SQLiteStore(dbPath);
    const rt1 = new CertalRuntime({
      store: store1,
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      hooks: adapter.hooks,
      clock: () => (clockMs += 10),
      maxInlinePayloadBytes: 2_000,
      fieldOffloadThresholdBytes: 512,
    });

    const humanAuth = {
      origin: { kind: 'Human' as const, actorId: 'pawel' },
      roles: ['operator'],
      authMethod: 'session',
    };
    const agentAuth = {
      origin: { kind: 'Agent' as const, actorId: 'exec-1', taskId: 't1', attemptId: 'att-sql' },
      roles: ['executor'],
      authMethod: 'sdk',
    };
    const sysAuth = {
      origin: { kind: 'System' as const, actorId: 'oracle' },
      roles: ['witness'],
      authMethod: 'internal',
    };

    // 1. Secrets are redacted before SQLite, designTokens are kept
    await rt1.submit('h1', humanAuth, {
      kind: 'HumanEdit',
      scopeId: 's1',
      classId: 'style',
      objectId: 'header',
      field: 'config',
      value: {
        designTokens: { accent: '#0055ff' },
        apiKey: 'sk-super-secret-value-123456',
        authHeader: 'Bearer ultra-secret-jwt-token',
      },
    });

    // A rejected event with a large payload must NOT write any blob to the blobs table
    const rejectedBig = 'Z'.repeat(3_000);
    const rejRes = await rt1.submit('rejected-big-op', humanAuth, {
      kind: 'HumanEdit',
      scopeId: 's1',
      classId: 'style',
      objectId: 'rejected',
      field: 'data',
      value: rejectedBig,
    }, 5_000); // CLOCK_REGRESSION -> applied = false
    assert.equal(rejRes.decision.reason, 'CLOCK_REGRESSION');

    const rawDbBefore = new DatabaseSync(dbPath, { readOnly: true });
    const blobsCountAfterReject = (
      rawDbBefore.prepare('SELECT COUNT(*) AS c FROM blobs').get() as { c: number }
    ).c;
    rawDbBefore.close();
    assert.equal(blobsCountAfterReject, 0);

    // A local attempt before the checkpoint writes a clean cluster ('replay-tool', 'c-shared') to clusters_index
    const preAuth = {
      origin: { kind: 'Agent' as const, actorId: 'exec-pre', taskId: 't-pre', attemptId: 'att-pre' },
      roles: ['executor'],
      authMethod: 'sdk',
    };
    const shPre = computeScopeHash(rt1.getState(), 's-pre', 'style');
    await rt1.submit('pre-lease', preAuth, {
      kind: 'AcquireLease',
      leaseId: 'l-pre',
      scopeId: 's-pre',
      classId: 'style',
      attemptId: 'att-pre',
      units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 },
    });
    const preLeaseEpoch = rt1.getState().leases.find((l) => l.leaseId === 'l-pre')!.leaseEpoch;
    await rt1.submit('pre-open', preAuth, {
      kind: 'OpenAttempt',
      attemptId: 'att-pre',
      taskId: 't-pre',
      toolId: 'replay-tool',
      clusterId: 'c-shared',
      executorId: 'exec-pre',
      scopeId: 's-pre',
      classId: 'style',
      expectedScopeHash: shPre,
    });
    const preSnap = {
      schemaVersion: 1,
      dataRef: 'mem://pre',
      hash: hashCanonical('snap', 1, { pre: true }),
      capturedAtMs: clockMs,
      confidence: 'exact' as const,
    };
    const preSub = await rt1.submit('pre-sub', preAuth, {
      kind: 'SubmitBatch',
      attemptId: 'att-pre',
      executorId: 'exec-pre',
      leaseId: 'l-pre',
      leaseEpoch: preLeaseEpoch,
      expectedScopeHash: shPre,
      ops: [
        {
          opIndex: 0,
          objectId: 'pre-obj',
          classId: 'style',
          field: 'color',
          expectedBeforeRev: 0,
          beforeValue: 'red',
          afterValue: 'blue',
          reversibility: 'REVERSIBLE',
        },
      ],
      snapshot: preSnap,
    });
    const preVerify = preSub.intents[0]!;
    assert.equal(preVerify.kind, 'Verify');
    await rt1.submit('pre-wit', sysAuth, {
      kind: 'WitnessVerdict',
      attemptId: 'att-pre',
      verifyId: preVerify.verifyId,
      stage: 'L0',
      epoch: pendingVerifyEpoch(rt1.getState(), 'att-pre') ?? rt1.getState().epoch,
      scopeHash: preVerify.binding.scopeHash,
      inputSnapshotHash: preVerify.binding.inputSnapshotHash,
      verdict: 'PASS',
      cpuMs: 2,
      nearMissPassed: true,
    });
    await rt1.submit('pre-fin', preAuth, { kind: 'FinalizeBatch', attemptId: 'att-pre' });
    assert.deepEqual(rt1.getState().toolClusterStats['replay-tool'], {
      cleanCount: 1,
      violationCount: 0,
    });

    rt1.saveCheckpoint();

    // A violation on the same cluster AFTER the checkpoint must switch ('replay-tool', 'c-shared') from CLEAN to VIOLATION
    const poisonAuth = {
      origin: { kind: 'Agent' as const, actorId: 'exec-pre', taskId: 't-pre', attemptId: 'att-poison' },
      roles: ['executor'],
      authMethod: 'sdk',
    };
    const shPoison = computeScopeHash(rt1.getState(), 's-pre', 'style');
    await rt1.submit('p-lease', poisonAuth, {
      kind: 'AcquireLease',
      leaseId: 'l-poison',
      scopeId: 's-pre',
      classId: 'style',
      attemptId: 'att-poison',
      units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 },
    });
    const pLeaseEpoch = rt1.getState().leases.find((l) => l.leaseId === 'l-poison')!.leaseEpoch;
    await rt1.submit('p-open', poisonAuth, {
      kind: 'OpenAttempt',
      attemptId: 'att-poison',
      taskId: 't-pre',
      toolId: 'replay-tool',
      clusterId: 'c-shared',
      executorId: 'exec-pre',
      scopeId: 's-pre',
      classId: 'style',
      expectedScopeHash: shPoison,
    });
    await rt1.submit('p-sub', poisonAuth, {
      kind: 'SubmitBatch',
      attemptId: 'att-poison',
      executorId: 'exec-pre',
      leaseId: 'l-poison',
      leaseEpoch: pLeaseEpoch,
      expectedScopeHash: shPoison,
      ops: [
        {
          opIndex: 0,
          objectId: 'pre-obj',
          classId: 'style',
          field: 'color',
          expectedBeforeRev: 1,
          beforeValue: 'blue',
          afterValue: 'green',
          reversibility: 'REVERSIBLE',
        },
      ],
      snapshot: { ...preSnap, confidence: 'unknown' },
    });
    assert.deepEqual(rt1.getState().toolClusterStats['replay-tool'], {
      cleanCount: 0,
      violationCount: 1,
    });

    // 2. Buffered per-field offload: large afterValue and actionPayload, small beforeValue inline
    const bigText = 'X'.repeat(3_000);
    const bigActionPayload = { orderId: 'order-1', blob: 'Y'.repeat(3_000) };
    const sh = computeScopeHash(rt1.getState(), 's1', 'orders');
    await rt1.submit('l1', agentAuth, {
      kind: 'AcquireLease',
      leaseId: 'l1',
      scopeId: 's1',
      classId: 'orders',
      attemptId: 'att-sql',
      units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 },
    });
    const leaseEpoch = rt1.getState().leases.find((l) => l.leaseId === 'l1')!.leaseEpoch;
    await rt1.submit('o1', agentAuth, {
      kind: 'OpenAttempt',
      attemptId: 'att-sql',
      taskId: 't1',
      toolId: 'sdk',
      clusterId: 'c1',
      executorId: 'exec-1',
      scopeId: 's1',
      classId: 'orders',
      expectedScopeHash: sh,
    });

    const snap = {
      schemaVersion: 1,
      dataRef: 'mem://1',
      hash: hashCanonical('snap', 1, { v: 1 }),
      capturedAtMs: clockMs,
      confidence: 'exact' as const,
    };
    const sub = await rt1.submit('s1', agentAuth, {
      kind: 'SubmitBatch',
      attemptId: 'att-sql',
      executorId: 'exec-1',
      leaseId: 'l1',
      leaseEpoch,
      expectedScopeHash: sh,
      ops: [
        {
          opIndex: 0,
          objectId: 'order-1',
          classId: 'orders',
          field: 'payload',
          expectedBeforeRev: 0,
          beforeValue: 'small-inline',
          afterValue: bigText,
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'eff-sql-1',
            recipientId: 'erp',
            supportsCas: true,
            actionPayload: bigActionPayload,
            inversePayload: { cancel: 'order-1' },
          },
        },
      ],
      snapshot: snap,
    });
    assert.equal(sub.decision.code, 'ALLOW');
    assert.ok(rt1.getMetrics().offloadedBlobs >= 2);
    const verify = sub.intents[0]!;
    assert.equal(verify.kind, 'Verify');

    await rt1.submit('w1', sysAuth, {
      kind: 'WitnessVerdict',
      attemptId: 'att-sql',
      verifyId: verify.verifyId,
      stage: 'L0',
      epoch: pendingVerifyEpoch(rt1.getState(), 'att-sql') ?? rt1.getState().epoch,
      scopeHash: verify.binding.scopeHash,
      inputSnapshotHash: verify.binding.inputSnapshotHash,
      verdict: 'PASS',
      cpuMs: 4,
      nearMissPassed: true,
    });

    const fin = await rt1.submit('f1', agentAuth, {
      kind: 'FinalizeBatch',
      attemptId: 'att-sql',
    });
    assert.equal(fin.decision.code, 'ALLOW');
    assert.equal(rt1.readHydratedSlot('s1', 'orders', 'order-1', 'payload'), bigText);
    const effectId = rt1.getState().effects[0]!.effectId;

    // 3. Crash window: a crash exactly BETWEEN transitionToInFlight in the outbox and EffectTransition(IN_FLIGHT) in the kernel
    // The kernel still has the effect in INTENT while outbox_intents already says IN_FLIGHT.
    const inFlightOutbox = store1.transitionToInFlight(effectId, rt1.getNowMs());
    assert.equal(inFlightOutbox?.status, 'IN_FLIGHT');
    assert.equal(rt1.getState().effects[0]?.status, 'INTENT');

    const expectedStateHash = rt1.getStateHash();
    const expectedLastHash = rt1.getState().lastEntryHash;
    const expectedSeq = rt1.getState().serverSeq;
    rt1.close();

    // Check the raw SQLite file: envelope_json holds no secrets
    const rawDb = new DatabaseSync(dbPath, { readOnly: true });
    const rows = rawDb.prepare('SELECT envelope_json FROM log_entries').all() as Array<{ envelope_json: string }>;
    rawDb.close();
    const joined = rows.map((r) => r.envelope_json).join('\n');
    assert.equal(joined.includes('sk-super-secret-value-123456'), false);
    assert.equal(joined.includes('ultra-secret-jwt-token'), false);
    assert.equal(joined.includes('designTokens'), true);

    // 4. Hard restart in a separate Node.js process: replay plus recoverInFlight() on the crash window -> Reconcile
    const storeUrl = pathToFileURL(path.resolve('core/runtime/store.ts')).href;
    const outboxUrl = pathToFileURL(path.resolve('core/runtime/outbox.ts')).href;
    const engineUrl = pathToFileURL(path.resolve('core/runtime/engine.ts')).href;
    const adapterUrl = pathToFileURL(path.resolve('core/adapters/in-memory.ts')).href;

    const script = `
      import assert from 'node:assert/strict';
      import { SQLiteStore } from ${JSON.stringify(storeUrl)};
      import { OutboxWorker } from ${JSON.stringify(outboxUrl)};
      import { CertalRuntime } from ${JSON.stringify(engineUrl)};
      import { InMemoryReferenceAdapter } from ${JSON.stringify(adapterUrl)};

      const store = new SQLiteStore(${JSON.stringify(dbPath)});
      const rep = store.replay();
      assert.equal(rep.stateHash, ${JSON.stringify(expectedStateHash)});
      assert.equal(rep.lastEntryHash, ${JSON.stringify(expectedLastHash)});
      assert.equal(rep.state.serverSeq, ${expectedSeq});
      assert.deepEqual(rep.state.toolClusterStats['replay-tool'], { cleanCount: 0, violationCount: 1 });

      const rt = new CertalRuntime({
        store,
        policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      });
      const ad = new InMemoryReferenceAdapter();
      const worker = new OutboxWorker(store, ad, {
        getState: () => rt.getState(),
        getNowMs: () => rt.getNowMs(),
        dispatch: (env) => rt.dispatch(env),
      });
      const recoveredCount = await worker.recoverInFlight();
      assert.equal(recoveredCount, 1);
      // After recoverInFlight the kernel must go from INTENT to UNKNOWN without INVALID_EFFECT_TRANSITION
      assert.equal(rt.getState().effects[0]?.status, 'UNKNOWN');
      const processed = await worker.processOnce();
      assert.equal(processed, 1);
      assert.equal(ad.deliverCalls, 0);
      assert.equal(ad.reconcileCalls, 1);
      const outboxAfter = store.getOutboxRecord(${JSON.stringify(effectId)});
      console.log(JSON.stringify({
        recoveredCount,
        deliverCalls: ad.deliverCalls,
        reconcileCalls: ad.reconcileCalls,
        effectStatus: rt.getState().effects[0]?.status,
        outboxStatus: outboxAfter?.status,
        outboxEffectKind: outboxAfter?.effectKind,
      }));
      rt.close();
    `;
    const stdout = execFileSync(process.execPath, ['--input-type=module', '-e', script], {
      encoding: 'utf8',
    });
    const parsed = JSON.parse(stdout.trim()) as {
      recoveredCount: number;
      deliverCalls: number;
      reconcileCalls: number;
      effectStatus: string;
      outboxStatus: string;
      outboxEffectKind: string;
    };
    assert.equal(parsed.recoveredCount, 1);
    assert.equal(parsed.deliverCalls, 0);
    assert.equal(parsed.reconcileCalls, 1);
    assert.equal(parsed.effectStatus, 'DELIVERY_FAILED');
    assert.equal(parsed.outboxStatus, 'REFUSED');
    assert.equal(parsed.outboxEffectKind, 'Deliver');
  } finally {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    } catch {
      for (const f of fs.readdirSync(tmpDir)) {
        try {
          fs.unlinkSync(path.join(tmpDir, f));
        } catch {
          // Windows may still be indexing the file
        }
      }
      try {
        fs.rmdirSync(tmpDir);
      } catch {
        // Windows may still hold the file
      }
    }
  }
});

test('the starting policy is the first log entry, and a replay without overrides rebuilds the same state', async () => {
  const human = { origin: { kind: 'Human' as const, actorId: 'pawel' }, roles: ['operator'], authMethod: 'session' };
  const overrides = { maxFailStreak: 7, requiredWitnessStages: ['L0' as const], enforceAutonomyLadder: false };
  const edit = { kind: 'HumanEdit' as const, scopeId: 's1', classId: 'style', objectId: 'btn', field: 'color', value: 'red' };

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-genesis-'));
  const dbPath = path.join(tmp, 'certal.db');
  try {
    const store1 = new SQLiteStore(dbPath);
    const rt1 = new CertalRuntime({ store: store1, policyOverrides: overrides, clock: () => 1000 });
    const res = await rt1.submit('op-1', human, edit);
    assert.equal(res.decision.code, 'ALLOW');
    const hash1 = rt1.getStateHash();
    store1.close();

    // Open the database file alone, without policy overrides. The policy comes from the first log entry.
    const store2 = new SQLiteStore(dbPath);
    const first = store2.readLogFrom(0)[0]!;
    assert.equal(first.entry.serverSeq, 1);
    assert.equal(first.entry.kind, 'PolicyUpdated');
    assert.equal(first.entry.origin.kind, 'System');
    assert.equal(first.entry.opId, 'genesis:policy');
    assert.equal(store2.replay().state.policy.maxFailStreak, 7);
    const rt2 = new CertalRuntime({ store: store2, clock: () => 2000 });
    assert.equal(rt2.getState().policy.maxFailStreak, 7);
    assert.deepEqual(rt2.getState().policy.requiredWitnessStages, ['L0']);
    assert.equal(rt2.getStateHash(), hash1);
    store2.close();

    // The same overrides are accepted, different ones stop the start.
    const store3 = new SQLiteStore(dbPath);
    assert.equal(new CertalRuntime({ store: store3, policyOverrides: overrides, clock: () => 3000 }).getStateHash(), hash1);
    assert.throws(
      () => new CertalRuntime({ store: store3, policyOverrides: { maxFailStreak: 9 }, clock: () => 3000 }),
      /GENESIS_POLICY_MISMATCH/,
    );
    store3.close();
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  const mem = new InMemoryStore();
  const m1 = new CertalRuntime({ store: mem, policyOverrides: overrides, clock: () => 1000 });
  await m1.submit('op-1', human, edit);
  const m2 = new CertalRuntime({ store: mem, clock: () => 2000 });
  assert.equal(m2.getState().policy.maxFailStreak, 7);
  assert.equal(m2.getStateHash(), m1.getStateHash());
  assert.throws(() => new CertalRuntime({ store: mem, policyOverrides: { maxFailStreak: 9 } }), /GENESIS_POLICY_MISMATCH/);
});
