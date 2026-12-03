import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import test from 'node:test';
import { pathToFileURL } from 'node:url';
import { InMemoryReferenceAdapter } from '../adapters/index.ts';
import { computeEffectPayloadHash, computeScopeHash, computeStateHash, hashCanonical, pendingVerifyEpoch } from '../kernel/index.ts';
import { InMemoryStore, SQLiteStore, CertalRuntime, replayFromStore } from '../runtime/index.ts';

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

test('the live state is the state that the log gives, also after repeated requests with redacted secrets', async () => {
  const human = { origin: { kind: 'Human' as const, actorId: 'pawel' }, roles: ['operator'], authMethod: 'session' };
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-derived-'));
  let open: { close(): void } | null = null;
  try {
    for (const kind of ['memory', 'sqlite'] as const) {
      const dbPath = path.join(tmp, 'certal.db');
      let store = kind === 'memory' ? new InMemoryStore() : new SQLiteStore(dbPath);
      open = store;
      let now = 1000;
      let rt = new CertalRuntime({ store, clock: () => (now += 7) });
      // The same scenario many times: one pass can hide a counter that drifts only on some orders of events.
      for (let round = 0; round < 25; round += 1) {
        const event = {
          kind: 'HumanEdit' as const,
          scopeId: 's1',
          classId: 'style',
          objectId: `card-${round % 4}`,
          field: 'note',
          value: { apiKey: 'sk-live-0123456789abcdef0123456789abcdef', round },
        };
        const first = await rt.submit(`edit-${round}`, human, event);
        assert.equal(first.decision.code, 'ALLOW');
        for (let repeat = 0; repeat <= round % 3; repeat += 1) {
          const again = await rt.submit(`edit-${round}`, human, event);
          assert.equal(again.idempotentReplay, true);
          assert.equal(again.logEntry, null);
        }
        if (round % 5 === 0) rt.saveCheckpoint();
        const audited = replayFromStore(store, undefined, { fromGenesis: true, audit: true });
        assert.equal(audited.stateHash, rt.getStateHash(), `${kind}: round ${round}`);
        assert.equal(store.replay().stateHash, rt.getStateHash(), `${kind}: round ${round}, from the checkpoint`);
        if (kind === 'sqlite' && round % 6 === 5) {
          // A restart in the middle: the state after the restart is the state before it.
          const before = rt.getStateHash();
          store.close();
          store = new SQLiteStore(dbPath);
          open = store;
          rt = new CertalRuntime({ store, clock: () => (now += 7) });
          assert.equal(rt.getStateHash(), before, `round ${round}, after a restart`);
        }
      }
      assert.ok(rt.getState().metrics.redactedSecretsTotal >= 25);
      assert.ok(rt.getMetrics().idempotentReplays >= 1);
      // A stored snapshot that differs from the replayed state in one field is found, whatever the field.
      const taken = rt.saveCheckpoint();
      const forged = { ...taken.state, epoch: taken.state.epoch + 1 };
      store.saveCheckpoint({ ...taken, state: forged, stateHash: computeStateHash(forged) });
      assert.throws(() => replayFromStore(store, undefined, { fromGenesis: true, audit: true }), /CHECKPOINT_STATE_MISMATCH/, kind);
      store.close();
      open = null;
    }
  } finally {
    open?.close();
    fs.rmSync(tmp, { recursive: true, force: true });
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

test('the store keeps every effect key: a restart and an audit find it, and a retry is refused from the index', async () => {
  const system = { origin: { kind: 'System' as const, actorId: 'oracle' }, roles: ['witness'], authMethod: 'internal' };
  const agentOf = (attemptId: string) => ({ origin: { kind: 'Agent' as const, actorId: 'exec-1', taskId: 't1', attemptId }, roles: ['executor'], authMethod: 'sdk' });
  const policy = { enforceAutonomyLadder: false, enforceApprovalSignature: false, requiredWitnessStages: ['L0' as const], maxAttempts: 1000 };
  /** Runs one batch with one effect to the end of FinalizeBatch and returns the last decision. */
  const batch = async (rt: CertalRuntime, attemptId: string, key: string, payload: unknown): Promise<string> => {
    const auth = agentOf(attemptId);
    const scopeHash = computeScopeHash(rt.getState(), 's1', 'style', rt.getNowMs());
    await rt.submit(`${attemptId}:lease`, auth, { kind: 'AcquireLease', leaseId: `l-${attemptId}`, scopeId: 's1', classId: 'style', attemptId, units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } });
    await rt.submit(`${attemptId}:open`, auth, { kind: 'OpenAttempt', attemptId, taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash });
    const lease = rt.getState().leases.find((l) => l.leaseId === `l-${attemptId}`);
    const slot = rt.getState().slots[`s1\0style\0${key}\0status`];
    const submitted = await rt.submit(`${attemptId}:submit`, auth, {
      kind: 'SubmitBatch', attemptId, executorId: 'exec-1', leaseId: `l-${attemptId}`, leaseEpoch: lease?.leaseEpoch ?? 0, expectedScopeHash: scopeHash,
      ops: [{ opIndex: 0, objectId: key, classId: 'style', field: 'status', expectedBeforeRev: slot?.rev ?? 0, beforeValue: slot?.value ?? null, afterValue: 'sent', reversibility: 'REVERSIBLE', externalEffect: { effectKey: key, recipientId: 'erp', supportsCas: false, actionPayload: payload } }],
      snapshot: { schemaVersion: 1, dataRef: 'mem://s', hash: hashCanonical('snap', 1, attemptId), capturedAtMs: 1, confidence: 'exact' },
    });
    if (submitted.decision.code !== 'ALLOW') {
      await rt.submit(`${attemptId}:cancel`, auth, { kind: 'CancelAttempt', attemptId, reason: 'refused' });
      return submitted.decision.reason;
    }
    const verify = submitted.intents.find((i) => i.kind === 'Verify');
    assert.ok(verify && verify.kind === 'Verify');
    await rt.submit(`${attemptId}:verdict`, system, { kind: 'WitnessVerdict', attemptId, verifyId: verify.verifyId, stage: verify.stage, epoch: pendingVerifyEpoch(rt.getState(), attemptId) ?? 0, scopeHash: verify.binding.scopeHash, inputSnapshotHash: verify.binding.inputSnapshotHash, verdict: 'PASS', cpuMs: 1, nearMissPassed: true });
    return (await rt.submit(`${attemptId}:finalize`, auth, { kind: 'FinalizeBatch', attemptId })).decision.reason;
  };

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-keys-'));
  const dbPath = path.join(tmp, 'certal.db');
  let open: { close(): void } | null = null;
  try {
    for (const kind of ['memory', 'sqlite'] as const) {
      let store = kind === 'memory' ? new InMemoryStore() : new SQLiteStore(dbPath);
      open = store;
      let now = 1000;
      let rt = new CertalRuntime({ store, policyOverrides: policy, clock: () => (now += 5) });
      assert.equal(await batch(rt, 'a1', 'pay-1', { amount: 1 }), 'BATCH_FINALIZED');
      const effectId = rt.getState().effects[0]?.effectId;
      assert.deepEqual(store.lookupEffectKey('erp', 'pay-1'), { effectId, payloadHash: computeEffectPayloadHash({ amount: 1 }) });
      assert.equal(store.lookupEffectKey('erp', 'pay-2'), null);
      assert.equal(store.lookupEffectKey('crm', 'pay-1'), null);
      assert.equal(store.getOutboxRecord(effectId as string)?.effectKey, 'pay-1');

      // The state keeps a bounded list of effects. After many more deliveries the first one is gone from it.
      // The file store writes every entry to disk, so the long run uses the memory store. Both share the kernel.
      for (let i = 0; i < (kind === 'memory' ? 258 : 0); i += 1) {
        assert.equal(await batch(rt, `fill-${i}`, `fill-${i}`, { i }), 'BATCH_FINALIZED', `fill ${i}`);
        const filled = rt.getState().effects.find((e) => e.effectKey === `fill-${i}`);
        assert.ok(filled);
        for (const outcome of ['IN_FLIGHT', 'APPLIED'] as const) {
          await rt.submit(`fill-${i}:${outcome}`, system, { kind: 'EffectTransition', effectId: filled.effectId, outcome });
        }
        if (i === 0) {
          for (const outcome of ['IN_FLIGHT', 'APPLIED'] as const) {
            await rt.submit(`a1:${outcome}`, system, { kind: 'EffectTransition', effectId: effectId as string, outcome });
          }
          // Past the undo window the old batches may leave the state, and their effects with them.
          now += 2 * 3_600_000;
        }
      }
      assert.equal(rt.getState().effects.some((e) => e.effectKey === 'pay-1'), kind !== 'memory');
      if (kind === 'sqlite') {
        rt.saveCheckpoint();
        store.close();
        store = new SQLiteStore(dbPath);
        open = store;
        rt = new CertalRuntime({ store, clock: () => (now += 5) });
        // The index is on disk: the store that was opened again still has the key.
        assert.deepEqual(store.lookupEffectKey('erp', 'pay-1'), { effectId, payloadHash: computeEffectPayloadHash({ amount: 1 }) });
      }
      // In the memory run only the index of the store still knows the key. It refuses the retry and the changed payload.
      assert.equal(await batch(rt, 'retry-same', 'pay-1', { amount: 1 }), 'EFFECT_KEY_ALREADY_USED');
      assert.equal(await batch(rt, 'retry-changed', 'pay-1', { amount: 2 }), 'EFFECT_KEY_CONFLICT');
      assert.equal(await batch(rt, 'fresh', 'pay-2', { amount: 1 }), 'BATCH_FINALIZED');

      // A replay from the first entry and a replay from the checkpoint give the live state, with the same refusals.
      const audited = replayFromStore(store, undefined, { fromGenesis: true, audit: true });
      assert.equal(audited.stateHash, rt.getStateHash());
      assert.equal(store.replay().stateHash, rt.getStateHash());
      store.close();
      open = null;
    }

    // The audit compares the index with the log: a missing key and a changed one are both found.
    for (const sql of ["DELETE FROM effect_keys WHERE effect_key = 'pay-1'", "UPDATE effect_keys SET payload_hash = 'x' WHERE effect_key = 'pay-1'"]) {
      const copy = path.join(tmp, 'tampered.db');
      fs.copyFileSync(dbPath, copy);
      const raw = new DatabaseSync(copy);
      raw.exec(sql);
      raw.close();
      const tampered = new SQLiteStore(copy);
      open = tampered;
      assert.throws(() => replayFromStore(tampered, undefined, { fromGenesis: true, audit: true }), /INDEX_MISMATCH|REPLAY_ENTRY/, sql);
      tampered.close();
      open = null;
    }
  } finally {
    open?.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('a store that opens while another process holds the database waits for it', async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-busy-'));
  const dbPath = path.join(tmp, 'certal.db');
  const storeUrl = pathToFileURL(path.join(import.meta.dirname, '..', 'runtime', 'store.ts')).href;
  const opener = path.join(tmp, 'open.mjs');
  fs.writeFileSync(opener, `import { SQLiteStore } from ${JSON.stringify(storeUrl)};\nconst started = Date.now();\nconst store = new SQLiteStore(${JSON.stringify(dbPath)});\nconst seq = store.getLastServerSeq();\nstore.close();\nconsole.log(JSON.stringify({ seq, waitedMs: Date.now() - started }));\n`);
  try {
    new SQLiteStore(dbPath).close();
    // Every statement of the constructor needs the lock, also the first one. The scenario runs several times,
    // and the holder keeps the lock for a different time in each round.
    for (let round = 0; round < 6; round += 1) {
      const holder = new DatabaseSync(dbPath);
      // An exclusive locking mode keeps every other connection out, readers too, until this one closes.
      holder.exec('PRAGMA locking_mode = EXCLUSIVE; BEGIN IMMEDIATE; CREATE TABLE IF NOT EXISTS held (n INTEGER); COMMIT;');
      const holdMs = 150 + round * 60;
      const child = spawn(process.execPath, [opener], { stdio: ['ignore', 'pipe', 'pipe'] });
      let out = '';
      let err = '';
      child.stdout.on('data', (chunk: Buffer) => { out += chunk.toString('utf8'); });
      child.stderr.on('data', (chunk: Buffer) => { err += chunk.toString('utf8'); });
      const exited = new Promise<number | null>((resolve) => child.on('exit', resolve));
      await new Promise((resolve) => setTimeout(resolve, holdMs));
      holder.close();
      const code = await exited;
      assert.equal(code, 0, `round ${round}: ${err.split('\n').find((line) => /Error/.test(line)) ?? err}`);
      assert.equal((JSON.parse(out) as { seq: number }).seq, 0, `round ${round}`);
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
