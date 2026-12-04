import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { AgentGateway, EmbeddedToolSdk, InMemoryReferenceAdapter, OperatorConsole } from '../adapters/index.ts';
import type { ApprovalSigner } from '../adapters/index.ts';
import { witnessInput } from '../adapters/commands.ts';
import { createKeyringSignatureVerifier, signApprovalHmac } from '../kernel/index.ts';
import { checkAgentOps, toStateOps } from '../mcp/server.ts';
import { OutboxWorker, InMemoryStore, SQLiteStore, CertalRuntime } from '../runtime/index.ts';

const OPERATOR_SECRET = 'operator-hmac-secret-e2e';
const OPERATOR_VERIFIER = createKeyringSignatureVerifier({ hmacSecrets: { op1: OPERATOR_SECRET } });
const OPERATOR_SIGNER: ApprovalSigner = (payload) => ({
  algorithm: 'HMAC-SHA256',
  keyId: 'op1',
  value: signApprovalHmac(OPERATOR_SECRET, payload),
});

test('SDK end to end: timeout -> UNKNOWN -> lookup without a second Deliver; OriginUndo keeps human work', async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-e2e-'));
  const dbPath = path.join(tmpDir, 'e2e.db');

  try {
    let clock = 50_000;
    const adapter = new InMemoryReferenceAdapter();
    adapter.setRecipientBehavior('erp-cas', {
      dropResponseTimes: 1,
      appliedOnTimeout: true,
    });

    const store = new SQLiteStore(dbPath);
    const origDeliver = adapter.deliver.bind(adapter);
    adapter.deliver = async (rec) => {
      const persisted = store.getOutboxRecord(rec.effectId);
      assert.equal(persisted?.status, 'IN_FLIGHT');
      return origDeliver(rec);
    };
    const runtime = new CertalRuntime({
      store,
      policyOverrides: { requiredWitnessStages: ['L0', 'L1'], enforceAutonomyLadder: false },
      hooks: adapter.hooks,
      clock: () => (clock += 100),
    });
    const sdk = new EmbeddedToolSdk(runtime, adapter);

    const callRes = await sdk.executeToolCall({
      opId: 'sdk-1',
      attemptId: 'att-e2e-1',
      taskId: 'task-1',
      toolId: 'erp-tool',
      domainObjectId: 'order-777',
      executorId: 'agent-a',
      scopeId: 'orders',
      classId: 'order-fields',
      rawInputs: { price: 100 },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'order-777',
          classId: 'order-fields',
          field: 'status',
          expectedBeforeRev: 0,
          beforeValue: 'draft',
          afterValue: 'booked',
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'book-777',
            recipientId: 'erp-cas',
            supportsCas: true,
            actionPayload: { id: 'order-777', action: 'book' },
            inversePayload: { id: 'order-777', action: 'unbook' },
          },
        },
        {
          opIndex: 1,
          objectId: 'order-777-note',
          classId: 'order-fields',
          field: 'summary',
          expectedBeforeRev: 0,
          beforeValue: '',
          afterValue: 'booked by agent',
          reversibility: 'REVERSIBLE',
        },
      ],
    });

    assert.equal(callRes.finalized, true);
    assert.equal(adapter.deliverCalls, 1);
    assert.equal(adapter.reconcileCalls, 1);
    const eff = runtime.getState().effects[0]!;
    assert.equal(eff.status, 'APPLIED');

    await sdk.humanEdit('pawel', 'orders', 'order-fields', 'order-777-note', 'summary', 'manual note');
    await sdk.humanEdit('pawel', 'orders', 'order-fields', 'invoice-900', 'parentRef', 'order-777', 'order-777');

    const undoRes = await sdk.originUndo('pawel', 'att-e2e-1', 'orders', 'undo the wrong change');
    assert.equal(undoRes.report?.appliedFields.length, 0);
    assert.equal(undoRes.report?.skippedConflicts.length, 2);
    const reasons = undoRes.report?.skippedConflicts.map((c) => c.reason).sort();
    assert.deepEqual(reasons, ['HUMAN_OVERWRITE', 'SKIPPED_DEPENDENT_REF']);
    // No local field can be restored, so the default policy changes nothing and pauses for the operator.
    assert.deepEqual(undoRes.result.decision, { code: 'PAUSE', reason: 'UNDO_PARTIAL_CONFLICT_APPROVAL' });
    assert.equal(runtime.getState().effects.find((e) => e.compensating), undefined);
    assert.equal(runtime.getState().effects[0]!.status, 'APPLIED');
    assert.equal(adapter.compensateCalls, 0);

    // The operator decides to compensate anyway.
    const forced = await sdk.originUndo('pawel', 'att-e2e-1', 'orders', 'compensate anyway', 'FORCE_COMPENSATE');
    assert.equal(forced.report?.compensationMode, 'QUEUED');
    assert.equal(adapter.compensateCalls, 1);
    assert.equal(runtime.getState().effects.find((e) => e.compensating)?.status, 'COMPENSATED');

    runtime.close();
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

test('SDK end to end: Compensate -> UNKNOWN -> Reconcile keeps effectKind; expired approval, stale scopeHash, preflightCheck, budget halt and no CAS', async () => {
  // 0. Compensate -> UNKNOWN -> Reconcile
  {
    let clock = 80_000;
    const adapter = new InMemoryReferenceAdapter();
    const store = new InMemoryStore();
    const runtime = new CertalRuntime({
      store,
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      hooks: adapter.hooks,
      clock: () => (clock += 10),
    });
    const sdk = new EmbeddedToolSdk(runtime, adapter);

    const callRes = await sdk.executeToolCall({
      opId: 'comp-unk-1',
      attemptId: 'att-comp-unk',
      taskId: 't-cu',
      toolId: 'erp',
      domainObjectId: 'ord-cu',
      executorId: 'a1',
      scopeId: 'orders',
      classId: 'fields',
      rawInputs: { ok: true },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'ord-cu',
          classId: 'fields',
          field: 'state',
          expectedBeforeRev: 0,
          beforeValue: 'new',
          afterValue: 'done',
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'k-cu',
            recipientId: 'erp-cu',
            supportsCas: true,
            actionPayload: { x: 1 },
            inversePayload: { x: 0 },
          },
        },
      ],
    });
    assert.equal(callRes.finalized, true);

    // Simulate a lost compensate response: the recipient applied it, the answer was lost -> UNKNOWN -> reconcile
    const origComp = adapter.compensate.bind(adapter);
    let compDropped = false;
    adapter.compensate = async (rec) => {
      await origComp(rec);
      if (!compDropped) {
        compDropped = true;
        return { status: 'UNKNOWN', reason: 'COMP_TIMEOUT' };
      }
      return { status: 'APPLIED' };
    };

    const undoRes = await sdk.originUndo('pawel', 'att-comp-unk', 'orders', 'undo after a timeout');
    assert.equal(undoRes.result.decision.code, 'ALLOW');
    const compEff = runtime.getState().effects.find((e) => e.compensating)!;
    assert.equal(compEff.status, 'COMPENSATED');
    assert.equal(adapter.reconcileCalls, 1);
    assert.equal(store.getOutboxRecord(compEff.effectId)?.effectKind, 'Compensate');
    assert.equal(store.getOutboxRecord(compEff.effectId)?.status, 'APPLIED');
  }

  // 1. Approval expires before the first send in OutboxWorker
  {
    let clock = 100_000;
    const adapter = new InMemoryReferenceAdapter();
    const store = new InMemoryStore();
    const runtime = new CertalRuntime({
      store,
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      hooks: { ...adapter.hooks, signatureVerifier: OPERATOR_VERIFIER },
      clock: () => clock,
    });
    const sdk = new EmbeddedToolSdk(runtime, adapter, { approvalSigner: OPERATOR_SIGNER });

    const origProcessOnce = sdk.outbox.processOnce.bind(sdk.outbox);
    sdk.outbox.processOnce = async () => {
      clock += 1000;
      return origProcessOnce();
    };

    const resExp = await sdk.executeToolCall({
      opId: 'exp-1',
      attemptId: 'att-exp',
      taskId: 't1',
      toolId: 'erp',
      domainObjectId: 'inv-1',
      executorId: 'a1',
      scopeId: 'finance',
      classId: 'invoice',
      rawInputs: { ok: true },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'inv-1',
          classId: 'invoice',
          field: 'paid',
          expectedBeforeRev: 0,
          beforeValue: false,
          afterValue: true,
          reversibility: 'IRREVERSIBLE',
          externalEffect: {
            effectKey: 'pay-1',
            recipientId: 'bank',
            supportsCas: false,
            actionPayload: { amount: 1000 },
          },
        },
      ],
    }, { approvalId: 'appr-short', humanId: 'pawel', ttlMs: 500 });
    assert.equal(resExp.finalized, true);
    assert.equal(resExp.state.spentApprovals.includes('appr-short'), true);
    assert.equal(adapter.deliverCalls, 0);
    assert.equal(resExp.state.effects[0]?.status, 'ABORTED_EXPIRED');
    assert.equal(store.getOutboxRecord(resExp.state.effects[0]!.effectId)?.attempts, 0);
  }

  // 2. Stale scopeHash before send: a HumanEdit between FinalizeBatch and processOnce -> SCOPE_STALE_BEFORE_SEND
  {
    let clock = 150_000;
    const adapter = new InMemoryReferenceAdapter();
    const store = new InMemoryStore();
    const runtime = new CertalRuntime({
      store,
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      hooks: adapter.hooks,
      clock: () => (clock += 10),
    });
    const sdk = new EmbeddedToolSdk(runtime, adapter);
    const origProcessOnce = sdk.outbox.processOnce.bind(sdk.outbox);
    let injected = false;
    sdk.outbox.processOnce = async () => {
      if (!injected) {
        injected = true;
        await sdk.humanEdit('pawel', 'finance', 'invoice', 'inv-2', 'status', 'manual-lock');
      }
      return origProcessOnce();
    };

    const resStale = await sdk.executeToolCall({
      opId: 'stale-send-1',
      attemptId: 'att-stale-send',
      taskId: 't-stale',
      toolId: 'erp',
      domainObjectId: 'inv-2',
      executorId: 'a1',
      scopeId: 'finance',
      classId: 'invoice',
      rawInputs: { ok: true },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'inv-2',
          classId: 'invoice',
          field: 'amount',
          expectedBeforeRev: 0,
          beforeValue: 0,
          afterValue: 200,
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'pay-2',
            recipientId: 'bank',
            supportsCas: true,
            actionPayload: { amount: 200 },
            inversePayload: { refund: 200 },
          },
        },
      ],
    });
    assert.equal(resStale.finalized, true);
    assert.equal(adapter.deliverCalls, 0);
    assert.equal(resStale.state.effects[0]?.status, 'ABORTED_EXPIRED');
  }

  // 3. Optional preflightCheck, for example a price tolerance before send
  {
    let clock = 180_000;
    const adapter = new InMemoryReferenceAdapter();
    const store = new InMemoryStore();
    const runtime = new CertalRuntime({
      store,
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      hooks: adapter.hooks,
      clock: () => (clock += 10),
    });
    const sdk = new EmbeddedToolSdk(runtime, adapter, {
      preflightCheck: () => ({ ok: false, reason: 'PRICE_DRIFT' }),
    });
    const resPreflight = await sdk.executeToolCall({
      opId: 'preflight-1',
      attemptId: 'att-preflight',
      taskId: 't-pre',
      toolId: 'exchange',
      domainObjectId: 'ord-9',
      executorId: 'a1',
      scopeId: 'market',
      classId: 'orders',
      rawInputs: { px: 100 },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'ord-9',
          classId: 'orders',
          field: 'state',
          expectedBeforeRev: 0,
          beforeValue: 'open',
          afterValue: 'filled',
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'fill-9',
            recipientId: 'cex',
            supportsCas: true,
            actionPayload: { px: 100 },
            inversePayload: { cancel: 'ord-9' },
          },
        },
      ],
    });
    assert.equal(resPreflight.finalized, true);
    assert.equal(adapter.deliverCalls, 0);
    assert.equal(resPreflight.state.effects[0]?.status, 'ABORTED_EXPIRED');
  }

  // 4. OriginUndo without CAS, and the fail-streak halt
  let clock = 200_000;
  const adapter = new InMemoryReferenceAdapter();
  const store = new InMemoryStore();
  const runtime = new CertalRuntime({
    store,
    policyOverrides: { requiredWitnessStages: ['L0'], maxFailStreak: 2, enforceAutonomyLadder: false },
    hooks: adapter.hooks,
    clock: () => (clock += 10),
  });
  const sdk = new EmbeddedToolSdk(runtime, adapter);

  const resNoCas = await sdk.executeToolCall({
    opId: 'nocas-1',
    attemptId: 'att-nocas',
    taskId: 't2',
    toolId: 'erp',
    domainObjectId: 'item-2',
    executorId: 'a1',
    scopeId: 'warehouse',
    classId: 'stock',
    rawInputs: { qty: 5 },
    confidence: 'exact',
    ops: [
      {
        opIndex: 0,
        objectId: 'item-2',
        classId: 'stock',
        field: 'reserved',
        expectedBeforeRev: 0,
        beforeValue: 0,
        afterValue: 5,
        reversibility: 'COMPENSABLE',
        externalEffect: {
          effectKey: 'res-2',
          recipientId: 'legacy-erp',
          supportsCas: false,
          actionPayload: { reserve: 5 },
          inversePayload: { release: 5 },
        },
      },
    ],
  });
  assert.equal(resNoCas.finalized, true);
  const undoNoCas = await sdk.originUndo('pawel', 'att-nocas', 'warehouse', 'undo without CAS');
  assert.equal(undoNoCas.result.decision.code, 'PAUSE');
  assert.equal(undoNoCas.result.decision.reason, 'MANUAL_COMPENSATION_REQUIRED');
  assert.equal(undoNoCas.report?.compensationMode, 'MANUAL_REQUIRED');

  await runtime.submit(
    'resume-1',
    { origin: { kind: 'Human', actorId: 'pawel' }, roles: ['operator'], authMethod: 'session' },
    { kind: 'HumanResume', scopeId: 'warehouse' },
  );
  adapter.setWitnessOverride('L0', { verdict: 'FAIL' });
  const fail1 = await sdk.executeToolCall({
    opId: 'c4-1',
    attemptId: 'att-c4-1',
    taskId: 't3',
    toolId: 'erp',
    domainObjectId: 'd1',
    executorId: 'a1',
    scopeId: 'warehouse',
    classId: 'stock',
    rawInputs: { x: 1 },
    confidence: 'exact',
    ops: [
      {
        opIndex: 0,
        objectId: 'item-3',
        classId: 'stock',
        field: 'qty',
        expectedBeforeRev: 0,
        beforeValue: 0,
        afterValue: 1,
        reversibility: 'REVERSIBLE',
      },
    ],
  });
  assert.equal(fail1.decisionCode, 'REJECT');

  const fail2 = await sdk.executeToolCall({
    opId: 'c4-2',
    attemptId: 'att-c4-2',
    taskId: 't3',
    toolId: 'erp',
    domainObjectId: 'd2',
    executorId: 'a1',
    scopeId: 'warehouse',
    classId: 'stock',
    rawInputs: { x: 2 },
    confidence: 'exact',
    ops: [
      {
        opIndex: 0,
        objectId: 'item-4',
        classId: 'stock',
        field: 'qty',
        expectedBeforeRev: 0,
        beforeValue: 0,
        afterValue: 2,
        reversibility: 'REVERSIBLE',
      },
    ],
  });
  assert.equal(fail2.decisionCode, 'HALT');
  assert.equal(fail2.state.taskStatus, 'HALTED');
});

test('SDK end to end: RECONCILE_EXHAUSTED stops the outbox; OutboxWorker resolves __certalBlobRef before sending', async () => {
  // 1. RECONCILE_EXHAUSTED: once reconcile attempts run out, the outbox stops and listActionable() is empty
  {
    let clock = 300_000;
    const adapter = new InMemoryReferenceAdapter();
    adapter.setRecipientBehavior('flaky-bank', {
      dropResponseTimes: 1,
      appliedOnTimeout: false,
      unknownReconcile: true,
    });
    const store = new InMemoryStore();
    const runtime = new CertalRuntime({
      store,
      policyOverrides: {
        requiredWitnessStages: ['L0'],
        maxReconcileAttempts: 1,
        enforceAutonomyLadder: false,
      },
      hooks: adapter.hooks,
      clock: () => (clock += 10),
    });
    const sdk = new EmbeddedToolSdk(runtime, adapter);

    const resExh = await sdk.executeToolCall({
      opId: 'exh-1',
      attemptId: 'att-exh',
      taskId: 't-exh',
      toolId: 'erp',
      domainObjectId: 'inv-exh',
      executorId: 'a1',
      scopeId: 'finance',
      classId: 'invoice',
      rawInputs: { ok: true },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'inv-exh',
          classId: 'invoice',
          field: 'paid',
          expectedBeforeRev: 0,
          beforeValue: false,
          afterValue: true,
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'pay-exh',
            recipientId: 'flaky-bank',
            supportsCas: true,
            actionPayload: { amount: 500 },
            inversePayload: { refund: 500 },
          },
        },
      ],
    });
    assert.equal(resExh.finalized, true);
    assert.equal(resExh.state.taskStatus, 'HALTED');
    assert.equal(resExh.state.haltReason, 'RECONCILE_EXHAUSTED');
    const effExh = resExh.state.effects[0]!;
    assert.equal(effExh.status, 'RECONCILE_EXHAUSTED');
    assert.equal(store.getOutboxRecord(effExh.effectId)?.status, 'RECONCILE_EXHAUSTED');
    assert.equal(store.listActionable(runtime.getNowMs() + 1_000_000).length, 0);
    assert.equal(adapter.reconcileCalls, 1);

    const seqBeforeExtra = runtime.getState().serverSeq;
    const extraProcessed = await sdk.outbox.processOnce();
    assert.equal(extraProcessed, 0);
    assert.equal(adapter.reconcileCalls, 1);
    assert.equal(runtime.getState().serverSeq, seqBeforeExtra);
  }

  // 2. __certalBlobRef is resolved before transport.deliver and transport.compensate. No BlobPointer leaks.
  {
    let clock = 400_000;
    const adapter = new InMemoryReferenceAdapter();
    const store = new InMemoryStore();
    const runtime = new CertalRuntime({
      store,
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      hooks: adapter.hooks,
      clock: () => (clock += 10),
      maxInlinePayloadBytes: 2_000,
      fieldOffloadThresholdBytes: 512,
    });
    const sdk = new EmbeddedToolSdk(runtime, adapter);
    const bigAction = { kind: 'wire-transfer', memo: 'A'.repeat(2_000) };
    const bigInverse = { kind: 'wire-reversal', memo: 'B'.repeat(2_000) };

    const resBlob = await sdk.executeToolCall({
      opId: 'blob-1',
      attemptId: 'att-blob',
      taskId: 't-blob',
      toolId: 'erp',
      domainObjectId: 'inv-blob',
      executorId: 'a1',
      scopeId: 'finance',
      classId: 'invoice',
      rawInputs: { ok: true },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'inv-blob',
          classId: 'invoice',
          field: 'wire',
          expectedBeforeRev: 0,
          beforeValue: 'none',
          afterValue: 'sent',
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'wire-1',
            recipientId: 'bank-blob',
            supportsCas: true,
            actionPayload: bigAction,
            inversePayload: bigInverse,
          },
        },
      ],
    });
    assert.equal(resBlob.finalized, true);
    const effBlob = resBlob.state.effects[0]!;
    const rec = store.getOutboxRecord(effBlob.effectId)!;
    assert.equal(rec.payloadJson.includes('__certalBlobRef'), true);
    assert.deepEqual(adapter.getExternalRecord(effBlob.effectId)?.payload, bigAction);

    const undoRes = await sdk.originUndo('pawel', 'att-blob', 'finance', 'undo with a blob');
    assert.equal(undoRes.result.decision.code, 'ALLOW');
    assert.deepEqual(adapter.getExternalRecord(effBlob.effectId)?.compensationPayload, bigInverse);

    // 3. A blob missing from the BlobStore at send time -> REFUSED without calling transport.deliver
    const emptyBlobAdapter = new InMemoryReferenceAdapter();
    const storeMissing = new InMemoryStore();
    let clockMissing = 500_000;
    const rtMissing = new CertalRuntime({
      store: storeMissing,
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
      hooks: emptyBlobAdapter.hooks,
      clock: () => (clockMissing += 10),
      maxInlinePayloadBytes: 2_000,
      fieldOffloadThresholdBytes: 512,
    });
    const nullWorker = new OutboxWorker(
      storeMissing,
      emptyBlobAdapter,
      {
        getState: () => rtMissing.getState(),
        getNowMs: () => rtMissing.getNowMs(),
        dispatch: (env) => rtMissing.dispatch(env),
      },
      {
        baseBackoffMs: 0,
        maxBackoffMs: 0,
        blobStore: {
          putBlob: () => ({ blobHash: 'missing', byteSize: 0 }),
          getBlob: () => null,
        },
      },
    );
    const sdkMissing = new EmbeddedToolSdk(rtMissing, emptyBlobAdapter);
    // Finalize only, without the automatic processOnce, then run nullWorker
    const origProcessOnce = sdkMissing.outbox.processOnce.bind(sdkMissing.outbox);
    sdkMissing.outbox.processOnce = async () => 0;
    await sdkMissing.executeToolCall({
      opId: 'blob-miss',
      attemptId: 'att-miss',
      taskId: 't-miss',
      toolId: 'erp',
      domainObjectId: 'inv-miss',
      executorId: 'a1',
      scopeId: 'finance',
      classId: 'invoice',
      rawInputs: { ok: true },
      confidence: 'exact',
      ops: [
        {
          opIndex: 0,
          objectId: 'inv-miss',
          classId: 'invoice',
          field: 'wire',
          expectedBeforeRev: 0,
          beforeValue: 'none',
          afterValue: 'sent',
          reversibility: 'COMPENSABLE',
          externalEffect: {
            effectKey: 'wire-miss',
            recipientId: 'bank-miss',
            supportsCas: true,
            actionPayload: bigAction,
          },
        },
      ],
    });
    sdkMissing.outbox.processOnce = origProcessOnce;
    await nullWorker.processOnce();
    assert.equal(emptyBlobAdapter.deliverCalls, 0);
    assert.equal(rtMissing.getState().effects[0]?.status, 'DELIVERY_FAILED');
  }
});

test('trust boundary: the agent port rejects human events, and approval needs the operator signature', async () => {
  const irreversibleCall = (attemptId: string) => ({
    opId: `op-${attemptId}`,
    attemptId,
    taskId: 't1',
    toolId: 'erp',
    domainObjectId: `obj-${attemptId}`,
    executorId: 'agent-x',
    scopeId: 'finance',
    classId: 'invoice',
    rawInputs: { ok: true },
    confidence: 'exact' as const,
    ops: [
      {
        opIndex: 0,
        objectId: `inv-${attemptId}`,
        classId: 'invoice',
        field: 'paid',
        expectedBeforeRev: 0,
        beforeValue: false,
        afterValue: true,
        reversibility: 'IRREVERSIBLE' as const,
      },
    ],
  });
  const adapter = new InMemoryReferenceAdapter();
  // Default policy: an approval signature is required without any overrides.
  const runtime = new CertalRuntime({
    store: new InMemoryStore(),
    policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
    hooks: { ...adapter.hooks, signatureVerifier: OPERATOR_VERIFIER },
    clock: () => 1000,
  });
  assert.equal(runtime.getState().policy.enforceApprovalSignature, true);

  // 1. The agent port rejects Human and System origins before the log.
  const agentPort = runtime.createPort(['Agent']);
  const seqBefore = runtime.getState().serverSeq;
  for (const kind of ['Human', 'System', 'Sensor'] as const) {
    const res = await agentPort.submit(`forged-${kind}`, { origin: { kind, actorId: 'pawel' }, roles: ['approver'], authMethod: 'session' }, {
      kind: 'HumanHalt', scopeId: 'finance', reason: 'forged',
    });
    assert.deepEqual(res.decision, { code: 'REJECT', reason: 'PORT_ORIGIN_FORBIDDEN' });
    assert.equal(res.logEntry, null);
  }
  assert.equal(runtime.getState().serverSeq, seqBefore);
  assert.equal(runtime.getState().taskStatus, 'ACTIVE');

  // 2. The agent side has no human methods and no access to the runtime.
  const sdk = new EmbeddedToolSdk(runtime, adapter, { approvalSigner: OPERATOR_SIGNER });
  const agentApi = Object.getOwnPropertyNames(AgentGateway.prototype).filter((n) => n !== 'constructor');
  assert.deepEqual(agentApi, ['executeToolCall']);
  assert.equal('runtime' in sdk.agent, false);
  assert.ok(sdk.operator instanceof OperatorConsole);

  // 3. Without the operator's decision the agent cannot finalize an irreversible batch.
  const noApproval = await sdk.agent.executeToolCall(irreversibleCall('att-no-appr'));
  assert.equal(noApproval.finalized, false);
  assert.equal(noApproval.decisionCode, 'PAUSE');
  assert.equal(noApproval.reason, 'IRREVERSIBLE_APPROVAL');
  assert.equal((await sdk.operator.cancelAttempt('pawel', 'att-no-appr', 'no approval')).decision.code, 'ALLOW');
  assert.equal((await sdk.operator.resume('pawel', 'finance')).decision.code, 'ALLOW');

  // 4. An unsigned approval (console without a key) is rejected under the default policy.
  const unsigned = new EmbeddedToolSdk(runtime, adapter);
  const resUnsigned = await unsigned.executeToolCall(irreversibleCall('att-unsigned'), { approvalId: 'appr-unsigned', humanId: 'pawel', ttlMs: 60_000 });
  assert.equal(resUnsigned.finalized, false);
  assert.equal(resUnsigned.reason, 'INVALID_APPROVAL_SIGNATURE');
  assert.equal((await sdk.operator.cancelAttempt('pawel', 'att-unsigned', 'unsigned approval')).decision.code, 'ALLOW');
  await sdk.operator.resume('pawel', 'finance');

  // 5. An approval signed with the operator key passes.
  const resSigned = await sdk.executeToolCall(irreversibleCall('att-signed'), { approvalId: 'appr-signed', humanId: 'pawel', ttlMs: 60_000 });
  assert.equal(resSigned.finalized, true);
  assert.equal(resSigned.state.spentApprovals.includes('appr-signed'), true);
});

test('witness document: an operation of an agent reaches the witness with the value, the effect and the normal form of its object', () => {
  const tool = { reversibility: 'COMPENSABLE' as const, supportsCas: true };
  const rawOps = [
    { objectId: 'orders/./o1', field: 'qty', value: { n: 2 }, effect: { key: 'pay-7', payload: { amount: 7 }, inversePayload: { refund: 7 } } },
    { objectId: 'orders/o2', field: 'qty', value: 0 },
  ];
  const checked = checkAgentOps({ baseDir: process.cwd(), scopes: [], pins: [] }, 'orders', rawOps);
  assert.ok(checked.ok, JSON.stringify(checked));
  assert.deepEqual(checked.objectIds, ['orders/o1', 'orders/o2']);
  const ops = toStateOps(rawOps, checked.objectIds, 'order', 'pay', tool, (objectId) => (objectId === 'orders/o2' ? { rev: 4, value: 9 } : undefined));
  assert.deepEqual(ops, [
    {
      opIndex: 0, objectId: 'orders/o1', classId: 'order', field: 'qty', expectedBeforeRev: 0, beforeValue: null, afterValue: { n: 2 }, reversibility: 'COMPENSABLE',
      externalEffect: { effectKey: 'pay-7', recipientId: 'pay', supportsCas: true, actionPayload: { amount: 7 }, inversePayload: { refund: 7 } },
    },
    { opIndex: 1, objectId: 'orders/o2', classId: 'order', field: 'qty', expectedBeforeRev: 4, beforeValue: 9, afterValue: 0, reversibility: 'COMPENSABLE' },
  ]);
  const document = witnessInput({
    verifyId: 'v', attemptId: 'a', stage: 'L0', binding: { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' },
    scopeId: 'orders', classId: 'order', toolId: 'pay', ops, budgetCpuMs: 9, requireNearMiss: false,
  }, 5) as { budgetCpuMs: number; ops: Record<string, unknown>[] };
  assert.equal(document.budgetCpuMs, 5);
  assert.deepEqual([document.ops[0]?.value, document.ops[0]?.effect], [{ n: 2 }, { key: 'pay-7', payload: { amount: 7 }, inversePayload: { refund: 7 } }]);
  // A value of zero is a value: the document has it under both names, and an operation without an effect has no `effect`.
  assert.deepEqual([document.ops[1]?.value, document.ops[1]?.afterValue, 'effect' in (document.ops[1] as object)], [0, 0, false]);

  // The same check refuses what the gate refuses, before any operation is built.
  assert.deepEqual(checkAgentOps({ baseDir: process.cwd(), scopes: [], pins: [] }, 'orders', [{ objectId: 'o1', field: 'qty' }]), { ok: false, reason: 'SCHEMA_OPS_INVALID' });
  assert.deepEqual(checkAgentOps({ baseDir: process.cwd(), scopes: [], pins: [] }, 'orders', 'no list'), { ok: false, reason: 'SCHEMA_OPS_INVALID' });
});
