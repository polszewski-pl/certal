// The outbox sends the effects of one batch in the order of its operations and stops after a failure.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { EmbeddedToolSdk, InMemoryReferenceAdapter } from '../adapters/index.ts';
import { CertalRuntime, InMemoryStore, OutboxWorker, SQLiteStore } from '../runtime/index.ts';
import type { DeliveryAdapterOutcome, OutboxPreflightCheck, OutboxRecord, OutboxWorkerOptions, UnifiedStore } from '../runtime/index.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-order-'));
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

type Script = (record: OutboxRecord) => DeliveryAdapterOutcome | Promise<DeliveryAdapterOutcome>;
const applied: Script = () => ({ status: 'APPLIED' });
const OPERATOR = { origin: { kind: 'Human', actorId: 'operator' }, roles: ['operator'], authMethod: 'session' } as const;
const OUTBOX = { origin: { kind: 'System', actorId: 'outbox' }, roles: ['system'], authMethod: 'internal' } as const;
let databases = 0;

interface Setup { readonly deliver?: Script; readonly reconcile?: Script; readonly preflight?: OutboxPreflightCheck; readonly supportsCas?: boolean; readonly timing?: OutboxWorkerOptions }

function setup(store: UnifiedStore, script: Setup = {}) {
  let now = 100_000;
  const calls: string[] = [];
  const runtime = new CertalRuntime({
    store, clock: () => now, policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false, maxReconcileAttempts: 2 },
  });
  const sdk = new EmbeddedToolSdk(runtime, new InMemoryReferenceAdapter());
  // The batches are only committed here. The worker below sends them.
  sdk.outbox.processOnce = async () => 0;
  const via = (phase: string, act: Script) => async (record: OutboxRecord) => {
    calls.push(`${phase} ${record.effectKey}`);
    return act(record);
  };
  const worker = new OutboxWorker(store, {
    deliver: via('deliver', script.deliver ?? applied), reconcile: via('reconcile', script.reconcile ?? applied), compensate: via('compensate', applied),
  }, runtime, { ...script.timing, ...(script.preflight ? { preflightCheck: script.preflight } : {}) });
  const commit = async (batch: string, names: string[], attemptId = batch) => {
    const result = await sdk.executeToolCall({
      opId: batch, attemptId, taskId: batch, toolId: 'save', domainObjectId: batch, executorId: 'agent', scopeId: batch, classId: 'item',
      rawInputs: {}, confidence: 'exact',
      ops: names.map((name, opIndex) => ({
        opIndex, objectId: name, classId: 'item', field: 'value', expectedBeforeRev: 0, beforeValue: null, afterValue: 1, reversibility: 'COMPENSABLE' as const,
        externalEffect: { effectKey: `${batch}/${name}`, recipientId: 'save', supportsCas: script.supportsCas ?? true, actionPayload: { name }, inversePayload: { undo: name } },
      })),
    });
    assert.equal(result.finalized, true, result.reason);
  };
  const statuses = (batch: string) => Object.fromEntries(runtime.getState().effects.filter((e) => e.batchId === batch).map((e) => [e.effectKey.slice(batch.length + 1), e.status]));
  const reasons = () => store.readLogFrom(0).map((row) => row.entry.decision.reason);
  /** Moves the clock to the next due record and runs rounds until nothing is ready. */
  const settle = async () => {
    for (let round = 0; await worker.processOnce(); round += 1) assert.ok(round < 50, 'the outbox does not settle');
  };
  const advance = async () => {
    const due = store.nextActionAt?.();
    assert.ok(due != null && due > now, `the next action is due at ${due}, now is ${now}`);
    now = due;
    await settle();
  };
  return { calls, runtime, worker, commit, statuses, reasons, settle, advance, now: () => now, pass: (ms: number) => { now += ms; } };
}

const stores: Record<string, () => UnifiedStore> = {
  'memory store': () => new InMemoryStore(),
  'SQLite store': () => {
    databases += 1;
    return new SQLiteStore(path.join(home, `${databases}.sqlite`));
  },
};

for (const [name, open] of Object.entries(stores)) {
  test(`${name}: effects leave in the order of the operations, the oldest batch first`, async () => {
    const store = open();
    try {
      const s = setup(store);
      const batches = Array.from({ length: 12 }, (_, index) => `batch-${index}`);
      for (const batch of batches) await s.commit(batch, ['c', 'a', 'b']);
      assert.equal(await s.worker.processOnce(), 36);
      assert.deepEqual(s.calls, batches.flatMap((batch) => ['c', 'a', 'b'].map((effect) => `deliver ${batch}/${effect}`)));
    } finally { store.close(); }
  });

  test(`${name}: after a refusal nothing more of the batch is sent, and other batches go on`, async () => {
    const store = open();
    try {
      const s = setup(store, { deliver: (record) => record.effectKey.endsWith('/refused') ? { status: 'REFUSED' } : { status: 'APPLIED' } });
      const batches = Array.from({ length: 8 }, (_, index) => `batch-${index}`);
      for (const batch of batches) await s.commit(batch, ['first', 'refused', 'third', 'fourth']);
      await s.commit('other', ['only']);
      await s.settle();
      for (const batch of batches) {
        assert.deepEqual(s.calls.filter((call) => call.includes(`${batch}/`)), [`deliver ${batch}/first`, `deliver ${batch}/refused`, `compensate ${batch}/first/comp`]);
        assert.deepEqual(s.statuses(batch), { first: 'APPLIED', refused: 'DELIVERY_FAILED', third: 'ABORTED_EXPIRED', fourth: 'ABORTED_EXPIRED', 'first/comp': 'COMPENSATED' });
      }
      assert.deepEqual(s.statuses('other'), { only: 'APPLIED' });
      assert.equal(s.reasons().filter((reason) => reason === 'EARLIER_EFFECT_NOT_APPLIED').length, 16);
      assert.equal(store.nextActionAt?.(), null);
    } finally { store.close(); }
  });

  for (const [answer, sent, last] of [['APPLIED', true, 'APPLIED'], ['REFUSED', false, 'ABORTED_EXPIRED']] as const) {
    test(`${name}: an effect waits while the one before it is unknown, and a lookup that says ${answer} decides`, async () => {
      const store = open();
      try {
        let lookups = 0;
        const s = setup(store, {
          deliver: (record) => record.effectKey.endsWith('/slow') ? { status: 'UNKNOWN' } : { status: 'APPLIED' },
          reconcile: () => { lookups += 1; return lookups < 2 ? { status: 'UNKNOWN' } : { status: answer }; },
        });
        await s.commit('batch', ['slow', 'next', 'last']);
        await s.commit('other', ['only']);
        await s.settle();
        assert.deepEqual(s.calls, ['deliver batch/slow', 'deliver other/only']);
        assert.equal(await s.worker.processOnce(), 0);
        const before = store.readLogFrom(0).length;
        await s.advance();
        // Two effects waited in this round too, and only the lookup is in the log.
        assert.deepEqual(store.readLogFrom(0).slice(before).map((row) => row.entry.opId.split(':')[1]), ['unknown']);
        assert.deepEqual(s.statuses('batch'), { slow: 'UNKNOWN', next: 'INTENT', last: 'INTENT' });
        await s.advance();
        assert.deepEqual(s.statuses('batch'), { slow: answer === 'APPLIED' ? 'APPLIED' : 'DELIVERY_FAILED', next: last, last });
        assert.deepEqual(s.calls.slice(2), ['reconcile batch/slow', 'reconcile batch/slow', ...(sent ? ['deliver batch/next', 'deliver batch/last'] : [])]);
        assert.equal(store.nextActionAt?.(), null);
      } finally { store.close(); }
    });
  }

  test(`${name}: an outcome that stays unknown ends the rest of the batch`, async () => {
    const store = open();
    try {
      // A waiting effect must not sleep past the last lookup: the host stops its timer in a halted task.
      const s = setup(store, { deliver: () => ({ status: 'UNKNOWN' }), reconcile: () => ({ status: 'UNKNOWN' }), timing: { baseBackoffMs: 1000, maxBackoffMs: 10 } });
      await s.commit('batch', ['slow', 'next']);
      await s.settle();
      await s.advance();
      await s.advance();
      assert.deepEqual(s.statuses('batch'), { slow: 'RECONCILE_EXHAUSTED', next: 'ABORTED_EXPIRED' });
      assert.deepEqual(s.calls, ['deliver batch/slow', 'reconcile batch/slow', 'reconcile batch/slow']);
      assert.equal(s.runtime.getState().taskStatus, 'HALTED');
      assert.ok(s.reasons().includes('EARLIER_EFFECT_NOT_APPLIED'));
      assert.equal(store.nextActionAt?.(), null);
    } finally { store.close(); }
  });

  test(`${name}: a slow round does not separate a waiting effect from the last lookup`, async () => {
    const store = open();
    try {
      const s = setup(store, { deliver: () => ({ status: 'UNKNOWN' }), reconcile: () => ({ status: 'UNKNOWN' }), timing: { baseBackoffMs: 1000, maxBackoffMs: 10 } });
      await s.commit('batch', ['slow', 'next']);
      const dispatch = s.runtime.dispatch.bind(s.runtime);
      s.runtime.dispatch = async (...args) => {
        const result = await dispatch(...args);
        s.pass(20);
        return result;
      };
      // The host starts no later round once the task is halted.
      for (let round = 0; round < 10 && s.runtime.getState().taskStatus === 'ACTIVE'; round += 1) await s.worker.processOnce();
      assert.deepEqual(s.statuses('batch'), { slow: 'RECONCILE_EXHAUSTED', next: 'ABORTED_EXPIRED' });
    } finally { store.close(); }
  });

  test(`${name}: an effect that is stopped before it is sent stops the effects after it`, async () => {
    const store = open();
    try {
      const s = setup(store, { preflight: (record) => record.effectKey.endsWith('/bad') ? { ok: false, reason: 'LIMIT' } : { ok: true } });
      for (let index = 0; index < 8; index += 1) await s.commit(`batch-${index}`, ['bad', 'next']);
      await s.settle();
      assert.deepEqual(s.calls, []);
      assert.deepEqual(s.statuses('batch-7'), { bad: 'ABORTED_EXPIRED', next: 'ABORTED_EXPIRED' });
      assert.equal(s.reasons().filter((reason) => reason === 'EARLIER_EFFECT_NOT_APPLIED').length, 8);
    } finally { store.close(); }
  });

  test(`${name}: a refusal that an earlier release recorded out of order stops the effects before it too`, async () => {
    const store = open();
    try {
      const s = setup(store);
      await s.commit('batch', ['one', 'two', 'three']);
      const effectId = s.runtime.getState().effects[2]?.effectId as string;
      assert.ok(store.transitionToInFlight(effectId, s.now()));
      for (const outcome of ['IN_FLIGHT', 'REFUSED'] as const) {
        await s.runtime.dispatch({
          opId: `old-${outcome}`, nowMs: s.now(), auth: OUTBOX,
          event: { kind: 'EffectTransition', effectId, outcome },
        });
      }
      assert.deepEqual(s.statuses('batch'), { one: 'INTENT', two: 'INTENT', three: 'DELIVERY_FAILED' });
      await s.settle();
      assert.deepEqual(s.calls, []);
      assert.deepEqual(s.statuses('batch'), { one: 'ABORTED_EXPIRED', two: 'ABORTED_EXPIRED', three: 'DELIVERY_FAILED' });
    } finally { store.close(); }
  });

  test(`${name}: an event during the preflight does not strand the effect or the rest of its batch`, async () => {
    const store = open();
    try {
      let others = 0;
      const s = setup(store, {
        preflight: async (record) => {
          if (!record.effectKey.startsWith('batch')) return { ok: true };
          others += 1;
          s.pass(5);
          await s.commit(`other-${others}`, ['only']);
          return record.effectKey.endsWith('/bad') ? { ok: false, reason: 'LIMIT' } : { ok: true };
        },
      });
      await s.commit('batch', ['good', 'bad', 'next']);
      await s.settle();
      assert.deepEqual(s.statuses('batch'), { good: 'APPLIED', bad: 'ABORTED_EXPIRED', next: 'ABORTED_EXPIRED' });
      assert.equal(others, 2);
    } finally { store.close(); }
  });

  for (const [title, event, status] of [
    ['a human edit in its scope', { kind: 'HumanEdit', scopeId: 'batch', classId: 'item', objectId: 'mine', field: 'value', value: 1 }, 'ABORTED_EXPIRED'],
    ['a halt', { kind: 'HumanHalt', scopeId: 'batch', reason: 'stop' }, 'INTENT'],
  ] as const) {
    test(`${name}: ${title} during the preflight keeps the effect back`, async () => {
      const store = open();
      try {
        const s = setup(store, {
          preflight: async () => {
            s.pass(5);
            const { decision } = await s.runtime.submit('human', OPERATOR, event);
            assert.notEqual(decision.code, 'REJECT', decision.reason);
            return { ok: true };
          },
        });
        await s.commit('batch', ['one', 'two']);
        await s.settle();
        assert.deepEqual(s.calls, []);
        assert.deepEqual(s.statuses('batch'), { one: status, two: status });
      } finally { store.close(); }
    });
  }

  test(`${name}: a halt between two effects keeps the second one back, without a preflight`, async () => {
    const store = open();
    try {
      const s = setup(store, {
        deliver: async () => {
          await s.runtime.submit('human', OPERATOR, { kind: 'HumanHalt', scopeId: 'batch', reason: 'stop' });
          return { status: 'APPLIED' };
        },
      });
      await s.commit('batch', ['one', 'two']);
      await s.settle();
      assert.deepEqual(s.calls, ['deliver batch/one']);
      assert.deepEqual(s.statuses('batch'), { one: 'APPLIED', two: 'INTENT' });
      await s.runtime.submit('reset', OPERATOR, { kind: 'HumanReset', scopeId: 'batch', reason: 'go on' });
      await s.settle();
      assert.deepEqual(s.calls, ['deliver batch/one', 'deliver batch/two']);
    } finally { store.close(); }
  });

  test(`${name}: a stop that 0.6.4 failed to record is recorded after the upgrade`, async () => {
    const store = open();
    try {
      const s = setup(store, { preflight: () => ({ ok: false, reason: 'LIMIT' }) });
      await s.commit('batch', ['one', 'two']);
      const effectId = s.runtime.getState().effects[0]?.effectId as string;
      const { decision } = await s.runtime.dispatch({
        opId: `outbox:preflight_abort:${effectId}:Deliver:0`, nowMs: s.now() - 1, auth: OUTBOX,
        event: { kind: 'EffectTransition', effectId, outcome: 'EXPIRED_BEFORE_SEND', reason: 'PREFLIGHT_REJECTED:LIMIT' },
      });
      assert.equal(decision.reason, 'CLOCK_REGRESSION');
      await s.settle();
      assert.deepEqual(s.statuses('batch'), { one: 'ABORTED_EXPIRED', two: 'ABORTED_EXPIRED' });
    } finally { store.close(); }
  });

  test(`${name}: a failed batch does not stop a later one with the same attempt id`, async () => {
    const store = open();
    try {
      const s = setup(store, { deliver: (record) => ({ status: record.effectKey === 'old/a' ? 'REFUSED' : 'APPLIED' }) });
      await s.commit('old', ['a', 'b'], 'attempt');
      await s.settle();
      await s.commit('new', ['c', 'd'], 'attempt');
      await s.settle();
      assert.deepEqual(s.calls, ['deliver old/a', 'deliver new/c', 'deliver new/d']);
    } finally { store.close(); }
  });

  test(`${name}: compensations start with the latest effect`, async () => {
    const store = open();
    try {
      const s = setup(store, { deliver: (record) => ({ status: record.effectKey.endsWith('/refused') ? 'REFUSED' : 'APPLIED' }) });
      await s.commit('batch', ['a', 'b', 'c', 'refused']);
      await s.settle();
      assert.deepEqual(s.calls.slice(4), ['compensate batch/c/comp', 'compensate batch/b/comp', 'compensate batch/a/comp']);
    } finally { store.close(); }
  });

  test(`${name}: two rounds at once send each effect once and in order`, async () => {
    const store = open();
    try {
      const { promise: started, resolve: start } = Promise.withResolvers<void>();
      const { promise: answered, resolve: answer } = Promise.withResolvers<void>();
      let sent = 0;
      // Only the first delivery waits. A second one must fail the test and not block it.
      const s = setup(store, { deliver: async () => { sent += 1; if (sent === 1) { start(); await answered; } return { status: 'APPLIED' }; } });
      await s.commit('batch', ['one', 'two']);
      const round = s.worker.processOnce();
      await started;
      assert.equal(await s.worker.processOnce(), 0);
      assert.ok((store.nextActionAt?.() ?? 0) > s.now(), 'the host may sleep while the first delivery runs');
      answer();
      await round;
      while (store.nextActionAt?.() != null) await s.advance();
      assert.deepEqual(s.calls, ['deliver batch/one', 'deliver batch/two']);
      assert.deepEqual(s.statuses('batch'), { one: 'APPLIED', two: 'APPLIED' });
    } finally { store.close(); }
  });

  test(`${name}: a refusal after an effect that cannot be reversed goes to the operator and stops the rest`, async () => {
    const store = open();
    try {
      const s = setup(store, { supportsCas: false, deliver: (record) => ({ status: record.effectKey.endsWith('/refused') ? 'REFUSED' : 'APPLIED' }) });
      await s.commit('batch', ['first', 'refused', 'third']);
      await s.settle();
      assert.deepEqual(s.calls, ['deliver batch/first', 'deliver batch/refused']);
      assert.deepEqual(s.statuses('batch'), { first: 'MANUAL_COMPENSATION_REQUIRED', refused: 'DELIVERY_FAILED', third: 'ABORTED_EXPIRED' });
      assert.equal(s.runtime.getState().taskStatus, 'PAUSED');
    } finally { store.close(); }
  });
}

test('a human event that overtakes the outbox in the queue does not strand an effect', async () => {
  let now = 100_000;
  const runtime = new CertalRuntime({ store: new InMemoryStore(), clock: () => now, policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false } });
  const dispatch = runtime.dispatch.bind(runtime);
  const overtaken: string[] = [];
  runtime.dispatch = (envelope, serverTime) => {
    const result = dispatch(envelope, serverTime);
    if (envelope.event.kind === 'EffectTransition') {
      now += 5;
      overtaken.push(envelope.event.outcome);
      void runtime.submit(`human-${overtaken.length}`, OPERATOR, { kind: 'HumanEdit', scopeId: 'elsewhere', classId: 'item', objectId: `o-${overtaken.length}`, field: 'value', value: 1 });
    }
    return result;
  };
  await new EmbeddedToolSdk(runtime, new InMemoryReferenceAdapter()).executeToolCall({
    opId: 'raced', attemptId: 'raced', taskId: 'raced', toolId: 'save', domainObjectId: 'raced', executorId: 'agent', scopeId: 'raced', classId: 'item', rawInputs: {}, confidence: 'exact',
    ops: ['one', 'two'].map((name, opIndex) => ({
      opIndex, objectId: name, classId: 'item', field: 'value', expectedBeforeRev: 0, beforeValue: null, afterValue: 1, reversibility: 'COMPENSABLE' as const,
      externalEffect: { effectKey: `raced/${name}`, recipientId: 'save', supportsCas: true, actionPayload: {}, inversePayload: {} },
    })),
  });
  assert.deepEqual(runtime.getState().effects.map((effect) => effect.status), ['APPLIED', 'APPLIED']);
  assert.deepEqual(overtaken, ['IN_FLIGHT', 'APPLIED', 'IN_FLIGHT', 'APPLIED']);
});

test('the SDK finishes a batch in which every effect needs a lookup', async () => {
  const runtime = new CertalRuntime({ store: new InMemoryStore(), clock: Date.now, policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false } });
  const adapter = new InMemoryReferenceAdapter();
  adapter.setRecipientBehavior('save', { dropResponseTimes: 12 });
  const result = await new EmbeddedToolSdk(runtime, adapter).executeToolCall({
    opId: 'long', attemptId: 'long', taskId: 'long', toolId: 'save', domainObjectId: 'long', executorId: 'agent', scopeId: 'long', classId: 'item',
    rawInputs: {}, confidence: 'exact',
    ops: Array.from({ length: 12 }, (_, opIndex) => ({
      opIndex, objectId: `item-${opIndex}`, classId: 'item', field: 'value', expectedBeforeRev: 0, beforeValue: null, afterValue: 1, reversibility: 'COMPENSABLE' as const,
      externalEffect: { effectKey: `long/${opIndex}`, recipientId: 'save', supportsCas: true, actionPayload: {}, inversePayload: {} },
    })),
  });
  assert.equal(result.finalized, true, result.reason);
  assert.deepEqual(runtime.getState().effects.map((effect) => effect.status), Array(12).fill('APPLIED'));
});

test('SQLite: a crash during the first delivery keeps the second one back until a lookup answers', async () => {
  const file = path.join(home, 'crash.sqlite');
  const first = new SQLiteStore(file);
  try {
    const { promise: started, resolve: start } = Promise.withResolvers<void>();
    const before = setup(first, { deliver: () => { start(); return new Promise(() => {}); } });
    await before.commit('batch', ['one', 'two']);
    void before.worker.processOnce();
    await started;
    assert.deepEqual(before.calls, ['deliver batch/one']);
  } finally { first.close(); }

  const second = new SQLiteStore(file);
  try {
    let lookups = 0;
    const s = setup(second, { reconcile: () => { lookups += 1; return { status: lookups < 2 ? 'UNKNOWN' : 'APPLIED' }; } });
    assert.equal(await s.worker.recoverInFlight(), 1);
    await s.settle();
    assert.deepEqual(s.calls, ['reconcile batch/one']);
    await s.advance();
    assert.deepEqual(s.calls, ['reconcile batch/one', 'reconcile batch/one', 'deliver batch/two']);
    assert.deepEqual(s.statuses('batch'), { one: 'APPLIED', two: 'APPLIED' });
  } finally { second.close(); }
});
