import assert from 'node:assert/strict';
import test from 'node:test';
import {
  computeScopeHash,
  createInitialState,
  deepFreeze,
  hashCanonical,
  step,
} from '../kernel/index.ts';
import type { AuthContext, EventEnvelope, KernelState, StateOp } from '../kernel/index.ts';

const HUMAN_AUTH: AuthContext = {
  origin: { kind: 'Human', actorId: 'pawel' },
  roles: ['operator'],
  authMethod: 'session',
};

const SYS_AUTH: AuthContext = {
  origin: { kind: 'System', actorId: 'oracle' },
  roles: ['witness'],
  authMethod: 'internal',
};

function agent(id: string, attemptId: string): AuthContext {
  return {
    origin: { kind: 'Agent', actorId: id, taskId: 't1', attemptId },
    roles: ['executor'],
    authMethod: 'sdk',
  };
}

function makeOp(
  objectId: string,
  field: string,
  afterValue: unknown,
  classId = 'style',
  rev: 'REVERSIBLE' | 'COMPENSABLE' = 'REVERSIBLE',
): StateOp {
  return {
    opIndex: 0,
    objectId,
    classId,
    field,
    expectedBeforeRev: 0,
    beforeValue: null,
    afterValue,
    reversibility: rev,
    ...(rev === 'COMPENSABLE'
      ? {
          externalEffect: {
            effectKey: `ext:${objectId}`,
            recipientId: 'erp',
            supportsCas: true,
            actionPayload: { set: afterValue },
            inversePayload: { revert: true },
          },
        }
      : {}),
  };
}

function semanticProjection(st: KernelState, effectId: string, nowMs: number): string {
  const eff = st.effects.find((e) => e.effectId === effectId)!;
  return hashCanonical('bfs_semantic_proj', 1, {
    taskStatus: st.taskStatus,
    effStatus: eff.status,
    reconcileCount: eff.reconcileCount,
    slots: st.slots,
    leaseExpired: nowMs >= 600,
    pinsCount: st.pins.length,
  });
}

test('none of the 6 interleavings of [WitnessVerdict, HumanEdit, FinalizeBatch] closes a stale state', () => {
  const perms: Array<Array<'W' | 'H' | 'F'>> = [
    ['W', 'H', 'F'],
    ['W', 'F', 'H'],
    ['H', 'W', 'F'],
    ['H', 'F', 'W'],
    ['F', 'W', 'H'],
    ['F', 'H', 'W'],
  ];

  for (const order of perms) {
    let state = createInitialState({ requiredWitnessStages: ['L0'], enforceAutonomyLadder: false });
    const scopeHash = computeScopeHash(state, 's1', 'style');
    const auth = agent('exec-1', 'att-1');
    let now = 100;
    const tick = (): number => {
      now += 10;
      return now;
    };

    state = step(state, {
      opId: 'l', nowMs: tick(), auth,
      event: { kind: 'AcquireLease', leaseId: 'l1', scopeId: 's1', classId: 'style', attemptId: 'att-1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
    }).state;
    const leaseEpoch = state.leases[0]!.leaseEpoch;
    state = step(state, {
      opId: 'o', nowMs: tick(), auth,
      event: { kind: 'OpenAttempt', attemptId: 'att-1', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash },
    }).state;
    const sub = step(state, {
      opId: 's', nowMs: tick(), auth,
      event: {
        kind: 'SubmitBatch', attemptId: 'att-1', executorId: 'exec-1', leaseId: 'l1', leaseEpoch,
        expectedScopeHash: scopeHash, ops: [makeOp('card', 'bg', 'gray')],
        snapshot: { schemaVersion: 1, dataRef: 'm', hash: hashCanonical('s', 1, 1), capturedAtMs: 100, confidence: 'exact' },
      },
    });
    state = sub.state;
    const verify = sub.intents[0]!;
    assert.equal(verify.kind, 'Verify');

    for (const action of order) {
      deepFreeze(state);
      now += 10;
      if (action === 'W') {
        state = step(state, {
          opId: `w-${order.join('')}`, nowMs: now, auth: SYS_AUTH,
          event: {
            kind: 'WitnessVerdict', attemptId: 'att-1', verifyId: verify.verifyId, stage: 'L0',
            epoch: 0, scopeHash: verify.binding.scopeHash, inputSnapshotHash: verify.binding.inputSnapshotHash,
            verdict: 'PASS', cpuMs: 2, nearMissPassed: true,
          },
        }).state;
      } else if (action === 'H') {
        state = step(state, {
          opId: `h-${order.join('')}`, nowMs: now, auth: HUMAN_AUTH,
          event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'card', field: 'bg', value: 'gold' },
        }).state;
      } else {
        state = step(state, {
          opId: `f-${order.join('')}`, nowMs: now, auth,
          event: { kind: 'FinalizeBatch', attemptId: 'att-1' },
        }).state;
      }
    }

    const slot = state.slots['s1\0style\0card\0bg'];
    assert.equal(slot?.value, 'gold');
    assert.equal(slot?.owner.kind, 'Human');
    if (order.join('') !== 'WFH') {
      assert.equal(state.batches.length, 0);
    }
  }
});

test('parallel batches on disjoint (scopeId, classId) pairs, and atomic base checks for a batch', () => {
  let state = createInitialState({ requiredWitnessStages: ['L0'], enforceAutonomyLadder: false });
  const shStyle = computeScopeHash(state, 's1', 'style');
  const shText = computeScopeHash(state, 's1', 'text');

  const rL1 = step(state, {
    opId: 'l1', nowMs: 100, auth: agent('e1', 'a1'),
    event: { kind: 'AcquireLease', leaseId: 'l1', scopeId: 's1', classId: 'style', attemptId: 'a1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  });
  assert.equal(rL1.decision.code, 'ALLOW');
  state = rL1.state;

  const rL2 = step(state, {
    opId: 'l2', nowMs: 105, auth: agent('e2', 'a2'),
    event: { kind: 'AcquireLease', leaseId: 'l2', scopeId: 's1', classId: 'text', attemptId: 'a2', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  });
  assert.equal(rL2.decision.code, 'ALLOW');
  state = rL2.state;

  const rWild = step(state, {
    opId: 'lw', nowMs: 110, auth: agent('e3', 'a3'),
    event: { kind: 'AcquireLease', leaseId: 'lw', scopeId: 's1', classId: '*', attemptId: 'a3', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  });
  assert.equal(rWild.decision.reason, 'LEASE_CONFLICT');
  state = rWild.state;

  state = step(state, {
    opId: 'o1', nowMs: 120, auth: agent('e1', 'a1'),
    event: { kind: 'OpenAttempt', attemptId: 'a1', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'e1', scopeId: 's1', classId: 'style', expectedScopeHash: shStyle },
  }).state;
  state = step(state, {
    opId: 'o2', nowMs: 125, auth: agent('e2', 'a2'),
    event: { kind: 'OpenAttempt', attemptId: 'a2', taskId: 't1', toolId: 'sdk', clusterId: 'c2', executorId: 'e2', scopeId: 's1', classId: 'text', expectedScopeHash: shText },
  }).state;

  const snap = { schemaVersion: 1, dataRef: 'm', hash: hashCanonical('s', 1, 1), capturedAtMs: 100, confidence: 'exact' as const };
  const s1 = step(state, {
    opId: 'sub1', nowMs: 130, auth: agent('e1', 'a1'),
    event: { kind: 'SubmitBatch', attemptId: 'a1', executorId: 'e1', leaseId: 'l1', leaseEpoch: 1, expectedScopeHash: shStyle, ops: [makeOp('box', 'color', 'navy', 'style')], snapshot: snap },
  });
  state = s1.state;
  const s2 = step(state, {
    opId: 'sub2', nowMs: 135, auth: agent('e2', 'a2'),
    event: { kind: 'SubmitBatch', attemptId: 'a2', executorId: 'e2', leaseId: 'l2', leaseEpoch: 2, expectedScopeHash: shText, ops: [makeOp('box', 'label', 'Zapisz', 'text')], snapshot: snap },
  });
  state = s2.state;

  const v1 = s1.intents[0]!;
  const v2 = s2.intents[0]!;
  assert.equal(v1.kind, 'Verify');
  assert.equal(v2.kind, 'Verify');

  state = step(state, {
    opId: 'w1', nowMs: 140, auth: SYS_AUTH,
    event: { kind: 'WitnessVerdict', attemptId: 'a1', verifyId: v1.verifyId, stage: 'L0', epoch: 0, scopeHash: shStyle, inputSnapshotHash: snap.hash, verdict: 'PASS', cpuMs: 2, nearMissPassed: true },
  }).state;
  state = step(state, {
    opId: 'w2', nowMs: 145, auth: SYS_AUTH,
    event: { kind: 'WitnessVerdict', attemptId: 'a2', verifyId: v2.verifyId, stage: 'L0', epoch: 0, scopeHash: shText, inputSnapshotHash: snap.hash, verdict: 'PASS', cpuMs: 2, nearMissPassed: true },
  }).state;

  const f1 = step(state, { opId: 'f1', nowMs: 150, auth: agent('e1', 'a1'), event: { kind: 'FinalizeBatch', attemptId: 'a1' } });
  assert.equal(f1.decision.code, 'ALLOW');
  const f2 = step(f1.state, { opId: 'f2', nowMs: 155, auth: agent('e2', 'a2'), event: { kind: 'FinalizeBatch', attemptId: 'a2' } });
  assert.equal(f2.decision.code, 'ALLOW');
  assert.equal(f2.state.batches.length, 2);
});

test('BFS explorer with semantic symmetry reduction: no deadlock in UNKNOWN and correct lease fencing', () => {
  const root = createInitialState({ requiredWitnessStages: ['L0'], maxReconcileAttempts: 2, enforceAutonomyLadder: false });
  const sh = computeScopeHash(root, 's1', 'style');
  const auth = agent('e1', 'a1');
  let s = step(root, {
    opId: 'l', nowMs: 100, auth,
    event: { kind: 'AcquireLease', leaseId: 'l1', scopeId: 's1', classId: 'style', attemptId: 'a1', ttlMs: 500, units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  s = step(s, {
    opId: 'o', nowMs: 110, auth,
    event: { kind: 'OpenAttempt', attemptId: 'a1', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'e1', scopeId: 's1', classId: 'style', expectedScopeHash: sh },
  }).state;
  const sub = step(s, {
    opId: 'sub', nowMs: 120, auth,
    event: {
      kind: 'SubmitBatch', attemptId: 'a1', executorId: 'e1', leaseId: 'l1', leaseEpoch: 1,
      expectedScopeHash: sh, ops: [makeOp('order', 'status', 'paid', 'style', 'COMPENSABLE')],
      snapshot: { schemaVersion: 1, dataRef: 'm', hash: hashCanonical('s', 1, 1), capturedAtMs: 100, confidence: 'exact' },
    },
  });
  const v = sub.intents[0]!;
  assert.equal(v.kind, 'Verify');
  s = step(sub.state, {
    opId: 'w', nowMs: 130, auth: SYS_AUTH,
    event: { kind: 'WitnessVerdict', attemptId: 'a1', verifyId: v.verifyId, stage: 'L0', epoch: 0, scopeHash: sh, inputSnapshotHash: v.binding.inputSnapshotHash, verdict: 'PASS', cpuMs: 2, nearMissPassed: true },
  }).state;
  const fin = step(s, { opId: 'fin', nowMs: 140, auth, event: { kind: 'FinalizeBatch', attemptId: 'a1' } });
  s = fin.state;
  const effectId = s.effects[0]!.effectId;

  interface BfsNode {
    state: KernelState;
    depth: number;
    seq: number;
  }

  const visited = new Set<string>();
  const queue: BfsNode[] = [{ state: s, depth: 0, seq: 1 }];
  let uniqueStates = 0;
  let mergedDuplicates = 0;
  let reachedApplied = 0;
  let reachedHaltedOrFailed = 0;
  let duplicateDeliverDetected = 0;

  while (queue.length > 0 && uniqueStates < 200) {
    const cur = queue.shift()!;
    const st = cur.state;
    const eff = st.effects.find((e) => e.effectId === effectId)!;
    const proj = semanticProjection(st, effectId, st.lastNowMs);
    if (visited.has(proj)) {
      mergedDuplicates += 1;
      continue;
    }
    visited.add(proj);
    uniqueStates += 1;

    if (eff.status === 'APPLIED') reachedApplied += 1;
    if (eff.status === 'DELIVERY_FAILED' || st.taskStatus === 'HALTED') reachedHaltedOrFailed += 1;

    if (cur.depth >= 6) continue;

    const candidates: Array<EventEnvelope['event']> = [
      { kind: 'EffectTransition', effectId, outcome: 'IN_FLIGHT' },
      { kind: 'EffectTransition', effectId, outcome: 'UNKNOWN' },
      { kind: 'EffectTransition', effectId, outcome: 'APPLIED' },
      { kind: 'EffectTransition', effectId, outcome: 'REFUSED', reason: 'no' },
      { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'order', field: 'note', value: 'human-fixed' },
      { kind: 'RenewLease', leaseId: 'l1', leaseEpoch: 1, ttlMs: 500 },
    ];

    for (let i = 0; i < candidates.length; i += 1) {
      const ev = candidates[i]!;
      const isHuman = ev.kind === 'HumanEdit';
      const nowMs = st.lastNowMs + 200;
      const res = step(st, {
        opId: `bfs:${cur.depth}:${cur.seq}:${i}`,
        nowMs,
        auth: isHuman ? HUMAN_AUTH : SYS_AUTH,
        event: ev,
      });

      if (eff.status === 'UNKNOWN' && res.intents.some((x) => x.kind === 'Deliver')) {
        duplicateDeliverDetected += 1;
      }
      if (ev.kind === 'RenewLease' && nowMs >= 600) {
        assert.ok(res.decision.code === 'REJECT' || res.decision.code === 'HALT');
        assert.equal(res.logEntry?.applied, false);
      }

      if (res.logEntry?.applied) {
        queue.push({ state: res.state, depth: cur.depth + 1, seq: cur.seq * 10 + i + 1 });
      }
    }
  }

  assert.equal(duplicateDeliverDetected, 0);
  assert.ok(mergedDuplicates > 0, 'the semantic projection should merge equivalent states');
  assert.ok(uniqueStates >= 8);
  assert.ok(reachedApplied > 0);
  assert.ok(reachedHaltedOrFailed > 0);
});
