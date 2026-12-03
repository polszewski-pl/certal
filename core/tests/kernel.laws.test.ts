import assert from 'node:assert/strict';
import { generateKeyPairSync } from 'node:crypto';
import test from 'node:test';
import {
  HASH_ALG,
  computeEffectPayloadHash,
  computeScopeHash,
  computeStateHash,
  computeToolAutonomy,
  createInitialState,
  createKeyringSignatureVerifier,
  deepFreeze,
  hashBinding,
  hashCanonical,
  jcs,
  markClusterViolation,
  pendingVerifyEpoch,
  recordClusterOutcome,
  signApprovalEd25519,
  signApprovalHmac,
  step,
} from '../kernel/index.ts';
import type {
  AuthContext,
  DeterministicHooks,
  EventEnvelope,
  InputSnapshot,
  KernelState,
  PinPolicy,
  StateOp,
  StepResult,
} from '../kernel/index.ts';
import { InMemoryStore, CertalRuntime, redactSecrets } from '../runtime/index.ts';

const HUMAN_AUTH: AuthContext = {
  origin: { kind: 'Human', actorId: 'pawel' },
  roles: ['operator'],
  authMethod: 'session',
};

const SYSTEM_AUTH: AuthContext = {
  origin: { kind: 'System', actorId: 'oracle' },
  roles: ['witness'],
  authMethod: 'internal',
};

function agentAuth(actorId: string, attemptId: string, taskId = 't1'): AuthContext {
  return {
    origin: { kind: 'Agent', actorId, taskId, attemptId },
    roles: ['executor'],
    authMethod: 'sdk',
  };
}

function frozenStep(
  state: KernelState,
  envelope: EventEnvelope,
  hooks?: DeterministicHooks,
): StepResult {
  deepFreeze(state);
  return step(state, envelope, hooks);
}

function makeSnapshot(raw: unknown, confidence: InputSnapshot['confidence'] = 'exact'): InputSnapshot {
  return {
    schemaVersion: 1,
    dataRef: 'mem://snap',
    hash: hashCanonical('snap', 1, raw),
    capturedAtMs: 1000,
    confidence,
  };
}

function makeOp(
  objectId: string,
  field: string,
  afterValue: unknown,
  opts?: Partial<StateOp>,
): StateOp {
  return {
    opIndex: opts?.opIndex ?? 0,
    objectId,
    classId: opts?.classId ?? 'style',
    field,
    expectedBeforeRev: opts?.expectedBeforeRev ?? 0,
    beforeValue: opts?.beforeValue ?? null,
    afterValue,
    reversibility: opts?.reversibility ?? 'REVERSIBLE',
    ...(opts?.parentObjectId !== undefined ? { parentObjectId: opts.parentObjectId } : {}),
    ...(opts?.externalEffect !== undefined ? { externalEffect: opts.externalEffect } : {}),
  };
}

function runAttemptThroughWitness(
  initialState: KernelState,
  opts: {
    attemptId: string;
    executorId?: string;
    scopeId?: string;
    classId?: string;
    clusterId?: string;
    ops: readonly StateOp[];
    snapshot: InputSnapshot;
    nowStart?: number;
    optimizationEnabled?: boolean;
  },
): { state: KernelState; nowMs: number } {
  let state = initialState;
  let now = opts.nowStart ?? 1000;
  const tick = (): number => {
    now += 10;
    return now;
  };
  const scopeId = opts.scopeId ?? 's1';
  const classId = opts.classId ?? 'style';
  const execId = opts.executorId ?? 'exec-1';
  const auth = agentAuth(execId, opts.attemptId);
  const scopeHash = computeScopeHash(state, scopeId, classId, now);

  let res = frozenStep(state, {
    opId: `${opts.attemptId}:lease`,
    nowMs: tick(),
    auth,
    event: {
      kind: 'AcquireLease',
      leaseId: `lease:${opts.attemptId}`,
      scopeId,
      classId,
      attemptId: opts.attemptId,
      units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 },
    },
  });
  assert.equal(res.decision.code, 'ALLOW');
  state = res.state;
  const leaseEpoch = state.leases.find((l) => l.leaseId === `lease:${opts.attemptId}`)!.leaseEpoch;

  res = frozenStep(state, {
    opId: `${opts.attemptId}:open`,
    nowMs: tick(),
    auth,
    event: {
      kind: 'OpenAttempt',
      attemptId: opts.attemptId,
      taskId: 't1',
      toolId: 'sdk',
      clusterId: opts.clusterId ?? 'c1',
      executorId: execId,
      scopeId,
      classId,
      expectedScopeHash: scopeHash,
    },
  });
  assert.equal(res.decision.code, 'ALLOW');
  state = res.state;

  res = frozenStep(state, {
    opId: `${opts.attemptId}:submit`,
    nowMs: tick(),
    auth,
    event: {
      kind: 'SubmitBatch',
      attemptId: opts.attemptId,
      executorId: execId,
      leaseId: `lease:${opts.attemptId}`,
      leaseEpoch,
      expectedScopeHash: scopeHash,
      ops: opts.ops,
      snapshot: opts.snapshot,
      ...(opts.optimizationEnabled ? { optimizationEnabled: true } : {}),
    },
  });
  assert.equal(res.decision.code, 'ALLOW');
  state = res.state;

  let intents = res.intents;
  while (intents.length > 0) {
    const verify = intents.find((i) => i.kind === 'Verify');
    if (!verify || verify.kind !== 'Verify') break;
    res = frozenStep(state, {
      opId: `${opts.attemptId}:w:${verify.stage}`,
      nowMs: tick(),
      auth: SYSTEM_AUTH,
      event: {
        kind: 'WitnessVerdict',
        attemptId: opts.attemptId,
        verifyId: verify.verifyId,
        stage: verify.stage,
        epoch: pendingVerifyEpoch(state, opts.attemptId) ?? state.epoch,
        scopeHash: verify.binding.scopeHash,
        inputSnapshotHash: verify.binding.inputSnapshotHash,
        verdict: 'PASS',
        cpuMs: 5,
        nearMissPassed: true,
        ...(opts.optimizationEnabled
          ? {
              optimization: {
                hardViolations: [],
                pinViolations: [],
                baselineViolations: ['v1'],
                afterViolations: [],
                costDeltaMicroUnits: -10,
              },
            }
          : {}),
      },
    });
    assert.ok(res.decision.code === 'ALLOW' || res.decision.code === 'PAUSE');
    state = res.state;
    intents = res.intents;
  }

  return { state, nowMs: now };
}

function createAutonomyBypassState(overrides?: Parameters<typeof createInitialState>[0]): KernelState {
  return createInitialState({ enforceAutonomyLadder: false, ...overrides });
}

test('JCS (RFC 8785) drops undefined, sorts keys, rejects floats and sets hashAlg', () => {
  const s1 = jcs({ b: 1, a: undefined, c: { y: 2, x: 'ok' } });
  const s2 = jcs({ c: { x: 'ok', y: 2 }, b: 1 });
  assert.equal(s1, s2);
  assert.equal(s1, '{"b":1,"c":{"x":"ok","y":2}}');
  assert.throws(() => jcs({ price: 12.34 }), /FLOAT_NOT_ALLOWED_IN_HASH/);
  assert.throws(() => hashCanonical('d', 1, { x: Number.NaN }), /FLOAT_NOT_ALLOWED_IN_HASH/);
  assert.equal(HASH_ALG, 'sha256-jcs-v1');
});

// A value shaped like an API key, assembled at run time so that secret scanners do not flag this file.
const API_KEY_CANARY = ['sk', '1234567890abcdef1234'].join('-');

test('shape validation runs before serverSeq, and redaction removes secrets without false positives', async () => {
  const s0 = createInitialState();
  const bad = frozenStep(s0, {
    opId: '',
    nowMs: 100,
    auth: HUMAN_AUTH,
    event: { kind: 'HumanHalt', scopeId: 's1', reason: 'test' },
  });
  assert.equal(bad.schemaRejected, true);
  assert.equal(bad.logEntry, null);
  assert.equal(bad.state.serverSeq, 0);

  const { sanitized, redactedCount } = redactSecrets({
    designTokens: { primary: '#fff' },
    tokenBudget: 1000,
    maxTokens: 2048,
    fencingToken: 7,
    apiKey: API_KEY_CANARY,
    accessToken: 'tok-secret-value',
    note: 'Bearer abc.def.ghi',
  });
  assert.equal(redactedCount, 3);
  assert.deepEqual(sanitized.designTokens, { primary: '#fff' });
  assert.equal(sanitized.tokenBudget, 1000);
  assert.equal(sanitized.maxTokens, 2048);
  assert.equal(sanitized.fencingToken, 7);
  assert.equal(sanitized.apiKey, '[REDACTED]');
  assert.equal(sanitized.accessToken, '[REDACTED]');
  assert.equal(sanitized.note, '[REDACTED]');

  const store = new InMemoryStore();
  const rt = new CertalRuntime({ store, clock: () => 500 });
  const res = await rt.submit('op-secret-1', HUMAN_AUTH, {
    kind: 'HumanEdit',
    scopeId: 's1',
    classId: 'style',
    objectId: 'btn',
    field: 'note',
    value: {
      designTokens: { gap: 8 },
      tokenBudget: 500,
      apiKey: API_KEY_CANARY,
      text: 'Bearer abc.def.ghi',
    },
  });
  assert.equal(res.decision.code, 'ALLOW');
  assert.equal(res.logEntry?.hashAlg, HASH_ALG);
  assert.ok(res.state.metrics.redactedSecretsTotal >= 2);
  const slot = res.state.slots['s1\0style\0btn\0note'];
  assert.deepEqual(slot?.value, {
    designTokens: { gap: 8 },
    tokenBudget: 500,
    apiKey: '[REDACTED]',
    text: '[REDACTED]',
  });
  const cp = rt.saveCheckpoint();
  assert.equal(cp.hashAlg, HASH_ALG);
});

test('opId deduplication: idempotent replay, and OP_ID_CONFLICT raises failStreak', () => {
  const s0 = createInitialState({ maxFailStreak: 2 });
  const env: EventEnvelope = {
    opId: 'op-dup',
    nowMs: 100,
    auth: HUMAN_AUTH,
    event: {
      kind: 'HumanEdit',
      scopeId: 's1',
      classId: 'style',
      objectId: 'card',
      field: 'color',
      value: 'blue',
    },
  };
  const r1 = frozenStep(s0, env);
  assert.equal(r1.decision.code, 'ALLOW');
  assert.equal(r1.state.serverSeq, 1);

  const r2 = frozenStep(r1.state, { ...env, nowMs: 110 });
  assert.equal(r2.idempotentReplay, true);
  assert.equal(r2.logEntry, null);
  assert.equal(r2.state.serverSeq, 1);
  assert.equal(r2.state, r1.state);

  const r3 = frozenStep(r2.state, {
    opId: 'op-dup',
    nowMs: 120,
    auth: HUMAN_AUTH,
    event: {
      kind: 'HumanEdit',
      scopeId: 's1',
      classId: 'style',
      objectId: 'card',
      field: 'color',
      value: 'red',
    },
  });
  assert.equal(r3.decision.code, 'REJECT');
  assert.equal(r3.decision.reason, 'OP_ID_CONFLICT');
  assert.equal(r3.logEntry?.applied, false);
  assert.equal(r3.state.serverSeq, 2);
  assert.equal(r3.state.budgets.failStreak, 1);
});

test('CLOCK_REGRESSION rejects a clock that goes back and leaves business state unchanged', () => {
  const s0 = createInitialState();
  const r1 = frozenStep(s0, {
    opId: 'op-1',
    nowMs: 5000,
    auth: HUMAN_AUTH,
    event: { kind: 'PolicyUpdated', policy: { maxAttempts: 10 } },
  });
  const r2 = frozenStep(r1.state, {
    opId: 'op-2',
    nowMs: 4999,
    auth: HUMAN_AUTH,
    event: { kind: 'PolicyUpdated', policy: { maxAttempts: 99 } },
  });
  assert.equal(r2.decision.code, 'REJECT');
  assert.equal(r2.decision.reason, 'CLOCK_REGRESSION');
  assert.equal(r2.logEntry?.applied, false);
  assert.equal(r2.state.policy.maxAttempts, 10);
});

test('op.classId cannot bypass a 2D lease; origin checks and PolicyUpdated', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });

  const badPolicy = frozenStep(s0, {
    opId: 'pol-bad',
    nowMs: 50,
    auth: HUMAN_AUTH,
    event: { kind: 'PolicyUpdated', policy: { maxFailStreak: 0, maxEventBytes: 512 } },
  });
  assert.equal(badPolicy.decision.code, 'REJECT');
  assert.equal(badPolicy.decision.reason, 'INVALID_POLICY_BOUNDS');

  const fakeAgentAuth = agentAuth('evil-agent', 'att-x');
  const fakeWitness = frozenStep(s0, {
    opId: 'spoof-w',
    nowMs: 60,
    auth: fakeAgentAuth,
    event: {
      kind: 'WitnessVerdict',
      attemptId: 'att-x',
      verifyId: 'v',
      stage: 'L0',
      epoch: 0,
      scopeHash: 'sh',
      inputSnapshotHash: 'ih',
      verdict: 'PASS',
      cpuMs: 1,
      nearMissPassed: true,
    },
  });
  assert.equal(fakeWitness.decision.reason, 'FORBIDDEN_ORIGIN');

  const fakeEffect = frozenStep(fakeWitness.state, {
    opId: 'spoof-eff',
    nowMs: 70,
    auth: fakeAgentAuth,
    event: { kind: 'EffectTransition', effectId: 'e1', outcome: 'APPLIED' },
  });
  assert.equal(fakeEffect.decision.reason, 'FORBIDDEN_ORIGIN');

  const fakeUndo = frozenStep(s0, {
    opId: 'spoof-undo',
    nowMs: 75,
    auth: fakeAgentAuth,
    event: { kind: 'OriginUndo', batchId: 'b1', scopeId: 's1', reason: 'spoof' },
  });
  assert.equal(fakeUndo.decision.reason, 'FORBIDDEN_ORIGIN');

  const fakeBudget = frozenStep(s0, {
    opId: 'spoof-budget',
    nowMs: 78,
    auth: fakeAgentAuth,
    event: { kind: 'RuntimeBudgetReported', scopeId: 's1', cpuMs: 10, costMicroUnits: 1 },
  });
  assert.equal(fakeBudget.decision.reason, 'FORBIDDEN_ORIGIN');

  const sh = computeScopeHash(s0, 's1', 'style');
  const l = frozenStep(s0, {
    opId: 'l-style',
    nowMs: 100,
    auth: agentAuth('e1', 'att-class'),
    event: { kind: 'AcquireLease', leaseId: 'l-style', scopeId: 's1', classId: 'style', attemptId: 'att-class', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const o = frozenStep(l, {
    opId: 'o-style',
    nowMs: 110,
    auth: agentAuth('e1', 'att-class'),
    event: { kind: 'OpenAttempt', attemptId: 'att-class', taskId: 't1', toolId: 'sdk', clusterId: 'c-bad', executorId: 'e1', scopeId: 's1', classId: 'style', expectedScopeHash: sh },
  }).state;
  const escapeAttempt = frozenStep(o, {
    opId: 's-escape',
    nowMs: 120,
    auth: agentAuth('e1', 'att-class'),
    event: {
      kind: 'SubmitBatch',
      attemptId: 'att-class',
      executorId: 'e1',
      leaseId: 'l-style',
      leaseEpoch: 1,
      expectedScopeHash: sh,
      ops: [makeOp('invoice-1', 'amount', 99999, { classId: 'billing' })],
      snapshot: makeSnapshot({ v: 1 }),
    },
  });
  assert.equal(escapeAttempt.decision.reason, 'OP_CLASS_OUT_OF_LEASE');
  assert.equal(computeToolAutonomy(escapeAttempt.state, 'sdk').downgraded, true);
});

test('C1 and C7: a scope change after WitnessVerdict blocks FinalizeBatch', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const { state: verified, nowMs } = runAttemptThroughWitness(s0, {
    attemptId: 'att-1',
    ops: [makeOp('o1', 'color', 'green')],
    snapshot: makeSnapshot({ v: 1 }),
  });

  const edited = frozenStep(verified, {
    opId: 'human-interrupt',
    nowMs: nowMs + 5,
    auth: HUMAN_AUTH,
    event: {
      kind: 'HumanEdit',
      scopeId: 's1',
      classId: 'style',
      objectId: 'o2',
      field: 'size',
      value: 14,
    },
  });
  assert.equal(edited.decision.code, 'ALLOW');

  const fin = frozenStep(edited.state, {
    opId: 'fin-1',
    nowMs: nowMs + 10,
    auth: agentAuth('exec-1', 'att-1'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-1' },
  });
  assert.equal(fin.decision.code, 'REJECT');
  assert.equal(fin.decision.reason, 'STALE_EPOCH');
  assert.equal(fin.state.batches.length, 0);

  const { state: verified2, nowMs: now2 } = runAttemptThroughWitness(s0, {
    attemptId: 'att-1b',
    ops: [makeOp('o1b', 'color', 'blue')],
    snapshot: makeSnapshot({ v: 2 }),
    nowStart: 2000,
  });
  const pinN = frozenStep(verified2, {
    opId: 'agent-pin-n',
    nowMs: now2 + 5,
    auth: agentAuth('exec-1', 'att-1b'),
    event: {
      kind: 'SetPin',
      pin: { pinId: 'pin-n-late', kind: 'N', scopeId: 's1', classId: 'style', ruleId: 'cost', ownerId: 'exec-1' },
    },
  });
  assert.equal(pinN.state.epoch, verified2.epoch);
  const finStaleScope = frozenStep(pinN.state, {
    opId: 'fin-1b',
    nowMs: now2 + 10,
    auth: agentAuth('exec-1', 'att-1b'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-1b' },
  });
  assert.equal(finStaleScope.decision.code, 'REJECT');
  assert.equal(finStaleScope.decision.reason, 'STALE_SCOPE');
});

test('C2: approvals signed with HMAC-SHA256 and Ed25519, single use, required for IRREVERSIBLE', () => {
  const secret = 'test-hmac-secret-certal';
  const { publicKey, privateKey } = generateKeyPairSync('ed25519', {
    publicKeyEncoding: { type: 'spki', format: 'pem' },
    privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
  });
  const verifier = createKeyringSignatureVerifier({
    hmacSecrets: { k1: secret },
    ed25519PublicKeysPem: { ed1: publicKey },
  });
  const s0 = createAutonomyBypassState({
    requiredWitnessStages: ['L0'],
    enforceApprovalSignature: true,
  });
  const { state: verified, nowMs } = runAttemptThroughWitness(s0, {
    attemptId: 'att-irrev',
    ops: [makeOp('o1', 'wire', 'sent', { reversibility: 'IRREVERSIBLE' })],
    snapshot: makeSnapshot({ v: 1 }),
  });
  assert.equal(verified.taskStatus, 'PAUSED');
  assert.equal(verified.pauseReason, 'IRREVERSIBLE_APPROVAL');

  const attempt = verified.activeAttempts[0]!;
  const bindingHash = hashBinding(
    attempt.binding!.diffHash,
    attempt.binding!.scopeHash,
    attempt.binding!.inputSnapshotHash,
  );
  const sig = signApprovalHmac(secret, {
    approvalId: 'appr-1',
    humanId: 'pawel',
    attemptId: 'att-irrev',
    bindingHash,
    expiresAtMs: nowMs + 5000,
    singleUse: true,
  });

  const badGrant = frozenStep(
    verified,
    {
      opId: 'grant-bad',
      nowMs: nowMs + 10,
      auth: HUMAN_AUTH,
      event: {
        kind: 'GrantApproval',
        approval: {
          approvalId: 'appr-bad',
          humanId: 'pawel',
          attemptId: 'att-irrev',
          binding: attempt.binding!,
          expiresAtMs: nowMs + 5000,
          singleUse: true,
          signature: { algorithm: 'HMAC-SHA256', keyId: 'k1', value: '0'.repeat(64) },
        },
      },
    },
    { signatureVerifier: verifier },
  );
  assert.equal(badGrant.decision.reason, 'INVALID_APPROVAL_SIGNATURE');

  const goodGrant = frozenStep(
    badGrant.state,
    {
      opId: 'grant-good',
      nowMs: nowMs + 20,
      auth: HUMAN_AUTH,
      event: {
        kind: 'GrantApproval',
        approval: {
          approvalId: 'appr-1',
          humanId: 'pawel',
          attemptId: 'att-irrev',
          binding: attempt.binding!,
          expiresAtMs: nowMs + 5000,
          singleUse: true,
          signature: { algorithm: 'HMAC-SHA256', keyId: 'k1', value: sig },
        },
      },
    },
    { signatureVerifier: verifier },
  );
  assert.equal(goodGrant.decision.code, 'ALLOW');
  assert.equal(goodGrant.state.taskStatus, 'ACTIVE');

  const fin = frozenStep(
    goodGrant.state,
    {
      opId: 'fin-irrev',
      nowMs: nowMs + 30,
      auth: agentAuth('exec-1', 'att-irrev'),
      event: { kind: 'FinalizeBatch', attemptId: 'att-irrev', approvalId: 'appr-1' },
    },
    { signatureVerifier: verifier },
  );
  assert.equal(fin.decision.code, 'ALLOW');
  assert.ok(fin.state.spentApprovals.includes('appr-1'));

  const { state: verified2, nowMs: now2 } = runAttemptThroughWitness(fin.state, {
    attemptId: 'att-irrev-2',
    clusterId: 'c2',
    ops: [makeOp('o2', 'wire', 'sent2', { reversibility: 'IRREVERSIBLE' })],
    snapshot: makeSnapshot({ v: 2 }),
    nowStart: nowMs + 100,
  });
  const attempt2 = verified2.activeAttempts.find((a) => a.attemptId === 'att-irrev-2')!;
  const reusedGrant = frozenStep(
    verified2,
    {
      opId: 'grant-reuse',
      nowMs: now2 + 10,
      auth: HUMAN_AUTH,
      event: {
        kind: 'GrantApproval',
        approval: {
          approvalId: 'appr-1',
          humanId: 'pawel',
          attemptId: 'att-irrev-2',
          binding: attempt2.binding!,
          expiresAtMs: now2 + 5000,
          singleUse: true,
        },
      },
    },
    { signatureVerifier: verifier },
  );
  assert.equal(reusedGrant.decision.reason, 'APPROVAL_ALREADY_SPENT');

  const bh2 = hashBinding(
    attempt2.binding!.diffHash,
    attempt2.binding!.scopeHash,
    attempt2.binding!.inputSnapshotHash,
  );
  const edSig = signApprovalEd25519(privateKey, {
    approvalId: 'appr-ed25519',
    humanId: 'pawel',
    attemptId: 'att-irrev-2',
    bindingHash: bh2,
    expiresAtMs: now2 + 5000,
    singleUse: true,
  });
  const edGrant = frozenStep(
    reusedGrant.state,
    {
      opId: 'grant-ed',
      nowMs: now2 + 20,
      auth: HUMAN_AUTH,
      event: {
        kind: 'GrantApproval',
        approval: {
          approvalId: 'appr-ed25519',
          humanId: 'pawel',
          attemptId: 'att-irrev-2',
          binding: attempt2.binding!,
          expiresAtMs: now2 + 5000,
          singleUse: true,
          signature: { algorithm: 'Ed25519', keyId: 'ed1', value: edSig },
        },
      },
    },
    { signatureVerifier: verifier },
  );
  assert.equal(edGrant.decision.code, 'ALLOW');
  const finEd = frozenStep(
    edGrant.state,
    {
      opId: 'fin-ed',
      nowMs: now2 + 30,
      auth: agentAuth('exec-1', 'att-irrev-2'),
      event: { kind: 'FinalizeBatch', attemptId: 'att-irrev-2', approvalId: 'appr-ed25519' },
    },
    { signatureVerifier: verifier },
  );
  assert.equal(finEd.decision.code, 'ALLOW');
});

test('C3: pins H/T/N, and leaseEpoch fencing in RenewLease', () => {
  let state = createAutonomyBypassState({ requiredWitnessStages: ['L0'], escalateSoftPinToC2: true });
  state = frozenStep(state, {
    opId: 'p-h',
    nowMs: 100,
    auth: HUMAN_AUTH,
    event: {
      kind: 'SetPin',
      pin: { pinId: 'pin-h', kind: 'H', scopeId: 's1', classId: 'locked', ruleId: 'r-h', ownerId: 'pawel' },
    },
  }).state;
  state = frozenStep(state, {
    opId: 'p-t',
    nowMs: 110,
    auth: HUMAN_AUTH,
    event: {
      kind: 'SetPin',
      pin: { pinId: 'pin-t', kind: 'T', scopeId: 's1', classId: 'temp', ruleId: 'r-t', ownerId: 'pawel', expiresAtMs: 2000 },
    },
  }).state;
  state = frozenStep(state, {
    opId: 'p-n',
    nowMs: 120,
    auth: HUMAN_AUTH,
    event: {
      kind: 'SetPin',
      pin: { pinId: 'pin-n', kind: 'N', scopeId: 's1', classId: 'soft', ruleId: 'r-n', ownerId: 'pawel', costPenaltyMicroUnits: 500 },
    },
  }).state;

  const rmFail = frozenStep(state, {
    opId: 'rm-h',
    nowMs: 130,
    auth: agentAuth('exec-1', 'a0'),
    event: { kind: 'RemovePin', pinId: 'pin-h', scopeId: 's1', reason: 'bypass' },
  });
  assert.equal(rmFail.decision.reason, 'FORBIDDEN_PIN_OP');
  state = rmFail.state;

  const scopeLocked = computeScopeHash(state, 's1', 'locked');
  state = frozenStep(state, {
    opId: 'l-h',
    nowMs: 132,
    auth: agentAuth('exec-1', 'att-h1'),
    event: { kind: 'AcquireLease', leaseId: 'lh', scopeId: 's1', classId: 'locked', attemptId: 'att-h1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const leaseEpochH = state.leases.find((l) => l.leaseId === 'lh')!.leaseEpoch;

  // Fencing token: a renewal with the wrong leaseEpoch must be rejected even before expiry
  const badRenew = frozenStep(state, {
    opId: 'l-h-bad-renew',
    nowMs: 133,
    auth: agentAuth('exec-1', 'att-h1'),
    event: { kind: 'RenewLease', leaseId: 'lh', leaseEpoch: 999, ttlMs: 5000 },
  });
  assert.equal(badRenew.decision.code, 'REJECT');
  assert.equal(badRenew.decision.reason, 'LEASE_CONFLICT');
  state = badRenew.state;

  state = frozenStep(state, {
    opId: 'o-h',
    nowMs: 134,
    auth: agentAuth('exec-1', 'att-h1'),
    event: { kind: 'OpenAttempt', attemptId: 'att-h1', taskId: 't1', toolId: 'sdk', clusterId: 'c', executorId: 'exec-1', scopeId: 's1', classId: 'locked', expectedScopeHash: scopeLocked },
  }).state;
  const blockedH = frozenStep(state, {
    opId: 's-h',
    nowMs: 136,
    auth: agentAuth('exec-1', 'att-h1'),
    event: {
      kind: 'SubmitBatch',
      attemptId: 'att-h1',
      executorId: 'exec-1',
      leaseId: 'lh',
      leaseEpoch: leaseEpochH,
      expectedScopeHash: scopeLocked,
      ops: [makeOp('o-lock', 'x', 1, { classId: 'locked' })],
      snapshot: makeSnapshot({ v: 1 }),
    },
  });
  assert.equal(blockedH.decision.reason, 'PIN_HARD_BLOCKED');
  state = blockedH.state;

  const scopeTemp = computeScopeHash(state, 's1', 'temp');
  state = frozenStep(state, {
    opId: 'l-t',
    nowMs: 140,
    auth: agentAuth('exec-1', 'att-t1'),
    event: { kind: 'AcquireLease', leaseId: 'lt', scopeId: 's1', classId: 'temp', attemptId: 'att-t1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const leaseEpochT = state.leases.find((l) => l.leaseId === 'lt')!.leaseEpoch;
  state = frozenStep(state, {
    opId: 'o-t',
    nowMs: 150,
    auth: agentAuth('exec-1', 'att-t1'),
    event: { kind: 'OpenAttempt', attemptId: 'att-t1', taskId: 't1', toolId: 'sdk', clusterId: 'c', executorId: 'exec-1', scopeId: 's1', classId: 'temp', expectedScopeHash: scopeTemp },
  }).state;
  const blockedT = frozenStep(state, {
    opId: 's-t',
    nowMs: 160,
    auth: agentAuth('exec-1', 'att-t1'),
    event: {
      kind: 'SubmitBatch',
      attemptId: 'att-t1',
      executorId: 'exec-1',
      leaseId: 'lt',
      leaseEpoch: leaseEpochT,
      expectedScopeHash: scopeTemp,
      ops: [makeOp('o1', 'x', 1, { classId: 'temp' })],
      snapshot: makeSnapshot({ v: 1 }),
    },
  });
  assert.equal(blockedT.decision.reason, 'PIN_TEMP_BLOCKED');
  state = blockedT.state;

  const staleAfterExpiry = frozenStep(state, {
    opId: 's-t-after',
    nowMs: 2100,
    auth: agentAuth('exec-1', 'att-t1'),
    event: {
      kind: 'SubmitBatch',
      attemptId: 'att-t1',
      executorId: 'exec-1',
      leaseId: 'lt',
      leaseEpoch: leaseEpochT,
      expectedScopeHash: scopeTemp,
      ops: [makeOp('o1', 'x', 1, { classId: 'temp' })],
      snapshot: makeSnapshot({ v: 1 }),
    },
  });
  assert.equal(staleAfterExpiry.decision.reason, 'STALE_SCOPE');
});

test('C4: separate counters, conflictStreak -> PAUSE and failStreak -> HALT', () => {
  const s0 = createAutonomyBypassState({ maxConflictStreak: 2, maxFailStreak: 2, requiredWitnessStages: ['L0'] });
  const c1 = frozenStep(s0, {
    opId: 'c1',
    nowMs: 100,
    auth: agentAuth('e1', 'a1'),
    event: {
      kind: 'OpenAttempt', attemptId: 'a1', taskId: 't1', toolId: 'sdk', clusterId: 'c',
      executorId: 'e1', scopeId: 's1', classId: 'style', expectedScopeHash: 'wrong',
    },
  });
  assert.equal(c1.decision.code, 'REJECT');
  const c2 = frozenStep(c1.state, {
    opId: 'c2',
    nowMs: 110,
    auth: agentAuth('e1', 'a2'),
    event: {
      kind: 'OpenAttempt', attemptId: 'a2', taskId: 't1', toolId: 'sdk', clusterId: 'c',
      executorId: 'e1', scopeId: 's1', classId: 'style', expectedScopeHash: 'wrong',
    },
  });
  assert.equal(c2.decision.code, 'PAUSE');
  assert.equal(c2.state.taskStatus, 'PAUSED');

  const resumed = frozenStep(c2.state, {
    opId: 'res',
    nowMs: 120,
    auth: HUMAN_AUTH,
    event: { kind: 'HumanResume', scopeId: 's1' },
  }).state;
  const f1 = frozenStep(resumed, {
    opId: 'f1',
    nowMs: 130,
    auth: agentAuth('e1', 'a3'),
    event: { kind: 'HumanHalt', scopeId: 's1', reason: 'spoof' },
  });
  assert.equal(f1.decision.code, 'REJECT');
  const f2 = frozenStep(f1.state, {
    opId: 'f2',
    nowMs: 140,
    auth: agentAuth('e1', 'a3'),
    event: { kind: 'HumanHalt', scopeId: 's1', reason: 'spoof2' },
  });
  assert.equal(f2.decision.code, 'HALT');
  assert.equal(f2.state.taskStatus, 'HALTED');
});

test('C5 ORPHAN_VERDICT, C6_ACTOR_DRIFT, CN3 unknown and partial input, verifyId check', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const scopeHash = computeScopeHash(s0, 's1', 'style');

  const leaseRes = frozenStep(s0, {
    opId: 'l1', nowMs: 100, auth: agentAuth('exec-1', 'a1'),
    event: { kind: 'AcquireLease', leaseId: 'l1', scopeId: 's1', classId: 'style', attemptId: 'a1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  });
  const leaseEpoch = leaseRes.state.leases[0]!.leaseEpoch;
  const openRes = frozenStep(leaseRes.state, {
    opId: 'o1', nowMs: 110, auth: agentAuth('exec-1', 'a1'),
    event: { kind: 'OpenAttempt', attemptId: 'a1', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash },
  });
  const driftRes = frozenStep(openRes.state, {
    opId: 's-drift', nowMs: 120, auth: agentAuth('exec-2', 'a1'),
    event: { kind: 'SubmitBatch', attemptId: 'a1', executorId: 'exec-2', leaseId: 'l1', leaseEpoch, expectedScopeHash: scopeHash, ops: [makeOp('x', 'f', 1)], snapshot: makeSnapshot({ v: 1 }) },
  });
  assert.equal(driftRes.decision.code, 'HALT');
  assert.equal(driftRes.decision.reason, 'C6_ACTOR_DRIFT');

  const reset = frozenStep(driftRes.state, {
    opId: 'rst', nowMs: 130, auth: HUMAN_AUTH,
    event: { kind: 'HumanReset', scopeId: 's1', reason: 'ok' },
  }).state;
  const scopeReset = computeScopeHash(reset, 's1', 'style');
  const l2 = frozenStep(reset, {
    opId: 'l2', nowMs: 140, auth: agentAuth('exec-1', 'a2'),
    event: { kind: 'AcquireLease', leaseId: 'l2', scopeId: 's1', classId: 'style', attemptId: 'a2', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const o2 = frozenStep(l2, {
    opId: 'o2', nowMs: 150, auth: agentAuth('exec-1', 'a2'),
    event: { kind: 'OpenAttempt', attemptId: 'a2', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeReset },
  }).state;
  const denyUnknown = frozenStep(o2, {
    opId: 's-unk', nowMs: 160, auth: agentAuth('exec-1', 'a2'),
    event: { kind: 'SubmitBatch', attemptId: 'a2', executorId: 'exec-1', leaseId: 'l2', leaseEpoch: l2.leases[0]!.leaseEpoch, expectedScopeHash: scopeReset, ops: [makeOp('x', 'f', 1)], snapshot: makeSnapshot({ v: 1 }, 'unknown') },
  });
  assert.equal(denyUnknown.decision.reason, 'DENY_UNKNOWN_INPUT');

  const orphan = frozenStep(denyUnknown.state, {
    opId: 'w-orph', nowMs: 170, auth: SYSTEM_AUTH,
    event: { kind: 'WitnessVerdict', attemptId: 'a2', verifyId: 'fake-verify-id', stage: 'L0', epoch: pendingVerifyEpoch(denyUnknown.state, 'a2') ?? denyUnknown.state.epoch, scopeHash: scopeReset, inputSnapshotHash: 'h', verdict: 'PASS', cpuMs: 1, nearMissPassed: true },
  });
  assert.equal(orphan.decision.reason, 'ORPHAN_VERDICT');
  assert.equal(orphan.state.metrics.orphanVerdicts, 1);

  const snapValid = makeSnapshot({ v: 99 });
  const scopeLayout = computeScopeHash(orphan.state, 's1', 'layout');
  const o3 = frozenStep(orphan.state, {
    opId: 'o3', nowMs: 180, auth: agentAuth('exec-1', 'a3'),
    event: { kind: 'OpenAttempt', attemptId: 'a3', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId: 's1', classId: 'layout', expectedScopeHash: scopeLayout },
  }).state;
  const l3 = frozenStep(o3, {
    opId: 'l3', nowMs: 185, auth: agentAuth('exec-1', 'a3'),
    event: { kind: 'AcquireLease', leaseId: 'l3', scopeId: 's1', classId: 'layout', attemptId: 'a3', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const sub3 = frozenStep(l3, {
    opId: 's3', nowMs: 190, auth: agentAuth('exec-1', 'a3'),
    event: { kind: 'SubmitBatch', attemptId: 'a3', executorId: 'exec-1', leaseId: 'l3', leaseEpoch: l3.leases.find((x) => x.leaseId === 'l3')!.leaseEpoch, expectedScopeHash: scopeLayout, ops: [makeOp('z', 'f', 1, { classId: 'layout' })], snapshot: snapValid },
  });
  const v3 = sub3.intents[0]!;
  assert.equal(v3.kind, 'Verify');

  const earlyFin = frozenStep(sub3.state, {
    opId: 'early-fin', nowMs: 195, auth: agentAuth('exec-1', 'a3'),
    event: { kind: 'FinalizeBatch', attemptId: 'a3' },
  });
  assert.equal(earlyFin.decision.reason, 'NO_VALID_PROOF');

  const badSnapVerdict = frozenStep(earlyFin.state, {
    opId: 'w-badsnap', nowMs: 200, auth: SYSTEM_AUTH,
    event: { kind: 'WitnessVerdict', attemptId: 'a3', verifyId: v3.verifyId, stage: 'L0', epoch: pendingVerifyEpoch(earlyFin.state, 'a3') ?? earlyFin.state.epoch, scopeHash: scopeLayout, inputSnapshotHash: 'wrong-snap-hash', verdict: 'PASS', cpuMs: 1, nearMissPassed: true },
  });
  assert.equal(badSnapVerdict.decision.reason, 'ORPHAN_VERDICT');

  const badVerifyIdVerdict = frozenStep(badSnapVerdict.state, {
    opId: 'w-badid', nowMs: 205, auth: SYSTEM_AUTH,
    event: { kind: 'WitnessVerdict', attemptId: 'a3', verifyId: 'wrong-verify-id', stage: 'L0', epoch: pendingVerifyEpoch(badSnapVerdict.state, 'a3') ?? badSnapVerdict.state.epoch, scopeHash: scopeLayout, inputSnapshotHash: snapValid.hash, verdict: 'PASS', cpuMs: 1, nearMissPassed: true },
  });
  assert.equal(badVerifyIdVerdict.decision.reason, 'ORPHAN_VERDICT');
});

test('optimization dominance: higher cost with fewer violations escalates to approval, a new violation fails', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const scopeHash = computeScopeHash(s0, 's1', 'opt');
  const l = frozenStep(s0, {
    opId: 'l', nowMs: 100, auth: agentAuth('e1', 'a-opt'),
    event: { kind: 'AcquireLease', leaseId: 'l', scopeId: 's1', classId: 'opt', attemptId: 'a-opt', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const o = frozenStep(l, {
    opId: 'o', nowMs: 110, auth: agentAuth('e1', 'a-opt'),
    event: { kind: 'OpenAttempt', attemptId: 'a-opt', taskId: 't1', toolId: 'vrp', clusterId: 'c1', executorId: 'e1', scopeId: 's1', classId: 'opt', expectedScopeHash: scopeHash },
  }).state;
  const sub = frozenStep(o, {
    opId: 's', nowMs: 120, auth: agentAuth('e1', 'a-opt'),
    event: {
      kind: 'SubmitBatch', attemptId: 'a-opt', executorId: 'e1', leaseId: 'l', leaseEpoch: l.leases[0]!.leaseEpoch,
      expectedScopeHash: scopeHash, ops: [makeOp('route', 'order', [2, 1], { classId: 'opt' })], snapshot: makeSnapshot({ v: 1 }),
      optimizationEnabled: true,
    },
  });
  const verify = sub.intents[0]!;
  assert.equal(verify.kind, 'Verify');

  const wCostUp = frozenStep(sub.state, {
    opId: 'w', nowMs: 130, auth: SYSTEM_AUTH,
    event: {
      kind: 'WitnessVerdict', attemptId: 'a-opt', verifyId: verify.verifyId, stage: 'L0',
      epoch: pendingVerifyEpoch(sub.state, 'a-opt') ?? sub.state.epoch, scopeHash: verify.binding.scopeHash, inputSnapshotHash: verify.binding.inputSnapshotHash,
      verdict: 'PASS', cpuMs: 5, nearMissPassed: true,
      optimization: {
        hardViolations: [],
        pinViolations: [],
        baselineViolations: ['late:v1', 'late:v2'],
        afterViolations: ['late:v1'],
        costDeltaMicroUnits: 500,
      },
    },
  });
  assert.equal(wCostUp.decision.code, 'PAUSE');
  assert.equal(wCostUp.decision.reason, 'COST_REGRESSION_APPROVAL');
});

test('autonomy ladder Shadow -> n=59 Approval -> n=299 Auto with auto-downgrade; OriginUndo is blocked while an effect is active', () => {
  const baseClusters = Array.from({ length: 59 }, (_, i) => ({
    toolId: 'my-tool',
    clusterId: `cl-${i}`,
    outcome: 'CLEAN' as const,
    firstSeq: i + 1,
  }));
  const st59 = {
    ...createInitialState(),
    clusters: baseClusters,
    toolClusterStats: { 'my-tool': { cleanCount: 59, violationCount: 0 } },
  };
  assert.equal(computeToolAutonomy(st59, 'my-tool').tier, 'APPROVAL');
  assert.equal(computeToolAutonomy(st59, 'my-tool').downgraded, false);

  const clusters299 = Array.from({ length: 299 }, (_, i) => ({
    toolId: 'my-tool',
    clusterId: `cl-${i}`,
    outcome: 'CLEAN' as const,
    firstSeq: i + 1,
  }));
  const st299 = {
    ...createInitialState(),
    clusters: clusters299,
    toolClusterStats: { 'my-tool': { cleanCount: 299, violationCount: 0 } },
  };
  assert.equal(computeToolAutonomy(st299, 'my-tool').tier, 'AUTO');

  const poisoned = markClusterViolation(st299, 'my-tool', 'cl-10');
  const downgraded = computeToolAutonomy(poisoned, 'my-tool');
  assert.equal(downgraded.tier, 'SHADOW');
  assert.equal(downgraded.downgraded, true);

  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const { state: verified, nowMs } = runAttemptThroughWitness(s0, {
    attemptId: 'att-race',
    ops: [
      makeOp('objR', 'status', 'active', {
        reversibility: 'COMPENSABLE',
        externalEffect: {
          effectKey: 'k-race',
          recipientId: 'erp',
          supportsCas: true,
          actionPayload: { x: 1 },
          inversePayload: { x: 0 },
        },
      }),
    ],
    snapshot: makeSnapshot({ v: 1 }),
  });
  const fin = frozenStep(verified, {
    opId: 'fin-race',
    nowMs: nowMs + 10,
    auth: agentAuth('exec-1', 'att-race'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-race' },
  }).state;
  const effId = fin.effects[0]!.effectId;

  const blockedUndo = frozenStep(fin, {
    opId: 'undo-blocked',
    nowMs: nowMs + 20,
    auth: HUMAN_AUTH,
    event: { kind: 'OriginUndo', batchId: 'att-race', scopeId: 's1', reason: 'early' },
  });
  assert.equal(blockedUndo.decision.code, 'PAUSE');
  assert.equal(blockedUndo.decision.reason, 'UNDO_BLOCKED_ACTIVE_EFFECT');
  assert.equal(blockedUndo.state.batches[0]!.undone, false);

  const inFlight = frozenStep(blockedUndo.state, {
    opId: 'eff-in',
    nowMs: nowMs + 30,
    auth: SYSTEM_AUTH,
    event: { kind: 'EffectTransition', effectId: effId, outcome: 'IN_FLIGHT' },
  }).state;
  const applied = frozenStep(inFlight, {
    opId: 'eff-app',
    nowMs: nowMs + 40,
    auth: SYSTEM_AUTH,
    event: { kind: 'EffectTransition', effectId: effId, outcome: 'APPLIED' },
  }).state;
  const okUndo = frozenStep(applied, {
    opId: 'undo-ok',
    nowMs: nowMs + 50,
    auth: HUMAN_AUTH,
    event: { kind: 'OriginUndo', batchId: 'att-race', scopeId: 's1', reason: 'now safe' },
  });
  assert.equal(okUndo.decision.code, 'ALLOW');
  assert.equal(okUndo.undoReport?.compensationMode, 'QUEUED');
  assert.equal(okUndo.state.batches[0]!.undone, true);
});

test('PolicyUpdated is logged; OriginUndo skips a field with a human dependency (SKIPPED_DEPENDENT_REF)', () => {
  let state = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  state = frozenStep(state, {
    opId: 'pol-1', nowMs: 100, auth: HUMAN_AUTH,
    event: { kind: 'PolicyUpdated', policy: { undoWindowTtlMs: 10_000 } },
  }).state;
  assert.equal(state.policy.undoWindowTtlMs, 10_000);

  const { state: verified, nowMs } = runAttemptThroughWitness(state, {
    attemptId: 'att-u',
    ops: [
      makeOp('objA', 'status', 'active'),
      makeOp('objB', 'title', 'agent-title', { opIndex: 1 }),
    ],
    snapshot: makeSnapshot({ v: 1 }),
  });
  const finalized = frozenStep(verified, {
    opId: 'fin-u', nowMs: nowMs + 10, auth: agentAuth('exec-1', 'att-u'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-u' },
  }).state;
  assert.equal(finalized.activeAttempts.length, 0);
  assert.equal(finalized.recentArchivedAttempts.length, 1);

  const withChild = frozenStep(finalized, {
    opId: 'human-child', nowMs: nowMs + 20, auth: HUMAN_AUTH,
    event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'childOfA', field: 'ref', value: 'ok', parentObjectId: 'objA' },
  }).state;

  const hooks: DeterministicHooks = {
    checkUndoDependencies: (st, patch) => {
      for (const sl of Object.values(st.slots)) {
        if (sl.parentObjectId === patch.objectId && sl.owner.kind === 'Human') {
          return { blocked: true, reason: `child ${sl.objectId}` };
        }
      }
      return { blocked: false };
    },
  };

  const undo = frozenStep(withChild, {
    opId: 'undo-u', nowMs: nowMs + 30, auth: HUMAN_AUTH,
    event: { kind: 'OriginUndo', batchId: 'att-u', scopeId: 's1', reason: 'revert' },
  }, hooks);

  assert.equal(undo.decision.code, 'ALLOW');
  assert.deepEqual(undo.undoReport?.appliedFields, [{ objectId: 'objB', field: 'title' }]);
  assert.equal(undo.undoReport?.skippedConflicts.length, 1);
  assert.equal(undo.undoReport?.skippedConflicts[0]?.reason, 'SKIPPED_DEPENDENT_REF');
  assert.ok(computeStateHash(undo.state).length === 64);
});

test('HALTED never degrades to PAUSED; only the owner may act on a lease, an attempt or an approval', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'], maxFailStreak: 10 });

  // 1. Lease owner authorization in RenewLease and ReleaseLease
  const l1 = frozenStep(s0, {
    opId: 'l-own', nowMs: 100, auth: agentAuth('owner-1', 'a1'),
    event: { kind: 'AcquireLease', leaseId: 'l-own', scopeId: 's1', classId: 'style', attemptId: 'a1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const hijackRenew = frozenStep(l1, {
    opId: 'l-hijack-1', nowMs: 110, auth: agentAuth('thief-2', 'a1'),
    event: { kind: 'RenewLease', leaseId: 'l-own', leaseEpoch: 1, ttlMs: 5000 },
  });
  assert.equal(hijackRenew.decision.reason, 'FORBIDDEN_LEASE_OWNER');

  const hijackRelease = frozenStep(hijackRenew.state, {
    opId: 'l-hijack-2', nowMs: 120, auth: agentAuth('thief-2', 'a1'),
    event: { kind: 'ReleaseLease', leaseId: 'l-own', leaseEpoch: 1 },
  });
  assert.equal(hijackRelease.decision.reason, 'FORBIDDEN_LEASE_OWNER');

  // 2. Origin authorization in OpenAttempt, FinalizeBatch, CancelAttempt and GrantApproval
  const sh = computeScopeHash(s0, 's1', 'style', 130);
  const badOpen = frozenStep(s0, {
    opId: 'bad-open', nowMs: 130, auth: agentAuth('impostor', 'a1'),
    event: { kind: 'OpenAttempt', attemptId: 'a1', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: sh },
  });
  assert.equal(badOpen.decision.reason, 'FORBIDDEN_ORIGIN');

  const { state: verified, nowMs } = runAttemptThroughWitness(s0, {
    attemptId: 'att-halt',
    ops: [
      makeOp('o-nocas', 'status', 'sent', {
        reversibility: 'COMPENSABLE',
        externalEffect: {
          effectKey: 'k-nocas',
          recipientId: 'legacy',
          supportsCas: false,
          actionPayload: { x: 1 },
          inversePayload: { x: 0 },
        },
      }),
    ],
    snapshot: makeSnapshot({ v: 1 }),
    nowStart: 200,
  });

  // GrantApproval with another person's humanId -> FORBIDDEN_ORIGIN
  const attemptHalt = verified.activeAttempts[0]!;
  const badHumanGrant = frozenStep(verified, {
    opId: 'bad-grant-human', nowMs: nowMs + 5, auth: HUMAN_AUTH,
    event: {
      kind: 'GrantApproval',
      approval: {
        approvalId: 'app-spoof',
        humanId: 'other-human',
        attemptId: 'att-halt',
        binding: attemptHalt.binding!,
        expiresAtMs: nowMs + 5000,
        singleUse: true,
      },
    },
  });
  assert.equal(badHumanGrant.decision.reason, 'FORBIDDEN_ORIGIN');

  // Another agent can neither finalize nor cancel attempt att-halt
  const badCancel = frozenStep(badHumanGrant.state, {
    opId: 'bad-cancel', nowMs: nowMs + 6, auth: agentAuth('other-agent', 'att-halt'),
    event: { kind: 'CancelAttempt', attemptId: 'att-halt', reason: 'sabotage' },
  });
  assert.equal(badCancel.decision.reason, 'FORBIDDEN_ORIGIN');

  const badFin = frozenStep(badCancel.state, {
    opId: 'bad-fin', nowMs: nowMs + 7, auth: agentAuth('other-agent', 'att-halt'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-halt' },
  });
  assert.equal(badFin.decision.reason, 'FORBIDDEN_ORIGIN');

  const fin = frozenStep(badFin.state, {
    opId: 'good-fin', nowMs: nowMs + 10, auth: agentAuth('exec-1', 'att-halt'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-halt' },
  }).state;
  const effId = fin.effects[0]!.effectId;

  // Without recoveredFromCrash the transition INTENT -> UNKNOWN must be rejected
  const noCrashFlag = frozenStep(fin, {
    opId: 'unk-nocrash', nowMs: nowMs + 15, auth: SYSTEM_AUTH,
    event: { kind: 'EffectTransition', effectId: effId, outcome: 'UNKNOWN' },
  });
  assert.equal(noCrashFlag.decision.reason, 'INVALID_EFFECT_TRANSITION');

  // With recoveredFromCrash the transition INTENT -> UNKNOWN is allowed, then APPLIED
  const recUnk = frozenStep(noCrashFlag.state, {
    opId: 'unk-rec', nowMs: nowMs + 20, auth: SYSTEM_AUTH,
    event: { kind: 'EffectTransition', effectId: effId, outcome: 'UNKNOWN', recoveredFromCrash: true },
  });
  assert.equal(recUnk.decision.code, 'ALLOW');
  const app = frozenStep(recUnk.state, {
    opId: 'eff-applied', nowMs: nowMs + 25, auth: SYSTEM_AUTH,
    event: { kind: 'EffectTransition', effectId: effId, outcome: 'APPLIED' },
  }).state;

  // The human halts the task, then calls OriginUndo on a batch without CAS
  const halted = frozenStep(app, {
    opId: 'h-halt', nowMs: nowMs + 30, auth: HUMAN_AUTH,
    event: { kind: 'HumanHalt', scopeId: 's1', reason: 'emergency' },
  }).state;
  assert.equal(halted.taskStatus, 'HALTED');

  const undoWhileHalted = frozenStep(halted, {
    opId: 'undo-halted', nowMs: nowMs + 40, auth: HUMAN_AUTH,
    event: { kind: 'OriginUndo', batchId: 'att-halt', scopeId: 's1', reason: 'cleanup' },
  });
  assert.equal(undoWhileHalted.state.taskStatus, 'HALTED');
  assert.equal(undoWhileHalted.decision.code, 'HALT');
  assert.equal(undoWhileHalted.undoReport?.compensationMode, 'MANUAL_REQUIRED');

  // HumanResume must still be rejected while HALTED
  const resumeRejected = frozenStep(undoWhileHalted.state, {
    opId: 'try-resume', nowMs: nowMs + 50, auth: HUMAN_AUTH,
    event: { kind: 'HumanResume', scopeId: 's1' },
  });
  assert.equal(resumeRejected.decision.code, 'HALT');
  assert.equal(resumeRejected.state.taskStatus, 'HALTED');
});

test('step() enforces the autonomy ladder with the default enforceAutonomyLadder: true', () => {
  const s0 = createInitialState({ requiredWitnessStages: ['L0'] });
  assert.equal(s0.policy.enforceAutonomyLadder, true);

  // 1. In SHADOW an attempt with an external effect is blocked
  const sh = computeScopeHash(s0, 's1', 'style', 100);
  let st = frozenStep(s0, {
    opId: 'sh-l', nowMs: 100, auth: agentAuth('e1', 'a-shad'),
    event: { kind: 'AcquireLease', leaseId: 'l-sh', scopeId: 's1', classId: 'style', attemptId: 'a-shad', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  st = frozenStep(st, {
    opId: 'sh-o', nowMs: 110, auth: agentAuth('e1', 'a-shad'),
    event: { kind: 'OpenAttempt', attemptId: 'a-shad', taskId: 't1', toolId: 'auto-tool', clusterId: 'c1', executorId: 'e1', scopeId: 's1', classId: 'style', expectedScopeHash: sh },
  }).state;
  const blockedShadow = frozenStep(st, {
    opId: 'sh-sub', nowMs: 120, auth: agentAuth('e1', 'a-shad'),
    event: {
      kind: 'SubmitBatch',
      attemptId: 'a-shad',
      executorId: 'e1',
      leaseId: 'l-sh',
      leaseEpoch: 1,
      expectedScopeHash: sh,
      ops: [
        makeOp('o1', 'status', 'sent', {
          reversibility: 'COMPENSABLE',
          externalEffect: { effectKey: 'k1', recipientId: 'erp', supportsCas: true, actionPayload: { a: 1 } },
        }),
      ],
      snapshot: makeSnapshot({ v: 1 }),
    },
  });
  assert.equal(blockedShadow.decision.reason, 'AUTONOMY_SHADOW_EXTERNAL_BLOCKED');

  // 2. With n = 59 clean clusters (APPROVAL) even a local reversible change needs approval
  const clusters59 = Array.from({ length: 59 }, (_, i) => ({
    toolId: 'sdk',
    clusterId: `c-${i}`,
    outcome: 'CLEAN' as const,
    firstSeq: i + 1,
  }));
  const s59: KernelState = {
    ...createInitialState({ requiredWitnessStages: ['L0'] }),
    clusters: clusters59,
    toolClusterStats: { sdk: { cleanCount: 59, violationCount: 0 } },
  };
  const { state: ver59, nowMs: n59 } = runAttemptThroughWitness(s59, {
    attemptId: 'att-59',
    clusterId: 'c-new-59',
    ops: [makeOp('o59', 'color', 'teal')],
    snapshot: makeSnapshot({ v: 59 }),
    nowStart: 500,
  });
  assert.equal(ver59.taskStatus, 'PAUSED');
  assert.equal(ver59.pauseReason, 'AUTONOMY_APPROVAL_REQUIRED');
  const finWithoutGrant = frozenStep(ver59, {
    opId: 'fin-59-no', nowMs: n59 + 10, auth: agentAuth('exec-1', 'att-59'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-59' },
  });
  assert.equal(finWithoutGrant.decision.code, 'PAUSE');

  // 3. With n = 299 clean clusters (AUTO) it passes without approval
  const clusters299 = Array.from({ length: 299 }, (_, i) => ({
    toolId: 'sdk',
    clusterId: `c-${i}`,
    outcome: 'CLEAN' as const,
    firstSeq: i + 1,
  }));
  const s299: KernelState = {
    ...createInitialState({ requiredWitnessStages: ['L0'] }),
    clusters: clusters299,
    toolClusterStats: { sdk: { cleanCount: 299, violationCount: 0 } },
  };
  const { state: ver299, nowMs: n299 } = runAttemptThroughWitness(s299, {
    attemptId: 'att-299',
    clusterId: 'c-new-299',
    ops: [
      makeOp('o299', 'status', 'sent', {
        reversibility: 'COMPENSABLE',
        externalEffect: { effectKey: 'k299', recipientId: 'erp', supportsCas: true, actionPayload: { a: 1 } },
      }),
    ],
    snapshot: makeSnapshot({ v: 299 }),
    nowStart: 1000,
  });
  assert.equal(ver299.taskStatus, 'ACTIVE');
  const finAuto = frozenStep(ver299, {
    opId: 'fin-299', nowMs: n299 + 10, auth: agentAuth('exec-1', 'att-299'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-299' },
  });
  assert.equal(finAuto.decision.code, 'ALLOW');
});

test('HALTED survives ExpireUndoWindow and UNDO_EXPIRED; ownerId checks in AcquireLease and SubmitBatch; bounded cluster retention', () => {
  // 1. ExpireUndoWindow and a late OriginUndo do not unblock HALTED
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'], undoWindowTtlMs: 100 });
  const { state: ver, nowMs } = runAttemptThroughWitness(s0, {
    attemptId: 'att-exp-halt',
    ops: [makeOp('box', 'color', 'green')],
    snapshot: makeSnapshot({ v: 1 }),
    nowStart: 100,
  });
  const fin = frozenStep(ver, {
    opId: 'fin-exp-halt', nowMs: nowMs + 10, auth: agentAuth('exec-1', 'att-exp-halt'),
    event: { kind: 'FinalizeBatch', attemptId: 'att-exp-halt' },
  });
  assert.equal(fin.decision.code, 'ALLOW');

  const halted = frozenStep(fin.state, {
    opId: 'halt-before-expire', nowMs: nowMs + 50, auth: HUMAN_AUTH,
    event: { kind: 'HumanHalt', scopeId: 's1', reason: 'stop' },
  }).state;
  assert.equal(halted.taskStatus, 'HALTED');

  const afterExpire = frozenStep(halted, {
    opId: 'expire-while-halted', nowMs: nowMs + 300, auth: SYSTEM_AUTH,
    event: { kind: 'ExpireUndoWindow', scopeId: 's1' },
  });
  assert.equal(afterExpire.decision.code, 'ALLOW');
  assert.equal(afterExpire.state.taskStatus, 'HALTED');
  assert.deepEqual(afterExpire.state.undoExpiredScopes, ['s1']);

  const lateUndo = frozenStep(afterExpire.state, {
    opId: 'late-undo-halted', nowMs: nowMs + 310, auth: HUMAN_AUTH,
    event: { kind: 'OriginUndo', batchId: 'att-exp-halt', scopeId: 's1', reason: 'too late' },
  });
  assert.equal(lateUndo.decision.reason, 'UNDO_EXPIRED');
  assert.equal(lateUndo.state.taskStatus, 'HALTED');

  const openAfterExpire = frozenStep(lateUndo.state, {
    opId: 'open-while-halted', nowMs: nowMs + 320, auth: agentAuth('exec-1', 'att-sneak'),
    event: {
      kind: 'OpenAttempt',
      attemptId: 'att-sneak',
      taskId: 't1',
      toolId: 'sdk',
      clusterId: 'c1',
      executorId: 'exec-1',
      scopeId: 's1',
      classId: 'style',
      expectedScopeHash: computeScopeHash(lateUndo.state, 's1', 'style', nowMs + 320),
    },
  });
  assert.equal(openAfterExpire.decision.code, 'HALT');

  // 2. Origin check in AcquireLease, and lease.ownerId === attempt.executorId in SubmitBatch
  const base = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const sh = computeScopeHash(base, 's1', 'style', 100);
  const humanLease = frozenStep(base, {
    opId: 'l-human', nowMs: 100, auth: HUMAN_AUTH,
    event: { kind: 'AcquireLease', leaseId: 'lh', scopeId: 's1', classId: 'style', attemptId: 'a1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  });
  assert.equal(humanLease.decision.reason, 'FORBIDDEN_ORIGIN');

  const wrongAttemptLease = frozenStep(humanLease.state, {
    opId: 'l-wrong-att', nowMs: 110, auth: agentAuth('e1', 'other-att'),
    event: { kind: 'AcquireLease', leaseId: 'lwa', scopeId: 's1', classId: 'style', attemptId: 'a1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  });
  assert.equal(wrongAttemptLease.decision.reason, 'FORBIDDEN_ORIGIN');

  const thiefLease = frozenStep(wrongAttemptLease.state, {
    opId: 'l-thief', nowMs: 120, auth: agentAuth('thief', 'a1'),
    event: { kind: 'AcquireLease', leaseId: 'l-thief', scopeId: 's1', classId: 'style', attemptId: 'a1', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const openReal = frozenStep(thiefLease, {
    opId: 'o-real', nowMs: 130, auth: agentAuth('exec-1', 'a1'),
    event: { kind: 'OpenAttempt', attemptId: 'a1', taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: sh },
  }).state;
  const subStolenLease = frozenStep(openReal, {
    opId: 'sub-stolen', nowMs: 140, auth: agentAuth('exec-1', 'a1'),
    event: {
      kind: 'SubmitBatch',
      attemptId: 'a1',
      executorId: 'exec-1',
      leaseId: 'l-thief',
      leaseEpoch: 1,
      expectedScopeHash: sh,
      ops: [makeOp('o1', 'color', 'blue')],
      snapshot: makeSnapshot({ v: 1 }),
    },
  });
  assert.equal(subStolenLease.decision.reason, 'LEASE_CONFLICT');

  // 3. Bounded cluster retention (<= 64) and deduplication through lookupClusterOutcome
  let clState = createInitialState();
  for (let i = 0; i < 80; i += 1) {
    const patch = recordClusterOutcome(clState, 'bounded-tool', `cl-${i}`, 'CLEAN', i + 1);
    clState = { ...clState, ...patch };
  }
  assert.equal(clState.clusters.length, 64);
  assert.equal(clState.toolClusterStats['bounded-tool']?.cleanCount, 80);

  const hooks: DeterministicHooks = {
    lookupClusterOutcome: (toolId, clusterId) =>
      toolId === 'bounded-tool' && clusterId === 'cl-0' ? 'CLEAN' : null,
  };
  const dedupOld = recordClusterOutcome(clState, 'bounded-tool', 'cl-0', 'CLEAN', 81, hooks);
  assert.equal(dedupOld.toolClusterStats['bounded-tool']?.cleanCount, 80);

  const poisonOld = recordClusterOutcome(clState, 'bounded-tool', 'cl-0', 'VIOLATION', 82, hooks);
  assert.equal(poisonOld.toolClusterStats['bounded-tool']?.cleanCount, 79);
  assert.equal(poisonOld.toolClusterStats['bounded-tool']?.violationCount, 1);
});

test('C4: negative budget fields in SubmitBatch and HumanResume are rejected before serverSeq', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const auth = agentAuth('exec-1', 'neg-1');
  const submit = (extra: Record<string, number>): StepResult =>
    frozenStep(s0, {
      opId: `neg-submit-${JSON.stringify(extra)}`,
      nowMs: 100,
      auth,
      event: {
        kind: 'SubmitBatch',
        attemptId: 'neg-1',
        executorId: 'exec-1',
        leaseId: 'lease:neg-1',
        leaseEpoch: 1,
        expectedScopeHash: 'h',
        ops: [makeOp('btn', 'color', 'red')],
        snapshot: makeSnapshot('neg'),
        ...extra,
      },
    });
  for (const extra of [{ costEstimateMicroUnits: -5_000_000 }, { budgetCpuMs: -1 }]) {
    const res = submit(extra);
    assert.equal(res.schemaRejected, true, JSON.stringify(extra));
    assert.equal(res.decision.reason, 'SCHEMA_INVALID');
    assert.equal(res.logEntry, null);
    assert.equal(res.state.serverSeq, 0);
  }
  assert.equal(submit({ costEstimateMicroUnits: 0, budgetCpuMs: 0 }).schemaRejected, false);

  const paused: KernelState = { ...s0, taskStatus: 'PAUSED', pauseReason: 'BUDGET_EXHAUSTED' };
  for (const extra of [{ extraAttempts: -1 }, { extraCpuMs: -10 }, { extraCostMicroUnits: -10 }]) {
    const res = frozenStep(paused, {
      opId: `neg-resume-${JSON.stringify(extra)}`,
      nowMs: 100,
      auth: HUMAN_AUTH,
      event: { kind: 'HumanResume', scopeId: 's1', ...extra },
    });
    assert.equal(res.schemaRejected, true, JSON.stringify(extra));
    assert.equal(res.decision.reason, 'SCHEMA_INVALID');
    assert.deepEqual(res.state.policy, paused.policy);
  }
  const ok = frozenStep(paused, {
    opId: 'neg-resume-ok',
    nowMs: 100,
    auth: HUMAN_AUTH,
    event: { kind: 'HumanResume', scopeId: 's1', extraAttempts: 0, extraCpuMs: 5, extraCostMicroUnits: 7 },
  });
  assert.equal(ok.decision.reason, 'RESUMED');
});

test('an agent operation overtaken by the human priority lane does not get CLOCK_REGRESSION', async () => {
  let tick = 1000;
  const rt = new CertalRuntime({ store: new InMemoryStore(), clock: () => (tick += 1) });
  const budget = (i: number) =>
    rt.submit(`agent-${i}`, SYSTEM_AUTH, { kind: 'RuntimeBudgetReported', scopeId: 's1', cpuMs: 1, costMicroUnits: 1 });
  const edit = (i: number) =>
    rt.submit(`human-${i}`, HUMAN_AUTH, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'btn', field: 'color', value: i });

  // The agent submits first, the human later. The human lane is served first.
  const pending = [budget(1), budget(2), edit(1), budget(3), edit(2)];
  const results = await Promise.all(pending);
  for (const res of results) {
    assert.notEqual(res.decision.reason, 'CLOCK_REGRESSION');
    assert.equal(res.decision.code, 'ALLOW');
  }
  const times = rt.getStore().readLogFrom(0).map((row) => row.entry.timestampMs);
  assert.equal(times.length, 5);
  for (let i = 1; i < times.length; i += 1) assert.ok(times[i]! >= times[i - 1]!, 'log entry time must not go back');

  // An explicit time that goes back is still rejected by the kernel.
  const late = await rt.submit('explicit-late', HUMAN_AUTH, { kind: 'HumanHalt', scopeId: 's1', reason: 'x' }, 5);
  assert.equal(late.decision.reason, 'CLOCK_REGRESSION');
});

test('per-scope epoch: a human edit in another scope does not invalidate an agent attempt', () => {
  const prepare = (): { state: KernelState; nowMs: number } =>
    runAttemptThroughWitness(createAutonomyBypassState({ requiredWitnessStages: ['L0'] }), {
      attemptId: 'rz12',
      ops: [makeOp('btn', 'color', 'red')],
      snapshot: makeSnapshot('rz12'),
    });
  const finalize = (state: KernelState, nowMs: number): StepResult =>
    frozenStep(state, { opId: 'rz12:fin', nowMs, auth: agentAuth('exec-1', 'rz12'), event: { kind: 'FinalizeBatch', attemptId: 'rz12' } });
  const human = (state: KernelState, nowMs: number, event: EventEnvelope['event']): KernelState => {
    const res = frozenStep(state, { opId: `rz12:h:${nowMs}`, nowMs, auth: HUMAN_AUTH, event });
    assert.notEqual(res.decision.code, 'REJECT');
    return res.state;
  };

  // Another scope: the attempt in s1 stays valid, while the global epoch still grows (log order).
  {
    const { state, nowMs } = prepare();
    const edited = human(state, nowMs + 1, { kind: 'HumanEdit', scopeId: 's2', classId: 'style', objectId: 'card', field: 'gap', value: 4, autoPinTtlMs: 1 });
    assert.equal(edited.epoch, state.epoch + 1);
    const res = finalize(edited, nowMs + 10);
    assert.equal(res.decision.reason, 'BATCH_FINALIZED');
  }
  // Same scope, another class: the scope hash of (s1, style) does not change, so the scope epoch protects it.
  {
    const { state, nowMs } = prepare();
    const edited = human(state, nowMs + 1, { kind: 'HumanEdit', scopeId: 's1', classId: 'layout', objectId: 'frame', field: 'w', value: 10, autoPinTtlMs: 1 });
    assert.match(finalize(edited, nowMs + 10).decision.reason, /STALE_EPOCH/);
  }
  // Global human events invalidate attempts in every scope.
  {
    const { state, nowMs } = prepare();
    const halted = human(state, nowMs + 1, { kind: 'HumanHalt', scopeId: 's2', reason: 'stop' });
    const reset = human(halted, nowMs + 2, { kind: 'HumanReset', scopeId: 's2', reason: 'go' });
    assert.match(finalize(reset, nowMs + 10).decision.reason, /STALE_EPOCH/);
  }
  {
    const { state, nowMs } = prepare();
    const pinned = human(state, nowMs + 1, {
      kind: 'SetPin',
      pin: { pinId: 'wild', kind: 'N', scopeId: '*', classId: 'layout', ruleId: 'r', ownerId: 'pawel' },
    });
    assert.match(finalize(pinned, nowMs + 10).decision.reason, /STALE_EPOCH/);
  }
  // A pin in another scope does not invalidate the attempt in s1.
  {
    const { state, nowMs } = prepare();
    const pinned = human(state, nowMs + 1, {
      kind: 'SetPin',
      pin: { pinId: 'other', kind: 'H', scopeId: 's2', classId: 'style', ruleId: 'r', ownerId: 'pawel' },
    });
    assert.equal(finalize(pinned, nowMs + 10).decision.reason, 'BATCH_FINALIZED');
  }
});

test('OriginUndo with a field conflict follows the compensation policy: pause by default, abort, or force', () => {
  const effect = (key: string) => ({
    effectKey: key,
    recipientId: 'erp',
    supportsCas: true,
    actionPayload: { set: key },
    inversePayload: { unset: key },
  });
  const build = (): { state: KernelState; nowMs: number } => {
    const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
    const { state: verified, nowMs } = runAttemptThroughWitness(s0, {
      attemptId: 'rz15',
      ops: [
        makeOp('order', 'status', 'sent', { reversibility: 'COMPENSABLE', externalEffect: effect('k1') }),
        makeOp('order', 'note', 'auto', { opIndex: 1 }),
      ],
      snapshot: makeSnapshot('rz15'),
    });
    let state = frozenStep(verified, {
      opId: 'rz15:fin', nowMs: nowMs + 1, auth: agentAuth('exec-1', 'rz15'), event: { kind: 'FinalizeBatch', attemptId: 'rz15' },
    }).state;
    const effId = state.effects[0]!.effectId;
    for (const [i, outcome] of (['IN_FLIGHT', 'APPLIED'] as const).entries()) {
      state = frozenStep(state, {
        opId: `rz15:eff:${i}`, nowMs: nowMs + 2 + i, auth: SYSTEM_AUTH, event: { kind: 'EffectTransition', effectId: effId, outcome },
      }).state;
    }
    assert.equal(state.effects[0]!.status, 'APPLIED');
    return { state, nowMs: nowMs + 10 };
  };
  const undo = (
    state: KernelState,
    nowMs: number,
    compensationPolicy?: 'ABORT_ON_CONFLICT' | 'COMPENSATE_ONLY_IF_ALL_REVERTED' | 'FORCE_COMPENSATE',
  ): StepResult =>
    frozenStep(state, {
      opId: `rz15:undo:${compensationPolicy ?? 'default'}`,
      nowMs,
      auth: HUMAN_AUTH,
      event: { kind: 'OriginUndo', batchId: 'rz15', scopeId: 's1', reason: 'x', ...(compensationPolicy ? { compensationPolicy } : {}) },
    });
  const overwrite = (state: KernelState, nowMs: number, field: string): KernelState =>
    frozenStep(state, {
      opId: `rz15:h:${field}`, nowMs, auth: HUMAN_AUTH,
      event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'order', field, value: 'human', autoPinTtlMs: 1 },
    }).state;

  // No conflict: compensation is queued.
  {
    const { state, nowMs } = build();
    const res = undo(state, nowMs);
    assert.equal(res.undoReport?.compensationMode, 'QUEUED');
    assert.equal(res.intents.filter((i) => i.kind === 'Compensate').length, 1);
  }
  // Partial conflict: the human overwrote one of the two fields.
  {
    const { state, nowMs } = build();
    const edited = overwrite(state, nowMs, 'note');

    // Default policy: nothing changes, the task pauses and the operator decides.
    const res = undo(edited, nowMs + 1);
    assert.deepEqual(res.decision, { code: 'PAUSE', reason: 'UNDO_PARTIAL_CONFLICT_APPROVAL' });
    assert.equal(res.logEntry?.applied, false);
    assert.deepEqual(res.intents, []);
    assert.equal(res.undoReport?.appliedFields.length, 0);
    assert.equal(res.undoReport?.skippedConflicts.length, 1);
    assert.equal(res.state.taskStatus, 'PAUSED');
    assert.equal(res.state.pauseReason, 'UNDO_PARTIAL_CONFLICT_APPROVAL');
    assert.equal(res.state.batches[0]!.undone, false);
    assert.deepEqual(res.state.slots, edited.slots);
    assert.equal(res.state.effects[0]!.status, 'APPLIED');
    assert.deepEqual(undo(edited, nowMs + 1, 'COMPENSATE_ONLY_IF_ALL_REVERTED').decision, res.decision);

    // ABORT_ON_CONFLICT: rejected, nothing changes, the task keeps running.
    const aborted = undo(edited, nowMs + 1, 'ABORT_ON_CONFLICT');
    assert.deepEqual(aborted.decision, { code: 'REJECT', reason: 'UNDO_ABORTED_ON_CONFLICT' });
    assert.equal(aborted.state.taskStatus, 'ACTIVE');
    assert.deepEqual(aborted.state.slots, edited.slots);
    assert.equal(aborted.state.batches[0]!.undone, false);

    // FORCE_COMPENSATE, also after the pause: restore what is still the agent's and compensate.
    const forced = undo(res.state, nowMs + 2, 'FORCE_COMPENSATE');
    assert.equal(forced.decision.reason, 'ORIGIN_UNDO_APPLIED');
    assert.equal(forced.undoReport?.appliedFields.length, 1);
    assert.equal(forced.undoReport?.skippedConflicts.length, 1);
    assert.equal(forced.undoReport?.compensationMode, 'QUEUED');
    assert.equal(forced.intents.filter((i) => i.kind === 'Compensate').length, 1);
    assert.equal(forced.state.slots['s1\0style\0order\0note']?.value, 'human');
    assert.equal(forced.state.batches[0]!.undone, true);
  }
  // Full conflict: no local field was restored.
  {
    const { state, nowMs } = build();
    const res = undo(overwrite(overwrite(state, nowMs, 'note'), nowMs + 1, 'status'), nowMs + 2);
    assert.deepEqual(res.decision, { code: 'PAUSE', reason: 'UNDO_PARTIAL_CONFLICT_APPROVAL' });
    assert.equal(res.undoReport?.skippedConflicts.length, 2);
    assert.deepEqual(res.intents, []);
    assert.equal(res.state.effects[0]!.status, 'APPLIED');
  }
  // A conflict in a batch without external effects does not need the operator: the rest is restored.
  {
    const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
    const { state: verified, nowMs } = runAttemptThroughWitness(s0, {
      attemptId: 'plain',
      ops: [makeOp('doc', 'a', 1), makeOp('doc', 'b', 2, { opIndex: 1 })],
      snapshot: makeSnapshot('plain'),
    });
    const fin = frozenStep(verified, { opId: 'plain:fin', nowMs: nowMs + 1, auth: agentAuth('exec-1', 'plain'), event: { kind: 'FinalizeBatch', attemptId: 'plain' } }).state;
    const edited = frozenStep(fin, { opId: 'plain:h', nowMs: nowMs + 2, auth: HUMAN_AUTH, event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'doc', field: 'b', value: 'human', autoPinTtlMs: 1 } }).state;
    const res = frozenStep(edited, { opId: 'plain:undo', nowMs: nowMs + 3, auth: HUMAN_AUTH, event: { kind: 'OriginUndo', batchId: 'plain', scopeId: 's1', reason: 'x' } });
    assert.equal(res.decision.reason, 'ORIGIN_UNDO_APPLIED');
    assert.equal(res.undoReport?.appliedFields.length, 1);
    assert.equal(res.undoReport?.skippedConflicts.length, 1);
  }
});

test('C3: an agent cannot replace or remove a hard or timed pin, and manages only its own soft pins', () => {
  const s0 = createInitialState();
  const agent = agentAuth('exec-1', 'att-pin');
  const softPin = (pinId: string, ownerId: string) => ({ pinId, kind: 'N' as const, scopeId: 's1', classId: 'style', ruleId: 'r', ownerId });
  const setPin = (state: KernelState, auth: AuthContext, pin: PinPolicy, nowMs: number): StepResult =>
    frozenStep(state, { opId: `pin-${nowMs}`, nowMs, auth, event: { kind: 'SetPin', pin } });

  const hard = setPin(s0, HUMAN_AUTH, { pinId: 'guard', kind: 'H', scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'pawel' }, 10).state;
  const edited = frozenStep(hard, { opId: 'edit', nowMs: 20, auth: HUMAN_AUTH, event: { kind: 'HumanEdit', scopeId: 's1', classId: 'layout', objectId: 'o', field: 'f', value: 1 } }).state;
  const autoPinId = edited.pins.find((p) => p.kind === 'T')!.pinId;

  // Same pinId, soft kind: the hard pin and the timed pin must survive.
  for (const pinId of ['guard', autoPinId]) {
    const res = setPin(edited, agent, softPin(pinId, 'exec-1'), 30);
    assert.equal(res.decision.reason, 'FORBIDDEN_PIN_OP', pinId);
    assert.equal(res.logEntry?.applied, false);
    assert.deepEqual(res.state.pins, edited.pins);
  }
  // An agent's soft pin must name the agent as its owner.
  assert.equal(setPin(edited, agent, softPin('mine', 'pawel'), 31).decision.reason, 'FORBIDDEN_PIN_OP');
  const own = setPin(edited, agent, softPin('mine', 'exec-1'), 32);
  assert.equal(own.decision.reason, 'PIN_SET');
  // Another agent can neither replace nor remove it.
  const other = agentAuth('exec-2', 'att-other');
  assert.equal(setPin(own.state, other, softPin('mine', 'exec-2'), 33).decision.reason, 'FORBIDDEN_PIN_OP');
  const removeByOther = frozenStep(own.state, { opId: 'rm-other', nowMs: 34, auth: other, event: { kind: 'RemovePin', pinId: 'mine', scopeId: 's1', reason: 'x' } });
  assert.equal(removeByOther.decision.reason, 'FORBIDDEN_PIN_OP');
  const removeByOwner = frozenStep(own.state, { opId: 'rm-own', nowMs: 35, auth: agent, event: { kind: 'RemovePin', pinId: 'mine', scopeId: 's1', reason: 'x' } });
  assert.equal(removeByOwner.decision.reason, 'PIN_REMOVED');

  // While the task is paused, only a human may touch pins.
  const paused: KernelState = { ...own.state, taskStatus: 'PAUSED', pauseReason: 'BUDGET_EXHAUSTED' };
  assert.equal(setPin(paused, agent, softPin('later', 'exec-1'), 40).decision.code, 'PAUSE');
  const rmPaused = frozenStep(paused, { opId: 'rm-paused', nowMs: 41, auth: agent, event: { kind: 'RemovePin', pinId: 'mine', scopeId: 's1', reason: 'x' } });
  assert.equal(rmPaused.decision.code, 'PAUSE');
  assert.equal(setPin(paused, HUMAN_AUTH, { pinId: 'h2', kind: 'H', scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'pawel' }, 42).decision.reason, 'PIN_SET');
});

test('C4: negative pin penalty, expiry and TTL fields are rejected before serverSeq', () => {
  const s0 = createInitialState();
  const agent = agentAuth('exec-1', 'att-neg');
  const basePin = { pinId: 'p', kind: 'N' as const, scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'exec-1' };
  const cases: EventEnvelope['event'][] = [
    { kind: 'SetPin', pin: { ...basePin, costPenaltyMicroUnits: -10_000_000 } },
    { kind: 'SetPin', pin: { ...basePin, expiresAtMs: -1 } },
    { kind: 'SetPin', pin: { ...basePin, contractVersion: -1 } },
    { kind: 'AcquireLease', leaseId: 'l', scopeId: 's1', classId: 'style', attemptId: 'att-neg', ttlMs: -5, units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
    { kind: 'RenewLease', leaseId: 'l', leaseEpoch: 1, ttlMs: -5 },
    { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'o', field: 'f', value: 1, autoPinTtlMs: -1 },
  ];
  cases.forEach((event, i) => {
    const res = frozenStep(s0, { opId: `neg-${i}`, nowMs: 10, auth: event.kind === 'HumanEdit' ? HUMAN_AUTH : agent, event });
    assert.equal(res.schemaRejected, true, JSON.stringify(event));
    assert.equal(res.decision.reason, 'SCHEMA_INVALID');
    assert.equal(res.state.serverSeq, 0);
  });
  const ok = frozenStep(s0, { opId: 'pin-ok', nowMs: 10, auth: agent, event: { kind: 'SetPin', pin: { ...basePin, costPenaltyMicroUnits: 0, expiresAtMs: 0 } } });
  assert.equal(ok.schemaRejected, false);
});

test('SubmitBatch rejects a malformed operation before serverSeq', () => {
  const s0 = createInitialState();
  const good = makeOp('btn', 'color', 'red');
  const submit = (ops: unknown[]): StepResult =>
    frozenStep(s0, {
      opId: `ops-${JSON.stringify(ops).length}-${Math.abs(JSON.stringify(ops).split('').reduce((a, c) => (a * 31 + c.charCodeAt(0)) | 0, 7))}`,
      nowMs: 10,
      auth: agentAuth('exec-1', 'att-ops'),
      event: { kind: 'SubmitBatch', attemptId: 'att-ops', executorId: 'exec-1', leaseId: 'l', leaseEpoch: 1, expectedScopeHash: 'h', ops: ops as StateOp[], snapshot: makeSnapshot('ops') },
    });
  const effect = { effectKey: 'k', recipientId: 'erp', supportsCas: true, actionPayload: {} };
  const bad: unknown[] = [
    { ...good, reversibility: 'WEIRD' },
    { ...good, reversibility: undefined },
    { ...good, objectId: '' },
    { ...good, classId: 7 },
    { ...good, field: '' },
    { ...good, opIndex: -1 },
    { ...good, expectedBeforeRev: -1 },
    { ...good, parentObjectId: 5 },
    { ...good, externalEffect: { ...effect, effectKey: '' } },
    { ...good, externalEffect: { ...effect, recipientId: 9 } },
    { ...good, externalEffect: { ...effect, supportsCas: 'yes' } },
    { ...good, externalEffect: 'nope' },
    null,
    'op',
  ];
  for (const op of bad) {
    const res = submit([good, op]);
    assert.equal(res.schemaRejected, true, JSON.stringify(op));
    assert.equal(res.decision.reason, 'SCHEMA_INVALID');
  }
  assert.equal(submit([good, { ...good, opIndex: 1, field: 'gap', externalEffect: effect }]).schemaRejected, false);
});

test('a repeated request leaves the state as it is, also when it carried secrets', () => {
  const env: EventEnvelope = {
    opId: 'op-repeat',
    nowMs: 100,
    auth: HUMAN_AUTH,
    event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'card', field: 'color', value: 'blue' },
  };
  const first = frozenStep(createInitialState(), env);
  assert.equal(first.decision.code, 'ALLOW');
  const hash = computeStateHash(first.state);
  let state = first.state;
  for (let i = 0; i < 50; i += 1) {
    const again = frozenStep(state, { ...env, nowMs: 100 + i, dp1Meta: { redactedCount: 1 + (i % 3) } });
    assert.equal(again.idempotentReplay, true);
    assert.equal(again.logEntry, null);
    assert.equal(again.decision.reason, 'HUMAN_EDIT_APPLIED');
    // No log entry, so no change: the state that the log gives stays the live state.
    assert.equal(again.state, state);
    assert.equal(computeStateHash(again.state), hash);
    state = again.state;
  }
});

test('a log entry binds the whole envelope: the roles, the auth method and every other field', () => {
  const base: EventEnvelope = {
    opId: 'op-bind',
    nowMs: 100,
    auth: HUMAN_AUTH,
    event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'card', field: 'color', value: 'blue' },
  };
  const entryOf = (envelope: EventEnvelope) => {
    const res = frozenStep(createInitialState(), envelope);
    assert.ok(res.logEntry);
    return res.logEntry;
  };
  const entry = entryOf(base);
  assert.equal(entry.schemaVersion, 2);
  assert.equal(entry.envelopeHash, hashCanonical('envelope', 1, base));
  const variants: readonly EventEnvelope[] = [
    { ...base, auth: { ...HUMAN_AUTH, authMethod: 'forged' } },
    { ...base, auth: { ...HUMAN_AUTH, roles: ['operator', 'admin'] } },
    { ...base, auth: { ...HUMAN_AUTH, note: 'added' } as AuthContext },
    { ...base, note: 'added' } as EventEnvelope,
    { ...base, dp1Meta: { redactedCount: 1 } },
  ];
  for (const variant of variants) {
    const other = entryOf(variant);
    // The event is the same one, so only the envelope hash tells the two entries apart.
    assert.equal(other.payloadHash, entry.payloadHash, JSON.stringify(variant));
    assert.notEqual(other.envelopeHash, entry.envelopeHash, JSON.stringify(variant));
    assert.notEqual(other.entryHash, entry.entryHash, JSON.stringify(variant));
  }
  // A float anywhere in the envelope is refused before the entry is made, as it is inside the event.
  const withFloat = frozenStep(createInitialState(), { ...base, auth: { ...HUMAN_AUTH, weight: 0.5 } as AuthContext });
  assert.equal(withFloat.schemaRejected, true);
  assert.equal(withFloat.decision.reason, 'FLOAT_NOT_ALLOWED');
});

/** Opens an attempt with a lease and submits a batch. Returns the result of the submit. */
function submitAttempt(
  state: KernelState,
  attemptId: string,
  ops: readonly StateOp[],
  nowMs: number,
  hooks?: DeterministicHooks,
  scopeId = 's1',
): StepResult {
  const auth = agentAuth('exec-1', attemptId);
  const scopeHash = computeScopeHash(state, scopeId, 'style', nowMs);
  let st = frozenStep(state, {
    opId: `${attemptId}:lease`, nowMs, auth,
    event: { kind: 'AcquireLease', leaseId: `lease:${attemptId}`, scopeId, classId: 'style', attemptId, units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
  }).state;
  const lease = st.leases.find((l) => l.leaseId === `lease:${attemptId}`);
  assert.ok(lease, `${attemptId}: no lease`);
  st = frozenStep(st, {
    opId: `${attemptId}:open`, nowMs, auth,
    event: { kind: 'OpenAttempt', attemptId, taskId: 't1', toolId: 'sdk', clusterId: 'c1', executorId: 'exec-1', scopeId, classId: 'style', expectedScopeHash: scopeHash },
  }).state;
  return frozenStep(st, {
    opId: `${attemptId}:submit`, nowMs, auth,
    event: { kind: 'SubmitBatch', attemptId, executorId: 'exec-1', leaseId: `lease:${attemptId}`, leaseEpoch: lease.leaseEpoch, expectedScopeHash: scopeHash, ops, snapshot: makeSnapshot({ attemptId }) },
  }, hooks);
}

function effectOp(objectId: string, key: string, payload: unknown, opts?: Partial<StateOp> & { recipientId?: string; supportsCas?: boolean }): StateOp {
  return makeOp(objectId, 'status', 'sent', {
    ...opts,
    externalEffect: { effectKey: key, recipientId: opts?.recipientId ?? 'erp', supportsCas: opts?.supportsCas ?? false, actionPayload: payload, inversePayload: { undo: key } },
  });
}

/** Runs one batch to the end of FinalizeBatch and returns that result. */
function finalizeAttempt(state: KernelState, attemptId: string, ops: readonly StateOp[], nowStart: number, scopeId = 's1'): StepResult {
  const verified = runAttemptThroughWitness(state, { attemptId, ops, snapshot: makeSnapshot({ attemptId }), nowStart, scopeId });
  return frozenStep(verified.state, {
    opId: `${attemptId}:fin`, nowMs: verified.nowMs + 1, auth: agentAuth('exec-1', attemptId),
    event: { kind: 'FinalizeBatch', attemptId },
  });
}

function transition(state: KernelState, effectId: string, outcome: 'IN_FLIGHT' | 'APPLIED' | 'UNKNOWN' | 'REFUSED', nowMs: number): KernelState {
  const res = frozenStep(state, {
    opId: `tr:${effectId}:${outcome}:${nowMs}`, nowMs, auth: SYSTEM_AUTH,
    event: { kind: 'EffectTransition', effectId, outcome },
  });
  assert.equal(res.logEntry?.applied, true, `${outcome}: ${res.decision.reason}`);
  return res.state;
}

test('an effect key is used once: a later batch with the same key is refused and nothing is sent again', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const first = finalizeAttempt(s0, 'att-1', [effectOp('order', 'pay-1', { amount: 1 })], 1000);
  assert.equal(first.decision.reason, 'BATCH_FINALIZED');
  const deliver = first.intents.filter((i) => i.kind === 'Deliver');
  assert.equal(deliver.length, 1);
  // The key travels with the intent, so the command that sends the effect can pass it on.
  assert.equal(deliver[0]?.kind === 'Deliver' && deliver[0].effectKey, 'pay-1');
  const effectId = first.state.effects[0]!.effectId;

  // The first delivery passes through every state. In each of them a retry with the same key sends nothing.
  const inFlight = transition(first.state, effectId, 'IN_FLIGHT', 2000);
  const unknown = transition(inFlight, effectId, 'UNKNOWN', 2010);
  const applied = transition(unknown, effectId, 'APPLIED', 2020);
  const refused = transition(inFlight, effectId, 'REFUSED', 2020);
  const stages: readonly (readonly [string, KernelState])[] = [['INTENT', first.state], ['IN_FLIGHT', inFlight], ['UNKNOWN', unknown], ['APPLIED', applied], ['DELIVERY_FAILED', refused]];
  for (const [status, state] of stages) {
    assert.equal(state.effects[0]?.status, status);
    const fresh = { expectedBeforeRev: 1, beforeValue: 'sent' };
    const same = submitAttempt(state, `retry-${status}`, [effectOp('order', 'pay-1', { amount: 1 }, fresh)], 3000);
    assert.equal(same.decision.code, 'REJECT', status);
    assert.equal(same.decision.reason, 'EFFECT_KEY_ALREADY_USED', status);
    assert.equal(same.logEntry?.applied, false);
    assert.deepEqual(same.intents, []);
    assert.equal(same.state.effects.length, 1, status);
    // A refusal for a used key is an answer, not a fault of the agent.
    assert.equal(same.state.budgets.failStreak, state.budgets.failStreak);

    const changed = submitAttempt(state, `conflict-${status}`, [effectOp('order', 'pay-1', { amount: 2 }, fresh)], 3000);
    assert.equal(changed.decision.reason, 'EFFECT_KEY_CONFLICT', status);
    assert.deepEqual(changed.intents, []);

    // The key belongs to one recipient. Another recipient and another key are free.
    assert.equal(submitAttempt(state, `other-tool-${status}`, [effectOp('order', 'pay-1', { amount: 1 }, { ...fresh, recipientId: 'crm' })], 3000).decision.reason, 'VERIFY_DISPATCHED');
    assert.equal(submitAttempt(state, `other-key-${status}`, [effectOp('order', 'pay-2', { amount: 1 }, fresh)], 3000).decision.reason, 'VERIFY_DISPATCHED');
  }
});

test('an effect key is checked again at the end of a batch, in one batch, and against effects that the state no longer holds', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });

  // Two attempts in two scopes pass the submit with the same key. Only the first one to finalize sends.
  const a = runAttemptThroughWitness(s0, { attemptId: 'race-a', scopeId: 's1', ops: [effectOp('order', 'pay-9', { amount: 1 })], snapshot: makeSnapshot({ a: 1 }), nowStart: 1000 });
  const b = runAttemptThroughWitness(a.state, { attemptId: 'race-b', scopeId: 's2', ops: [effectOp('order', 'pay-9', { amount: 1 })], snapshot: makeSnapshot({ b: 1 }), nowStart: a.nowMs });
  const finA = frozenStep(b.state, { opId: 'race-a:fin', nowMs: b.nowMs + 1, auth: agentAuth('exec-1', 'race-a'), event: { kind: 'FinalizeBatch', attemptId: 'race-a' } });
  assert.equal(finA.decision.reason, 'BATCH_FINALIZED');
  assert.equal(finA.intents.filter((i) => i.kind === 'Deliver').length, 1);
  const finB = frozenStep(finA.state, { opId: 'race-b:fin', nowMs: b.nowMs + 2, auth: agentAuth('exec-1', 'race-b'), event: { kind: 'FinalizeBatch', attemptId: 'race-b' } });
  assert.equal(finB.decision.code, 'REJECT');
  assert.equal(finB.decision.reason, 'EFFECT_KEY_ALREADY_USED');
  assert.deepEqual(finB.intents, []);
  assert.equal(finB.state.effects.length, 1);
  assert.equal(finB.state.batches.length, 1);
  assert.equal(finB.state.slots['s2\0style\0order\0status'], undefined);

  // The same key twice in one batch.
  const twice = submitAttempt(s0, 'twice', [effectOp('o1', 'pay-3', { amount: 1 }), effectOp('o2', 'pay-3', { amount: 1 }, { opIndex: 1 })], 1000);
  assert.equal(twice.decision.code, 'REJECT');
  assert.equal(twice.decision.reason, 'DUPLICATE_EFFECT_KEY');
  assert.equal(submitAttempt(s0, 'two-tools', [effectOp('o1', 'pay-3', { amount: 1 }), effectOp('o2', 'pay-3', { amount: 1 }, { opIndex: 1, recipientId: 'crm' })], 1000).decision.reason, 'VERIFY_DISPATCHED');

  // The state keeps a bounded list of effects. The index of the store answers for the older ones.
  const payloadHash = computeEffectPayloadHash({ amount: 1 });
  const lookups: string[] = [];
  const hooks: DeterministicHooks = {
    lookupEffectKey: (recipientId, effectKey) => {
      lookups.push(`${recipientId}/${effectKey}`);
      return recipientId === 'erp' && effectKey === 'pay-old' ? { effectId: 'e-old', payloadHash } : null;
    },
  };
  assert.equal(submitAttempt(s0, 'old-same', [effectOp('order', 'pay-old', { amount: 1 })], 1000, hooks).decision.reason, 'EFFECT_KEY_ALREADY_USED');
  assert.equal(submitAttempt(s0, 'old-changed', [effectOp('order', 'pay-old', { amount: 2 })], 1000, hooks).decision.reason, 'EFFECT_KEY_CONFLICT');
  assert.equal(submitAttempt(s0, 'old-free', [effectOp('order', 'pay-new', { amount: 1 })], 1000, hooks).decision.reason, 'VERIFY_DISPATCHED');
  assert.deepEqual(lookups, ['erp/pay-old', 'erp/pay-old', 'erp/pay-new']);
  const verified = runAttemptThroughWitness(s0, { attemptId: 'old-late', ops: [effectOp('order', 'pay-old', { amount: 1 })], snapshot: makeSnapshot({ c: 1 }), nowStart: 1000 });
  const late = frozenStep(verified.state, { opId: 'old-late:fin', nowMs: verified.nowMs + 1, auth: agentAuth('exec-1', 'old-late'), event: { kind: 'FinalizeBatch', attemptId: 'old-late' } }, hooks);
  assert.equal(late.decision.reason, 'EFFECT_KEY_ALREADY_USED');
  assert.deepEqual(late.intents, []);
});

test('undo of a reversible batch with a delivered effect compensates it or hands it to the operator', () => {
  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  const undoOf = (batchId: string, nowMs: number): EventEnvelope => ({ opId: `undo:${batchId}`, nowMs, auth: HUMAN_AUTH, event: { kind: 'OriginUndo', batchId, scopeId: 's1', reason: 'revert' } });
  const delivered = (attemptId: string, supportsCas: boolean, outcome: 'APPLIED' | 'REFUSED'): KernelState => {
    const fin = finalizeAttempt(s0, attemptId, [effectOp('order', `key-${attemptId}`, { amount: 1 }, { supportsCas, reversibility: 'REVERSIBLE' })], 1000);
    assert.equal(fin.state.batches[0]?.reversibility, 'REVERSIBLE');
    const effectId = fin.state.effects[0]!.effectId;
    return transition(transition(fin.state, effectId, 'IN_FLIGHT', 2000), effectId, outcome, 2010);
  };

  // The tool cannot take the effect back: the undo restores the fields and stops for the operator.
  const manual = frozenStep(delivered('no-cas', false, 'APPLIED'), undoOf('no-cas', 3000));
  assert.equal(manual.decision.code, 'PAUSE');
  assert.equal(manual.decision.reason, 'MANUAL_COMPENSATION_REQUIRED');
  assert.equal(manual.undoReport?.compensationMode, 'MANUAL_REQUIRED');
  assert.equal(manual.state.effects[0]?.status, 'MANUAL_COMPENSATION_REQUIRED');
  assert.equal(manual.state.taskStatus, 'PAUSED');
  assert.deepEqual(manual.intents, []);

  // The tool can take it back: the compensation is queued with a key of its own.
  const queued = frozenStep(delivered('cas', true, 'APPLIED'), undoOf('cas', 3000));
  assert.equal(queued.decision.reason, 'ORIGIN_UNDO_APPLIED');
  assert.equal(queued.undoReport?.compensationMode, 'QUEUED');
  assert.equal(queued.intents.length, 1);
  const compensate = queued.intents[0];
  assert.ok(compensate?.kind === 'Compensate');
  assert.equal(compensate.effectKey, 'key-cas/undo');
  assert.deepEqual(compensate.inversePayload, { undo: 'key-cas' });
  assert.equal(queued.state.effects.at(-1)?.status, 'COMP_INTENT');

  // An effect that the recipient refused left nothing behind, so the undo is a plain success.
  const nothing = frozenStep(delivered('refused', false, 'REFUSED'), undoOf('refused', 3000));
  assert.equal(nothing.decision.reason, 'ORIGIN_UNDO_APPLIED');
  assert.equal(nothing.undoReport?.compensationMode, 'NONE');

  // A field conflict next to a delivered effect waits for the operator, as it does for a compensable batch.
  const overwritten = frozenStep(delivered('conflict', true, 'APPLIED'), {
    opId: 'human-over', nowMs: 2500, auth: HUMAN_AUTH,
    event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'order', field: 'status', value: 'human', autoPinTtlMs: 1 },
  }).state;
  const conflict = frozenStep(overwritten, undoOf('conflict', 3000));
  assert.equal(conflict.decision.reason, 'UNDO_PARTIAL_CONFLICT_APPROVAL');
  assert.deepEqual(conflict.intents, []);
});

test('C3: the pin that a human edit sets always expires, after the time of the policy or of the event', () => {
  const edit = (state: KernelState, nowMs: number, extra: { autoPinTtlMs?: number } = {}): StepResult =>
    frozenStep(state, {
      opId: `edit-${nowMs}`, nowMs, auth: HUMAN_AUTH,
      event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'card', field: 'color', value: nowMs, ...extra },
    });
  const autoPin = (state: KernelState): PinPolicy | undefined => state.pins.find((p) => p.pinId.startsWith('auto-t:s1:style:'));
  const agentAt = (state: KernelState, nowMs: number): string =>
    submitAttempt(state, `agent-${nowMs}`, [makeOp('card', 'gap', 4)], nowMs).decision.reason;

  const s0 = createAutonomyBypassState({ requiredWitnessStages: ['L0'] });
  assert.equal(s0.policy.autoPinTtlMs, 600_000);

  // No time in the event: the policy gives it. A pin without an end would hold the scope for good.
  const byPolicy = edit(s0, 1000).state;
  assert.equal(autoPin(byPolicy)?.kind, 'T');
  assert.equal(autoPin(byPolicy)?.expiresAtMs, 601_000);
  assert.equal(agentAt(byPolicy, 2000), 'PIN_TEMP_BLOCKED');
  assert.equal(agentAt(byPolicy, 600_999), 'PIN_TEMP_BLOCKED');
  assert.equal(agentAt(byPolicy, 601_000), 'VERIFY_DISPATCHED');

  // The event may name its own time, shorter or longer.
  assert.equal(autoPin(edit(s0, 1000, { autoPinTtlMs: 5 }).state)?.expiresAtMs, 1005);
  assert.equal(autoPin(edit(s0, 1000, { autoPinTtlMs: 0 }).state)?.expiresAtMs, 1000);
  assert.equal(autoPin(edit(s0, 1000, { autoPinTtlMs: 900_000 }).state)?.expiresAtMs, 901_000);

  // The policy value can change, and it is at least one millisecond.
  const short = createAutonomyBypassState({ requiredWitnessStages: ['L0'], autoPinTtlMs: 50 });
  assert.equal(autoPin(edit(short, 1000).state)?.expiresAtMs, 1050);
  const updated = frozenStep(s0, { opId: 'pol', nowMs: 500, auth: HUMAN_AUTH, event: { kind: 'PolicyUpdated', policy: { autoPinTtlMs: 70 } } });
  assert.equal(updated.decision.reason, 'POLICY_UPDATED');
  assert.equal(autoPin(edit(updated.state, 1000).state)?.expiresAtMs, 1070);
  for (const bad of [0, -1]) {
    const refused = frozenStep(s0, { opId: `pol-${bad}`, nowMs: 500, auth: HUMAN_AUTH, event: { kind: 'PolicyUpdated', policy: { autoPinTtlMs: bad } } });
    assert.equal(refused.decision.reason, 'INVALID_POLICY_BOUNDS');
    assert.equal(refused.state.policy.autoPinTtlMs, 600_000);
  }

  // A second edit replaces the pin, so the time runs from the last edit.
  const twice = edit(byPolicy, 300_000).state;
  assert.equal(twice.pins.filter((p) => p.pinId.startsWith('auto-t:s1:style:')).length, 1);
  assert.equal(autoPin(twice)?.expiresAtMs, 900_000);

  // The human can release the scope before the time is up.
  const pinId = autoPin(byPolicy)?.pinId as string;
  const released = frozenStep(byPolicy, { opId: 'unpin', nowMs: 2000, auth: HUMAN_AUTH, event: { kind: 'RemovePin', pinId, scopeId: 's1', reason: 'done editing' } });
  assert.equal(released.decision.reason, 'PIN_REMOVED');
  assert.equal(agentAt(released.state, 2001), 'VERIFY_DISPATCHED');
});
