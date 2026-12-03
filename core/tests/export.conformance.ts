/**
 * Exporter of differential conformance vectors.
 *
 * Each JSONL line holds the input state, the envelope, the oracle answers (hashes and hooks
 * computed by the TypeScript kernel) and the expected result of `step()`. The `certal_conformance`
 * binary (Lean 4) runs the same step on the formal model and compares the result field by field.
 *
 * Usage: node core/tests/export.conformance.ts <output.jsonl>
 * The output is deterministic: scripted cases plus a random walk seeded with 0x5A0D2026.
 */
import fs from 'node:fs';
import path from 'node:path';
import {
  computeEffectPayloadHash,
  computePolicyHash,
  computeScopeHash,
  computeVerifyId,
  createInitialState,
  createKeyringSignatureVerifier,
  deepFreeze,
  hashBinding,
  hashCanonical,
  pendingVerifyEpoch,
  signApprovalHmac,
  step,
} from '../kernel/index.ts';
import type {
  ApprovalToken,
  AttemptState,
  AuthContext,
  DeterministicHooks,
  EffectKeyRecord,
  EffectRecord,
  EventEnvelope,
  InputSnapshot,
  Intent,
  KernelEvent,
  KernelState,
  OpIndexRecord,
  PinPolicy,
  PolicyConfig,
  StateOp,
  StateSlotValue,
  StepResult,
  WitnessStage,
} from '../kernel/index.ts';

const SEED = 0x5a0d2026;
const MIN_VECTORS = 5000;
const TS_EMPTY_SNAPSHOT_HASH = hashCanonical('empty_snapshot', 1, null);
const LEAN_EMPTY_SNAPSHOT_HASH = 'empty_snapshot_v1';
const HMAC_KEY_ID = 'k1';
const HMAC_SECRET = 'conformance-fixture-secret';
const VERIFIER = createKeyringSignatureVerifier({ hmacSecrets: { [HMAC_KEY_ID]: HMAC_SECRET } });
const STAGES: readonly WitnessStage[] = ['L0', 'L1', 'L2', 'L3'];

type Json = null | boolean | number | string | Json[] | { [key: string]: Json };

// ---------------------------------------------------------------------------
// PRNG (mulberry32). Deterministic, no Math.random().
// ---------------------------------------------------------------------------

class Rng {
  private s: number;
  constructor(seed: number) {
    this.s = seed >>> 0;
  }
  next(): number {
    this.s = (this.s + 0x6d2b79f5) >>> 0;
    let t = this.s;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  }
  int(n: number): number {
    return Math.floor(this.next() * n);
  }
  chance(p: number): boolean {
    return this.next() < p;
  }
  pick<T>(items: readonly T[]): T {
    const item = items[this.int(items.length)];
    if (item === undefined) throw new Error('Rng.pick: empty list');
    return item;
  }
}

// ---------------------------------------------------------------------------
// Encoding: TypeScript values -> JSON in the shape of the Lean types
// ---------------------------------------------------------------------------

function stable(value: unknown): string {
  if (value === undefined) return 'undefined';
  if (value === null || typeof value !== 'object') return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map((v) => stable(v)).join(',')}]`;
  const rec = value as Record<string, unknown>;
  const keys = Object.keys(rec)
    .filter((k) => rec[k] !== undefined)
    .sort();
  return `{${keys.map((k) => `${JSON.stringify(k)}:${stable(rec[k])}`).join(',')}}`;
}

/** The kernel stores a missing inverse payload as null, so null and undefined both mean absent here. */
function optVal(value: unknown): string | null {
  return value === undefined || value === null ? null : stable(value);
}

function plain(value: unknown): Json {
  return JSON.parse(JSON.stringify(value)) as Json;
}

function encOp(op: StateOp): Json {
  return {
    opIndex: op.opIndex,
    objectId: op.objectId,
    classId: op.classId,
    field: op.field,
    expectedBeforeRev: op.expectedBeforeRev,
    beforeValue: stable(op.beforeValue),
    afterValue: stable(op.afterValue),
    reversibility: op.reversibility,
    parentObjectId: op.parentObjectId ?? null,
    externalEffect: op.externalEffect
      ? {
          effectKey: op.externalEffect.effectKey,
          recipientId: op.externalEffect.recipientId,
          supportsCas: op.externalEffect.supportsCas,
          actionPayload: stable(op.externalEffect.actionPayload),
          inversePayload: optVal(op.externalEffect.inversePayload),
        }
      : null,
  };
}

function encSlot(slot: StateSlotValue): Json {
  return {
    objectId: slot.objectId,
    classId: slot.classId,
    field: slot.field,
    rev: slot.rev,
    value: stable(slot.value),
    owner: plain(slot.owner),
    batchId: slot.batchId,
    parentObjectId: slot.parentObjectId ?? null,
  };
}

function encAttempt(a: AttemptState): Json {
  return {
    ...(plain({ ...a, ops: undefined }) as { [key: string]: Json }),
    ops: a.ops.map(encOp),
  };
}

function encEffect(e: EffectRecord): Json {
  return {
    ...(plain({ ...e, actionPayload: undefined, inversePayload: undefined }) as { [key: string]: Json }),
    actionPayload: stable(e.actionPayload),
    inversePayload: optVal(e.inversePayload),
  };
}

function encIntent(i: Intent): Json {
  switch (i.kind) {
    case 'Deliver':
      return { ...(plain({ ...i, payload: undefined }) as { [key: string]: Json }), payload: stable(i.payload) };
    case 'Compensate':
      return {
        ...(plain({ ...i, inversePayload: undefined }) as { [key: string]: Json }),
        inversePayload: optVal(i.inversePayload),
      };
    default:
      return plain(i);
  }
}

function encState(s: KernelState): Json {
  return {
    schemaVersion: s.schemaVersion,
    serverSeq: s.serverSeq,
    epoch: s.epoch,
    scopeEpochs: Object.keys(s.scopeEpochs).map((scopeId) => ({ scopeId, epoch: s.scopeEpochs[scopeId] ?? 0 })),
    lastNowMs: s.lastNowMs,
    taskStatus: s.taskStatus,
    haltReason: s.haltReason,
    pauseReason: s.pauseReason,
    policy: plain(s.policy),
    policyHash: s.policyHash,
    slots: Object.keys(s.slots).map((key) => {
      const parts = key.split('\0');
      const slot = s.slots[key];
      if (parts.length !== 4 || !slot) throw new Error(`Unexpected slot key: ${JSON.stringify(key)}`);
      return {
        key: { scopeId: parts[0]!, classId: parts[1]!, objectId: parts[2]!, field: parts[3]! },
        value: encSlot(slot),
      };
    }),
    pins: plain(s.pins),
    leases: plain(s.leases),
    nextLeaseEpoch: s.nextLeaseEpoch,
    activeAttempts: s.activeAttempts.map(encAttempt),
    recentArchivedAttempts: s.recentArchivedAttempts.map(encAttempt),
    batches: s.batches.map((b) => ({
      ...(plain({ ...b, ops: undefined }) as { [key: string]: Json }),
      ops: b.ops.map(encOp),
    })),
    effects: s.effects.map(encEffect),
    spentApprovals: plain(s.spentApprovals),
    budgets: plain(s.budgets),
    undoExpiredScopes: plain(s.undoExpiredScopes),
    toolClusterStats: Object.keys(s.toolClusterStats).map((toolId) => ({
      toolId,
      stats: plain(s.toolClusterStats[toolId]),
    })),
    clusters: plain(s.clusters),
    recentOps: plain(s.recentOps),
    lastEntryHash: s.lastEntryHash,
    metrics: plain(s.metrics),
  };
}

function containsFloat(value: unknown): boolean {
  if (typeof value === 'number') return !Number.isSafeInteger(value);
  if (value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) return value.some((v) => containsFloat(v));
  return Object.values(value as Record<string, unknown>).some((v) => containsFloat(v));
}

function encEvent(ev: KernelEvent): Json {
  switch (ev.kind) {
    case 'HumanEdit':
      return {
        kind: ev.kind,
        scopeId: ev.scopeId,
        classId: ev.classId,
        objectId: ev.objectId,
        field: ev.field,
        value: stable(ev.value),
        parentObjectId: ev.parentObjectId ?? null,
        autoPinTtlMs: ev.autoPinTtlMs ?? null,
      };
    case 'SubmitBatch':
      return {
        kind: ev.kind,
        attemptId: ev.attemptId,
        executorId: ev.executorId,
        leaseId: ev.leaseId,
        leaseEpoch: ev.leaseEpoch,
        expectedScopeHash: ev.expectedScopeHash,
        ops: ev.ops.map(encOp),
        snapshot: plain(ev.snapshot),
        optimizationEnabled: ev.optimizationEnabled ?? false,
        budgetCpuMs: ev.budgetCpuMs ?? null,
        requireNearMiss: ev.requireNearMiss ?? null,
        costEstimateMicroUnits: ev.costEstimateMicroUnits ?? null,
        hasBlobRef: ev.blobRef !== undefined,
      };
    case 'OriginUndo':
      return {
        kind: ev.kind,
        batchId: ev.batchId,
        scopeId: ev.scopeId,
        reason: ev.reason,
        compensationPolicy: ev.compensationPolicy ?? 'COMPENSATE_ONLY_IF_ALL_REVERTED',
      };
    case 'PolicyUpdated': {
      const policyIsObject = ev.policy !== null && typeof ev.policy === 'object';
      const patch = policyIsObject ? (plain(ev.policy) as { [key: string]: Json }) : {};
      const cap = patch['resourcePoolCapacity'];
      if (cap !== undefined) {
        const capRec = cap !== null && typeof cap === 'object' && !Array.isArray(cap) ? cap : {};
        const isInt = (v: Json | undefined): boolean => typeof v === 'number' && Number.isSafeInteger(v);
        const capValid =
          isInt(capRec['inferenceSlots']) && isInt(capRec['witnessSlots']) && isInt(capRec['mutationSlots']);
        patch['resourcePoolCapacity'] = capValid
          ? { ...capRec, hasValidShape: true }
          : { hasValidShape: false };
      }
      return {
        kind: ev.kind,
        policy: { ...patch, hasValidShape: policyIsObject },
        scopeId: ev.scopeId ?? null,
      };
    }
    default:
      return plain(ev);
  }
}

interface LeanEnvelopeOverride {
  readonly hasValidEnvelopeShape?: boolean;
  readonly placeholderEvent?: KernelEvent;
  readonly placeholderNowMs?: number;
  readonly placeholderOpId?: string;
}

function encEnvelope(env: EventEnvelope, override?: LeanEnvelopeOverride): Json {
  const event = override?.placeholderEvent ?? env.event;
  return {
    opId: override?.placeholderOpId ?? env.opId,
    nowMs: override?.placeholderNowMs ?? env.nowMs,
    auth: plain(env.auth),
    event: encEvent(event),
    dp1RedactedCount: env.dp1Meta?.redactedCount ?? 0,
    // The kernel hashes the whole envelope, so a float anywhere in it is refused, not only one in the event.
    hasFloatInPayload: containsFloat(event) || containsFloat({ ...env, event: null }),
    hasValidEnvelopeShape: override?.hasValidEnvelopeShape ?? true,
  };
}

function encResult(r: StepResult): Json {
  return {
    state: encState(r.state),
    decision: plain(r.decision),
    intents: r.intents.map(encIntent),
    logEntry: r.logEntry
      ? {
          ...(plain(r.logEntry) as { [key: string]: Json }),
          inputSnapshotHash:
            r.logEntry.inputSnapshotHash === TS_EMPTY_SNAPSHOT_HASH
              ? LEAN_EMPTY_SNAPSHOT_HASH
              : r.logEntry.inputSnapshotHash,
        }
      : null,
    idempotentReplay: r.idempotentReplay,
    schemaRejected: r.schemaRejected,
    undoReport: r.undoReport ? plain(r.undoReport) : null,
  };
}

// ---------------------------------------------------------------------------
// Oracle: hash and hook answers computed on the TypeScript side
// ---------------------------------------------------------------------------

interface HookTables {
  readonly useVerifier: boolean;
  readonly opIndex: ReadonlyMap<string, OpIndexRecord>;
  readonly spent: ReadonlySet<string>;
  readonly clusterOutcomes: ReadonlyMap<string, 'CLEAN' | 'VIOLATION'>;
  readonly undoBlockedSuffix: string | null;
  /** The effect key index of a store: `recipientId\0effectKey` to the first use of the key. */
  readonly effectKeys?: ReadonlyMap<string, EffectKeyRecord>;
}

const NO_HOOKS: HookTables = {
  useVerifier: true,
  opIndex: new Map(),
  spent: new Set(),
  clusterOutcomes: new Map(),
  undoBlockedSuffix: null,
};

function undoDep(tables: HookTables, objectId: string): { blocked: boolean; reason?: string } {
  if (tables.undoBlockedSuffix !== null && objectId.endsWith(tables.undoBlockedSuffix)) {
    return objectId.length % 2 === 0
      ? { blocked: true, reason: `dep:${objectId}` }
      : { blocked: true };
  }
  return { blocked: false };
}

function buildHooks(tables: HookTables): DeterministicHooks {
  return {
    ...(tables.useVerifier ? { signatureVerifier: VERIFIER } : {}),
    lookupOpId: (opId) => tables.opIndex.get(opId) ?? null,
    isApprovalSpent: (approvalId) => tables.spent.has(approvalId),
    lookupClusterOutcome: (toolId, clusterId) => tables.clusterOutcomes.get(`${toolId}\0${clusterId}`) ?? null,
    lookupEffectKey: (recipientId, effectKey) => tables.effectKeys?.get(`${recipientId}\0${effectKey}`) ?? null,
    checkUndoDependencies: (_state, patch) => undoDep(tables, patch.objectId),
  };
}

function verifySigAnswer(state: KernelState, tables: HookTables, approval: ApprovalToken): boolean {
  if (!tables.useVerifier) return !state.policy.enforceApprovalSignature;
  if (!approval.signature) return false;
  return VERIFIER.verifyApprovalSignature({
    algorithm: approval.signature.algorithm,
    keyId: approval.signature.keyId,
    signature: approval.signature.value,
    payload: {
      approvalId: approval.approvalId,
      humanId: approval.humanId,
      attemptId: approval.attemptId,
      bindingHash: hashBinding(
        approval.binding.diffHash,
        approval.binding.scopeHash,
        approval.binding.inputSnapshotHash,
      ),
      expiresAtMs: approval.expiresAtMs,
      singleUse: true,
    },
  });
}

function safeHash(domain: string, payload: unknown): string {
  try {
    return hashCanonical(domain, 1, payload);
  } catch {
    return '';
  }
}

function scopePairs(state: KernelState, post: KernelState, ev: KernelEvent | null): [string, string][] {
  const seen = new Set<string>();
  const out: [string, string][] = [];
  const add = (scopeId: unknown, classId: unknown): void => {
    if (typeof scopeId !== 'string' || typeof classId !== 'string') return;
    const key = `${scopeId}\0${classId}`;
    if (seen.has(key)) return;
    seen.add(key);
    out.push([scopeId, classId]);
  };
  add('*', '*');
  for (const st of [state, post]) {
    for (const a of [...st.activeAttempts, ...st.recentArchivedAttempts]) {
      add(a.scopeId, a.classId);
      add(a.scopeId, '*');
    }
    for (const l of st.leases) {
      add(l.scopeId, l.classId);
      add(l.scopeId, '*');
    }
    for (const e of st.effects) {
      add(e.scopeId, e.classId);
      add(e.scopeId, '*');
    }
    for (const b of st.batches) add(b.scopeId, '*');
    for (const p of st.pins) {
      add(p.scopeId, p.classId);
      add(p.scopeId, '*');
    }
  }
  if (ev !== null && typeof ev === 'object') {
    const rec = ev as unknown as Record<string, unknown>;
    add(rec['scopeId'], rec['classId']);
    add(rec['scopeId'], '*');
    const pin = rec['pin'];
    if (pin !== null && typeof pin === 'object') {
      const pinRec = pin as Record<string, unknown>;
      add(pinRec['scopeId'], pinRec['classId']);
    }
  }
  return out;
}

function buildOracle(
  state: KernelState,
  env: EventEnvelope,
  result: StepResult,
  tables: HookTables,
  leanEvent: KernelEvent | null,
): Json {
  const now = typeof env.nowMs === 'number' && Number.isSafeInteger(env.nowMs) ? env.nowMs : 0;
  const ev = leanEvent;
  const pairs = scopePairs(state, result.state, ev);
  const scopeTable = (st: KernelState): Json =>
    pairs.map(([scopeId, classId]) => ({ scopeId, classId, hash: computeScopeHash(st, scopeId, classId, now) }));

  const attempts = [...state.activeAttempts];
  const effectIds: Json[] = [];
  for (const a of attempts) {
    for (const op of a.ops) {
      if (op.externalEffect) {
        effectIds.push({
          batchId: a.attemptId,
          opIndex: op.opIndex,
          effectKey: op.externalEffect.effectKey,
          id: hashCanonical('effect', 1, {
            batchId: a.attemptId,
            opIndex: op.opIndex,
            effectKey: op.externalEffect.effectKey,
          }),
        });
      }
    }
  }

  const verifyIds: Json[] = [];
  const seenVerify = new Set<string>();
  for (const a of attempts) {
    const hashes = new Set<string>([computeScopeHash(state, a.scopeId, a.classId, now), a.openedScopeHash]);
    if (a.binding) hashes.add(a.binding.scopeHash);
    if (a.pendingVerify) hashes.add(a.pendingVerify.scopeHash);
    const epochs = new Set<number>([state.epoch, a.openedAtEpoch]);
    if (a.pendingVerify) epochs.add(a.pendingVerify.epoch);
    for (const scopeHash of hashes) {
      for (const epoch of epochs) {
        for (const stage of STAGES) {
          const key = `${a.attemptId}\0${epoch}\0${scopeHash}\0${stage}`;
          if (seenVerify.has(key)) continue;
          seenVerify.add(key);
          verifyIds.push({
            attemptId: a.attemptId,
            epoch,
            scopeHash,
            stage,
            id: computeVerifyId(a.attemptId, epoch, scopeHash, stage),
          });
        }
      }
    }
  }

  const approvals: ApprovalToken[] = [];
  if (ev !== null && ev.kind === 'GrantApproval' && ev.approval) approvals.push(ev.approval);
  for (const a of attempts) if (a.approval) approvals.push(a.approval);

  const undoDeps: Json[] = [];
  if (ev !== null && ev.kind === 'OriginUndo') {
    const batch = state.batches.find((b) => b.batchId === ev.batchId);
    for (const op of batch?.ops ?? []) {
      const dep = undoDep(tables, op.objectId);
      undoDeps.push({
        batchId: ev.batchId,
        objectId: op.objectId,
        field: op.field,
        blocked: dep.blocked,
        reason: dep.reason ?? null,
      });
    }
  }

  const opRec = typeof env.opId === 'string' ? tables.opIndex.get(env.opId) : undefined;

  // The model holds a payload as text. The hash of every payload that a key check may compare comes from here.
  const payloads = new Map<string, string>();
  const addPayload = (value: unknown): void => {
    try {
      payloads.set(stable(value), computeEffectPayloadHash(value));
    } catch {
      // A payload without a canonical form never reaches a key check: the envelope is refused first.
    }
  };
  for (const e of state.effects) addPayload(e.actionPayload);
  for (const a of attempts) for (const op of a.ops) if (op.externalEffect) addPayload(op.externalEffect.actionPayload);
  if (ev !== null && ev.kind === 'SubmitBatch' && Array.isArray(ev.ops)) {
    for (const op of ev.ops) if (op !== null && typeof op === 'object' && op.externalEffect) addPayload(op.externalEffect.actionPayload);
  }

  return {
    scopePre: scopeTable(state),
    scopePost: scopeTable(result.state),
    diffHash: ev !== null && ev.kind === 'SubmitBatch' ? safeHash('diff', ev.ops) : '',
    payloadHash: safeHash('event_payload', env.event),
    envelopeHash: result.logEntry?.envelopeHash ?? '',
    effectPayloadHashes: [...payloads.entries()].map(([payload, hash]) => ({ payload, hash })),
    effectKeys: [...(tables.effectKeys ?? new Map<string, EffectKeyRecord>()).entries()].map(([key, rec]) => {
      const [recipientId, effectKey] = key.split('\0');
      return { recipientId: recipientId ?? '', effectKey: effectKey ?? '', effectId: rec.effectId, payloadHash: rec.payloadHash };
    }),
    policyHash: computePolicyHash(result.state.policy),
    entryHash: result.logEntry?.entryHash ?? '',
    effectIds,
    compEffectIds: state.effects.map((e) => ({
      originalEffectId: e.effectId,
      id: hashCanonical('comp_effect', 1, { originalEffectId: e.effectId }),
    })),
    verifyIds,
    verifySig: approvals.map((approval) => ({
      approval: plain(approval),
      ok: verifySigAnswer(state, tables, approval),
    })),
    opIndex: opRec ? [plain(opRec)] : [],
    spentApprovals: [...tables.spent],
    clusterOutcomes: [...tables.clusterOutcomes.entries()].map(([key, outcome]) => {
      const [toolId, clusterId] = key.split('\0');
      return { toolId: toolId ?? '', clusterId: clusterId ?? '', outcome };
    }),
    undoDeps,
  };
}

// ---------------------------------------------------------------------------
// Vector collection
// ---------------------------------------------------------------------------

const lines: string[] = [];
const kindCounts = new Map<string, number>();
const reasonCounts = new Map<string, number>();
const codeCounts = new Map<string, number>();
let replayCount = 0;
let schemaRejectedCount = 0;

function bump(map: Map<string, number>, key: string): void {
  map.set(key, (map.get(key) ?? 0) + 1);
}

function emit(
  label: string,
  state: KernelState,
  env: EventEnvelope,
  tables: HookTables = NO_HOOKS,
  override?: LeanEnvelopeOverride,
): StepResult {
  deepFreeze(state);
  const result = step(state, env, buildHooks(tables));
  const leanEvent = override?.placeholderEvent ?? env.event;
  const vector: Json = {
    id: lines.length + 1,
    label,
    state: encState(state),
    envelope: encEnvelope(env, override),
    oracle: buildOracle(state, env, result, tables, leanEvent ?? null),
    expected: encResult(result),
  };
  lines.push(JSON.stringify(vector));
  bump(kindCounts, leanEvent.kind);
  bump(codeCounts, result.decision.code);
  bump(reasonCounts, result.decision.reason.replace(/^(FAIL_STREAK_EXCEEDED|CONTENTION_LIMIT):/, '$1:*:'));
  if (result.idempotentReplay) replayCount += 1;
  if (result.schemaRejected) schemaRejectedCount += 1;
  return result;
}

// ---------------------------------------------------------------------------
// Event builders
// ---------------------------------------------------------------------------

const HUMAN: AuthContext = { origin: { kind: 'Human', actorId: 'pawel' }, roles: ['operator'], authMethod: 'session' };
const HUMAN2: AuthContext = { origin: { kind: 'Human', actorId: 'anna' }, roles: ['operator'], authMethod: 'session' };
const SYSTEM: AuthContext = { origin: { kind: 'System', actorId: 'oracle' }, roles: ['witness'], authMethod: 'internal' };
const SENSOR: AuthContext = { origin: { kind: 'Sensor', actorId: 'probe' }, roles: [], authMethod: 'mtls' };

function agent(actorId: string, attemptId: string, taskId = 't1'): AuthContext {
  return { origin: { kind: 'Agent', actorId, taskId, attemptId }, roles: ['executor'], authMethod: 'sdk' };
}

function snapshot(raw: unknown, confidence: InputSnapshot['confidence'] = 'exact'): InputSnapshot {
  return {
    schemaVersion: 1,
    dataRef: 'mem://snap',
    hash: hashCanonical('snap', 1, raw),
    capturedAtMs: 1000,
    confidence,
    ...(confidence !== 'exact' ? { missingFields: ['eta'] } : {}),
  };
}

function signedApproval(
  approvalId: string,
  humanId: string,
  attempt: AttemptState,
  expiresAtMs: number,
  mode: 'none' | 'valid' | 'invalid',
): ApprovalToken {
  const binding = attempt.binding ?? { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' };
  const base = { approvalId, humanId, attemptId: attempt.attemptId, binding, expiresAtMs, singleUse: true as const };
  if (mode === 'none') return base;
  const value = signApprovalHmac(HMAC_SECRET, {
    approvalId,
    humanId,
    attemptId: attempt.attemptId,
    bindingHash: hashBinding(binding.diffHash, binding.scopeHash, binding.inputSnapshotHash),
    expiresAtMs,
    singleUse: true,
  });
  return {
    ...base,
    signature: { algorithm: 'HMAC-SHA256', keyId: HMAC_KEY_ID, value: mode === 'valid' ? value : `${value}00` },
  };
}

/** One well-formed event of each of the 20 kinds, for the HALTED and PAUSED gates. */
function oneOfEachKind(state: KernelState, now: number): { auth: AuthContext; event: KernelEvent }[] {
  const scopeHash = computeScopeHash(state, 's1', 'style', now);
  const att = state.activeAttempts[0];
  const attemptId = att?.attemptId ?? 'ghost';
  const eff = state.effects[0];
  const batch = state.batches[0];
  return [
    { auth: HUMAN, event: { kind: 'PolicyUpdated', policy: { maxAttempts: 30 } } },
    { auth: SYSTEM, event: { kind: 'PolicyUpdated', policy: { maxCpuMs: 70_000 }, scopeId: 's1' } },
    { auth: HUMAN, event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'gate', field: 'x', value: 1 } },
    { auth: HUMAN, event: { kind: 'SetPin', pin: { pinId: 'gate-pin', kind: 'N', scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'pawel' } } },
    { auth: HUMAN, event: { kind: 'RemovePin', pinId: state.pins[0]?.pinId ?? 'nope', scopeId: 's1', reason: 'gate' } },
    { auth: HUMAN, event: { kind: 'HumanHalt', scopeId: 's1', reason: 'gate-halt' } },
    { auth: HUMAN, event: { kind: 'HumanResume', scopeId: 's1', extraAttempts: 2 } },
    { auth: HUMAN, event: { kind: 'HumanReset', scopeId: 's1', reason: 'gate-reset' } },
    { auth: agent('exec-9', 'gate-att'), event: { kind: 'AcquireLease', leaseId: 'gate-lease', scopeId: 's9', classId: 'style', attemptId: 'gate-att', units: { inferenceSlots: 0, witnessSlots: 0, mutationSlots: 0 } } },
    { auth: agent('exec-9', 'gate-att'), event: { kind: 'RenewLease', leaseId: state.leases[0]?.leaseId ?? 'nope', leaseEpoch: state.leases[0]?.leaseEpoch ?? 1 } },
    { auth: agent('exec-9', 'gate-att'), event: { kind: 'ReleaseLease', leaseId: state.leases[0]?.leaseId ?? 'nope', leaseEpoch: state.leases[0]?.leaseEpoch ?? 1 } },
    { auth: agent('exec-9', 'gate-att'), event: { kind: 'OpenAttempt', attemptId: 'gate-att', taskId: 't1', toolId: 'sdk', clusterId: 'gate', executorId: 'exec-9', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash } },
    { auth: agent(att?.executorId ?? 'exec-9', attemptId), event: { kind: 'SubmitBatch', attemptId, executorId: att?.executorId ?? 'exec-9', leaseId: 'nope', leaseEpoch: 1, expectedScopeHash: scopeHash, ops: [{ opIndex: 0, objectId: 'gate', classId: 'style', field: 'x', expectedBeforeRev: 0, beforeValue: null, afterValue: 2, reversibility: 'REVERSIBLE' }], snapshot: snapshot('gate') } },
    { auth: SYSTEM, event: { kind: 'WitnessVerdict', attemptId, verifyId: att?.pendingVerify?.verifyId ?? 'v', stage: 'L0', epoch: pendingVerifyEpoch(state, attemptId) ?? state.epoch, scopeHash, inputSnapshotHash: 'i', verdict: 'PASS', cpuMs: 1, nearMissPassed: true } },
    { auth: HUMAN, event: { kind: 'GrantApproval', approval: { approvalId: 'gate-appr', humanId: 'pawel', attemptId, binding: att?.binding ?? { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' }, expiresAtMs: now + 1000, singleUse: true } } },
    { auth: agent(att?.executorId ?? 'exec-9', attemptId), event: { kind: 'FinalizeBatch', attemptId } },
    { auth: HUMAN, event: { kind: 'CancelAttempt', attemptId, reason: 'gate-cancel' } },
    { auth: SYSTEM, event: { kind: 'EffectTransition', effectId: eff?.effectId ?? 'nope', outcome: 'IN_FLIGHT' } },
    { auth: HUMAN, event: { kind: 'OriginUndo', batchId: batch?.batchId ?? 'nope', scopeId: batch?.scopeId ?? 's1', reason: 'gate-undo' } },
    { auth: SYSTEM, event: { kind: 'ExpireUndoWindow', scopeId: 's1' } },
    { auth: SYSTEM, event: { kind: 'RuntimeBudgetReported', scopeId: 's1', cpuMs: 3, costMicroUnits: 4 } },
  ];
}

// ---------------------------------------------------------------------------
// Part A: edge cases (deterministic, no PRNG)
// ---------------------------------------------------------------------------

function edgeCases(): void {
  const s0 = createInitialState();
  const halt: KernelEvent = { kind: 'HumanHalt', scopeId: 's1', reason: 'edge' };

  // A1. Envelope shape and authentication
  emit('shape:empty-opId', s0, { opId: '', nowMs: 10, auth: HUMAN, event: halt });
  emit('shape:negative-nowMs', s0, { opId: 'a1', nowMs: -1, auth: HUMAN, event: halt });
  emit('shape:float-nowMs', s0, { opId: 'a2', nowMs: 10.5, auth: HUMAN, event: halt }, NO_HOOKS, {
    hasValidEnvelopeShape: false,
    placeholderNowMs: 10,
  });
  emit('shape:empty-authMethod', s0, { opId: 'a3', nowMs: 10, auth: { ...HUMAN, authMethod: '' }, event: halt });
  emit('shape:empty-actor', s0, { opId: 'a4', nowMs: 10, auth: { ...HUMAN, origin: { kind: 'Human', actorId: '' } }, event: halt });
  emit('shape:agent-empty-task', s0, { opId: 'a5', nowMs: 10, auth: agent('e', 'att', ''), event: halt });
  emit('shape:agent-empty-attempt', s0, { opId: 'a6', nowMs: 10, auth: agent('e', ''), event: halt });
  emit('shape:sensor-empty-actor', s0, { opId: 'a7', nowMs: 10, auth: { ...SENSOR, origin: { kind: 'Sensor', actorId: '' } }, event: halt });
  emit('shape:float-in-value', s0, {
    opId: 'a8',
    nowMs: 10,
    auth: HUMAN,
    event: { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'o', field: 'f', value: { price: 12.34 } },
  });
  emit('shape:unknown-kind', s0, { opId: 'a9', nowMs: 10, auth: HUMAN, event: { kind: 'Bogus' } as unknown as KernelEvent }, NO_HOOKS, {
    hasValidEnvelopeShape: false,
    placeholderEvent: halt,
  });
  emit('shape:bad-outcome-type', s0, { opId: 'a10', nowMs: 10, auth: SYSTEM, event: { kind: 'EffectTransition', effectId: 'e', outcome: '' } as unknown as KernelEvent }, NO_HOOKS, {
    hasValidEnvelopeShape: false,
    placeholderEvent: { kind: 'EffectTransition', effectId: 'e', outcome: 'APPLIED' },
  });
  emit('shape:lease-missing-units', s0, { opId: 'a11', nowMs: 10, auth: agent('e', 'att'), event: { kind: 'AcquireLease', leaseId: 'l', scopeId: 's1', classId: 'style', attemptId: 'att' } as unknown as KernelEvent }, NO_HOOKS, {
    hasValidEnvelopeShape: false,
    placeholderEvent: { kind: 'AcquireLease', leaseId: 'l', scopeId: 's1', classId: 'style', attemptId: 'att', units: { inferenceSlots: 0, witnessSlots: 0, mutationSlots: 0 } },
  });
  emit('shape:policy-not-object', s0, { opId: 'a12', nowMs: 10, auth: HUMAN, event: { kind: 'PolicyUpdated', policy: null } as unknown as KernelEvent });

  // A1b. Negative budget fields. The Lean model uses Nat here, so a negative value is a shape error.
  const negSubmit = (extra: Record<string, number>): KernelEvent => ({
    kind: 'SubmitBatch',
    attemptId: 'att',
    executorId: 'e',
    leaseId: 'l',
    leaseEpoch: 1,
    expectedScopeHash: 'h',
    ops: [{ opIndex: 0, objectId: 'o', classId: 'style', field: 'f', expectedBeforeRev: 0, beforeValue: null, afterValue: 1, reversibility: 'REVERSIBLE' }],
    snapshot: snapshot('neg'),
    ...extra,
  });
  const negCases: [string, AuthContext, KernelEvent, KernelEvent][] = [
    ['submit-cost', agent('e', 'att'), negSubmit({ costEstimateMicroUnits: -5_000_000 }), negSubmit({})],
    ['submit-cpu', agent('e', 'att'), negSubmit({ budgetCpuMs: -1 }), negSubmit({})],
    ['resume-attempts', HUMAN, { kind: 'HumanResume', scopeId: 's1', extraAttempts: -1 }, { kind: 'HumanResume', scopeId: 's1' }],
    ['resume-cpu', HUMAN, { kind: 'HumanResume', scopeId: 's1', extraCpuMs: -10 }, { kind: 'HumanResume', scopeId: 's1' }],
    ['resume-cost', HUMAN, { kind: 'HumanResume', scopeId: 's1', extraCostMicroUnits: -10 }, { kind: 'HumanResume', scopeId: 's1' }],
  ];
  const pausedForNeg: KernelState = { ...s0, taskStatus: 'PAUSED', pauseReason: 'BUDGET_EXHAUSTED' };
  negCases.forEach(([name, auth, event, placeholderEvent], i) => {
    emit(`shape:negative:${name}`, pausedForNeg, { opId: `neg${i}`, nowMs: 10, auth, event }, NO_HOOKS, {
      hasValidEnvelopeShape: false,
      placeholderEvent,
    });
  });
  emit('shape:zero-budget-fields', s0, { opId: 'neg-zero', nowMs: 10, auth: agent('e', 'att'), event: negSubmit({ costEstimateMicroUnits: 0, budgetCpuMs: 0 }) });
  emit('shape:zero-resume-fields', pausedForNeg, { opId: 'neg-zero-2', nowMs: 10, auth: HUMAN, event: { kind: 'HumanResume', scopeId: 's1', extraAttempts: 0, extraCpuMs: 0, extraCostMicroUnits: 0 } });

  // A1c. Pins: a non-human origin cannot replace or remove a hard, timed or foreign pin.
  {
    let ps = s0;
    const pinStep = (label: string, auth: AuthContext, event: KernelEvent, nowMs: number): void => {
      ps = emit(`pins:${label}`, ps, { opId: `pin-${lines.length}`, nowMs, auth, event }).state;
    };
    const pin = (pinId: string, kind: 'H' | 'T' | 'N', ownerId: string, extra: Partial<PinPolicy> = {}): PinPolicy => ({ pinId, kind, scopeId: 's1', classId: 'style', ruleId: 'r', ownerId, ...extra });
    pinStep('human-hard', HUMAN, { kind: 'SetPin', pin: pin('guard', 'H', 'pawel') }, 11);
    pinStep('human-edit', HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'layout', objectId: 'o', field: 'f', value: 1 }, 12);
    const autoPin = ps.pins.find((p) => p.kind === 'T');
    pinStep('agent-replaces-hard', agent('exec-1', 'x'), { kind: 'SetPin', pin: pin('guard', 'N', 'exec-1') }, 13);
    pinStep('agent-replaces-timed', agent('exec-1', 'x'), { kind: 'SetPin', pin: pin(autoPin?.pinId ?? 'auto', 'N', 'exec-1') }, 14);
    pinStep('system-replaces-hard', SYSTEM, { kind: 'SetPin', pin: pin('guard', 'N', 'oracle') }, 15);
    pinStep('agent-foreign-owner', agent('exec-1', 'x'), { kind: 'SetPin', pin: pin('mine', 'N', 'pawel') }, 16);
    pinStep('agent-own-soft', agent('exec-1', 'x'), { kind: 'SetPin', pin: pin('mine', 'N', 'exec-1', { costPenaltyMicroUnits: 3 }) }, 17);
    pinStep('agent-updates-own-soft', agent('exec-1', 'x'), { kind: 'SetPin', pin: pin('mine', 'N', 'exec-1', { costPenaltyMicroUnits: 0, expiresAtMs: 0 }) }, 18);
    pinStep('other-agent-replaces-soft', agent('exec-2', 'y'), { kind: 'SetPin', pin: pin('mine', 'N', 'exec-2') }, 19);
    pinStep('other-agent-removes-soft', agent('exec-2', 'y'), { kind: 'RemovePin', pinId: 'mine', scopeId: 's1', reason: 'x' }, 20);
    pinStep('agent-removes-hard', agent('exec-1', 'x'), { kind: 'RemovePin', pinId: 'guard', scopeId: 's1', reason: 'x' }, 21);
    pinStep('human-resets-streak', HUMAN, { kind: 'HumanReset', scopeId: 's1', reason: 'continue' }, 22);
    const pausedPins: KernelState = { ...ps, taskStatus: 'PAUSED', pauseReason: 'BUDGET_EXHAUSTED' };
    emit('pins:paused-agent-set', pausedPins, { opId: 'pin-paused-1', nowMs: 23, auth: agent('exec-1', 'x'), event: { kind: 'SetPin', pin: pin('later', 'N', 'exec-1') } });
    emit('pins:paused-agent-remove', pausedPins, { opId: 'pin-paused-2', nowMs: 23, auth: agent('exec-1', 'x'), event: { kind: 'RemovePin', pinId: 'mine', scopeId: 's1', reason: 'x' } });
    emit('pins:paused-human-set', pausedPins, { opId: 'pin-paused-3', nowMs: 23, auth: HUMAN, event: { kind: 'SetPin', pin: pin('h2', 'H', 'pawel') } });
    pinStep('owner-removes-soft', agent('exec-1', 'x'), { kind: 'RemovePin', pinId: 'mine', scopeId: 's1', reason: 'x' }, 24);
    pinStep('human-removes-hard', HUMAN, { kind: 'RemovePin', pinId: 'guard', scopeId: 's1', reason: 'x' }, 25);
  }

  // A1d. Negative expiry and TTL fields. The Lean model holds them as Int and rejects them itself.
  const softPin: PinPolicy = { pinId: 'p', kind: 'N', scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'e' };
  const leaseUnits = { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 };
  const negativeInts: [string, AuthContext, KernelEvent][] = [
    ['pin-expiry', agent('e', 'att'), { kind: 'SetPin', pin: { ...softPin, expiresAtMs: -1 } }],
    ['lease-ttl', agent('e', 'att'), { kind: 'AcquireLease', leaseId: 'l', scopeId: 's1', classId: 'style', attemptId: 'att', ttlMs: -5, units: leaseUnits }],
    ['renew-ttl', agent('e', 'att'), { kind: 'RenewLease', leaseId: 'l', leaseEpoch: 1, ttlMs: -5 }],
    ['edit-auto-pin-ttl', HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'o', field: 'f', value: 1, autoPinTtlMs: -1 }],
    ['edit-empty-parent', HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'o', field: 'f', value: 1, parentObjectId: '' }],
    ['zero-ttl', agent('e', 'att'), { kind: 'AcquireLease', leaseId: 'l', scopeId: 's1', classId: 'style', attemptId: 'att', ttlMs: 0, units: leaseUnits }],
  ];
  negativeInts.forEach(([name, auth, event], i) => {
    emit(`shape:int-bounds:${name}`, s0, { opId: `nint${i}`, nowMs: 10, auth, event });
  });
  // Negative values in fields the model holds as Nat: a shape error on the Lean side.
  const negativeNats: [string, KernelEvent, KernelEvent][] = [
    ['pin-penalty', { kind: 'SetPin', pin: { ...softPin, costPenaltyMicroUnits: -10_000_000 } }, { kind: 'SetPin', pin: softPin }],
    ['pin-contract', { kind: 'SetPin', pin: { ...softPin, contractVersion: -1 } }, { kind: 'SetPin', pin: softPin }],
  ];
  negativeNats.forEach(([name, event, placeholderEvent], i) => {
    emit(`shape:negative:${name}`, s0, { opId: `nnat${i}`, nowMs: 10, auth: agent('e', 'att'), event }, NO_HOOKS, { hasValidEnvelopeShape: false, placeholderEvent });
  });

  // A1e. Malformed operations in SubmitBatch.
  const goodOp: StateOp = { opIndex: 0, objectId: 'o', classId: 'style', field: 'f', expectedBeforeRev: 0, beforeValue: null, afterValue: 1, reversibility: 'REVERSIBLE' };
  const effectOk = { effectKey: 'k', recipientId: 'erp', supportsCas: true, actionPayload: {} };
  const batchWith = (ops: readonly StateOp[]): KernelEvent => ({ kind: 'SubmitBatch', attemptId: 'att', executorId: 'e', leaseId: 'l', leaseEpoch: 1, expectedScopeHash: 'h', ops, snapshot: snapshot('ops') });
  // Empty strings are representable in the model, which rejects them itself.
  const emptyStringOps: [string, StateOp][] = [
    ['empty-objectId', { ...goodOp, objectId: '' }],
    ['empty-classId', { ...goodOp, classId: '' }],
    ['empty-field', { ...goodOp, field: '' }],
    ['empty-parent', { ...goodOp, parentObjectId: '' }],
    ['empty-effectKey', { ...goodOp, externalEffect: { ...effectOk, effectKey: '' } }],
    ['empty-recipient', { ...goodOp, externalEffect: { ...effectOk, recipientId: '' } }],
  ];
  emptyStringOps.forEach(([name, op], i) => {
    emit(`shape:op:${name}`, s0, { opId: `opE${i}`, nowMs: 10, auth: agent('e', 'att'), event: batchWith([goodOp, { ...op, opIndex: 1 }]) });
  });
  // Type errors are not representable in the model.
  const malformedOps: [string, unknown][] = [
    ['bad-reversibility', { ...goodOp, reversibility: 'WEIRD' }],
    ['negative-opIndex', { ...goodOp, opIndex: -1 }],
    ['negative-rev', { ...goodOp, expectedBeforeRev: -1 }],
    ['effect-not-object', { ...goodOp, externalEffect: 'nope' }],
    ['cas-not-boolean', { ...goodOp, externalEffect: { ...effectOk, supportsCas: 'yes' } }],
    ['op-null', null],
  ];
  malformedOps.forEach(([name, op], i) => {
    emit(`shape:op:${name}`, s0, { opId: `opM${i}`, nowMs: 10, auth: agent('e', 'att'), event: batchWith([goodOp, op as StateOp]) }, NO_HOOKS, { hasValidEnvelopeShape: false, placeholderEvent: batchWith([goodOp]) });
  });
  emit('shape:op:valid-with-effect', s0, { opId: 'opOk', nowMs: 10, auth: agent('e', 'att'), event: batchWith([goodOp, { ...goodOp, opIndex: 1, field: 'g', parentObjectId: 'root', externalEffect: effectOk }]) });

  // A2. Empty required fields, one per event kind
  const emptyFieldEvents: KernelEvent[] = [
    { kind: 'HumanEdit', scopeId: '', classId: 'style', objectId: 'o', field: 'f', value: 1 },
    { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'o', field: '', value: 1 },
    { kind: 'SetPin', pin: { pinId: '', kind: 'H', scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'pawel' } },
    { kind: 'SetPin', pin: { pinId: 'p', kind: 'H', scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: '' } },
    { kind: 'RemovePin', pinId: 'p', scopeId: 's1', reason: '' },
    { kind: 'HumanHalt', scopeId: '', reason: 'r' },
    { kind: 'HumanResume', scopeId: '' },
    { kind: 'HumanReset', scopeId: 's1', reason: '' },
    { kind: 'AcquireLease', leaseId: '', scopeId: 's1', classId: 'style', attemptId: 'att', units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } },
    { kind: 'RenewLease', leaseId: '', leaseEpoch: 1 },
    { kind: 'ReleaseLease', leaseId: '', leaseEpoch: 1 },
    { kind: 'OpenAttempt', attemptId: 'att', taskId: 't1', toolId: '', clusterId: 'c', executorId: 'e', scopeId: 's1', classId: 'style', expectedScopeHash: 'h' },
    { kind: 'SubmitBatch', attemptId: 'att', executorId: 'e', leaseId: 'l', leaseEpoch: 1, expectedScopeHash: 'h', ops: [], snapshot: snapshot('x') },
    { kind: 'SubmitBatch', attemptId: 'att', executorId: 'e', leaseId: 'l', leaseEpoch: 1, expectedScopeHash: 'h', ops: [{ opIndex: 0, objectId: 'o', classId: 'style', field: 'f', expectedBeforeRev: 0, beforeValue: null, afterValue: 1, reversibility: 'REVERSIBLE' }], snapshot: { ...snapshot('x'), hash: '' } },
    { kind: 'WitnessVerdict', attemptId: 'att', verifyId: '', stage: 'L0', epoch: 0, scopeHash: 'h', inputSnapshotHash: 'i', verdict: 'PASS', cpuMs: 1, nearMissPassed: true },
    { kind: 'GrantApproval', approval: { approvalId: '', humanId: 'pawel', attemptId: 'att', binding: { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' }, expiresAtMs: 100, singleUse: true } },
    { kind: 'GrantApproval', approval: { approvalId: 'ap', humanId: 'pawel', attemptId: 'att', binding: { diffHash: 'd', scopeHash: '', inputSnapshotHash: 'i' }, expiresAtMs: 100, singleUse: true } },
    { kind: 'FinalizeBatch', attemptId: '' },
    { kind: 'CancelAttempt', attemptId: 'att', reason: '' },
    { kind: 'EffectTransition', effectId: '', outcome: 'APPLIED' },
    { kind: 'OriginUndo', batchId: '', scopeId: 's1', reason: 'r' },
    { kind: 'ExpireUndoWindow', scopeId: '' },
    { kind: 'RuntimeBudgetReported', scopeId: '', cpuMs: 1, costMicroUnits: 1 },
  ];
  emptyFieldEvents.forEach((event, i) => {
    emit(`shape:empty-field:${event.kind}`, s0, { opId: `b${i}`, nowMs: 20, auth: HUMAN, event });
  });

  // A3. Policy bounds
  const patches: Partial<PolicyConfig>[] = [
    { maxAttempts: 0 },
    { maxFailStreak: -1 },
    { maxConflictStreak: 0 },
    { maxCpuMs: 0 },
    { maxCostMicroUnits: -1 },
    { maxCostMicroUnits: 0 },
    { maxReconcileAttempts: 0 },
    { undoWindowTtlMs: -5 },
    { undoWindowTtlMs: 0 },
    { defaultLeaseTtlMs: 0 },
    { maxConcurrentPerScope: 0 },
    { minImprovementMicroUnits: -1 },
    { maxEventBytes: 1023 },
    { maxEventBytes: 1024 },
    { schemaVersion: 0 },
    { schemaVersion: 2, maxAttempts: 7, denyPartial: true },
    { requiredWitnessStages: [] },
    { requiredWitnessStages: ['L2', 'L0'] },
    { resourcePoolCapacity: { inferenceSlots: -1, witnessSlots: 1, mutationSlots: 1 } },
    { resourcePoolCapacity: { inferenceSlots: 9, witnessSlots: 8, mutationSlots: 7 } },
    { resourcePoolCapacity: { inferenceSlots: 1 } as unknown as PolicyConfig['resourcePoolCapacity'] },
    { enforceApprovalSignature: true, enforceAutonomyLadder: false, escalateSoftPinToC2: true, escalatePartialToC2: false },
    {},
  ];
  let ps = s0;
  patches.forEach((policy, i) => {
    const res = emit('policy:bounds', ps, { opId: `c${i}`, nowMs: 30 + i, auth: i % 3 === 2 ? SYSTEM : HUMAN, event: { kind: 'PolicyUpdated', policy } });
    ps = res.state;
  });
  emit('policy:forbidden-agent', ps, { opId: 'c-agent', nowMs: 90, auth: agent('e', 'att'), event: { kind: 'PolicyUpdated', policy: { maxAttempts: 5 } } });
  emit('policy:forbidden-sensor', ps, { opId: 'c-sensor', nowMs: 91, auth: SENSOR, event: { kind: 'PolicyUpdated', policy: { maxAttempts: 5 } } });

  // A4. opId deduplication, payload conflict, clock regression, redaction count
  const edit: KernelEvent = { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'card', field: 'color', value: 'blue' };
  let st = emit('dedup:first', s0, { opId: 'op-dup', nowMs: 100, auth: HUMAN, event: edit, dp1Meta: { redactedCount: 2 } }).state;
  st = emit('dedup:replay', st, { opId: 'op-dup', nowMs: 110, auth: HUMAN, event: edit, dp1Meta: { redactedCount: 1 } }).state;
  st = emit('dedup:conflict', st, { opId: 'op-dup', nowMs: 120, auth: HUMAN, event: { ...edit, value: 'red' } }).state;
  st = emit('clock:regression', st, { opId: 'op-clock', nowMs: 50, auth: HUMAN, event: { ...edit, value: 'green' } }).state;
  st = emit('clock:equal-now', st, { opId: 'op-clock-eq', nowMs: 120, auth: HUMAN2, event: { ...edit, value: 'teal', parentObjectId: 'root', autoPinTtlMs: 500 } }).state;

  // A record from the durable index (lookupOpId hook) that is absent from recentOps
  const storedRec: OpIndexRecord = {
    opId: 'op-stored',
    payloadHash: hashCanonical('event_payload', 1, edit),
    decision: { code: 'ALLOW', reason: 'HUMAN_EDIT_APPLIED' },
    applied: true,
    serverSeq: 1,
    undoReport: { batchId: 'b-old', appliedFields: [{ objectId: 'o', field: 'f' }], skippedConflicts: [{ objectId: 'o2', field: 'g', reason: 'HUMAN_OVERWRITE', detail: 'x' }], compensationMode: 'QUEUED' },
  };
  const storedTables: HookTables = { ...NO_HOOKS, opIndex: new Map([[storedRec.opId, storedRec]]) };
  st = emit('dedup:hook-replay', st, { opId: 'op-stored', nowMs: 130, auth: HUMAN, event: edit }, storedTables).state;
  st = emit('dedup:hook-conflict', st, { opId: 'op-stored', nowMs: 131, auth: HUMAN, event: { ...edit, value: 'black' } }, storedTables).state;
  st = emit('dedup:hook-conflict-2', st, { opId: 'op-stored', nowMs: 132, auth: HUMAN, event: { ...edit, value: 'white' } }, storedTables).state;

  // A5. HALTED and PAUSED gates for every event kind
  const base = buildRichState();
  const halted = emit('gate:halt', base.state, { opId: 'gate-halt', nowMs: base.now + 1, auth: HUMAN, event: { kind: 'HumanHalt', scopeId: 's1', reason: 'operator-stop' } }).state;
  oneOfEachKind(halted, base.now + 2).forEach((item, i) => {
    emit(`gate:halted:${item.event.kind}`, halted, { opId: `gh${i}`, nowMs: base.now + 2, auth: item.auth, event: item.event });
  });
  const paused: KernelState = { ...base.state, taskStatus: 'PAUSED', pauseReason: 'BUDGET_EXHAUSTED' };
  oneOfEachKind(paused, base.now + 2).forEach((item, i) => {
    emit(`gate:paused:${item.event.kind}`, paused, { opId: `gp${i}`, nowMs: base.now + 2, auth: item.auth, event: item.event });
  });
  const pausedApproval: KernelState = { ...base.state, taskStatus: 'PAUSED', pauseReason: 'IRREVERSIBLE_APPROVAL' };
  oneOfEachKind(pausedApproval, base.now + 2).forEach((item, i) => {
    emit(`gate:paused-approval:${item.event.kind}`, pausedApproval, { opId: `ga${i}`, nowMs: base.now + 2, auth: item.auth, event: item.event });
  });
  oneOfEachKind(base.state, base.now + 2).forEach((item, i) => {
    emit(`gate:active:${item.event.kind}`, base.state, { opId: `gx${i}`, nowMs: base.now + 2, auth: item.auth, event: item.event });
  });
  // The same event with the wrong origin (sensor)
  oneOfEachKind(base.state, base.now + 3).forEach((item, i) => {
    emit(`origin:sensor:${item.event.kind}`, base.state, { opId: `go${i}`, nowMs: base.now + 3, auth: SENSOR, event: item.event });
  });
}

/** A state with an attempt in verification, a lease, a pin, a finalized batch and an external effect. */
function buildRichState(): { state: KernelState; now: number } {
  let state = createInitialState({ enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] });
  let now = 1000;
  const run = (label: string, auth: AuthContext, event: KernelEvent): StepResult => {
    now += 10;
    const res = emit(`rich:${label}`, state, { opId: `rich-${lines.length}`, nowMs: now, auth, event });
    state = res.state;
    return res;
  };
  run('edit', HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'layout', objectId: 'frame', field: 'w', value: 100 });
  run('pin', HUMAN, { kind: 'SetPin', pin: { pinId: 'pin-n', kind: 'N', scopeId: 's1', classId: 'layout', ruleId: 'soft', ownerId: 'pawel', costPenaltyMicroUnits: 5 } });

  const driveAttempt = (attemptId: string, withEffect: boolean, finalize: boolean): void => {
    const auth = agent('exec-1', attemptId);
    const scopeHash = computeScopeHash(state, 's1', 'style', now + 10);
    run('lease', auth, { kind: 'AcquireLease', leaseId: `lease:${attemptId}`, scopeId: 's1', classId: 'style', attemptId, units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } });
    run('open', auth, { kind: 'OpenAttempt', attemptId, taskId: 't1', toolId: 'sdk', clusterId: `c-${attemptId}`, executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash });
    const lease = state.leases.find((l) => l.leaseId === `lease:${attemptId}`);
    const rev = state.slots['s1\0style\0btn\0color']?.rev ?? 0;
    const sub = run('submit', auth, {
      kind: 'SubmitBatch',
      attemptId,
      executorId: 'exec-1',
      leaseId: `lease:${attemptId}`,
      leaseEpoch: lease?.leaseEpoch ?? 0,
      expectedScopeHash: scopeHash,
      ops: [
        {
          opIndex: 0,
          objectId: 'btn',
          classId: 'style',
          field: 'color',
          expectedBeforeRev: rev,
          beforeValue: state.slots['s1\0style\0btn\0color']?.value ?? null,
          afterValue: `c-${attemptId}`,
          reversibility: withEffect ? 'COMPENSABLE' : 'REVERSIBLE',
          ...(withEffect
            ? { externalEffect: { effectKey: 'notify', recipientId: 'erp', supportsCas: true, actionPayload: { set: attemptId }, inversePayload: { unset: attemptId } } }
            : {}),
        },
      ],
      snapshot: snapshot(attemptId),
    });
    if (!finalize) return;
    const verify = sub.intents.find((i) => i.kind === 'Verify');
    if (verify && verify.kind === 'Verify') {
      run('verdict', SYSTEM, { kind: 'WitnessVerdict', attemptId, verifyId: verify.verifyId, stage: verify.stage, epoch: pendingVerifyEpoch(state, attemptId) ?? state.epoch, scopeHash: verify.binding.scopeHash, inputSnapshotHash: verify.binding.inputSnapshotHash, verdict: 'PASS', cpuMs: 5, nearMissPassed: true });
    }
    run('finalize', auth, { kind: 'FinalizeBatch', attemptId });
  };

  driveAttempt('att-1', true, true);
  driveAttempt('att-2', false, false);
  return { state, now };
}

// ---------------------------------------------------------------------------
// Part B: random walk over the event space
// ---------------------------------------------------------------------------

const SCOPES = ['s1', 's2'] as const;
const CLASSES = ['style', 'layout'] as const;
const OBJECTS = ['btn', 'card', 'nav-dep'] as const;
const FIELDS = ['color', 'gap'] as const;
const EXECUTORS = ['exec-1', 'exec-2'] as const;
const TOOLS = ['sdk', 'solver'] as const;

interface Episode {
  readonly name: string;
  readonly policy: Partial<PolicyConfig>;
  readonly steps: number;
  readonly useVerifier: boolean;
  readonly storeHooks: boolean;
  /** Scopes the walk moves in. Default: two scopes. */
  readonly scopes?: readonly string[];
}

const EPISODES: readonly Episode[] = [
  { name: 'fast', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxFailStreak: 40, maxConflictStreak: 40 }, steps: 110, useVerifier: true, storeHooks: false },
  { name: 'full-ladder', policy: { maxFailStreak: 30, maxConflictStreak: 30 }, steps: 110, useVerifier: true, storeHooks: true },
  { name: 'strict', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0', 'L2'], enforceApprovalSignature: true, escalateSoftPinToC2: true, denyPartial: true, maxFailStreak: 25 }, steps: 100, useVerifier: true, storeHooks: true },
  { name: 'tight', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L1'], maxFailStreak: 3, maxConflictStreak: 3, maxAttempts: 6, maxCpuMs: 60, maxCostMicroUnits: 40, undoWindowTtlMs: 300, defaultLeaseTtlMs: 120, maxReconcileAttempts: 1 }, steps: 100, useVerifier: false, storeHooks: false },
  { name: 'effects', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxFailStreak: 60, maxConflictStreak: 60, maxReconcileAttempts: 2, undoWindowTtlMs: 2000 }, steps: 130, useVerifier: true, storeHooks: true },
  { name: 'three-scopes', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxFailStreak: 80, maxConflictStreak: 80, maxAttempts: 200 }, steps: 420, useVerifier: true, storeHooks: false, scopes: ['scopeA', 'scopeB', 'scopeC'] },
  { name: 'three-scopes-effects', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0', 'L1'], maxFailStreak: 80, maxConflictStreak: 80, maxAttempts: 200, maxReconcileAttempts: 2 }, steps: 420, useVerifier: true, storeHooks: true, scopes: ['scopeA', 'scopeB', 'scopeC'] },
  { name: 'three-scopes-ladder', policy: { maxFailStreak: 60, maxConflictStreak: 60, maxAttempts: 200 }, steps: 380, useVerifier: true, storeHooks: true, scopes: ['scopeA', 'scopeB', 'scopeC'] },
  { name: 'long-fast', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxFailStreak: 100, maxConflictStreak: 100, maxAttempts: 300, undoWindowTtlMs: 4000 }, steps: 460, useVerifier: true, storeHooks: false },
  { name: 'long-signed', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], enforceApprovalSignature: true, maxFailStreak: 100, maxConflictStreak: 100, maxAttempts: 300 }, steps: 420, useVerifier: true, storeHooks: true },
  { name: 'long-no-verifier', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0', 'L2'], enforceApprovalSignature: true, maxFailStreak: 100, maxConflictStreak: 100, maxAttempts: 300 }, steps: 300, useVerifier: false, storeHooks: false },
  { name: 'long-tight-budget', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxFailStreak: 4, maxConflictStreak: 4, maxAttempts: 12, maxCpuMs: 120, maxCostMicroUnits: 80, undoWindowTtlMs: 250, defaultLeaseTtlMs: 90 }, steps: 380, useVerifier: true, storeHooks: true, scopes: ['scopeA', 'scopeB'] },
  { name: 'long-default-policy', policy: { enforceApprovalSignature: true, maxFailStreak: 60, maxConflictStreak: 60, maxAttempts: 300 }, steps: 360, useVerifier: true, storeHooks: false, scopes: ['scopeA', 'scopeB', 'scopeC'] },
  { name: 'optimize', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0', 'L3'], maxFailStreak: 40, maxConflictStreak: 40, minImprovementMicroUnits: 5 }, steps: 100, useVerifier: true, storeHooks: false },
];

function randomWalk(rng: Rng, ep: Episode): void {
  const scopes = ep.scopes ?? SCOPES;
  let state = createInitialState({ enforceApprovalSignature: false, ...ep.policy });
  let now = 1000 + rng.int(100);
  let seq = 0;
  const nextSeq = (): number => {
    seq += 1;
    return seq;
  };
  let lastEnvelope: EventEnvelope | null = null;
  const opIndex = new Map<string, OpIndexRecord>();
  const spent = new Set<string>();
  const clusterOutcomes = new Map<string, 'CLEAN' | 'VIOLATION'>();
  const effectKeys = new Map<string, EffectKeyRecord>();
  const pendingVerifies: Extract<Intent, { kind: 'Verify' }>[] = [];

  const tables = (): HookTables => ({
    useVerifier: ep.useVerifier,
    opIndex: ep.storeHooks ? opIndex : new Map(),
    spent: ep.storeHooks ? spent : new Set(),
    clusterOutcomes: ep.storeHooks ? clusterOutcomes : new Map(),
    undoBlockedSuffix: ep.storeHooks ? '-dep' : null,
    effectKeys: ep.storeHooks ? effectKeys : new Map(),
  });

  const newId = (prefix: string): string => `${ep.name}-${prefix}-${nextSeq()}`;
  const value = (): unknown => rng.pick<unknown>(['red', 7, null, true, { w: rng.int(9), tags: ['a', 'b'] }, [1, 2, rng.int(5)]]);

  const run = (label: string, auth: AuthContext, event: KernelEvent, opId?: string): StepResult => {
    const env: EventEnvelope = {
      opId: opId ?? newId('op'),
      nowMs: now,
      auth,
      event,
      ...(rng.chance(0.05) ? { dp1Meta: { redactedCount: rng.int(3) } } : {}),
    };
    const res = emit(`walk:${ep.name}:${label}`, state, env, tables());
    lastEnvelope = env;
    state = res.state;
    for (const rec of state.recentOps) opIndex.set(rec.opId, rec);
    for (const id of state.spentApprovals) spent.add(id);
    for (const c of state.clusters) clusterOutcomes.set(`${c.toolId}\0${c.clusterId}`, c.outcome);
    for (const intent of res.intents) if (intent.kind === 'Verify') pendingVerifies.push(intent);
    for (const intent of res.intents) {
      if (intent.kind !== 'Deliver') continue;
      const id = `${intent.recipientId}\0${intent.effectKey}`;
      if (!effectKeys.has(id)) effectKeys.set(id, { effectId: intent.effectId, payloadHash: computeEffectPayloadHash(intent.payload) });
    }
    return res;
  };

  const ownerAuth = (a: AttemptState): AuthContext => agent(a.executorId, a.attemptId, a.taskId);

  const makeOps = (a: AttemptState): StateOp[] => {
    const count = 1 + rng.int(3);
    const ops: StateOp[] = [];
    const used = new Set<string>();
    for (let i = 0; i < count; i += 1) {
      const classId = a.classId === '*' || rng.chance(0.06) ? rng.pick(CLASSES) : a.classId;
      const objectId = rng.pick(OBJECTS);
      const field = rng.pick(FIELDS);
      const key = `${a.scopeId}\0${classId}\0${objectId}\0${field}`;
      if (used.has(key) && !rng.chance(0.1)) continue;
      used.add(key);
      const slot = state.slots[key];
      const withEffect = rng.chance(ep.name === 'effects' ? 0.7 : 0.25);
      const reversibility = withEffect
        ? rng.pick<StateOp['reversibility']>(['COMPENSABLE', 'COMPENSABLE', 'IRREVERSIBLE'])
        : rng.pick<StateOp['reversibility']>(['REVERSIBLE', 'REVERSIBLE', 'REVERSIBLE', 'IRREVERSIBLE']);
      ops.push({
        opIndex: i,
        objectId,
        classId,
        field,
        expectedBeforeRev: rng.chance(0.07) ? (slot?.rev ?? 0) + 1 : (slot?.rev ?? 0),
        beforeValue: slot?.value ?? null,
        afterValue: value(),
        reversibility,
        ...(rng.chance(0.2) ? { parentObjectId: 'root' } : {}),
        ...(withEffect
          ? {
              externalEffect: {
                effectKey: `${rng.pick(['notify', 'sync'])}-${rng.int(60)}`,
                recipientId: rng.pick(['erp', 'crm']),
                supportsCas: rng.chance(0.7),
                actionPayload: { v: rng.int(100) },
                ...(rng.chance(0.75) ? { inversePayload: { undo: rng.int(100) } } : {}),
              },
            }
          : {}),
      });
    }
    if (ops.length === 0) {
      ops.push({ opIndex: 0, objectId: 'btn', classId: a.classId === '*' ? 'style' : a.classId, field: 'color', expectedBeforeRev: 0, beforeValue: null, afterValue: 'x', reversibility: 'REVERSIBLE' });
    }
    return ops;
  };

  type Action = () => void;

  const progressActions = (): Action[] => {
    const acts: Action[] = [];
    for (const a of state.activeAttempts) {
      if (a.openedAtEpoch !== state.epoch && !rng.chance(0.2)) {
        acts.push(() => {
          run('cancel-stale', rng.chance(0.5) ? HUMAN : ownerAuth(a), { kind: 'CancelAttempt', attemptId: a.attemptId, reason: 'stale' });
        });
        continue;
      }
      const lease = state.leases.find((l) => l.attemptId === a.attemptId && l.expiresAtMs > now);
      if (a.status === 'OPEN' && !lease) {
        acts.push(() => {
          run('acquire', ownerAuth(a), {
            kind: 'AcquireLease',
            leaseId: newId('lease'),
            scopeId: a.scopeId,
            classId: a.classId,
            attemptId: a.attemptId,
            ...(rng.chance(0.3) ? { ttlMs: 50 + rng.int(400) } : {}),
            units: { inferenceSlots: rng.int(2), witnessSlots: rng.int(2), mutationSlots: 1 },
          });
        });
      }
      if (a.status === 'OPEN' && lease) {
        acts.push(() => {
          const conf = rng.pick<InputSnapshot['confidence']>(['exact', 'exact', 'exact', 'exact', 'partial', 'unknown']);
          run('submit', rng.chance(0.05) ? agent('intruder', a.attemptId) : ownerAuth(a), {
            kind: 'SubmitBatch',
            attemptId: a.attemptId,
            executorId: rng.chance(0.04) ? 'exec-drift' : a.executorId,
            leaseId: lease.leaseId,
            leaseEpoch: rng.chance(0.05) ? lease.leaseEpoch + 1 : lease.leaseEpoch,
            expectedScopeHash: rng.chance(0.05) ? 'stale' : computeScopeHash(state, a.scopeId, a.classId, now),
            ops: makeOps(a),
            snapshot: snapshot(newId('snap'), conf),
            ...(ep.name === 'optimize' && rng.chance(0.8) ? { optimizationEnabled: true } : {}),
            ...(rng.chance(0.3) ? { budgetCpuMs: 10 + rng.int(50) } : {}),
            ...(rng.chance(0.2) ? { requireNearMiss: rng.chance(0.5) } : {}),
            ...(rng.chance(0.3) ? { costEstimateMicroUnits: rng.int(20) } : {}),
            ...(rng.chance(0.1) ? { blobRef: { blobHash: 'b'.repeat(8), byteSize: 10 } } : {}),
          });
        });
        if (rng.chance(0.15)) acts.push(() => {
          run('renew', ownerAuth(a), { kind: 'RenewLease', leaseId: lease.leaseId, leaseEpoch: rng.chance(0.1) ? 999 : lease.leaseEpoch, ...(rng.chance(0.5) ? { ttlMs: 300 } : {}) });
        });
      }
      if (a.status === 'VERIFYING' && a.pendingVerify) {
        const pv = a.pendingVerify;
        acts.push(() => {
          const verdict = rng.pick<'PASS' | 'FAIL' | 'UNKNOWN'>(['PASS', 'PASS', 'PASS', 'PASS', 'PASS', 'FAIL', 'UNKNOWN']);
          const improve = rng.chance(0.7);
          run('verdict', rng.chance(0.04) ? HUMAN : SYSTEM, {
            kind: 'WitnessVerdict',
            attemptId: a.attemptId,
            verifyId: rng.chance(0.05) ? 'orphan-verify' : pv.verifyId,
            stage: rng.chance(0.04) ? 'L3' : pv.stage,
            epoch: rng.chance(0.04) ? pv.epoch + 1 : pv.epoch,
            scopeHash: rng.chance(0.04) ? 'stale-scope' : pv.scopeHash,
            inputSnapshotHash: rng.chance(0.04) ? 'stale-input' : pv.inputSnapshotHash,
            verdict,
            cpuMs: rng.chance(0.08) ? pv.budgetCpuMs + 1 : rng.int(8),
            nearMissPassed: !rng.chance(0.12),
            ...(a.optimizationEnabled || rng.chance(0.1)
              ? {
                  optimization: {
                    hardViolations: rng.chance(0.1) ? ['hard-1'] : [],
                    pinViolations: rng.chance(0.1) ? ['pin-1'] : [],
                    baselineViolations: improve ? ['v1', 'v2'] : ['v1'],
                    afterViolations: improve ? (rng.chance(0.2) ? ['v9'] : []) : ['v1'],
                    costDeltaMicroUnits: rng.pick([-10, -5, -1, 0, 3, 50]),
                  },
                }
              : {}),
          });
        });
      }
      if ((a.status === 'VERIFYING' || a.status === 'VERIFIED') && (a.needsApproval || rng.chance(0.15))) {
        acts.push(() => {
          const human = rng.chance(0.9) ? HUMAN : HUMAN2;
          const mode = rng.pick<'none' | 'valid' | 'invalid'>(ep.policy.enforceApprovalSignature ? ['valid', 'valid', 'valid', 'invalid', 'none'] : ['none', 'none', 'valid', 'invalid']);
          const token = signedApproval(
            rng.chance(0.08) && state.spentApprovals[0] ? state.spentApprovals[0] : newId('appr'),
            rng.chance(0.06) ? 'someone-else' : human.origin.actorId,
            rng.chance(0.05) ? { ...a, binding: { diffHash: 'x', scopeHash: 'y', inputSnapshotHash: 'z' } } : a,
            rng.chance(0.1) ? now - 1 : now + 100 + rng.int(2000),
            mode,
          );
          run('grant', human, { kind: 'GrantApproval', approval: token });
        });
      }
      if (a.status === 'VERIFIED' || (a.status === 'VERIFYING' && rng.chance(0.1))) {
        acts.push(() => {
          run('finalize', rng.chance(0.05) ? HUMAN : ownerAuth(a), {
            kind: 'FinalizeBatch',
            attemptId: a.attemptId,
            ...(a.approval && rng.chance(0.5) ? { approvalId: rng.chance(0.1) ? 'other-approval' : a.approval.approvalId } : {}),
            ...(!a.approval && rng.chance(0.05) ? { approvalId: 'missing-approval' } : {}),
          });
        });
      }
      if (rng.chance(0.08)) {
        acts.push(() => {
          run('cancel', rng.pick([HUMAN, ownerAuth(a), agent('intruder', 'x')]), { kind: 'CancelAttempt', attemptId: a.attemptId, reason: 'walk' });
        });
      }
    }
    for (const e of state.effects) {
      const active = ['INTENT', 'IN_FLIGHT', 'UNKNOWN', 'COMP_INTENT', 'COMP_IN_FLIGHT', 'COMP_UNKNOWN'].includes(e.status);
      if (!active && !rng.chance(0.03)) continue;
      acts.push(() => {
        const outcome =
          e.status === 'INTENT' || e.status === 'COMP_INTENT'
            ? rng.pick<'IN_FLIGHT' | 'EXPIRED_BEFORE_SEND' | 'UNKNOWN' | 'APPLIED'>(['IN_FLIGHT', 'IN_FLIGHT', 'IN_FLIGHT', 'IN_FLIGHT', 'EXPIRED_BEFORE_SEND', 'UNKNOWN', 'APPLIED'])
            : rng.pick<'APPLIED' | 'UNKNOWN' | 'REFUSED' | 'IN_FLIGHT' | 'EXPIRED_BEFORE_SEND'>(['APPLIED', 'APPLIED', 'APPLIED', 'UNKNOWN', 'UNKNOWN', 'REFUSED', 'REFUSED', 'IN_FLIGHT', 'EXPIRED_BEFORE_SEND']);
        run('effect', rng.chance(0.05) ? agent('intruder', 'x') : SYSTEM, {
          kind: 'EffectTransition',
          effectId: e.effectId,
          outcome,
          ...(rng.chance(0.3) ? { recoveredFromCrash: rng.chance(0.7) } : {}),
          ...(rng.chance(0.3) ? { reason: 'walk-reason' } : {}),
        });
      });
    }
    for (const b of state.batches) {
      if (b.undone && !rng.chance(0.1)) continue;
      if (!rng.chance(0.35)) continue;
      acts.push(() => {
        const policy = rng.pick<'ABORT_ON_CONFLICT' | 'COMPENSATE_ONLY_IF_ALL_REVERTED' | 'FORCE_COMPENSATE' | null>([null, null, 'ABORT_ON_CONFLICT', 'COMPENSATE_ONLY_IF_ALL_REVERTED', 'FORCE_COMPENSATE']);
        run('undo', rng.chance(0.9) ? HUMAN : agent('intruder', 'x'), { kind: 'OriginUndo', batchId: b.batchId, scopeId: rng.chance(0.05) ? 'other-scope' : b.scopeId, reason: 'walk-undo', ...(policy ? { compensationPolicy: policy } : {}) });
      });
    }
    return acts;
  };

  const noiseActions = (): [number, Action][] => {
    const scopeId = rng.pick(scopes);
    const classId = rng.pick(CLASSES);
    return [
      [2, () => {
        run('edit', rng.chance(0.93) ? rng.pick([HUMAN, HUMAN2]) : SYSTEM, {
          kind: 'HumanEdit',
          scopeId,
          classId,
          objectId: rng.pick(OBJECTS),
          field: rng.pick(FIELDS),
          value: value(),
          ...(rng.chance(0.2) ? { parentObjectId: 'root' } : {}),
          ...(rng.chance(0.85) ? { autoPinTtlMs: 5 + rng.int(60) } : {}),
        });
      }],
      [6, () => {
        const executorId = rng.pick(EXECUTORS);
        const attemptId = newId('att');
        const cls = rng.chance(0.15) ? '*' : classId;
        run('open', rng.chance(0.06) ? HUMAN : agent(executorId, attemptId, rng.chance(0.05) ? 't-other' : 't1'), {
          kind: 'OpenAttempt',
          attemptId: rng.chance(0.05) && state.activeAttempts[0] ? state.activeAttempts[0].attemptId : attemptId,
          taskId: 't1',
          toolId: rng.pick(TOOLS),
          clusterId: `cl-${rng.int(6)}`,
          executorId,
          scopeId,
          classId: cls,
          expectedScopeHash: rng.chance(0.08) ? 'stale' : computeScopeHash(state, scopeId, cls, now),
          ...(rng.chance(0.2) ? { isRiskReducing: true } : {}),
        });
      }],
      [1, () => {
        const kind = rng.pick<'H' | 'T' | 'N'>(['H', 'T', 'N', 'N']);
        run('setpin', rng.pick([HUMAN, HUMAN, HUMAN, SYSTEM, agent('exec-1', 'x')]), {
          kind: 'SetPin',
          pin: {
            pinId: `pin-${rng.int(5)}`,
            kind,
            scopeId: rng.chance(0.15) ? '*' : scopeId,
            classId: rng.chance(0.2) ? '*' : classId,
            ruleId: 'walk-rule',
            ownerId: 'pawel',
            ...(kind === 'N' ? (rng.chance(0.3) ? { expiresAtMs: now + rng.int(300) } : {}) : rng.chance(0.9) ? { expiresAtMs: now + rng.int(80) } : {}),
            ...(rng.chance(0.2) ? { contractVersion: 2 } : {}),
            ...(kind === 'N' && rng.chance(0.7) ? { costPenaltyMicroUnits: rng.int(15) } : {}),
          },
        });
      }],
      [1, () => {
        const pin = state.pins.length > 0 && rng.chance(0.85) ? rng.pick(state.pins) : null;
        run('rmpin', rng.pick([HUMAN, HUMAN, SYSTEM, agent('exec-1', 'x')]), { kind: 'RemovePin', pinId: pin?.pinId ?? 'pin-missing', scopeId: pin?.scopeId ?? scopeId, reason: 'walk' });
      }],
      [1, () => {
        const lease = state.leases.length > 0 ? rng.pick(state.leases) : null;
        const owner = lease ? agent(lease.ownerId, lease.attemptId) : agent('exec-1', 'x');
        run('release', rng.chance(0.85) ? owner : agent('intruder', 'x'), { kind: 'ReleaseLease', leaseId: lease?.leaseId ?? 'lease-missing', leaseEpoch: lease && !rng.chance(0.1) ? lease.leaseEpoch : 777 });
      }],
      [0.5, () => {
        const lease = state.leases.length > 0 ? rng.pick(state.leases) : null;
        const owner = lease ? agent(lease.ownerId, lease.attemptId) : agent('exec-1', 'x');
        run('renew', rng.chance(0.85) ? owner : HUMAN, { kind: 'RenewLease', leaseId: lease?.leaseId ?? 'lease-missing', leaseEpoch: lease?.leaseEpoch ?? 1, ...(rng.chance(0.5) ? { ttlMs: 100 + rng.int(300) } : {}) });
      }],
      [1, () => {
        const attemptId = newId('lone');
        run('acquire-free', agent(rng.pick(EXECUTORS), attemptId), { kind: 'AcquireLease', leaseId: newId('lease'), scopeId, classId: rng.chance(0.2) ? '*' : classId, attemptId, units: { inferenceSlots: rng.int(4), witnessSlots: rng.int(3), mutationSlots: rng.int(4) } });
      }],
      [1, () => {
        run('budget', rng.chance(0.9) ? SYSTEM : HUMAN, { kind: 'RuntimeBudgetReported', scopeId, cpuMs: rng.int(ep.name === 'tight' ? 30 : 200), costMicroUnits: rng.int(ep.name === 'tight' ? 20 : 500) });
      }],
      [1, () => {
        run('expire-undo', rng.pick([SYSTEM, HUMAN, SENSOR]), { kind: 'ExpireUndoWindow', scopeId });
      }],
      [1, () => {
        run('policy', rng.pick([HUMAN, HUMAN, SYSTEM, agent('exec-1', 'x')]), {
          kind: 'PolicyUpdated',
          policy: rng.pick<Partial<PolicyConfig>>([
            { maxAttempts: state.policy.maxAttempts + 5 },
            { maxCpuMs: state.policy.maxCpuMs + 100 },
            { escalatePartialToC2: !state.policy.escalatePartialToC2 },
            { denyPartial: !state.policy.denyPartial },
            { maxConcurrentPerScope: 1 + rng.int(4) },
            { maxAttempts: 0 },
            { resourcePoolCapacity: { inferenceSlots: 2 + rng.int(4), witnessSlots: 2 + rng.int(4), mutationSlots: 3 + rng.int(4) } },
          ]),
          ...(rng.chance(0.3) ? { scopeId } : {}),
        });
      }],
      [0.5, () => {
        run('undo-missing', HUMAN, { kind: 'OriginUndo', batchId: 'batch-missing', scopeId, reason: 'walk' });
      }],
      [0.5, () => {
        run('verdict-orphan', SYSTEM, { kind: 'WitnessVerdict', attemptId: 'att-missing', verifyId: 'v', stage: 'L0', epoch: state.epoch, scopeHash: 'h', inputSnapshotHash: 'i', verdict: 'PASS', cpuMs: 1, nearMissPassed: true });
      }],
      [1, () => {
        const old = pendingVerifies.length > 0 ? rng.pick(pendingVerifies) : null;
        if (!old) return;
        run('verdict-late', SYSTEM, { kind: 'WitnessVerdict', attemptId: old.attemptId, verifyId: old.verifyId, stage: old.stage, epoch: state.epoch, scopeHash: old.binding.scopeHash, inputSnapshotHash: old.binding.inputSnapshotHash, verdict: 'PASS', cpuMs: 2, nearMissPassed: true });
      }],
      [1.5, () => {
        if (!lastEnvelope) return;
        const prev: EventEnvelope = lastEnvelope;
        if (rng.chance(0.6)) {
          run('replay', prev.auth, prev.event, prev.opId);
        } else {
          run('opid-conflict', HUMAN, { kind: 'HumanHalt', scopeId, reason: 'conflicting-payload' }, prev.opId);
        }
      }],
      [0.7, () => {
        const saved = now;
        now = Math.max(0, state.lastNowMs - 1 - rng.int(50));
        run('clock-regression', HUMAN, { kind: 'HumanEdit', scopeId, classId, objectId: 'btn', field: 'color', value: 'late' });
        now = saved;
      }],
      [1, () => {
        if (rng.chance(0.25)) run('halt', rng.chance(0.9) ? HUMAN : SYSTEM, { kind: 'HumanHalt', scopeId, reason: 'walk-halt' });
      }],
    ];
  };

  for (let i = 0; i < ep.steps; i += 1) {
    now += 1 + rng.int(40);
    if (rng.chance(0.04)) now += 200 + rng.int(ep.name === 'tight' ? 400 : 3000);
    const before = lines.length;

    if (state.taskStatus === 'HALTED' && rng.chance(0.55)) {
      run('reset', rng.chance(0.9) ? HUMAN : SYSTEM, { kind: 'HumanReset', scopeId: rng.pick(scopes), reason: 'walk-reset' });
    } else if (state.taskStatus === 'PAUSED' && rng.chance(0.45)) {
      run('resume', rng.chance(0.9) ? HUMAN : SYSTEM, {
        kind: 'HumanResume',
        scopeId: rng.pick(scopes),
        ...(rng.chance(0.6) ? { extraAttempts: 1 + rng.int(5) } : {}),
        ...(rng.chance(0.6) ? { extraCpuMs: 50 + rng.int(200) } : {}),
        ...(rng.chance(0.6) ? { extraCostMicroUnits: 20 + rng.int(200) } : {}),
      });
    } else {
      const progress = progressActions();
      if (progress.length > 0 && rng.chance(0.8)) {
        rng.pick(progress)();
      } else {
        const noise = noiseActions();
        let ticket = rng.next() * noise.reduce((sum, [w]) => sum + w, 0);
        let chosen = noise[0]![1];
        for (const [w, act] of noise) {
          chosen = act;
          ticket -= w;
          if (ticket < 0) break;
        }
        chosen();
      }
    }
    if (lines.length === before) {
      run('resume-idle', HUMAN, { kind: 'HumanResume', scopeId: 's1' });
    }
  }
}

// ---------------------------------------------------------------------------
// Part C: scripted end-to-end flows (proof, approval, effect, undo)
// ---------------------------------------------------------------------------

type Outcome = Extract<KernelEvent, { kind: 'EffectTransition' }>['outcome'];
type VerdictMode = 'PASS' | 'FAIL' | 'UNKNOWN' | 'NEAR_MISS_FAIL' | 'OVER_BUDGET';

interface FlowSpec {
  readonly name: string;
  readonly policy: Partial<PolicyConfig>;
  readonly repeat?: number;
  readonly effects: readonly { readonly cas: boolean; readonly inverse: boolean; readonly script: readonly (Outcome | 'CRASH')[] }[];
  readonly plainOps?: number;
  readonly irreversible?: boolean;
  readonly confidence?: InputSnapshot['confidence'];
  readonly softPin?: boolean;
  readonly optimization?: readonly { readonly base: readonly string[]; readonly after: readonly string[]; readonly cost: number }[];
  readonly verdicts?: readonly VerdictMode[];
  readonly approval?: 'none' | 'valid' | 'invalid' | 'expired' | 'skip';
  readonly expireApprovalBeforeSend?: boolean;
  readonly humanOverwrite?: boolean;
  readonly undo?: boolean;
  readonly undoPolicy?: 'ABORT_ON_CONFLICT' | 'COMPENSATE_ONLY_IF_ALL_REVERTED' | 'FORCE_COMPENSATE';
  readonly compScript?: readonly (Outcome | 'CRASH')[];
  readonly expireUndo?: boolean;
  readonly storeHooks?: boolean;
  /** A human edit in another scope, or in the same scope and another class, before the batch is finalized. */
  readonly humanEditBeforeFinalize?: 'other-scope' | 'same-scope-other-class' | 'global-pin';
}

const FAST: Partial<PolicyConfig> = { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] };

const FLOWS: readonly FlowSpec[] = [
  { name: 'reversible-undo', policy: FAST, effects: [], plainOps: 2, undo: true, expireUndo: true },
  { name: 'reversible-overwrite-undo', policy: { ...FAST, requiredWitnessStages: ['L0', 'L1'] }, effects: [], plainOps: 3, humanOverwrite: true, undo: true, storeHooks: true },
  { name: 'cas-applied-compensated', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], undo: true, compScript: ['IN_FLIGHT', 'APPLIED'] },
  { name: 'cas-applied-comp-refused', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], undo: true, compScript: ['IN_FLIGHT', 'REFUSED'] },
  { name: 'cas-comp-unknown-reconcile', policy: { ...FAST, maxReconcileAttempts: 2 }, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], undo: true, compScript: ['CRASH', 'IN_FLIGHT', 'UNKNOWN', 'UNKNOWN', 'UNKNOWN', 'APPLIED'] },
  { name: 'no-cas-manual', policy: FAST, effects: [{ cas: false, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], undo: true },
  { name: 'no-inverse', policy: FAST, effects: [{ cas: true, inverse: false, script: ['IN_FLIGHT', 'APPLIED'] }], undo: true },
  { name: 'reconcile-exhausted', policy: { ...FAST, maxReconcileAttempts: 2 }, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'UNKNOWN', 'UNKNOWN', 'UNKNOWN', 'UNKNOWN', 'APPLIED'] }], undo: true },
  { name: 'crash-recovery', policy: FAST, effects: [{ cas: true, inverse: true, script: ['UNKNOWN', 'CRASH', 'APPLIED'] }], undo: true, compScript: ['IN_FLIGHT', 'APPLIED'] },
  { name: 'refused', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'REFUSED', 'APPLIED'] }], undo: true },
  { name: 'unknown-then-refused', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'UNKNOWN', 'REFUSED'] }], humanOverwrite: true, undo: true },
  { name: 'expired-before-send', policy: FAST, effects: [{ cas: true, inverse: true, script: ['EXPIRED_BEFORE_SEND', 'IN_FLIGHT'] }], undo: true },
  { name: 'prefix-compensation', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }, { cas: true, inverse: true, script: ['IN_FLIGHT', 'REFUSED'] }], plainOps: 1, compScript: ['IN_FLIGHT', 'APPLIED'], undo: true },
  { name: 'prefix-no-cas', policy: FAST, effects: [{ cas: false, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }, { cas: true, inverse: true, script: ['IN_FLIGHT', 'REFUSED'] }, { cas: true, inverse: true, script: ['EXPIRED_BEFORE_SEND'] }] },
  { name: 'irreversible-approval', policy: FAST, effects: [{ cas: true, inverse: false, script: ['IN_FLIGHT', 'APPLIED'] }], irreversible: true, approval: 'none', undo: true },
  { name: 'irreversible-signed', policy: { ...FAST, enforceApprovalSignature: true }, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], irreversible: true, approval: 'valid', undo: true },
  { name: 'irreversible-bad-signature', policy: { ...FAST, enforceApprovalSignature: true }, effects: [], plainOps: 1, irreversible: true, approval: 'invalid' },
  { name: 'irreversible-unsigned-enforced', policy: { ...FAST, enforceApprovalSignature: true }, effects: [], plainOps: 1, irreversible: true, approval: 'none' },
  { name: 'irreversible-no-approval', policy: FAST, effects: [], plainOps: 1, irreversible: true, approval: 'skip' },
  { name: 'approval-expired-before-send', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT'] }], irreversible: true, approval: 'none', expireApprovalBeforeSend: true },
  { name: 'approval-expired', policy: FAST, effects: [], plainOps: 1, irreversible: true, approval: 'expired' },
  { name: 'partial-input', policy: FAST, effects: [], plainOps: 1, confidence: 'partial', approval: 'none', undo: true },
  { name: 'partial-no-escalation', policy: { ...FAST, escalatePartialToC2: false }, effects: [], plainOps: 1, confidence: 'partial' },
  { name: 'soft-pin-escalation', policy: { ...FAST, escalateSoftPinToC2: true }, effects: [], plainOps: 2, softPin: true, approval: 'none' },
  { name: 'soft-pin-penalty', policy: FAST, effects: [], plainOps: 2, softPin: true },
  { name: 'witness-fail', policy: { ...FAST, requiredWitnessStages: ['L0', 'L1'] }, effects: [], plainOps: 1, verdicts: ['PASS', 'FAIL'] },
  { name: 'witness-unknown', policy: { ...FAST, requiredWitnessStages: ['L0', 'L1'] }, effects: [], plainOps: 1, verdicts: ['UNKNOWN'] },
  { name: 'near-miss-fail', policy: { ...FAST, requiredWitnessStages: ['L0', 'L2'] }, effects: [], plainOps: 1, verdicts: ['PASS', 'NEAR_MISS_FAIL'] },
  { name: 'witness-over-budget', policy: { ...FAST, requiredWitnessStages: ['L0', 'L1'] }, effects: [], plainOps: 1, verdicts: ['OVER_BUDGET'] },
  { name: 'four-stages', policy: { enforceAutonomyLadder: false }, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 1, undo: true, compScript: ['IN_FLIGHT', 'APPLIED'] },
  { name: 'optimize-improves', policy: { ...FAST, requiredWitnessStages: ['L0', 'L3'], minImprovementMicroUnits: 5 }, effects: [], plainOps: 1, optimization: [{ base: ['v1', 'v2'], after: [], cost: -10 }, { base: ['v1'], after: [], cost: -6 }] },
  { name: 'optimize-insufficient', policy: { ...FAST, minImprovementMicroUnits: 5 }, effects: [], plainOps: 1, optimization: [{ base: [], after: [], cost: -1 }] },
  { name: 'optimize-new-violation', policy: FAST, effects: [], plainOps: 1, optimization: [{ base: ['v1'], after: ['v2'], cost: -50 }] },
  { name: 'optimize-cost-regression', policy: FAST, effects: [], plainOps: 1, optimization: [{ base: ['v1', 'v2'], after: ['v1'], cost: 40 }], approval: 'none' },
  { name: 'optimize-equal', policy: FAST, effects: [], plainOps: 1, optimization: [{ base: ['v1'], after: ['v1'], cost: 0 }] },
  { name: 'epoch-other-scope', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 1, humanEditBeforeFinalize: 'other-scope', undo: true, compScript: ['IN_FLIGHT', 'APPLIED'] },
  { name: 'epoch-other-scope-stages', policy: { ...FAST, requiredWitnessStages: ['L0', 'L1', 'L2'] }, effects: [], plainOps: 2, humanEditBeforeFinalize: 'other-scope', undo: true },
  { name: 'epoch-same-scope-other-class', policy: FAST, effects: [], plainOps: 1, humanEditBeforeFinalize: 'same-scope-other-class' },
  { name: 'epoch-global-pin', policy: FAST, effects: [], plainOps: 1, humanEditBeforeFinalize: 'global-pin' },
  { name: 'undo-conflict-partial', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }, { cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 2, humanOverwrite: true, undo: true },
  { name: 'undo-conflict-force', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }, { cas: false, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 2, humanOverwrite: true, undo: true, undoPolicy: 'FORCE_COMPENSATE', compScript: ['IN_FLIGHT', 'APPLIED'] },
  { name: 'undo-conflict-abort', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 2, humanOverwrite: true, undo: true, undoPolicy: 'ABORT_ON_CONFLICT' },
  { name: 'undo-conflict-abort-plain', policy: FAST, effects: [], plainOps: 3, humanOverwrite: true, undo: true, undoPolicy: 'ABORT_ON_CONFLICT', storeHooks: true },
  { name: 'undo-no-conflict-explicit-policy', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 1, undo: true, undoPolicy: 'COMPENSATE_ONLY_IF_ALL_REVERTED', compScript: ['IN_FLIGHT', 'APPLIED'] },
  { name: 'undo-conflict-dependent', policy: FAST, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 3, undo: true, storeHooks: true },
  { name: 'default-policy-unsigned', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], enforceApprovalSignature: true }, effects: [], plainOps: 1, irreversible: true, approval: 'none' },
  { name: 'default-policy-signed', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], enforceApprovalSignature: true }, effects: [], plainOps: 1, irreversible: true, approval: 'valid' },
  { name: 'ladder-climb', policy: { maxAttempts: 40 }, repeat: 12, effects: [{ cas: true, inverse: true, script: ['IN_FLIGHT', 'APPLIED'] }], plainOps: 1, approval: 'none', storeHooks: true },
  { name: 'ladder-plain', policy: { maxAttempts: 40, requiredWitnessStages: ['L0'] }, repeat: 14, effects: [], plainOps: 1, approval: 'none' },
];

function scriptedFlows(): void {
  for (const spec of FLOWS) {
    let state = createInitialState({ enforceApprovalSignature: false, ...spec.policy });
    let now = 5000;
    const opIndex = new Map<string, OpIndexRecord>();
    const spent = new Set<string>();
    const clusterOutcomes = new Map<string, 'CLEAN' | 'VIOLATION'>();
    const run = (label: string, auth: AuthContext, event: KernelEvent): StepResult => {
      now += 7;
      const tables: HookTables = spec.storeHooks
        ? { useVerifier: true, opIndex, spent, clusterOutcomes, undoBlockedSuffix: '-dep' }
        : NO_HOOKS;
      const res = emit(`flow:${spec.name}:${label}`, state, { opId: `${spec.name}-${lines.length}`, nowMs: now, auth, event }, tables);
      state = res.state;
      for (const rec of state.recentOps) opIndex.set(rec.opId, rec);
      for (const id of state.spentApprovals) spent.add(id);
      for (const c of state.clusters) clusterOutcomes.set(`${c.toolId}\0${c.clusterId}`, c.outcome);
      return res;
    };
    const unblock = (): void => {
      if (state.taskStatus === 'HALTED') run('reset', HUMAN, { kind: 'HumanReset', scopeId: 's1', reason: 'flow-reset' });
      if (state.taskStatus === 'PAUSED') run('resume', HUMAN, { kind: 'HumanResume', scopeId: 's1' });
    };
    const drive = (effectId: string, script: readonly (Outcome | 'CRASH')[]): void => {
      for (const item of script) {
        run(
          `effect:${item}`,
          SYSTEM,
          item === 'CRASH'
            ? { kind: 'EffectTransition', effectId, outcome: 'UNKNOWN', recoveredFromCrash: true, reason: 'crash-window' }
            : { kind: 'EffectTransition', effectId, outcome: item },
        );
        unblock();
      }
    };

    run('seed-edit', HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'seed', field: 'color', value: 'base', autoPinTtlMs: 1 });
    if (spec.softPin) {
      run('soft-pin', HUMAN, { kind: 'SetPin', pin: { pinId: 'soft', kind: 'N', scopeId: 's1', classId: 'style', ruleId: 'contract', ownerId: 'pawel', contractVersion: 3, costPenaltyMicroUnits: 11 } });
    }

    for (let round = 0; round < (spec.repeat ?? 1); round += 1) {
      now += 20;
      const attemptId = `${spec.name}-att-${round}`;
      const auth = agent('exec-1', attemptId);
      const scopeHash = computeScopeHash(state, 's1', 'style', now + 7);
      run('acquire', auth, { kind: 'AcquireLease', leaseId: `lease-${attemptId}`, scopeId: 's1', classId: 'style', attemptId, units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } });
      run('open', auth, { kind: 'OpenAttempt', attemptId, taskId: 't1', toolId: 'sdk', clusterId: `cluster-${round}`, executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash });
      const lease = state.leases.find((l) => l.leaseId === `lease-${attemptId}`);

      const ops: StateOp[] = [];
      const slotOf = (objectId: string): StateSlotValue | undefined => state.slots[`s1\0style\0${objectId}\0color`];
      spec.effects.forEach((eff, i) => {
        const objectId = `eff-${i}`;
        ops.push({
          opIndex: ops.length,
          objectId,
          classId: 'style',
          field: 'color',
          expectedBeforeRev: slotOf(objectId)?.rev ?? 0,
          beforeValue: slotOf(objectId)?.value ?? null,
          afterValue: { round, i },
          reversibility: spec.irreversible && i === 0 ? 'IRREVERSIBLE' : 'COMPENSABLE',
          externalEffect: {
            effectKey: `key-${i}`,
            recipientId: 'erp',
            supportsCas: eff.cas,
            actionPayload: { apply: [round, i] },
            ...(eff.inverse ? { inversePayload: { revert: [round, i] } } : {}),
          },
        });
      });
      for (let i = 0; i < (spec.plainOps ?? 0); i += 1) {
        const objectId = i === 2 ? 'child-dep' : i === 0 ? 'seed' : `plain-${i}`;
        ops.push({
          opIndex: ops.length,
          objectId,
          classId: 'style',
          field: 'color',
          expectedBeforeRev: slotOf(objectId)?.rev ?? 0,
          beforeValue: slotOf(objectId)?.value ?? null,
          afterValue: `r${round}-p${i}`,
          reversibility: spec.irreversible && spec.effects.length === 0 && i === 0 ? 'IRREVERSIBLE' : 'REVERSIBLE',
          ...(i === 1 ? { parentObjectId: 'seed' } : {}),
        });
      }

      const sub = run('submit', auth, {
        kind: 'SubmitBatch',
        attemptId,
        executorId: 'exec-1',
        leaseId: `lease-${attemptId}`,
        leaseEpoch: lease?.leaseEpoch ?? 0,
        expectedScopeHash: scopeHash,
        ops,
        snapshot: snapshot(attemptId, spec.confidence ?? 'exact'),
        ...(spec.optimization ? { optimizationEnabled: true } : {}),
        costEstimateMicroUnits: 3,
      });

      let intents = sub.intents;
      let stageNo = 0;
      for (;;) {
        const verify = intents.find((i) => i.kind === 'Verify');
        if (!verify || verify.kind !== 'Verify') break;
        const mode: VerdictMode = spec.verdicts?.[stageNo] ?? 'PASS';
        const opt = spec.optimization?.[Math.min(stageNo, spec.optimization.length - 1)];
        const res = run(`verdict:${verify.stage}:${mode}`, SYSTEM, {
          kind: 'WitnessVerdict',
          attemptId,
          verifyId: verify.verifyId,
          stage: verify.stage,
          epoch: pendingVerifyEpoch(state, attemptId) ?? state.epoch,
          scopeHash: verify.binding.scopeHash,
          inputSnapshotHash: verify.binding.inputSnapshotHash,
          verdict: mode === 'FAIL' ? 'FAIL' : mode === 'UNKNOWN' ? 'UNKNOWN' : 'PASS',
          cpuMs: mode === 'OVER_BUDGET' ? verify.budgetCpuMs + 1 : 5,
          nearMissPassed: mode !== 'NEAR_MISS_FAIL',
          ...(opt ? { optimization: { hardViolations: [], pinViolations: [], baselineViolations: opt.base, afterViolations: opt.after, costDeltaMicroUnits: opt.cost } } : {}),
        });
        intents = res.intents;
        stageNo += 1;
      }

      if (spec.humanEditBeforeFinalize === 'other-scope') {
        run('human-edit-other-scope', HUMAN, { kind: 'HumanEdit', scopeId: 's2', classId: 'style', objectId: 'elsewhere', field: 'color', value: round, autoPinTtlMs: 1 });
        run('human-pin-other-scope', HUMAN, { kind: 'SetPin', pin: { pinId: 'elsewhere-pin', kind: 'H', scopeId: 's2', classId: 'style', ruleId: 'r', ownerId: 'pawel' } });
        run('human-unpin-other-scope', HUMAN, { kind: 'RemovePin', pinId: 'elsewhere-pin', scopeId: 's2', reason: 'flow' });
      } else if (spec.humanEditBeforeFinalize === 'same-scope-other-class') {
        run('human-edit-other-class', HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'layout', objectId: 'frame', field: 'w', value: round, autoPinTtlMs: 1 });
      } else if (spec.humanEditBeforeFinalize === 'global-pin') {
        run('human-global-pin', HUMAN, { kind: 'SetPin', pin: { pinId: 'wild', kind: 'N', scopeId: '*', classId: 'layout', ruleId: 'r', ownerId: 'pawel' } });
      }
      const attempt = state.activeAttempts.find((a) => a.attemptId === attemptId);
      if (attempt && spec.approval === 'skip') {
        run('finalize-without-approval', auth, { kind: 'FinalizeBatch', attemptId });
        run('finalize-wrong-approval-id', auth, { kind: 'FinalizeBatch', attemptId, approvalId: 'nope' });
      }
      let approvalExpiresAt = 0;
      if (attempt && spec.approval !== undefined && spec.approval !== 'skip') {
        run('finalize-before-approval', auth, { kind: 'FinalizeBatch', attemptId });
        approvalExpiresAt = spec.approval === 'expired' ? now + 20 : now + (spec.expireApprovalBeforeSend ? 60 : 100_000);
        const token = signedApproval(`appr-${attemptId}`, 'pawel', attempt, approvalExpiresAt, spec.approval === 'expired' ? 'none' : spec.approval);
        run('grant-wrong-human', HUMAN2, { kind: 'GrantApproval', approval: token });
        run('grant', HUMAN, { kind: 'GrantApproval', approval: token });
        if (spec.approval === 'expired') now += 50;
      }
      const fin = run('finalize', auth, {
        kind: 'FinalizeBatch',
        attemptId,
        ...(spec.approval === 'none' && round % 2 === 0 ? { approvalId: `appr-${attemptId}` } : {}),
      });
      run('finalize-again', auth, { kind: 'FinalizeBatch', attemptId });
      unblock();

      const delivers = fin.intents.filter((i) => i.kind === 'Deliver');
      if (spec.expireApprovalBeforeSend) now = approvalExpiresAt + 10;
      delivers.forEach((d, i) => {
        if (d.kind === 'Deliver') drive(d.effectId, spec.effects[i]?.script ?? []);
      });

      const batch = state.batches.find((b) => b.batchId === attemptId);
      if (spec.humanOverwrite && batch) {
        const target = batch.ops[0];
        if (target) {
          run('human-overwrite', HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: target.objectId, field: target.field, value: 'human-wins', autoPinTtlMs: 1 });
        }
      }
      if (spec.undo && batch) {
        run('undo-agent-forbidden', auth, { kind: 'OriginUndo', batchId: attemptId, scopeId: 's1', reason: 'flow' });
        let undo = run('undo', HUMAN, { kind: 'OriginUndo', batchId: attemptId, scopeId: 's1', reason: 'flow', ...(spec.undoPolicy ? { compensationPolicy: spec.undoPolicy } : {}) });
        if (undo.decision.reason === 'UNDO_PARTIAL_CONFLICT_APPROVAL') {
          unblock();
          run('undo-abort-after-pause', HUMAN, { kind: 'OriginUndo', batchId: attemptId, scopeId: 's1', reason: 'flow', compensationPolicy: 'ABORT_ON_CONFLICT' });
          undo = run('undo-forced-after-pause', HUMAN, { kind: 'OriginUndo', batchId: attemptId, scopeId: 's1', reason: 'flow', compensationPolicy: 'FORCE_COMPENSATE' });
        }
        for (const intent of undo.intents) {
          if (intent.kind === 'Compensate') drive(intent.compensationId, spec.compScript ?? []);
        }
        run('undo-again', HUMAN, { kind: 'OriginUndo', batchId: attemptId, scopeId: 's1', reason: 'flow' });
      }
      if (spec.compScript && !spec.undo) {
        for (const e of state.effects) if (e.compensating) drive(e.effectId, spec.compScript);
      }
      if (spec.expireUndo) {
        run('expire-too-early', SYSTEM, { kind: 'ExpireUndoWindow', scopeId: 's1' });
        now += state.policy.undoWindowTtlMs + 1;
        run('expire', SYSTEM, { kind: 'ExpireUndoWindow', scopeId: 's1' });
        run('expire-repeat', HUMAN, { kind: 'ExpireUndoWindow', scopeId: 's1' });
        run('undo-after-expiry', HUMAN, { kind: 'OriginUndo', batchId: attemptId, scopeId: 's1', reason: 'late' });
      }
      unblock();
    }
  }
}

// ---------------------------------------------------------------------------
// Part D: retention above MAX_RETAINED_BATCHES = 128 and MAX_RETAINED_EFFECTS = 256
// ---------------------------------------------------------------------------

function retentionCases(): void {
  const TTL = 1000;
  const variants: readonly { readonly name: string; readonly batchAgeMs: number; readonly undoneEvery: number; readonly activeEvery: number; readonly orphanEffects: boolean; readonly batchCount?: number; readonly effectCount?: number }[] = [
    { name: 'all-expired', batchAgeMs: 5000, undoneEvery: 0, activeEvery: 0, orphanEffects: true },
    { name: 'none-expired', batchAgeMs: 10, undoneEvery: 0, activeEvery: 0, orphanEffects: false },
    { name: 'undone-only', batchAgeMs: 10, undoneEvery: 3, activeEvery: 0, orphanEffects: true },
    { name: 'active-effects-protect', batchAgeMs: 5000, undoneEvery: 2, activeEvery: 4, orphanEffects: true },
    { name: 'mixed', batchAgeMs: 5000, undoneEvery: 5, activeEvery: 7, orphanEffects: false },
    { name: 'over-limit-all-expired', batchAgeMs: 5000, undoneEvery: 0, activeEvery: 0, orphanEffects: true, batchCount: 136, effectCount: 266 },
    { name: 'over-limit-none-expired', batchAgeMs: 10, undoneEvery: 0, activeEvery: 0, orphanEffects: false, batchCount: 136, effectCount: 266 },
    { name: 'over-limit-partly-prunable', batchAgeMs: 10, undoneEvery: 20, activeEvery: 3, orphanEffects: true, batchCount: 140, effectCount: 270 },
    { name: 'over-limit-mixed', batchAgeMs: 5000, undoneEvery: 4, activeEvery: 9, orphanEffects: false, batchCount: 150, effectCount: 300 },
  ];
  for (const variant of variants) {
    let state = createInitialState({ enforceAutonomyLadder: false, enforceApprovalSignature: false, requiredWitnessStages: ['L0'], undoWindowTtlMs: TTL });
    let now = 100_000;
    const attemptId = `ret-${variant.name}`;
    const auth = agent('exec-1', attemptId);
    const run = (label: string, who: AuthContext, event: KernelEvent): StepResult => {
      now += 5;
      const res = emit(`retention:${variant.name}:${label}`, state, { opId: `ret-${lines.length}`, nowMs: now, auth: who, event });
      state = res.state;
      return res;
    };
    const scopeHash = computeScopeHash(state, 's1', 'style', now + 5);
    run('acquire', auth, { kind: 'AcquireLease', leaseId: `lease-${attemptId}`, scopeId: 's1', classId: 'style', attemptId, units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 } });
    run('open', auth, { kind: 'OpenAttempt', attemptId, taskId: 't1', toolId: 'sdk', clusterId: 'ret', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash });
    const lease = state.leases.find((l) => l.leaseId === `lease-${attemptId}`);
    const sub = run('submit', auth, {
      kind: 'SubmitBatch',
      attemptId,
      executorId: 'exec-1',
      leaseId: `lease-${attemptId}`,
      leaseEpoch: lease?.leaseEpoch ?? 0,
      expectedScopeHash: scopeHash,
      ops: [
        { opIndex: 0, objectId: 'new', classId: 'style', field: 'color', expectedBeforeRev: 0, beforeValue: null, afterValue: 'x', reversibility: 'COMPENSABLE', externalEffect: { effectKey: 'k', recipientId: 'erp', supportsCas: true, actionPayload: { a: 1 }, inversePayload: { a: 0 } } },
      ],
      snapshot: snapshot(attemptId),
    });
    const verify = sub.intents.find((i) => i.kind === 'Verify');
    if (verify && verify.kind === 'Verify') {
      run('verdict', SYSTEM, { kind: 'WitnessVerdict', attemptId, verifyId: verify.verifyId, stage: verify.stage, epoch: pendingVerifyEpoch(state, attemptId) ?? state.epoch, scopeHash: verify.binding.scopeHash, inputSnapshotHash: verify.binding.inputSnapshotHash, verdict: 'PASS', cpuMs: 1, nearMissPassed: true });
    }

    // A state with history exactly at the limit. The records are synthetic but have the full kernel shape.
    const binding = { diffHash: 'old-diff', scopeHash: 'old-scope', inputSnapshotHash: 'old-snap' };
    const batchCount = variant.batchCount ?? 128;
    const effectCount = variant.effectCount ?? 256;
    const batches = Array.from({ length: batchCount }, (_, i) => ({
      batchId: `old-${i}`,
      attemptId: `old-${i}`,
      taskId: 't-old',
      committedAtMs: now - variant.batchAgeMs,
      committedAtSeq: i + 1,
      scopeId: i % 2 === 0 ? 's1' : 's2',
      reversibility: 'COMPENSABLE' as const,
      ops: [],
      effectIds: [`old-eff-${i}`],
      undone: variant.undoneEvery > 0 && i % variant.undoneEvery === 0,
    }));
    const effects: EffectRecord[] = Array.from({ length: effectCount }, (_, i) => {
      const active = variant.activeEvery > 0 && i % variant.activeEvery === 0;
      const owner = variant.orphanEffects && i >= batchCount ? `gone-${i}` : `old-${i % batchCount}`;
      return {
        effectId: `old-eff-${i}`,
        batchId: owner,
        attemptId: owner,
        scopeId: 's1',
        classId: 'style',
        effectKey: `k-${i}`,
        recipientId: 'erp',
        supportsCas: i % 2 === 0,
        actionPayload: { i },
        inversePayload: i % 3 === 0 ? null : { undo: i },
        binding,
        approvalId: null,
        approvalExpiresAtMs: null,
        status: active ? (i % 2 === 0 ? 'IN_FLIGHT' : 'UNKNOWN') : i % 5 === 0 ? 'COMPENSATED' : 'APPLIED',
        reconcileCount: active ? 1 : 0,
        orderIndex: i % 4,
        compensating: false,
        originalEffectId: null,
      };
    });
    state = { ...state, batches, effects };
    const fin = run('finalize-over-limit', auth, { kind: 'FinalizeBatch', attemptId });
    if (fin.decision.code !== 'ALLOW') throw new Error(`retention:${variant.name}: finalize was not allowed (${fin.decision.reason})`);
    const delivered = fin.intents.find((i) => i.kind === 'Deliver');
    if (delivered && delivered.kind === 'Deliver') {
      run('effect-in-flight', SYSTEM, { kind: 'EffectTransition', effectId: delivered.effectId, outcome: 'IN_FLIGHT' });
      run('effect-applied', SYSTEM, { kind: 'EffectTransition', effectId: delivered.effectId, outcome: 'APPLIED' });
    }
    run('undo-old', HUMAN, { kind: 'OriginUndo', batchId: 'old-127', scopeId: 's2', reason: 'retention' });
    run('expire', SYSTEM, { kind: 'ExpireUndoWindow', scopeId: 's1' });
  }
}

// ---------------------------------------------------------------------------
// Part E: time boundaries (nowMs equal to an expiry, and one millisecond around it)
// ---------------------------------------------------------------------------

function ttlBoundaryCases(): void {
  const policy: Partial<PolicyConfig> = { enforceAutonomyLadder: false, enforceApprovalSignature: false, requiredWitnessStages: ['L0'], undoWindowTtlMs: 500 };
  const units = { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 };
  const around = (t: number): [string, number][] => [['before', t - 1], ['at', t], ['after', t + 1]];

  const session = (name: string) => {
    let state = createInitialState(policy);
    const advance = (label: string, auth: AuthContext, event: KernelEvent, nowMs: number): StepResult => {
      const res = emit(`ttl:${name}:${label}`, state, { opId: `ttl-${lines.length}`, nowMs, auth, event });
      state = res.state;
      return res;
    };
    // A probe is evaluated on the current state and does not advance it.
    const probe = (label: string, auth: AuthContext, event: KernelEvent, nowMs: number): StepResult =>
      emit(`ttl:${name}:${label}`, state, { opId: `ttl-${lines.length}`, nowMs, auth, event });
    const toVerified = (attemptId: string, op: StateOp, startMs: number, leaseTtlMs?: number): void => {
      const auth = agent('exec-1', attemptId);
      const scopeHash = computeScopeHash(state, 's1', 'style', startMs);
      advance('acquire', auth, { kind: 'AcquireLease', leaseId: `lease-${attemptId}`, scopeId: 's1', classId: 'style', attemptId, units, ...(leaseTtlMs !== undefined ? { ttlMs: leaseTtlMs } : {}) }, startMs);
      advance('open', auth, { kind: 'OpenAttempt', attemptId, taskId: 't1', toolId: 'sdk', clusterId: `c-${attemptId}`, executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash }, startMs + 1);
      const lease = state.leases.find((l) => l.leaseId === `lease-${attemptId}`);
      const sub = advance('submit', auth, { kind: 'SubmitBatch', attemptId, executorId: 'exec-1', leaseId: `lease-${attemptId}`, leaseEpoch: lease?.leaseEpoch ?? 0, expectedScopeHash: scopeHash, ops: [op], snapshot: snapshot(attemptId) }, startMs + 2);
      const verify = sub.intents.find((i) => i.kind === 'Verify');
      if (verify && verify.kind === 'Verify') {
        advance('verdict', SYSTEM, { kind: 'WitnessVerdict', attemptId, verifyId: verify.verifyId, stage: verify.stage, epoch: pendingVerifyEpoch(state, attemptId) ?? state.epoch, scopeHash: verify.binding.scopeHash, inputSnapshotHash: verify.binding.inputSnapshotHash, verdict: 'PASS', cpuMs: 1, nearMissPassed: true }, startMs + 3);
      }
    };
    return { advance, probe, toVerified, current: () => state };
  };
  const plainOp = (objectId: string, reversibility: StateOp['reversibility'] = 'REVERSIBLE'): StateOp => ({ opIndex: 0, objectId, classId: 'style', field: 'color', expectedBeforeRev: 0, beforeValue: null, afterValue: 'x', reversibility });

  // Lease expiry: a lease is active while expiresAtMs > nowMs.
  {
    const s = session('lease');
    const auth = agent('exec-1', 'ttl-lease');
    const scopeHash = computeScopeHash(s.current(), 's1', 'style', 1000);
    s.advance('acquire', auth, { kind: 'AcquireLease', leaseId: 'lease-ttl', scopeId: 's1', classId: 'style', attemptId: 'ttl-lease', ttlMs: 100, units }, 1000);
    s.advance('open', auth, { kind: 'OpenAttempt', attemptId: 'ttl-lease', taskId: 't1', toolId: 'sdk', clusterId: 'c', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash }, 1001);
    const leaseEpoch = s.current().leases[0]?.leaseEpoch ?? 0;
    for (const [when, now] of around(1100)) {
      s.probe(`submit:${when}`, auth, { kind: 'SubmitBatch', attemptId: 'ttl-lease', executorId: 'exec-1', leaseId: 'lease-ttl', leaseEpoch, expectedScopeHash: scopeHash, ops: [plainOp('a')], snapshot: snapshot('ttl-lease') }, now);
      s.probe(`renew:${when}`, auth, { kind: 'RenewLease', leaseId: 'lease-ttl', leaseEpoch, ttlMs: 50 }, now);
      s.probe(`release:${when}`, auth, { kind: 'ReleaseLease', leaseId: 'lease-ttl', leaseEpoch }, now);
      s.probe(`acquire-by-other:${when}`, agent('exec-2', 'ttl-other'), { kind: 'AcquireLease', leaseId: 'lease-other', scopeId: 's1', classId: 'style', attemptId: 'ttl-other', units }, now);
      s.probe(`human-edit:${when}`, HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'a', field: 'color', value: when, autoPinTtlMs: 0 }, now);
    }
    s.probe('acquire-zero-ttl', agent('exec-2', 'ttl-zero'), { kind: 'AcquireLease', leaseId: 'lease-zero', scopeId: 's2', classId: 'style', attemptId: 'ttl-zero', ttlMs: 0, units }, 1050);
  }

  // Timed pin: a pin is active while nowMs < expiresAtMs.
  for (const kind of ['T', 'H', 'N'] as const) {
    const s = session(`pin-${kind}`);
    s.advance('set-pin', HUMAN, { kind: 'SetPin', pin: { pinId: 'timed', kind, scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'pawel', expiresAtMs: 2100, ...(kind === 'N' ? { costPenaltyMicroUnits: 4 } : {}) } }, 2000);
    const auth = agent('exec-1', 'ttl-pin');
    const openHash = computeScopeHash(s.current(), 's1', 'style', 2001);
    s.advance('acquire', auth, { kind: 'AcquireLease', leaseId: 'lease-pin', scopeId: 's1', classId: 'style', attemptId: 'ttl-pin', units }, 2001);
    s.advance('open', auth, { kind: 'OpenAttempt', attemptId: 'ttl-pin', taskId: 't1', toolId: 'sdk', clusterId: 'c', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: openHash }, 2002);
    const leaseEpoch = s.current().leases[0]?.leaseEpoch ?? 0;
    for (const [when, now] of around(2100)) {
      for (const hashAt of ['open', 'now'] as const) {
        const expectedScopeHash = hashAt === 'open' ? openHash : computeScopeHash(s.current(), 's1', 'style', now);
        s.probe(`submit:${when}:hash-${hashAt}`, auth, { kind: 'SubmitBatch', attemptId: 'ttl-pin', executorId: 'exec-1', leaseId: 'lease-pin', leaseEpoch, expectedScopeHash, ops: [plainOp('a')], snapshot: snapshot('ttl-pin') }, now);
      }
      s.probe(`open-second:${when}`, agent('exec-2', 'ttl-pin-2'), { kind: 'OpenAttempt', attemptId: 'ttl-pin-2', taskId: 't1', toolId: 'sdk', clusterId: 'c2', executorId: 'exec-2', scopeId: 's1', classId: 'style', expectedScopeHash: computeScopeHash(s.current(), 's1', 'style', now) }, now);
    }
  }

  // Approval expiry: an approval is valid while nowMs <= expiresAtMs.
  for (const withEffect of [false, true]) {
    const s = session(`approval-${withEffect ? 'effect' : 'plain'}`);
    const op: StateOp = withEffect
      ? { ...plainOp('pay', 'IRREVERSIBLE'), externalEffect: { effectKey: 'pay', recipientId: 'bank', supportsCas: false, actionPayload: { amount: 1 } } }
      : plainOp('pay', 'IRREVERSIBLE');
    s.toVerified('ttl-appr', op, 3000);
    const attempt = s.current().activeAttempts.find((a) => a.attemptId === 'ttl-appr');
    if (!attempt) throw new Error('ttl: the approval attempt is missing');
    for (const [when, now] of around(3200)) {
      s.probe(`grant:${when}`, HUMAN, { kind: 'GrantApproval', approval: signedApproval(`appr-${when}`, 'pawel', attempt, 3200, 'none') }, now);
    }
    s.advance('grant', HUMAN, { kind: 'GrantApproval', approval: signedApproval('appr-ttl', 'pawel', attempt, 3200, 'none') }, 3100);
    const auth = agent('exec-1', 'ttl-appr');
    for (const [when, now] of around(3200)) {
      s.probe(`finalize:${when}`, auth, { kind: 'FinalizeBatch', attemptId: 'ttl-appr', approvalId: 'appr-ttl' }, now);
    }
    const fin = s.advance('finalize', auth, { kind: 'FinalizeBatch', attemptId: 'ttl-appr', approvalId: 'appr-ttl' }, 3150);
    const deliver = fin.intents.find((i) => i.kind === 'Deliver');
    if (deliver && deliver.kind === 'Deliver') {
      for (const [when, now] of around(3200)) {
        s.probe(`send:${when}`, SYSTEM, { kind: 'EffectTransition', effectId: deliver.effectId, outcome: 'IN_FLIGHT' }, now);
        s.probe(`expired-before-send:${when}`, SYSTEM, { kind: 'EffectTransition', effectId: deliver.effectId, outcome: 'EXPIRED_BEFORE_SEND' }, now);
      }
    }
  }

  // Undo window: a batch can be undone while nowMs - committedAtMs <= undoWindowTtlMs.
  {
    const s = session('undo-window');
    s.toVerified('ttl-undo', plainOp('doc'), 4000);
    s.advance('finalize', agent('exec-1', 'ttl-undo'), { kind: 'FinalizeBatch', attemptId: 'ttl-undo' }, 4010);
    for (const [when, now] of around(4510)) {
      s.probe(`undo:${when}`, HUMAN, { kind: 'OriginUndo', batchId: 'ttl-undo', scopeId: 's1', reason: 'boundary' }, now);
      s.probe(`expire:${when}`, SYSTEM, { kind: 'ExpireUndoWindow', scopeId: 's1' }, now);
    }
  }

  // Large integers in fields that are compared, not accumulated.
  {
    const s = session('big-int');
    const big = Number.MAX_SAFE_INTEGER;
    const auth = agent('exec-1', 'ttl-big');
    const scopeHash = computeScopeHash(s.current(), 's1', 'style', 5000);
    s.advance('acquire', auth, { kind: 'AcquireLease', leaseId: 'lease-big', scopeId: 's1', classId: 'style', attemptId: 'ttl-big', units }, 5000);
    s.advance('open', auth, { kind: 'OpenAttempt', attemptId: 'ttl-big', taskId: 't1', toolId: 'sdk', clusterId: 'c', executorId: 'exec-1', scopeId: 's1', classId: 'style', expectedScopeHash: scopeHash }, 5001);
    const leaseEpoch = s.current().leases[0]?.leaseEpoch ?? 0;
    const submit = (label: string, extra: Partial<Extract<KernelEvent, { kind: 'SubmitBatch' }>>, op: StateOp = plainOp('a')): void => {
      s.probe(label, auth, { kind: 'SubmitBatch', attemptId: 'ttl-big', executorId: 'exec-1', leaseId: 'lease-big', leaseEpoch, expectedScopeHash: scopeHash, ops: [op], snapshot: snapshot('ttl-big'), ...extra }, 5002);
    };
    submit('submit:lease-epoch-max', { leaseEpoch: big });
    submit('submit:rev-max', {}, { ...plainOp('a'), expectedBeforeRev: big });
    submit('submit:op-index-max', {}, { ...plainOp('a'), opIndex: big });
    submit('submit:budget-max', { budgetCpuMs: big });
    submit('submit:cost-max', { costEstimateMicroUnits: big });
    submit('submit:captured-at-max', { snapshot: { ...snapshot('ttl-big'), capturedAtMs: big } });
    s.probe('renew:lease-epoch-max', auth, { kind: 'RenewLease', leaseId: 'lease-big', leaseEpoch: big }, 5002);
    s.probe('pin:expiry-max', HUMAN, { kind: 'SetPin', pin: { pinId: 'far', kind: 'T', scopeId: 's1', classId: 'style', ruleId: 'r', ownerId: 'pawel', expiresAtMs: big } }, 5002);
    s.probe('verdict:epoch-max', SYSTEM, { kind: 'WitnessVerdict', attemptId: 'ttl-big', verifyId: 'v', stage: 'L0', epoch: big, scopeHash, inputSnapshotHash: 'i', verdict: 'PASS', cpuMs: 0, nearMissPassed: true }, 5002);
    s.probe('budget:zero', SYSTEM, { kind: 'RuntimeBudgetReported', scopeId: 's1', cpuMs: 0, costMicroUnits: 0 }, 5002);
    s.probe('policy:max-bounds', HUMAN, { kind: 'PolicyUpdated', policy: { maxAttempts: big, maxCpuMs: big, maxCostMicroUnits: big, undoWindowTtlMs: big } }, 5002);
  }
}

// ---------------------------------------------------------------------------
// Effect keys, undo of a delivered effect, the pin of a human edit, repeated requests
// ---------------------------------------------------------------------------

function effectKeyAndPinCases(): void {
  const policy: Partial<PolicyConfig> = { enforceAutonomyLadder: false, enforceApprovalSignature: false, requiredWitnessStages: ['L0'] };
  const units = { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 };
  let state = createInitialState(policy);
  let now = 9000;
  const effectKeys = new Map<string, EffectKeyRecord>();
  let useStore = false;
  const tables = (): HookTables => (useStore ? { ...NO_HOOKS, effectKeys } : NO_HOOKS);
  const advance = (label: string, auth: AuthContext, event: KernelEvent, extra: Partial<EventEnvelope> = {}): StepResult => {
    now += 3;
    const res = emit(`keys:${label}`, state, { opId: `keys-${lines.length}`, nowMs: now, auth, event, ...extra }, tables());
    state = res.state;
    return res;
  };
  const probe = (label: string, at: KernelState, auth: AuthContext, event: KernelEvent, nowMs = now + 1): StepResult =>
    emit(`keys:${label}`, at, { opId: `keys-${lines.length}`, nowMs, auth, event }, tables());
  const effect = (key: string, payload: unknown, recipientId = 'erp', supportsCas = true): NonNullable<StateOp['externalEffect']> => ({
    effectKey: key, recipientId, supportsCas, actionPayload: payload, inversePayload: { undo: key },
  });
  const opFor = (objectId: string, opIndex: number, externalEffect?: StateOp['externalEffect'], reversibility: StateOp['reversibility'] = 'REVERSIBLE'): StateOp => {
    const slot = state.slots[`s1\0style\0${objectId}\0color`];
    return { opIndex, objectId, classId: 'style', field: 'color', expectedBeforeRev: slot?.rev ?? 0, beforeValue: slot?.value ?? null, afterValue: `v${lines.length}`, reversibility, ...(externalEffect ? { externalEffect } : {}) };
  };
  /** Opens an attempt and returns the event that submits `ops`, without sending it. */
  const opened = (attemptId: string, scopeId = 's1'): { auth: AuthContext; submit: (ops: readonly StateOp[]) => KernelEvent } => {
    const auth = agent('exec-1', attemptId);
    const scopeHash = computeScopeHash(state, scopeId, 'style', now + 3);
    advance(`${attemptId}:acquire`, auth, { kind: 'AcquireLease', leaseId: `lease-${attemptId}`, scopeId, classId: 'style', attemptId, units });
    advance(`${attemptId}:open`, auth, { kind: 'OpenAttempt', attemptId, taskId: 't1', toolId: 'sdk', clusterId: `c-${attemptId}`, executorId: 'exec-1', scopeId, classId: 'style', expectedScopeHash: scopeHash });
    const lease = state.leases.find((l) => l.leaseId === `lease-${attemptId}`);
    return {
      auth,
      submit: (ops) => ({ kind: 'SubmitBatch', attemptId, executorId: 'exec-1', leaseId: `lease-${attemptId}`, leaseEpoch: lease?.leaseEpoch ?? 0, expectedScopeHash: scopeHash, ops, snapshot: snapshot(attemptId) }),
    };
  };
  const verify = (attemptId: string, sub: StepResult): void => {
    const intent = sub.intents.find((i) => i.kind === 'Verify');
    if (intent && intent.kind === 'Verify') {
      advance(`${attemptId}:verdict`, SYSTEM, { kind: 'WitnessVerdict', attemptId, verifyId: intent.verifyId, stage: intent.stage, epoch: pendingVerifyEpoch(state, attemptId) ?? state.epoch, scopeHash: intent.binding.scopeHash, inputSnapshotHash: intent.binding.inputSnapshotHash, verdict: 'PASS', cpuMs: 1, nearMissPassed: true });
    }
  };
  const finalize = (attemptId: string, ops: readonly StateOp[], scopeId = 's1'): StepResult => {
    const a = opened(attemptId, scopeId);
    verify(attemptId, advance(`${attemptId}:submit`, a.auth, a.submit(ops)));
    const fin = advance(`${attemptId}:finalize`, a.auth, { kind: 'FinalizeBatch', attemptId });
    for (const intent of fin.intents) {
      if (intent.kind === 'Deliver') effectKeys.set(`${intent.recipientId}\0${intent.effectKey}`, { effectId: intent.effectId, payloadHash: computeEffectPayloadHash(intent.payload) });
    }
    return fin;
  };
  const transition = (effectId: string, outcome: 'IN_FLIGHT' | 'APPLIED' | 'UNKNOWN' | 'REFUSED'): void => {
    advance(`transition:${outcome}`, SYSTEM, { kind: 'EffectTransition', effectId, outcome });
  };
  /** Every way to use a key again, tried on the current state without changing it. */
  const retries = (label: string, key: string, payload: unknown): void => {
    const at = state;
    for (const [name, ops] of [
      ['same', [opFor('retry', 0, effect(key, payload))]],
      ['changed', [opFor('retry', 0, effect(key, { other: 1 }))]],
      ['other-recipient', [opFor('retry', 0, effect(key, payload, 'crm'))]],
      ['other-key', [opFor('retry', 0, effect(`${key}-b`, payload))]],
      ['second-op', [opFor('retry', 0), opFor('retry2', 1, effect(key, payload))]],
      ['twice-in-batch', [opFor('retry', 0, effect(`${key}-c`, payload)), opFor('retry2', 1, effect(`${key}-c`, payload))]],
      ['twice-two-recipients', [opFor('retry', 0, effect(`${key}-c`, payload)), opFor('retry2', 1, effect(`${key}-c`, payload, 'crm'))]],
      ['duplicate-and-used', [opFor('retry', 0, effect(key, payload)), opFor('retry2', 1, effect(key, payload))]],
    ] as const) {
      const a = opened(`retry-${lines.length}`);
      probe(`${label}:${name}`, state, a.auth, a.submit(ops));
      state = at;
    }
  };

  // One delivery through every state. In each state the key is tried again.
  const first = finalize('k-first', [opFor('order', 0, effect('pay-1', { amount: 1 }))]);
  const firstId = state.effects[0]?.effectId ?? '';
  if (first.decision.reason !== 'BATCH_FINALIZED' || firstId === '') throw new Error('effectKeyAndPinCases: the first batch did not finalize');
  retries('intent', 'pay-1', { amount: 1 });
  transition(firstId, 'IN_FLIGHT');
  retries('in-flight', 'pay-1', { amount: 1 });
  const beforeOutcome = state;
  transition(firstId, 'REFUSED');
  retries('refused', 'pay-1', { amount: 1 });
  state = beforeOutcome;
  transition(firstId, 'UNKNOWN');
  retries('unknown', 'pay-1', { amount: 1 });
  transition(firstId, 'APPLIED');
  retries('applied', 'pay-1', { amount: 1 });

  // The key is taken between the submit and the finalize of another attempt.
  {
    const a = opened('k-race-a');
    const subA = advance('race-a:submit', a.auth, a.submit([opFor('race', 0, effect('pay-race', { n: 1 }))]));
    verify('k-race-a', subA);
    const b = opened('k-race-b', 's2');
    const subB = advance('race-b:submit', b.auth, b.submit([{ ...opFor('race', 0, effect('pay-race', { n: 1 })), expectedBeforeRev: 0, beforeValue: null }]));
    verify('k-race-b', subB);
    advance('race-a:finalize', a.auth, { kind: 'FinalizeBatch', attemptId: 'k-race-a' });
    advance('race-b:finalize', b.auth, { kind: 'FinalizeBatch', attemptId: 'k-race-b' });
    advance('race-b:finalize-again', b.auth, { kind: 'FinalizeBatch', attemptId: 'k-race-b' });
  }

  // The store answers for a key that the state does not hold.
  {
    useStore = true;
    const kept = state;
    state = createInitialState(policy);
    retries('store', 'pay-1', { amount: 1 });
    effectKeys.set('erp\0pay-store', { effectId: 'e-store', payloadHash: computeEffectPayloadHash({ amount: 9 }) });
    const a = opened('k-store');
    const sub = advance('store:submit-free', a.auth, a.submit([opFor('stored', 0, effect('pay-free', { amount: 9 }))]));
    verify('k-store', sub);
    effectKeys.set('erp\0pay-free', { effectId: 'e-free', payloadHash: computeEffectPayloadHash({ amount: 9 }) });
    advance('store:finalize-taken', a.auth, { kind: 'FinalizeBatch', attemptId: 'k-store' });
    effectKeys.set('erp\0pay-free', { effectId: 'e-free', payloadHash: computeEffectPayloadHash({ amount: 8 }) });
    advance('store:finalize-conflict', a.auth, { kind: 'FinalizeBatch', attemptId: 'k-store' });
    state = kept;
    useStore = false;
  }

  // Undo of a batch with a delivered effect, for every declared reversibility and both kinds of tool.
  for (const reversibility of ['REVERSIBLE', 'COMPENSABLE'] as const) {
    for (const supportsCas of [true, false]) {
      for (const outcome of ['APPLIED', 'REFUSED'] as const) {
        const name = `undo-${reversibility}-${supportsCas ? 'cas' : 'nocas'}-${outcome}`.toLowerCase();
        const base = state;
        finalize(`k-${name}`, [opFor(name, 0, effect(`key-${name}`, { n: 1 }, 'erp', supportsCas), reversibility), opFor(`${name}-plain`, 1, undefined, reversibility)]);
        const effectId = state.effects.find((e) => e.effectKey === `key-${name}`)?.effectId ?? '';
        probe(`${name}:before-send`, state, HUMAN, { kind: 'OriginUndo', batchId: `k-${name}`, scopeId: 's1', reason: 'r' });
        transition(effectId, 'IN_FLIGHT');
        transition(effectId, outcome);
        const delivered = state;
        for (const compensationPolicy of [undefined, 'ABORT_ON_CONFLICT', 'FORCE_COMPENSATE'] as const) {
          probe(`${name}:clean:${compensationPolicy ?? 'default'}`, delivered, HUMAN, { kind: 'OriginUndo', batchId: `k-${name}`, scopeId: 's1', reason: 'r', ...(compensationPolicy ? { compensationPolicy } : {}) });
        }
        advance(`${name}:overwrite`, HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: `${name}-plain`, field: 'color', value: 'human', autoPinTtlMs: 1 });
        for (const compensationPolicy of [undefined, 'ABORT_ON_CONFLICT', 'FORCE_COMPENSATE'] as const) {
          probe(`${name}:conflict:${compensationPolicy ?? 'default'}`, state, HUMAN, { kind: 'OriginUndo', batchId: `k-${name}`, scopeId: 's1', reason: 'r', ...(compensationPolicy ? { compensationPolicy } : {}) });
        }
        advance(`${name}:undo`, HUMAN, { kind: 'OriginUndo', batchId: `k-${name}`, scopeId: 's1', reason: 'r', compensationPolicy: 'FORCE_COMPENSATE' });
        if (state.taskStatus === 'PAUSED') advance(`${name}:resume`, HUMAN, { kind: 'HumanResume', scopeId: 's1' });
        // The undone batch is kept for the cases that follow only when it changed nothing for them.
        if (state.taskStatus !== 'ACTIVE') state = base;
      }
    }
  }

  // The pin of a human edit: the time of the policy, the time of the event, and the edges of both.
  {
    state = createInitialState(policy);
    const edit = (label: string, extra: { autoPinTtlMs?: number } = {}): void => {
      advance(`pin:${label}`, HUMAN, { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'card', field: 'color', value: label, ...extra });
    };
    const tryAgent = (label: string, nowMs: number): void => {
      const at = state;
      const saved = now;
      now = nowMs - 9;
      const a = opened(`pin-${lines.length}`);
      probe(`pin:${label}`, state, a.auth, a.submit([opFor('other', 0)]), nowMs);
      state = at;
      now = saved;
    };
    edit('by-policy');
    const ends = now + 600_000;
    for (const [name, at] of [['before', ends - 1], ['at', ends], ['after', ends + 1]] as const) tryAgent(`by-policy:${name}`, at);
    edit('by-event', { autoPinTtlMs: 40 });
    for (const [name, at] of [['before', now + 39], ['at', now + 40], ['after', now + 41]] as const) tryAgent(`by-event:${name}`, at);
    edit('zero', { autoPinTtlMs: 0 });
    tryAgent('zero:same-time', now);
    for (const value of [1, 50, 0, -1]) advance(`pin:policy-${value}`, HUMAN, { kind: 'PolicyUpdated', policy: { autoPinTtlMs: value } });
    edit('by-new-policy');
    for (const [name, at] of [['before', now + 49], ['at', now + 50], ['after', now + 51]] as const) tryAgent(`by-new-policy:${name}`, at);
    const pinId = state.pins.find((p) => p.kind === 'T')?.pinId ?? '';
    advance('pin:release', HUMAN, { kind: 'RemovePin', pinId, scopeId: 's1', reason: 'done' });
    tryAgent('released', now + 1);
  }

  // A repeated request, with and without redacted secrets: the state stays as it is.
  {
    const event: KernelEvent = { kind: 'HumanEdit', scopeId: 's1', classId: 'style', objectId: 'card', field: 'note', value: 'x' };
    const env: EventEnvelope = { opId: 'keys-repeat', nowMs: now + 5, auth: HUMAN, event, dp1Meta: { redactedCount: 2 } };
    state = emit('repeat:first', state, env).state;
    for (const redactedCount of [0, 1, 7]) {
      state = emit(`repeat:again-${redactedCount}`, state, { ...env, nowMs: env.nowMs + redactedCount, ...(redactedCount > 0 ? { dp1Meta: { redactedCount } } : { dp1Meta: { redactedCount: 0 } }) }).state;
    }
    // The envelope hash covers the auth context: the same event from another session is another entry.
    emit('envelope:other-method', state, { ...env, opId: 'keys-env-1', auth: { ...HUMAN, authMethod: 'manifest' } });
    emit('envelope:other-roles', state, { ...env, opId: 'keys-env-2', auth: { ...HUMAN, roles: ['operator', 'admin'] } });
    emit('envelope:float-in-auth', state, { ...env, opId: 'keys-env-3', auth: { ...HUMAN, weight: 0.5 } as AuthContext });
  }
}

// ---------------------------------------------------------------------------
// Entry point
// ---------------------------------------------------------------------------

const ALL_KINDS: readonly KernelEvent['kind'][] = [
  'PolicyUpdated', 'HumanEdit', 'SetPin', 'RemovePin', 'HumanHalt', 'HumanResume', 'HumanReset',
  'AcquireLease', 'RenewLease', 'ReleaseLease', 'OpenAttempt', 'SubmitBatch', 'WitnessVerdict',
  'GrantApproval', 'FinalizeBatch', 'CancelAttempt', 'EffectTransition', 'OriginUndo',
  'ExpireUndoWindow', 'RuntimeBudgetReported',
];

function main(): void {
  const outArg = process.argv[2];
  if (!outArg) {
    console.error('Usage: node core/tests/export.conformance.ts <output.jsonl>');
    process.exit(2);
  }
  edgeCases();
  scriptedFlows();
  retentionCases();
  ttlBoundaryCases();
  effectKeyAndPinCases();
  const edgeCount = lines.length;
  const rng = new Rng(SEED);
  for (const ep of EPISODES) randomWalk(rng, ep);

  const missing = ALL_KINDS.filter((k) => (kindCounts.get(k) ?? 0) < 5);
  if (missing.length > 0) {
    console.error(`Too few vectors for event kinds: ${missing.join(', ')}`);
    process.exit(1);
  }
  if (lines.length < MIN_VECTORS) {
    console.error(`Too few vectors: ${lines.length} < ${MIN_VECTORS}`);
    process.exit(1);
  }

  const outPath = path.resolve(outArg);
  fs.mkdirSync(path.dirname(outPath), { recursive: true });
  fs.writeFileSync(outPath, `${lines.join('\n')}\n`, 'utf8');

  const sorted = (m: Map<string, number>): string =>
    [...m.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join(' ');
  console.log(`Vectors: ${lines.length} (scripted ${edgeCount}, random ${lines.length - edgeCount}, seed 0x${SEED.toString(16).toUpperCase()})`);
  console.log(`Event kinds (${kindCounts.size}/20): ${sorted(kindCounts)}`);
  console.log(`Decisions: ${sorted(codeCounts)}; replay=${replayCount}; schemaRejected=${schemaRejectedCount}`);
  console.log(`Reasons (${reasonCounts.size}): ${sorted(reasonCounts)}`);
  console.log(`Written: ${outPath}`);
}

main();
