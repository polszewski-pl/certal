import { HASH_ALG, compareUtf16, hashCanonical, sortDeterministically } from './jcs.ts';
import type {
  AttemptState,
  Decision,
  EffectRecord,
  EventEnvelope,
  Intent,
  KernelState,
  Lease2D,
  LogEntry,
  OpIndexRecord,
  PinPolicy,
  PolicyConfig,
  StateSlotValue,
  StepResult,
  UndoReport,
} from './types.ts';

export const DEFAULT_POLICY: PolicyConfig = {
  schemaVersion: 1,
  maxAttempts: 20,
  maxFailStreak: 3,
  maxConflictStreak: 5,
  maxCpuMs: 60_000,
  maxCostMicroUnits: 10_000_000,
  maxReconcileAttempts: 3,
  undoWindowTtlMs: 3_600_000,
  autoPinTtlMs: 600_000,
  defaultLeaseTtlMs: 30_000,
  maxConcurrentPerScope: 4,
  resourcePoolCapacity: {
    inferenceSlots: 4,
    witnessSlots: 4,
    mutationSlots: 6,
  },
  minImprovementMicroUnits: 1,
  escalatePartialToC2: true,
  denyPartial: false,
  escalateSoftPinToC2: false,
  enforceApprovalSignature: true,
  enforceAutonomyLadder: true,
  maxEventBytes: 65_536,
  requiredWitnessStages: ['L0', 'L1', 'L2', 'L3'],
};

/** Version of the state, of a log entry and of a checkpoint. One number for the three: they change together. */
export const SCHEMA_VERSION = 2;

export const GENESIS_HASH = '0'.repeat(64);
export const EMPTY_SNAPSHOT_HASH = hashCanonical('empty_snapshot', 1, null);
export const GLOBAL_SCOPE_HASH = hashCanonical('scope_global', 1, '*');
export const RECENT_OPS_LIMIT = 64;
export const RECENT_ARCHIVED_ATTEMPTS_LIMIT = 32;
export const RECENT_SPENT_APPROVALS_LIMIT = 64;
export const RECENT_CLUSTERS_LIMIT = 64;
export const MAX_RETAINED_BATCHES = 128;
export const MAX_RETAINED_EFFECTS = 256;

export function slotKey(scopeId: string, classId: string, objectId: string, field: string): string {
  return `${scopeId}\0${classId}\0${objectId}\0${field}`;
}

export function computePolicyHash(policy: PolicyConfig): string {
  return hashCanonical('policy', policy.schemaVersion, policy);
}

export function pinMatches(pin: PinPolicy, scopeId: string, classId: string): boolean {
  const scopeOk = pin.scopeId === scopeId || pin.scopeId === '*';
  const classOk = pin.classId === classId || pin.classId === '*';
  return scopeOk && classOk;
}

export function leaseMatches(lease: Lease2D, scopeId: string, classId: string): boolean {
  if (lease.scopeId !== scopeId) return false;
  return lease.classId === '*' || classId === '*' || lease.classId === classId;
}

export function activeLeasesAt(leases: readonly Lease2D[], nowMs: number): readonly Lease2D[] {
  return leases.filter((l) => l.expiresAtMs > nowMs);
}

export function activePinsAt(pins: readonly PinPolicy[], nowMs: number): readonly PinPolicy[] {
  return pins.filter((p) => p.expiresAtMs === undefined || nowMs < p.expiresAtMs);
}

export function computeScopeHash(
  state: KernelState,
  scopeId: string,
  classId: string,
  atNowMs = state.lastNowMs,
): string {
  if (scopeId === '*') {
    return GLOBAL_SCOPE_HASH;
  }
  const relevantKeys: string[] = [];
  const slotPrefix = `${scopeId}\0`;
  for (const key of Object.keys(state.slots)) {
    if (key.startsWith(slotPrefix)) {
      relevantKeys.push(key);
    }
  }
  relevantKeys.sort(compareUtf16);
  const relevantSlots: StateSlotValue[] = [];
  for (const key of relevantKeys) {
    const slot = state.slots[key];
    if (!slot) continue;
    if (classId === '*' || slot.classId === classId) {
      relevantSlots.push(slot);
    }
  }
  const relevantPins = sortDeterministically(
    activePinsAt(state.pins, atNowMs).filter((p) => pinMatches(p, scopeId, classId)),
    (p) => p.pinId,
  );
  return hashCanonical('scope', 1, { scopeId, classId, relevantSlots, relevantPins });
}

/**
 * Epoch that decides whether agent work in a scope is still valid.
 * Scope `*` depends on every human action, so it uses the global epoch.
 * Any other scope counts its own human actions plus the global ones (key `*`).
 */
export function scopeEpochOf(state: KernelState, scopeId: string): number {
  if (scopeId === '*') return state.epoch;
  return (state.scopeEpochs[scopeId] ?? 0) + (state.scopeEpochs['*'] ?? 0);
}

export function bumpScopeEpoch(
  scopeEpochs: Readonly<Record<string, number>>,
  scopeId: string,
): Readonly<Record<string, number>> {
  return { ...scopeEpochs, [scopeId]: (scopeEpochs[scopeId] ?? 0) + 1 };
}

export function pauseUnlessHalted(status: KernelState['taskStatus']): KernelState['taskStatus'] {
  return status === 'HALTED' ? 'HALTED' : 'PAUSED';
}

export function sortIntents(intents: readonly Intent[]): readonly Intent[] {
  return sortDeterministically(intents, (intent) => {
    switch (intent.kind) {
      case 'Verify':
        return `0:${intent.verifyId}`;
      case 'Deliver':
        return `1:${intent.effectId}`;
      case 'Reconcile':
        return `2:${intent.effectId}`;
      case 'Compensate':
        return `3:${intent.compensationId}`;
    }
  });
}

function appendRecentOp(
  recentOps: readonly OpIndexRecord[],
  record: OpIndexRecord,
): readonly OpIndexRecord[] {
  const next = [...recentOps, record];
  return next.length > RECENT_OPS_LIMIT ? next.slice(next.length - RECENT_OPS_LIMIT) : next;
}

export function commitEntry(
  prevState: KernelState,
  nextStateDraft: KernelState,
  envelope: EventEnvelope,
  payloadHash: string,
  applied: boolean,
  decision: Decision,
  intents: readonly Intent[],
  scopeId: string,
  classId: string,
  diffHash: string | null,
  inputSnapshotHash: string,
  undoReport?: UndoReport,
  skipOpIndex = false,
): StepResult {
  const nextSeq = prevState.serverSeq + 1;
  const scopeHash = computeScopeHash(nextStateDraft, scopeId, classId, envelope.nowMs);
  const entryWithoutHash = {
    schemaVersion: SCHEMA_VERSION,
    hashAlg: HASH_ALG,
    serverSeq: nextSeq,
    opId: envelope.opId,
    payloadHash,
    envelopeHash: hashCanonical('envelope', 1, envelope),
    timestampMs: envelope.nowMs,
    origin: envelope.auth.origin,
    scopeId,
    classId,
    epoch: nextStateDraft.epoch,
    scopeHash,
    inputSnapshotHash,
    diffHash,
    kind: envelope.event.kind,
    applied,
    decision,
    prevEntryHash: prevState.lastEntryHash,
    ...(undoReport !== undefined ? { undoReport } : {}),
  };
  const entryHash = hashCanonical('log_entry', SCHEMA_VERSION, entryWithoutHash);
  const logEntry: LogEntry = {
    ...entryWithoutHash,
    entryHash,
  };

  const nextRecentOps = skipOpIndex
    ? nextStateDraft.recentOps
    : appendRecentOp(nextStateDraft.recentOps, {
        opId: envelope.opId,
        payloadHash,
        decision,
        applied,
        serverSeq: nextSeq,
        ...(undoReport !== undefined ? { undoReport } : {}),
      });

  const finalState: KernelState = {
    ...nextStateDraft,
    serverSeq: nextSeq,
    lastNowMs: Math.max(prevState.lastNowMs, envelope.nowMs),
    lastEntryHash: entryHash,
    recentOps: nextRecentOps,
    metrics: {
      ...nextStateDraft.metrics,
      rejectedCount: nextStateDraft.metrics.rejectedCount + (applied ? 0 : 1),
    },
  };

  return {
    state: finalState,
    decision,
    intents: sortIntents(intents),
    logEntry,
    idempotentReplay: false,
    schemaRejected: false,
    ...(undoReport !== undefined ? { undoReport } : {}),
  };
}

export function recordFailStreak(
  state: KernelState,
  reason: string,
): { nextState: KernelState; decision: Decision } {
  const nextFail = state.budgets.failStreak + 1;
  const shouldHalt = nextFail >= state.policy.maxFailStreak;
  const decision: Decision = shouldHalt
    ? { code: 'HALT', reason: `FAIL_STREAK_EXCEEDED:${reason}` }
    : { code: 'REJECT', reason };
  return {
    decision,
    nextState: {
      ...state,
      taskStatus: shouldHalt ? 'HALTED' : state.taskStatus,
      haltReason: shouldHalt ? `FAIL_STREAK_EXCEEDED:${reason}` : state.haltReason,
      budgets: {
        ...state.budgets,
        failStreak: nextFail,
      },
    },
  };
}

export function recordConflictStreak(
  state: KernelState,
  reason: string,
): { nextState: KernelState; decision: Decision } {
  const nextConflict = state.budgets.conflictStreak + 1;
  const shouldPause = nextConflict >= state.policy.maxConflictStreak;
  const decision: Decision = shouldPause
    ? { code: 'PAUSE', reason: `CONTENTION_LIMIT:${reason}` }
    : { code: 'REJECT', reason };
  return {
    decision,
    nextState: {
      ...state,
      taskStatus: shouldPause && state.taskStatus === 'ACTIVE' ? 'PAUSED' : state.taskStatus,
      pauseReason:
        shouldPause && state.taskStatus === 'ACTIVE'
          ? `CONTENTION_LIMIT:${reason}`
          : state.pauseReason,
      budgets: {
        ...state.budgets,
        conflictStreak: nextConflict,
      },
    },
  };
}

export function replaceAttempt(
  attempts: readonly AttemptState[],
  updated: AttemptState,
): readonly AttemptState[] {
  return attempts.map((a) => (a.attemptId === updated.attemptId ? updated : a));
}

/**
 * Removes a finished or aborted attempt from activeAttempts and keeps it in a bounded archive window.
 */
export function archiveAttempt(
  state: KernelState,
  archived: AttemptState,
): {
  readonly activeAttempts: readonly AttemptState[];
  readonly recentArchivedAttempts: readonly AttemptState[];
} {
  const activeAttempts = state.activeAttempts.filter((a) => a.attemptId !== archived.attemptId);
  const appended = [...state.recentArchivedAttempts, archived];
  const recentArchivedAttempts =
    appended.length > RECENT_ARCHIVED_ATTEMPTS_LIMIT
      ? appended.slice(appended.length - RECENT_ARCHIVED_ATTEMPTS_LIMIT)
      : appended;
  return { activeAttempts, recentArchivedAttempts };
}

export function replaceEffect(
  effects: readonly EffectRecord[],
  updated: EffectRecord,
): readonly EffectRecord[] {
  return effects.map((e) => (e.effectId === updated.effectId ? updated : e));
}

export function isPauseApprovalReason(reason: string | null): boolean {
  return (
    reason === 'APPROVAL_REQUIRED' ||
    reason === 'PARTIAL_INPUT_APPROVAL' ||
    reason === 'COST_REGRESSION_APPROVAL' ||
    reason === 'IRREVERSIBLE_APPROVAL' ||
    reason === 'SOFT_PIN_APPROVAL'
  );
}
