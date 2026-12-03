import {
  DEFAULT_POLICY,
  EMPTY_SNAPSHOT_HASH,
  GENESIS_HASH,
  MAX_RETAINED_BATCHES,
  MAX_RETAINED_EFFECTS,
  RECENT_SPENT_APPROVALS_LIMIT,
  SCHEMA_VERSION,
  activeLeasesAt,
  activePinsAt,
  archiveAttempt,
  bumpScopeEpoch,
  commitEntry,
  computePolicyHash,
  computeScopeHash,
  isPauseApprovalReason,
  leaseMatches,
  pinMatches,
  recordConflictStreak,
  recordFailStreak,
  replaceAttempt,
  scopeEpochOf,
  slotKey,
} from './common.ts';
import { hashBinding } from './crypto.ts';
import { effectKeyProblem, handleEffectTransition } from './effects.ts';
import { hashCanonical, sortDeterministically } from './jcs.ts';
import { handleAcquireLease, handleReleaseLease, handleRenewLease } from './leases.ts';
import type {
  ApprovalToken,
  AttemptState,
  Binding,
  CommittedBatchRecord,
  DeterministicHooks,
  EffectRecord,
  EffectStatus,
  EventEnvelope,
  Intent,
  KernelState,
  PinPolicy,
  PolicyConfig,
  StateOp,
  StateSlotValue,
  StepResult,
  WitnessStage,
} from './types.ts';
import { handleOriginUndo } from './undo.ts';
import { eventScopeAndClass, validateEnvelopeShape, validatePolicyBounds } from './validation.ts';
import {
  computeToolAutonomy,
  computeVerifyId,
  handleWitnessVerdict,
  recordClusterOutcome,
} from './witness.ts';

export { DEFAULT_POLICY, SCHEMA_VERSION, computePolicyHash, computeScopeHash, scopeEpochOf, slotKey };

const ACTIVE_EFFECT_STATUSES: ReadonlySet<EffectStatus> = new Set([
  'INTENT',
  'IN_FLIGHT',
  'UNKNOWN',
  'RECONCILE_EXHAUSTED',
  'COMP_INTENT',
  'COMP_IN_FLIGHT',
  'COMP_UNKNOWN',
]);

export function createInitialState(policyOverrides?: Partial<PolicyConfig>): KernelState {
  const policy: PolicyConfig = {
    ...DEFAULT_POLICY,
    ...policyOverrides,
    resourcePoolCapacity: {
      ...DEFAULT_POLICY.resourcePoolCapacity,
      ...(policyOverrides?.resourcePoolCapacity ?? {}),
    },
  };
  return {
    schemaVersion: SCHEMA_VERSION,
    serverSeq: 0,
    epoch: 0,
    scopeEpochs: {},
    lastNowMs: 0,
    taskStatus: 'ACTIVE',
    haltReason: null,
    pauseReason: null,
    policy,
    policyHash: computePolicyHash(policy),
    slots: {},
    pins: [],
    leases: [],
    nextLeaseEpoch: 1,
    activeAttempts: [],
    recentArchivedAttempts: [],
    batches: [],
    effects: [],
    spentApprovals: [],
    budgets: {
      attempts: 0,
      failStreak: 0,
      conflictStreak: 0,
      cpuMs: 0,
      costMicroUnits: 0,
    },
    undoExpiredScopes: [],
    toolClusterStats: {},
    clusters: [],
    recentOps: [],
    lastEntryHash: GENESIS_HASH,
    metrics: {
      redactedSecretsTotal: 0,
      rejectedCount: 0,
      orphanVerdicts: 0,
    },
  };
}

export function computeStateHash(state: KernelState): string {
  return hashCanonical('kernel_state', state.schemaVersion, state);
}

function computeDiffHash(ops: readonly StateOp[]): string {
  return hashCanonical('diff', 1, ops);
}

function checkOpsBaseConsistency(state: KernelState, scopeId: string, ops: readonly StateOp[]): boolean {
  const seen = new Set<string>();
  for (const op of ops) {
    const key = slotKey(scopeId, op.classId, op.objectId, op.field);
    if (seen.has(key)) return false;
    seen.add(key);
    const existing = state.slots[key];
    const currentRev = existing ? existing.rev : 0;
    if (currentRev !== op.expectedBeforeRev) {
      return false;
    }
  }
  return true;
}

function hasOutOfLeaseClass(attemptClassId: string, ops: readonly StateOp[]): boolean {
  if (attemptClassId === '*') return false;
  for (const op of ops) {
    if (op.classId !== attemptClassId) return true;
  }
  return false;
}

function evaluatePinsForOps(
  state: KernelState,
  scopeId: string,
  ops: readonly StateOp[],
  nowMs: number,
): { blockedBy: 'PIN_HARD_BLOCKED' | 'PIN_TEMP_BLOCKED' | null; softPenalty: number; softEscalate: boolean } {
  const pins = activePinsAt(state.pins, nowMs);
  let blockedByTemp = false;
  let softPenalty = 0;
  let softEscalate = false;
  const countedSoftPins = new Set<string>();

  for (const op of ops) {
    for (const pin of pins) {
      if (!pinMatches(pin, scopeId, op.classId)) continue;
      if (pin.kind === 'H') {
        return { blockedBy: 'PIN_HARD_BLOCKED', softPenalty: 0, softEscalate: false };
      }
      if (pin.kind === 'T') {
        blockedByTemp = true;
      }
      if (pin.kind === 'N' && !countedSoftPins.has(pin.pinId)) {
        countedSoftPins.add(pin.pinId);
        softPenalty += pin.costPenaltyMicroUnits ?? 0;
        if (state.policy.escalateSoftPinToC2) {
          softEscalate = true;
        }
      }
    }
  }

  return {
    blockedBy: blockedByTemp ? 'PIN_TEMP_BLOCKED' : null,
    softPenalty,
    softEscalate,
  };
}

function checkApprovalValidity(
  state: KernelState,
  approval: ApprovalToken,
  expectedAttemptId: string,
  expectedBinding: Binding,
  nowMs: number,
  hooks?: DeterministicHooks,
): string | null {
  if (approval.attemptId !== expectedAttemptId) return 'APPROVAL_WRONG_ATTEMPT';
  if (hooks?.isApprovalSpent?.(approval.approvalId) || state.spentApprovals.includes(approval.approvalId)) {
    return 'APPROVAL_ALREADY_SPENT';
  }
  if (nowMs > approval.expiresAtMs) return 'APPROVAL_EXPIRED';
  if (
    approval.binding.diffHash !== expectedBinding.diffHash ||
    approval.binding.scopeHash !== expectedBinding.scopeHash ||
    approval.binding.inputSnapshotHash !== expectedBinding.inputSnapshotHash
  ) {
    return 'APPROVAL_BINDING_MISMATCH';
  }
  const verifier = hooks?.signatureVerifier;
  if (state.policy.enforceApprovalSignature || (approval.signature && verifier)) {
    if (!approval.signature || !verifier) {
      return 'INVALID_APPROVAL_SIGNATURE';
    }
    const valid = verifier.verifyApprovalSignature({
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
    if (!valid) return 'INVALID_APPROVAL_SIGNATURE';
  }
  return null;
}

function appendSpentApproval(spent: readonly string[], approvalId: string): readonly string[] {
  const next = [...spent, approvalId];
  return next.length > RECENT_SPENT_APPROVALS_LIMIT
    ? next.slice(next.length - RECENT_SPENT_APPROVALS_LIMIT)
    : next;
}

function pruneRetainedHistory(
  batches: readonly CommittedBatchRecord[],
  effects: readonly EffectRecord[],
  nowMs: number,
  undoWindowTtlMs: number,
): { readonly batches: readonly CommittedBatchRecord[]; readonly effects: readonly EffectRecord[] } {
  const activeBatchIds = new Set<string>();
  for (const eff of effects) {
    if (ACTIVE_EFFECT_STATUSES.has(eff.status)) {
      activeBatchIds.add(eff.batchId);
    }
  }

  let nextBatches = [...batches];
  if (nextBatches.length > MAX_RETAINED_BATCHES) {
    const kept: CommittedBatchRecord[] = [];
    let toDrop = nextBatches.length - MAX_RETAINED_BATCHES;
    for (const batch of nextBatches) {
      const expired = nowMs - batch.committedAtMs > undoWindowTtlMs;
      if (toDrop > 0 && !activeBatchIds.has(batch.batchId) && (batch.undone || expired)) {
        toDrop -= 1;
        continue;
      }
      kept.push(batch);
    }
    nextBatches = kept;
  }

  const keptBatchIds = new Set(nextBatches.map((b) => b.batchId));
  let nextEffects = [...effects];
  if (nextEffects.length > MAX_RETAINED_EFFECTS) {
    const keptEff: EffectRecord[] = [];
    let toDrop = nextEffects.length - MAX_RETAINED_EFFECTS;
    for (const eff of nextEffects) {
      if (toDrop > 0 && !ACTIVE_EFFECT_STATUSES.has(eff.status) && !keptBatchIds.has(eff.batchId)) {
        toDrop -= 1;
        continue;
      }
      keptEff.push(eff);
    }
    nextEffects = keptEff;
  }

  return { batches: nextBatches, effects: nextEffects };
}

function isPauseApprovalOrAutonomyReason(reason: string | null): boolean {
  return isPauseApprovalReason(reason) || reason === 'AUTONOMY_APPROVAL_REQUIRED';
}

/**
 * Pure, deterministic transition function of the Certal kernel.
 * No I/O, no Date.now(), no Math.random(), no regular expressions. It never mutates the input state.
 */
export function step(
  state: KernelState,
  envelope: EventEnvelope,
  hooks?: DeterministicHooks,
): StepResult {
  const shapeError = validateEnvelopeShape(envelope);
  if (shapeError !== null) {
    return {
      state,
      decision: { code: 'REJECT', reason: shapeError },
      intents: [],
      logEntry: null,
      idempotentReplay: false,
      schemaRejected: true,
    };
  }

  const redactedCount = envelope.dp1Meta?.redactedCount ?? 0;
  const stateAfterRedact: KernelState =
    redactedCount > 0
      ? {
          ...state,
          metrics: {
            ...state.metrics,
            redactedSecretsTotal: state.metrics.redactedSecretsTotal + redactedCount,
          },
        }
      : state;

  const ev = envelope.event;
  const payloadHash = hashCanonical('event_payload', 1, ev);
  const { scopeId, classId } = eventScopeAndClass(state, ev);

  const existingOp =
    hooks?.lookupOpId?.(envelope.opId) ??
    state.recentOps.find((rec) => rec.opId === envelope.opId) ??
    null;

  if (existingOp) {
    if (existingOp.payloadHash === payloadHash) {
      // A repeated request writes no log entry, so it must not change the state: the state is a
      // function of the log. The caller counts repeats from `idempotentReplay`.
      return {
        state,
        decision: existingOp.decision,
        intents: [],
        logEntry: null,
        idempotentReplay: true,
        schemaRejected: false,
        ...(existingOp.undoReport !== undefined ? { undoReport: existingOp.undoReport } : {}),
      };
    }
    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'OP_ID_CONFLICT');
    return commitEntry(
      state,
      nextState,
      envelope,
      payloadHash,
      false,
      decision,
      [],
      scopeId,
      classId,
      null,
      EMPTY_SNAPSHOT_HASH,
      undefined,
      true,
    );
  }

  if (envelope.nowMs < state.lastNowMs) {
    return commitEntry(
      state,
      stateAfterRedact,
      envelope,
      payloadHash,
      false,
      { code: 'REJECT', reason: 'CLOCK_REGRESSION' },
      [],
      scopeId,
      classId,
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  const origin = envelope.auth.origin;
  const isHuman = origin.kind === 'Human';
  const isSystem = origin.kind === 'System';

  if (state.taskStatus === 'HALTED') {
    const allowedWhenHalted =
      ev.kind === 'HumanReset' ||
      ev.kind === 'OriginUndo' ||
      ev.kind === 'ExpireUndoWindow' ||
      ev.kind === 'EffectTransition' ||
      (ev.kind === 'PolicyUpdated' && isHuman);
    if (!allowedWhenHalted) {
      return commitEntry(
        state,
        stateAfterRedact,
        envelope,
        payloadHash,
        false,
        { code: 'HALT', reason: state.haltReason ?? 'TASK_HALTED' },
        [],
        scopeId,
        classId,
        null,
        EMPTY_SNAPSHOT_HASH,
      );
    }
  }

  if (state.taskStatus === 'PAUSED') {
    const allowedWhenPaused =
      ev.kind === 'HumanResume' ||
      ev.kind === 'HumanHalt' ||
      ev.kind === 'HumanReset' ||
      ev.kind === 'HumanEdit' ||
      ((ev.kind === 'SetPin' || ev.kind === 'RemovePin') && isHuman) ||
      ev.kind === 'GrantApproval' ||
      ev.kind === 'CancelAttempt' ||
      ev.kind === 'OriginUndo' ||
      ev.kind === 'ExpireUndoWindow' ||
      ev.kind === 'EffectTransition' ||
      (ev.kind === 'PolicyUpdated' && isHuman) ||
      (ev.kind === 'FinalizeBatch' && isPauseApprovalOrAutonomyReason(state.pauseReason));

    if (!allowedWhenPaused) {
      return commitEntry(
        state,
        stateAfterRedact,
        envelope,
        payloadHash,
        false,
        { code: 'PAUSE', reason: state.pauseReason ?? 'TASK_PAUSED' },
        [],
        scopeId,
        classId,
        null,
        EMPTY_SNAPSHOT_HASH,
      );
    }
  }

  switch (ev.kind) {
    case 'PolicyUpdated': {
      if (!isHuman && !isSystem) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], scopeId, classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const boundsErr = validatePolicyBounds(ev.policy);
      if (boundsErr !== null) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: boundsErr }, [], scopeId, classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const nextPolicy: PolicyConfig = {
        ...state.policy,
        ...ev.policy,
        resourcePoolCapacity: {
          ...state.policy.resourcePoolCapacity,
          ...(ev.policy.resourcePoolCapacity ?? {}),
        },
      };
      const nextState: KernelState = {
        ...stateAfterRedact,
        policy: nextPolicy,
        policyHash: computePolicyHash(nextPolicy),
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'POLICY_UPDATED' }, [], scopeId, classId, null, EMPTY_SNAPSHOT_HASH);
    }

    case 'HumanEdit': {
      if (!isHuman) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], scopeId, classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const nextEpoch = state.epoch + 1;
      const key = slotKey(ev.scopeId, ev.classId, ev.objectId, ev.field);
      const prevSlot = state.slots[key];
      const nextSlot: StateSlotValue = {
        objectId: ev.objectId,
        classId: ev.classId,
        field: ev.field,
        rev: (prevSlot?.rev ?? 0) + 1,
        value: ev.value,
        owner: origin,
        batchId: null,
        ...(ev.parentObjectId !== undefined
          ? { parentObjectId: ev.parentObjectId }
          : prevSlot?.parentObjectId !== undefined
            ? { parentObjectId: prevSlot.parentObjectId }
            : {}),
      };
      const nextSlots: Record<string, StateSlotValue> = { ...state.slots, [key]: nextSlot };
      const activeLeases = activeLeasesAt(state.leases, envelope.nowMs).filter(
        (l) => !leaseMatches(l, ev.scopeId, ev.classId),
      );
      const autoPinId = `auto-t:${ev.scopeId}:${ev.classId}:${nextEpoch}`;
      const existingPinsWithoutOldAuto = state.pins.filter(
        (p) => !(p.kind === 'T' && p.pinId.startsWith(`auto-t:${ev.scopeId}:${ev.classId}:`)),
      );
      const autoPin: PinPolicy = {
        pinId: autoPinId,
        kind: 'T',
        scopeId: ev.scopeId,
        classId: ev.classId,
        ruleId: 'human_touch',
        ownerId: origin.actorId,
        // The pin always has an end: a timed pin without one would hold the scope until someone removed it by hand.
        expiresAtMs: envelope.nowMs + (ev.autoPinTtlMs ?? state.policy.autoPinTtlMs),
      };
      const nextState: KernelState = {
        ...stateAfterRedact,
        epoch: nextEpoch,
        scopeEpochs: bumpScopeEpoch(state.scopeEpochs, ev.scopeId),
        slots: nextSlots,
        leases: activeLeases,
        pins: sortDeterministically([...existingPinsWithoutOldAuto, autoPin], (p) => p.pinId),
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'HUMAN_EDIT_APPLIED' }, [], ev.scopeId, ev.classId, null, EMPTY_SNAPSHOT_HASH);
    }

    case 'SetPin': {
      // A non-human origin may set only a soft pin that it owns, and may not replace a pin
      // that is hard, timed or owned by someone else.
      const replacesForeignPin = state.pins.some(
        (p) => p.pinId === ev.pin.pinId && (p.kind !== 'N' || p.ownerId !== origin.actorId),
      );
      if (!isHuman && (ev.pin.kind !== 'N' || ev.pin.ownerId !== origin.actorId || replacesForeignPin)) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_PIN_OP');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], scopeId, classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const nextEpoch = isHuman ? state.epoch + 1 : state.epoch;
      const filtered = state.pins.filter((p) => p.pinId !== ev.pin.pinId);
      const nextPins = sortDeterministically([...filtered, ev.pin], (p) => p.pinId);
      const nextLeases = isHuman
        ? activeLeasesAt(state.leases, envelope.nowMs).filter((l) => !leaseMatches(l, ev.pin.scopeId, ev.pin.classId))
        : state.leases;
      const nextState: KernelState = {
        ...stateAfterRedact,
        epoch: nextEpoch,
        scopeEpochs: isHuman ? bumpScopeEpoch(state.scopeEpochs, ev.pin.scopeId) : state.scopeEpochs,
        pins: nextPins,
        leases: nextLeases,
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'PIN_SET' }, [], ev.pin.scopeId, ev.pin.classId, null, EMPTY_SNAPSHOT_HASH);
    }

    case 'RemovePin': {
      const target = state.pins.find((p) => p.pinId === ev.pinId);
      if (!target) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: 'PIN_NOT_FOUND' }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      const removesForeignPin = state.pins.some(
        (p) => p.pinId === ev.pinId && (p.kind !== 'N' || p.ownerId !== origin.actorId),
      );
      if (!isHuman && removesForeignPin) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_PIN_OP');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, target.classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const nextState: KernelState = {
        ...stateAfterRedact,
        epoch: isHuman ? state.epoch + 1 : state.epoch,
        scopeEpochs: isHuman ? bumpScopeEpoch(state.scopeEpochs, target.scopeId) : state.scopeEpochs,
        pins: state.pins.filter((p) => p.pinId !== ev.pinId),
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'PIN_REMOVED' }, [], ev.scopeId, target.classId, null, EMPTY_SNAPSHOT_HASH);
    }

    case 'HumanHalt': {
      if (!isHuman) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      const nextState: KernelState = {
        ...stateAfterRedact,
        epoch: state.epoch + 1,
        scopeEpochs: bumpScopeEpoch(state.scopeEpochs, '*'),
        taskStatus: 'HALTED',
        haltReason: ev.reason,
        leases: [],
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'HALT', reason: ev.reason }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
    }

    case 'HumanResume': {
      if (!isHuman) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      if (state.taskStatus !== 'PAUSED') {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: 'NOT_PAUSED' }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      const nextPolicy: PolicyConfig = {
        ...state.policy,
        maxAttempts: state.policy.maxAttempts + (ev.extraAttempts ?? 0),
        maxCpuMs: state.policy.maxCpuMs + (ev.extraCpuMs ?? 0),
        maxCostMicroUnits: state.policy.maxCostMicroUnits + (ev.extraCostMicroUnits ?? 0),
      };
      const nextState: KernelState = {
        ...stateAfterRedact,
        epoch: state.epoch + 1,
        scopeEpochs: bumpScopeEpoch(state.scopeEpochs, '*'),
        taskStatus: 'ACTIVE',
        pauseReason: null,
        policy: nextPolicy,
        policyHash: computePolicyHash(nextPolicy),
        budgets: { ...state.budgets, conflictStreak: 0 },
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'RESUMED' }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
    }

    case 'HumanReset': {
      if (!isHuman) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      const nextState: KernelState = {
        ...stateAfterRedact,
        epoch: state.epoch + 1,
        scopeEpochs: bumpScopeEpoch(state.scopeEpochs, '*'),
        taskStatus: 'ACTIVE',
        haltReason: null,
        pauseReason: null,
        leases: [],
        budgets: { ...state.budgets, failStreak: 0, conflictStreak: 0 },
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'RESET_BY_HUMAN' }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
    }

    case 'AcquireLease':
      return handleAcquireLease(state, stateAfterRedact, envelope, payloadHash, ev);

    case 'RenewLease':
      return handleRenewLease(state, stateAfterRedact, envelope, payloadHash, ev, scopeId, classId);

    case 'ReleaseLease':
      return handleReleaseLease(state, stateAfterRedact, envelope, payloadHash, ev, scopeId, classId);

    case 'OpenAttempt': {
      if (
        origin.kind !== 'Agent' ||
        origin.actorId !== ev.executorId ||
        origin.attemptId !== ev.attemptId ||
        origin.taskId !== ev.taskId
      ) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, ev.classId, null, EMPTY_SNAPSHOT_HASH);
      }
      if (state.activeAttempts.some((a) => a.attemptId === ev.attemptId)) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'DUPLICATE_ATTEMPT_ID');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, ev.classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const currentScopeHash = computeScopeHash(state, ev.scopeId, ev.classId, envelope.nowMs);
      if (ev.expectedScopeHash !== currentScopeHash) {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_SCOPE');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, ev.classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const nextAttemptsCount = state.budgets.attempts + 1;
      if (nextAttemptsCount > state.policy.maxAttempts) {
        const nextState: KernelState = {
          ...stateAfterRedact,
          taskStatus: 'PAUSED',
          pauseReason: 'BUDGET_EXHAUSTED',
        };
        return commitEntry(state, nextState, envelope, payloadHash, false, { code: 'PAUSE', reason: 'BUDGET_EXHAUSTED' }, [], ev.scopeId, ev.classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const attempt: AttemptState = {
        attemptId: ev.attemptId,
        taskId: ev.taskId,
        toolId: ev.toolId,
        clusterId: ev.clusterId,
        executorId: ev.executorId,
        scopeId: ev.scopeId,
        classId: ev.classId,
        status: 'OPEN',
        openedAtEpoch: scopeEpochOf(state, ev.scopeId),
        openedScopeHash: currentScopeHash,
        diffHash: null,
        binding: null,
        ops: [],
        snapshot: null,
        needsApproval: false,
        approvalReason: null,
        approval: null,
        pendingVerify: null,
        stages: [],
        optimizationEnabled: false,
        lastOptimization: null,
        isRiskReducing: ev.isRiskReducing ?? false,
      };
      const nextState: KernelState = {
        ...stateAfterRedact,
        activeAttempts: [...state.activeAttempts, attempt],
        budgets: { ...state.budgets, attempts: nextAttemptsCount },
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'ATTEMPT_OPENED' }, [], ev.scopeId, ev.classId, null, EMPTY_SNAPSHOT_HASH);
    }

    case 'SubmitBatch': {
      const attempt = state.activeAttempts.find((a) => a.attemptId === ev.attemptId);
      if (!attempt || attempt.status !== 'OPEN') {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'ATTEMPT_NOT_OPEN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], scopeId, classId, null, ev.snapshot.hash);
      }
      if (
        origin.kind !== 'Agent' ||
        origin.actorId !== ev.executorId ||
        origin.attemptId !== ev.attemptId
      ) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      if (ev.executorId !== attempt.executorId) {
        const archived = archiveAttempt(state, { ...attempt, status: 'HALTED' });
        const nextState: KernelState = {
          ...stateAfterRedact,
          taskStatus: 'HALTED',
          haltReason: 'C6_ACTOR_DRIFT',
          ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),
          ...archived,
        };
        return commitEntry(state, nextState, envelope, payloadHash, false, { code: 'HALT', reason: 'C6_ACTOR_DRIFT' }, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      if (hasOutOfLeaseClass(attempt.classId, ev.ops)) {
        const { nextState, decision } = recordFailStreak(
          {
            ...stateAfterRedact,
            ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),
          },
          'OP_CLASS_OUT_OF_LEASE',
        );
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      const currentLeases = activeLeasesAt(state.leases, envelope.nowMs);
      const lease = currentLeases.find(
        (l) =>
          l.leaseId === ev.leaseId &&
          l.leaseEpoch === ev.leaseEpoch &&
          l.attemptId === attempt.attemptId &&
          l.ownerId === attempt.executorId &&
          leaseMatches(l, attempt.scopeId, attempt.classId),
      );
      if (!lease) {
        const { nextState, decision } = recordConflictStreak(
          { ...stateAfterRedact, leases: currentLeases },
          'LEASE_CONFLICT',
        );
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      if (attempt.openedAtEpoch !== scopeEpochOf(state, attempt.scopeId)) {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_EPOCH');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      const currentScopeHash = computeScopeHash(state, attempt.scopeId, attempt.classId, envelope.nowMs);
      if (ev.expectedScopeHash !== currentScopeHash || attempt.openedScopeHash !== currentScopeHash) {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_SCOPE');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      if (ev.snapshot.confidence === 'unknown' && !attempt.isRiskReducing) {
        const { nextState, decision } = recordFailStreak(
          {
            ...stateAfterRedact,
            ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),
          },
          'DENY_UNKNOWN_INPUT',
        );
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      if (ev.snapshot.confidence === 'partial' && state.policy.denyPartial && !attempt.isRiskReducing) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'DENY_PARTIAL_INPUT');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      const pinEval = evaluatePinsForOps(state, attempt.scopeId, ev.ops, envelope.nowMs);
      if (pinEval.blockedBy === 'PIN_HARD_BLOCKED') {
        const { nextState, decision } = recordFailStreak(
          {
            ...stateAfterRedact,
            ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),
          },
          'PIN_HARD_BLOCKED',
        );
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      if (pinEval.blockedBy === 'PIN_TEMP_BLOCKED') {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'PIN_TEMP_BLOCKED');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }

      // Autonomy ladder: SHADOW blocks external effects and requires approval, APPROVAL requires approval
      const autonomy = state.policy.enforceAutonomyLadder
        ? computeToolAutonomy(state, attempt.toolId)
        : null;
      if (
        autonomy !== null &&
        autonomy.tier === 'SHADOW' &&
        ev.ops.some((o) => o.externalEffect !== undefined)
      ) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'AUTONOMY_SHADOW_EXTERNAL_BLOCKED');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }

      // Refused here, before a witness spends its budget. FinalizeBatch asks again: the key may be taken in between.
      const keyProblem = effectKeyProblem(state, ev.ops, hooks);
      if (keyProblem !== null) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: keyProblem }, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }

      if (!checkOpsBaseConsistency(state, attempt.scopeId, ev.ops)) {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_BASE');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }
      const estCost = (ev.costEstimateMicroUnits ?? 0) + pinEval.softPenalty;
      if (
        state.budgets.costMicroUnits + estCost > state.policy.maxCostMicroUnits ||
        state.budgets.cpuMs >= state.policy.maxCpuMs
      ) {
        const nextState: KernelState = {
          ...stateAfterRedact,
          taskStatus: 'PAUSED',
          pauseReason: 'BUDGET_EXHAUSTED',
        };
        return commitEntry(state, nextState, envelope, payloadHash, false, { code: 'PAUSE', reason: 'BUDGET_EXHAUSTED' }, [], attempt.scopeId, attempt.classId, null, ev.snapshot.hash);
      }

      const diffHash = computeDiffHash(ev.ops);
      const binding: Binding = {
        diffHash,
        scopeHash: currentScopeHash,
        inputSnapshotHash: ev.snapshot.hash,
      };
      const hasIrreversible = ev.ops.some((o) => o.reversibility === 'IRREVERSIBLE');
      const autonomyNeedsApproval =
        autonomy !== null && (autonomy.tier === 'SHADOW' || autonomy.tier === 'APPROVAL');
      const needsApproval =
        hasIrreversible ||
        (ev.snapshot.confidence === 'partial' && state.policy.escalatePartialToC2) ||
        pinEval.softEscalate ||
        autonomyNeedsApproval;
      const approvalReason = hasIrreversible
        ? 'IRREVERSIBLE_APPROVAL'
        : ev.snapshot.confidence === 'partial'
          ? 'PARTIAL_INPUT_APPROVAL'
          : pinEval.softEscalate
            ? 'SOFT_PIN_APPROVAL'
            : autonomyNeedsApproval
              ? 'AUTONOMY_APPROVAL_REQUIRED'
              : null;

      const stages = state.policy.requiredWitnessStages;
      const firstStage: WitnessStage = stages[0] ?? 'L0';
      const verifyId = computeVerifyId(attempt.attemptId, scopeEpochOf(state, attempt.scopeId), currentScopeHash, firstStage);
      const budgetCpuMs = Math.min(
        ev.budgetCpuMs ?? state.policy.maxCpuMs,
        state.policy.maxCpuMs - state.budgets.cpuMs,
      );
      const requireNearMiss = ev.requireNearMiss ?? firstStage === 'L2';

      const updatedAttempt: AttemptState = {
        ...attempt,
        status: 'VERIFYING',
        diffHash,
        binding,
        ops: ev.ops,
        snapshot: ev.snapshot,
        needsApproval,
        approvalReason,
        optimizationEnabled: ev.optimizationEnabled ?? false,
        pendingVerify: {
          verifyId,
          stage: firstStage,
          attemptId: attempt.attemptId,
          epoch: scopeEpochOf(state, attempt.scopeId),
          scopeHash: currentScopeHash,
          inputSnapshotHash: ev.snapshot.hash,
          budgetCpuMs,
          requireNearMiss,
        },
      };

      const verifyIntent: Intent = {
        kind: 'Verify',
        verifyId,
        attemptId: attempt.attemptId,
        stage: firstStage,
        budgetCpuMs,
        requireNearMiss,
        binding,
      };

      const nextState: KernelState = {
        ...stateAfterRedact,
        activeAttempts: replaceAttempt(state.activeAttempts, updatedAttempt),
        budgets: { ...state.budgets, costMicroUnits: state.budgets.costMicroUnits + estCost },
      };

      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'VERIFY_DISPATCHED' }, [verifyIntent], attempt.scopeId, attempt.classId, diffHash, ev.snapshot.hash);
    }

    case 'WitnessVerdict':
      return handleWitnessVerdict(state, stateAfterRedact, envelope, payloadHash, ev, hooks);

    case 'GrantApproval': {
      if (!isHuman || ev.approval.humanId !== origin.actorId) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], scopeId, classId, null, EMPTY_SNAPSHOT_HASH);
      }
      const attempt = state.activeAttempts.find((a) => a.attemptId === ev.approval.attemptId);
      if (!attempt || !attempt.binding || (attempt.status !== 'VERIFYING' && attempt.status !== 'VERIFIED')) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: 'ATTEMPT_NOT_APPROVABLE' }, [], attempt?.scopeId ?? '*', attempt?.classId ?? '*', attempt?.diffHash ?? null, ev.approval.binding.inputSnapshotHash);
      }
      const currentScopeHash = computeScopeHash(state, attempt.scopeId, attempt.classId, envelope.nowMs);
      if (attempt.openedAtEpoch !== scopeEpochOf(state, attempt.scopeId) || attempt.binding.scopeHash !== currentScopeHash) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: 'STALE_SCOPE' }, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.binding.inputSnapshotHash);
      }
      const approvalErr = checkApprovalValidity(state, ev.approval, attempt.attemptId, attempt.binding, envelope.nowMs, hooks);
      if (approvalErr !== null) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: approvalErr }, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.binding.inputSnapshotHash);
      }
      const updatedAttempt: AttemptState = { ...attempt, approval: ev.approval };
      const shouldUnpause = state.taskStatus === 'PAUSED' && isPauseApprovalOrAutonomyReason(state.pauseReason);
      const nextState: KernelState = {
        ...stateAfterRedact,
        taskStatus: shouldUnpause ? 'ACTIVE' : state.taskStatus,
        pauseReason: shouldUnpause ? null : state.pauseReason,
        activeAttempts: replaceAttempt(state.activeAttempts, updatedAttempt),
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'APPROVAL_GRANTED' }, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.binding.inputSnapshotHash);
    }

    case 'FinalizeBatch': {
      const attempt = state.activeAttempts.find((a) => a.attemptId === ev.attemptId);
      if (!attempt || attempt.status !== 'VERIFIED' || !attempt.binding || !attempt.snapshot) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: 'NO_VALID_PROOF' }, [], attempt?.scopeId ?? '*', attempt?.classId ?? '*', attempt?.diffHash ?? null, EMPTY_SNAPSHOT_HASH);
      }
      if (
        origin.kind !== 'Agent' ||
        origin.actorId !== attempt.executorId ||
        origin.attemptId !== ev.attemptId
      ) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }
      if (hasOutOfLeaseClass(attempt.classId, attempt.ops)) {
        const { nextState, decision } = recordFailStreak(
          {
            ...stateAfterRedact,
            ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),
          },
          'OP_CLASS_OUT_OF_LEASE',
        );
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }
      if (attempt.openedAtEpoch !== scopeEpochOf(state, attempt.scopeId)) {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_EPOCH');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }
      const currentScopeHash = computeScopeHash(state, attempt.scopeId, attempt.classId, envelope.nowMs);
      if (attempt.binding.scopeHash !== currentScopeHash) {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_SCOPE');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }
      const pinEval = evaluatePinsForOps(state, attempt.scopeId, attempt.ops, envelope.nowMs);
      if (pinEval.blockedBy === 'PIN_HARD_BLOCKED') {
        const { nextState, decision } = recordFailStreak(
          {
            ...stateAfterRedact,
            ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),
          },
          'PIN_HARD_BLOCKED',
        );
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }
      if (pinEval.blockedBy === 'PIN_TEMP_BLOCKED') {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'PIN_TEMP_BLOCKED');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }

      const autonomy = state.policy.enforceAutonomyLadder
        ? computeToolAutonomy(state, attempt.toolId)
        : null;
      if (
        autonomy !== null &&
        autonomy.tier === 'SHADOW' &&
        attempt.ops.some((o) => o.externalEffect !== undefined)
      ) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'AUTONOMY_SHADOW_EXTERNAL_BLOCKED');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }

      // One key of one recipient is delivered once. A batch that would send it again closes nothing.
      const keyProblem = effectKeyProblem(state, attempt.ops, hooks);
      if (keyProblem !== null) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: keyProblem }, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }

      let nextSpent = state.spentApprovals;
      let consumedApproval: ApprovalToken | null = null;
      const requiresApproval =
        attempt.needsApproval ||
        attempt.ops.some((o) => o.reversibility === 'IRREVERSIBLE') ||
        (autonomy !== null && (autonomy.tier === 'SHADOW' || autonomy.tier === 'APPROVAL')) ||
        ev.approvalId !== undefined;

      if (requiresApproval) {
        if (!attempt.approval || (ev.approvalId !== undefined && attempt.approval.approvalId !== ev.approvalId)) {
          const pausedState: KernelState = {
            ...stateAfterRedact,
            taskStatus: 'PAUSED',
            pauseReason: attempt.approvalReason ?? 'APPROVAL_REQUIRED',
          };
          return commitEntry(state, pausedState, envelope, payloadHash, false, { code: 'PAUSE', reason: attempt.approvalReason ?? 'APPROVAL_REQUIRED' }, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
        }
        const approvalErr = checkApprovalValidity(state, attempt.approval, attempt.attemptId, attempt.binding, envelope.nowMs, hooks);
        if (approvalErr !== null) {
          return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: approvalErr }, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
        }
        consumedApproval = attempt.approval;
        nextSpent = appendSpentApproval(state.spentApprovals, attempt.approval.approvalId);
      }

      if (!checkOpsBaseConsistency(state, attempt.scopeId, attempt.ops)) {
        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_BASE');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
      }

      const nextSlots: Record<string, StateSlotValue> = { ...state.slots };
      const agentOrigin = {
        kind: 'Agent' as const,
        actorId: attempt.executorId,
        taskId: attempt.taskId,
        attemptId: attempt.attemptId,
      };
      const newEffects: EffectRecord[] = [];
      const intents: Intent[] = [];
      const effectIds: string[] = [];
      let batchRev: 'REVERSIBLE' | 'COMPENSABLE' | 'IRREVERSIBLE' = 'REVERSIBLE';

      for (let i = 0; i < attempt.ops.length; i += 1) {
        const op = attempt.ops[i]!;
        if (op.reversibility === 'IRREVERSIBLE') {
          batchRev = 'IRREVERSIBLE';
        } else if (op.reversibility === 'COMPENSABLE' && batchRev === 'REVERSIBLE') {
          batchRev = 'COMPENSABLE';
        }
        const key = slotKey(attempt.scopeId, op.classId, op.objectId, op.field);
        const existing = nextSlots[key];
        nextSlots[key] = {
          objectId: op.objectId,
          classId: op.classId,
          field: op.field,
          rev: (existing?.rev ?? 0) + 1,
          value: op.afterValue,
          owner: agentOrigin,
          batchId: attempt.attemptId,
          ...(op.parentObjectId !== undefined
            ? { parentObjectId: op.parentObjectId }
            : existing?.parentObjectId !== undefined
              ? { parentObjectId: existing.parentObjectId }
              : {}),
        };

        if (op.externalEffect) {
          const effectId = hashCanonical('effect', 1, {
            batchId: attempt.attemptId,
            opIndex: op.opIndex,
            effectKey: op.externalEffect.effectKey,
          });
          effectIds.push(effectId);
          newEffects.push({
            effectId,
            batchId: attempt.attemptId,
            attemptId: attempt.attemptId,
            scopeId: attempt.scopeId,
            classId: attempt.classId,
            effectKey: op.externalEffect.effectKey,
            recipientId: op.externalEffect.recipientId,
            supportsCas: op.externalEffect.supportsCas,
            actionPayload: op.externalEffect.actionPayload,
            inversePayload: op.externalEffect.inversePayload ?? null,
            binding: attempt.binding,
            approvalId: consumedApproval?.approvalId ?? null,
            approvalExpiresAtMs: consumedApproval?.expiresAtMs ?? null,
            status: 'INTENT',
            reconcileCount: 0,
            orderIndex: newEffects.length,
            compensating: false,
            originalEffectId: null,
          });
          intents.push({
            kind: 'Deliver',
            effectId,
            effectKey: op.externalEffect.effectKey,
            batchId: attempt.attemptId,
            scopeId: attempt.scopeId,
            classId: attempt.classId,
            recipientId: op.externalEffect.recipientId,
            supportsCas: op.externalEffect.supportsCas,
            binding: attempt.binding,
            postCommitScopeHash: '',
            approvalExpiresAtMs: consumedApproval?.expiresAtMs ?? null,
            payload: op.externalEffect.actionPayload,
          });
        }
      }

      const archived = archiveAttempt(state, { ...attempt, status: 'FINALIZED', approval: null });
      const clusterPatch = recordClusterOutcome(
        state,
        attempt.toolId,
        attempt.clusterId,
        'CLEAN',
        state.serverSeq + 1,
        hooks,
      );

      const batchRecord: CommittedBatchRecord = {
        batchId: attempt.attemptId,
        attemptId: attempt.attemptId,
        taskId: attempt.taskId,
        committedAtMs: envelope.nowMs,
        committedAtSeq: state.serverSeq + 1,
        scopeId: attempt.scopeId,
        reversibility: batchRev,
        ops: attempt.ops,
        effectIds,
        undone: false,
      };

      const retained = pruneRetainedHistory(
        [...state.batches, batchRecord],
        [...state.effects, ...newEffects],
        envelope.nowMs,
        state.policy.undoWindowTtlMs,
      );

      const nextStateDraft: KernelState = {
        ...stateAfterRedact,
        taskStatus:
          state.taskStatus === 'PAUSED' && isPauseApprovalOrAutonomyReason(state.pauseReason)
            ? 'ACTIVE'
            : state.taskStatus,
        pauseReason:
          state.taskStatus === 'PAUSED' && isPauseApprovalOrAutonomyReason(state.pauseReason)
            ? null
            : state.pauseReason,
        slots: nextSlots,
        spentApprovals: nextSpent,
        leases: activeLeasesAt(state.leases, envelope.nowMs).filter((l) => l.attemptId !== attempt.attemptId),
        ...archived,
        batches: retained.batches,
        effects: retained.effects,
        ...clusterPatch,
        budgets: { ...state.budgets, failStreak: 0, conflictStreak: 0 },
      };

      const postCommitScopeHash = computeScopeHash(nextStateDraft, attempt.scopeId, attempt.classId, envelope.nowMs);
      const intentsWithPostScope: Intent[] = intents.map((intent) =>
        intent.kind === 'Deliver' ? { ...intent, postCommitScopeHash } : intent,
      );

      return commitEntry(state, nextStateDraft, envelope, payloadHash, true, { code: 'ALLOW', reason: 'BATCH_FINALIZED' }, intentsWithPostScope, attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);
    }

    case 'CancelAttempt': {
      const attempt = state.activeAttempts.find((a) => a.attemptId === ev.attemptId);
      if (!attempt || (attempt.status !== 'OPEN' && attempt.status !== 'VERIFYING' && attempt.status !== 'VERIFIED')) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: 'ATTEMPT_NOT_CANCELLABLE' }, [], attempt?.scopeId ?? '*', attempt?.classId ?? '*', attempt?.diffHash ?? null, EMPTY_SNAPSHOT_HASH);
      }
      const isAttemptOwner =
        origin.kind === 'Agent' &&
        origin.actorId === attempt.executorId &&
        origin.attemptId === ev.attemptId;
      if (!isHuman && !isAttemptOwner) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, EMPTY_SNAPSHOT_HASH);
      }
      const archived = archiveAttempt(state, { ...attempt, status: 'ABORTED', pendingVerify: null });
      const nextState: KernelState = {
        ...stateAfterRedact,
        ...archived,
        leases: activeLeasesAt(state.leases, envelope.nowMs).filter((l) => l.attemptId !== attempt.attemptId),
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'ATTEMPT_CANCELLED' }, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot?.hash ?? EMPTY_SNAPSHOT_HASH);
    }

    case 'EffectTransition':
      return handleEffectTransition(state, stateAfterRedact, envelope, payloadHash, ev);

    case 'OriginUndo':
      return handleOriginUndo(state, stateAfterRedact, envelope, payloadHash, ev, hooks);

    case 'ExpireUndoWindow': {
      if (!isHuman && !isSystem) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      const hasExpired = state.batches.some(
        (b) =>
          b.scopeId === ev.scopeId &&
          !b.undone &&
          envelope.nowMs - b.committedAtMs > state.policy.undoWindowTtlMs,
      );
      if (!hasExpired) {
        return commitEntry(state, stateAfterRedact, envelope, payloadHash, false, { code: 'REJECT', reason: 'NO_EXPIRED_UNDO_WINDOW' }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      const nextUndoExpiredScopes = state.undoExpiredScopes.includes(ev.scopeId)
        ? state.undoExpiredScopes
        : sortDeterministically([...state.undoExpiredScopes, ev.scopeId], (s) => s);
      const nextState: KernelState = {
        ...stateAfterRedact,
        taskStatus: state.taskStatus,
        undoExpiredScopes: nextUndoExpiredScopes,
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, { code: 'ALLOW', reason: 'UNDO_WINDOW_EXPIRED' }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
    }

    case 'RuntimeBudgetReported': {
      if (!isSystem) {
        const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
      }
      const nextCpu = state.budgets.cpuMs + ev.cpuMs;
      const nextCost = state.budgets.costMicroUnits + ev.costMicroUnits;
      const exhausted = nextCpu > state.policy.maxCpuMs || nextCost > state.policy.maxCostMicroUnits;
      const nextState: KernelState = {
        ...stateAfterRedact,
        taskStatus: exhausted && state.taskStatus === 'ACTIVE' ? 'PAUSED' : state.taskStatus,
        pauseReason: exhausted && state.taskStatus === 'ACTIVE' ? 'BUDGET_EXHAUSTED' : state.pauseReason,
        budgets: { ...state.budgets, cpuMs: nextCpu, costMicroUnits: nextCost },
      };
      return commitEntry(state, nextState, envelope, payloadHash, true, exhausted ? { code: 'PAUSE', reason: 'BUDGET_EXHAUSTED' } : { code: 'ALLOW', reason: 'BUDGET_RECORDED' }, [], ev.scopeId, '*', null, EMPTY_SNAPSHOT_HASH);
    }
  }
}
