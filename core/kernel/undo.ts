import {
  EMPTY_SNAPSHOT_HASH,
  bumpScopeEpoch,
  commitEntry,
  pauseUnlessHalted,
  recordFailStreak,
  slotKey,
} from './common.ts';
import { hashCanonical, sortDeterministically } from './jcs.ts';
import type {
  DeterministicHooks,
  EffectStatus,
  EventEnvelope,
  Intent,
  KernelEvent,
  KernelState,
  StateSlotValue,
  StepResult,
  UndoConflict,
  UndoReport,
} from './types.ts';

const ACTIVE_EFFECT_STATUSES: ReadonlySet<EffectStatus> = new Set([
  'INTENT',
  'IN_FLIGHT',
  'UNKNOWN',
  'RECONCILE_EXHAUSTED',
  'COMP_INTENT',
  'COMP_IN_FLIGHT',
  'COMP_UNKNOWN',
]);

export function handleOriginUndo(
  prevState: KernelState,
  stateAfterRedact: KernelState,
  cleanEnvelope: EventEnvelope,
  payloadHash: string,
  ev: Extract<KernelEvent, { kind: 'OriginUndo' }>,
  hooks?: DeterministicHooks,
): StepResult {
  if (cleanEnvelope.auth.origin.kind !== 'Human') {
    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      ev.scopeId,
      '*',
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  const batch = prevState.batches.find((b) => b.batchId === ev.batchId);
  if (!batch || batch.undone) {
    return commitEntry(
      prevState,
      stateAfterRedact,
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'REJECT', reason: 'BATCH_NOT_UNDOABLE' },
      [],
      ev.scopeId,
      '*',
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  if (cleanEnvelope.nowMs - batch.committedAtMs > prevState.policy.undoWindowTtlMs) {
    const nextUndoExpiredScopes = prevState.undoExpiredScopes.includes(ev.scopeId)
      ? prevState.undoExpiredScopes
      : sortDeterministically([...prevState.undoExpiredScopes, ev.scopeId], (s) => s);
    const expiredState: KernelState = {
      ...stateAfterRedact,
      taskStatus: prevState.taskStatus,
      undoExpiredScopes: nextUndoExpiredScopes,
    };
    return commitEntry(
      prevState,
      expiredState,
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'REJECT', reason: 'UNDO_EXPIRED' },
      [],
      ev.scopeId,
      '*',
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  if (batch.reversibility === 'IRREVERSIBLE') {
    return commitEntry(
      prevState,
      stateAfterRedact,
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'REJECT', reason: 'IRREVERSIBLE' },
      [],
      ev.scopeId,
      '*',
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  // Race guard: do not undo a batch while any of its external effects is still in a non-terminal state
  const hasActiveEffect = prevState.effects.some(
    (e) => e.batchId === batch.batchId && ACTIVE_EFFECT_STATUSES.has(e.status),
  );
  if (hasActiveEffect) {
    return commitEntry(
      prevState,
      stateAfterRedact,
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'PAUSE', reason: 'UNDO_BLOCKED_ACTIVE_EFFECT' },
      [],
      batch.scopeId,
      '*',
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  const nextSlots: Record<string, StateSlotValue> = { ...prevState.slots };
  const appliedFields: { readonly objectId: string; readonly field: string }[] = [];
  const skippedConflicts: UndoConflict[] = [];

  for (let i = batch.ops.length - 1; i >= 0; i -= 1) {
    const op = batch.ops[i]!;
    const key = slotKey(batch.scopeId, op.classId, op.objectId, op.field);
    const currentSlot = nextSlots[key];
    if (!currentSlot) continue;

    if (currentSlot.batchId !== batch.batchId) {
      skippedConflicts.push({
        objectId: op.objectId,
        field: op.field,
        reason: currentSlot.owner.kind === 'Human' ? 'HUMAN_OVERWRITE' : 'AGENT_OVERWRITE',
        detail: `Overwritten by ${currentSlot.owner.kind}:${currentSlot.owner.actorId}`,
      });
      continue;
    }

    const dep = hooks?.checkUndoDependencies?.(prevState, {
      batchId: batch.batchId,
      objectId: op.objectId,
      field: op.field,
      restoreValue: op.beforeValue,
    });
    if (dep?.blocked) {
      skippedConflicts.push({
        objectId: op.objectId,
        field: op.field,
        reason: 'SKIPPED_DEPENDENT_REF',
        detail: dep.reason ?? 'Dependent object created by a human',
      });
      continue;
    }

    nextSlots[key] = {
      ...currentSlot,
      rev: currentSlot.rev + 1,
      value: op.beforeValue,
      owner: cleanEnvelope.auth.origin,
      batchId: null,
    };
    appliedFields.push({ objectId: op.objectId, field: op.field });
  }

  // A field conflict means that local state and the recipient would disagree after an automatic
  // compensation. The event's policy decides: abort, hand the case to the operator, or force it.
  const policy = ev.compensationPolicy ?? 'COMPENSATE_ONLY_IF_ALL_REVERTED';
  const hasConflict = skippedConflicts.length > 0;
  // A delivered effect counts whatever the batch declared: the recipient holds it either way.
  const hasCompensableEffect =
    prevState.effects.some((e) => e.batchId === batch.batchId && !e.compensating && e.status === 'APPLIED');
  const conflictReport: UndoReport = {
    batchId: batch.batchId,
    appliedFields: [],
    skippedConflicts: sortDeterministically(skippedConflicts, (c) => `${c.objectId}\0${c.field}\0${c.reason}`),
    compensationMode: 'NONE',
  };
  if (hasConflict && policy === 'ABORT_ON_CONFLICT') {
    return commitEntry(prevState, stateAfterRedact, cleanEnvelope, payloadHash, false, { code: 'REJECT', reason: 'UNDO_ABORTED_ON_CONFLICT' }, [], batch.scopeId, '*', null, EMPTY_SNAPSHOT_HASH, conflictReport);
  }
  if (hasConflict && hasCompensableEffect && policy === 'COMPENSATE_ONLY_IF_ALL_REVERTED') {
    const pausedStatus = pauseUnlessHalted(prevState.taskStatus);
    const pausedState: KernelState = {
      ...stateAfterRedact,
      taskStatus: pausedStatus,
      pauseReason: pausedStatus === 'PAUSED' ? 'UNDO_PARTIAL_CONFLICT_APPROVAL' : prevState.pauseReason,
    };
    return commitEntry(prevState, pausedState, cleanEnvelope, payloadHash, false, { code: 'PAUSE', reason: 'UNDO_PARTIAL_CONFLICT_APPROVAL' }, [], batch.scopeId, '*', null, EMPTY_SNAPSHOT_HASH, conflictReport);
  }

  let nextEffects = [...prevState.effects];
  const compIntents: Intent[] = [];
  let compMode: UndoReport['compensationMode'] = 'NONE';
  let needsManual = false;

  // Every delivered effect of the batch is compensated or handed to the operator. A batch that was
  // declared REVERSIBLE gets no pass: an undo that left its effect in place would report a success
  // while the recipient keeps the value.
  {
    const batchEffects = prevState.effects
      .filter((e) => e.batchId === batch.batchId && !e.compensating && e.status === 'APPLIED')
      .sort((a, b) => b.orderIndex - a.orderIndex);
    for (const eff of batchEffects) {
      if (!eff.supportsCas) {
        needsManual = true;
        compMode = 'MANUAL_REQUIRED';
        nextEffects = nextEffects.map((x) =>
          x.effectId === eff.effectId ? { ...x, status: 'MANUAL_COMPENSATION_REQUIRED' as const } : x,
        );
      } else {
        if (!needsManual) compMode = 'QUEUED';
        const compId = hashCanonical('comp_effect', 1, { originalEffectId: eff.effectId });
        nextEffects.push({
          effectId: compId,
          batchId: eff.batchId,
          attemptId: eff.attemptId,
          scopeId: eff.scopeId,
          classId: eff.classId,
          effectKey: `${eff.effectKey}/undo`,
          recipientId: eff.recipientId,
          supportsCas: eff.supportsCas,
          actionPayload: eff.inversePayload,
          inversePayload: null,
          binding: eff.binding,
          approvalId: null,
          approvalExpiresAtMs: null,
          status: 'COMP_INTENT',
          reconcileCount: 0,
          orderIndex: eff.orderIndex,
          compensating: true,
          originalEffectId: eff.effectId,
        });
        compIntents.push({
          kind: 'Compensate',
          compensationId: compId,
          effectKey: `${eff.effectKey}/undo`,
          originalEffectId: eff.effectId,
          recipientId: eff.recipientId,
          supportsCas: eff.supportsCas,
          inversePayload: eff.inversePayload,
        });
      }
    }
  }

  const undoReport: UndoReport = {
    batchId: batch.batchId,
    appliedFields: sortDeterministically(appliedFields, (f) => `${f.objectId}\0${f.field}`),
    skippedConflicts: sortDeterministically(
      skippedConflicts,
      (c) => `${c.objectId}\0${c.field}\0${c.reason}`,
    ),
    compensationMode: compMode,
  };

  const nextBatches = prevState.batches.map((b) =>
    b.batchId === batch.batchId ? { ...b, undone: true } : b,
  );

  const nextTaskStatus = needsManual ? pauseUnlessHalted(prevState.taskStatus) : prevState.taskStatus;
  const nextState: KernelState = {
    ...stateAfterRedact,
    epoch: prevState.epoch + 1,
    scopeEpochs: bumpScopeEpoch(prevState.scopeEpochs, batch.scopeId),
    slots: nextSlots,
    batches: nextBatches,
    effects: nextEffects,
    taskStatus: nextTaskStatus,
    pauseReason:
      needsManual && nextTaskStatus === 'PAUSED'
        ? 'MANUAL_COMPENSATION_REQUIRED'
        : prevState.pauseReason,
  };

  return commitEntry(
    prevState,
    nextState,
    cleanEnvelope,
    payloadHash,
    true,
    needsManual
      ? nextTaskStatus === 'HALTED'
        ? { code: 'HALT', reason: prevState.haltReason ?? 'MANUAL_COMPENSATION_REQUIRED' }
        : { code: 'PAUSE', reason: 'MANUAL_COMPENSATION_REQUIRED' }
      : { code: 'ALLOW', reason: 'ORIGIN_UNDO_APPLIED' },
    compIntents,
    batch.scopeId,
    '*',
    null,
    EMPTY_SNAPSHOT_HASH,
    undoReport,
  );
}
