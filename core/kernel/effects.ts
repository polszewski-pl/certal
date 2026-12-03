import {
  EMPTY_SNAPSHOT_HASH,
  commitEntry,
  pauseUnlessHalted,
  recordFailStreak,
  replaceEffect,
} from './common.ts';
import { hashCanonical } from './jcs.ts';
import type {
  DeterministicHooks,
  EffectRecord,
  EffectStatus,
  EventEnvelope,
  Intent,
  KernelEvent,
  KernelState,
  StateOp,
  StepResult,
} from './types.ts';

/** Identity of what an effect sends. Two uses of one effect key are the same delivery only with the same hash. */
export function computeEffectPayloadHash(actionPayload: unknown): string {
  return hashCanonical('effect_payload', 1, actionPayload ?? null);
}

/**
 * An effect key of one recipient names one delivery, for good. Returns the reason to refuse a batch
 * whose effects break that rule, or null.
 *
 * - DUPLICATE_EFFECT_KEY: two operations of the batch use the same key for the same recipient.
 * - EFFECT_KEY_CONFLICT: the key was used before with another payload.
 * - EFFECT_KEY_ALREADY_USED: the key was used before with this payload. The first delivery stands,
 *   whatever its outcome, and nothing is sent again. A new delivery needs a new key.
 */
export function effectKeyProblem(
  state: KernelState,
  ops: readonly StateOp[],
  hooks?: DeterministicHooks,
): 'DUPLICATE_EFFECT_KEY' | 'EFFECT_KEY_CONFLICT' | 'EFFECT_KEY_ALREADY_USED' | null {
  const seen = new Set<string>();
  for (const op of ops) {
    if (!op.externalEffect) continue;
    const id = `${op.externalEffect.recipientId}\0${op.externalEffect.effectKey}`;
    if (seen.has(id)) return 'DUPLICATE_EFFECT_KEY';
    seen.add(id);
  }
  for (const op of ops) {
    const effect = op.externalEffect;
    if (!effect) continue;
    const held = state.effects.find(
      (e) => !e.compensating && e.recipientId === effect.recipientId && e.effectKey === effect.effectKey,
    );
    const usedHash = held
      ? computeEffectPayloadHash(held.actionPayload)
      : (hooks?.lookupEffectKey?.(effect.recipientId, effect.effectKey)?.payloadHash ?? null);
    if (usedHash === null) continue;
    return usedHash === computeEffectPayloadHash(effect.actionPayload) ? 'EFFECT_KEY_ALREADY_USED' : 'EFFECT_KEY_CONFLICT';
  }
  return null;
}

export function handleEffectTransition(
  prevState: KernelState,
  stateAfterRedact: KernelState,
  cleanEnvelope: EventEnvelope,
  payloadHash: string,
  ev: Extract<KernelEvent, { kind: 'EffectTransition' }>,
): StepResult {
  if (cleanEnvelope.auth.origin.kind !== 'System') {
    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      '*',
      '*',
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  const eff = prevState.effects.find((e) => e.effectId === ev.effectId);
  if (!eff) {
    return commitEntry(
      prevState,
      stateAfterRedact,
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'REJECT', reason: 'EFFECT_NOT_FOUND' },
      [],
      '*',
      '*',
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }
  const effScope = eff.scopeId;
  const effClass = eff.classId;

  if (ev.outcome === 'EXPIRED_BEFORE_SEND') {
    if (eff.status !== 'INTENT' && eff.status !== 'COMP_INTENT') {
      return commitEntry(
        prevState,
        stateAfterRedact,
        cleanEnvelope,
        payloadHash,
        false,
        { code: 'REJECT', reason: 'INVALID_EFFECT_TRANSITION' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }
    const nextStatus = eff.compensating ? 'COMP_FAILED' : 'ABORTED_EXPIRED';
    const nextEffects = replaceEffect(prevState.effects, { ...eff, status: nextStatus });
    const nextState: KernelState = { ...stateAfterRedact, effects: nextEffects };
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      true,
      { code: 'REJECT', reason: ev.reason ?? 'APPROVAL_EXPIRED_BEFORE_SEND' },
      [],
      effScope,
      effClass,
      eff.binding.diffHash,
      eff.binding.inputSnapshotHash,
    );
  }

  if (ev.outcome === 'IN_FLIGHT') {
    if (eff.status !== 'INTENT' && eff.status !== 'COMP_INTENT') {
      return commitEntry(
        prevState,
        stateAfterRedact,
        cleanEnvelope,
        payloadHash,
        false,
        { code: 'REJECT', reason: 'INVALID_EFFECT_TRANSITION' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }
    if (!eff.compensating && eff.approvalExpiresAtMs !== null && cleanEnvelope.nowMs > eff.approvalExpiresAtMs) {
      const nextEffects = replaceEffect(prevState.effects, { ...eff, status: 'ABORTED_EXPIRED' });
      const nextState: KernelState = { ...stateAfterRedact, effects: nextEffects };
      return commitEntry(
        prevState,
        nextState,
        cleanEnvelope,
        payloadHash,
        true,
        { code: 'REJECT', reason: 'APPROVAL_EXPIRED_BEFORE_SEND' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }
    const nextStatus = eff.compensating ? 'COMP_IN_FLIGHT' : 'IN_FLIGHT';
    const nextState: KernelState = {
      ...stateAfterRedact,
      effects: replaceEffect(prevState.effects, { ...eff, status: nextStatus }),
    };
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      true,
      { code: 'ALLOW', reason: 'EFFECT_IN_FLIGHT' },
      [],
      effScope,
      effClass,
      eff.binding.diffHash,
      eff.binding.inputSnapshotHash,
    );
  }

  if (ev.outcome === 'UNKNOWN') {
    const canRecoverIntent =
      ev.recoveredFromCrash === true &&
      (eff.compensating ? eff.status === 'COMP_INTENT' : eff.status === 'INTENT');
    const validStates =
      canRecoverIntent ||
      (eff.compensating
        ? eff.status === 'COMP_IN_FLIGHT' || eff.status === 'COMP_UNKNOWN'
        : eff.status === 'IN_FLIGHT' || eff.status === 'UNKNOWN');
    if (!validStates) {
      return commitEntry(
        prevState,
        stateAfterRedact,
        cleanEnvelope,
        payloadHash,
        false,
        { code: 'REJECT', reason: 'INVALID_EFFECT_TRANSITION' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }
    const nextCount = eff.reconcileCount + 1;
    const exhausted = nextCount > prevState.policy.maxReconcileAttempts;
    const nextStatus: EffectStatus = exhausted
      ? 'RECONCILE_EXHAUSTED'
      : eff.compensating
        ? 'COMP_UNKNOWN'
        : 'UNKNOWN';
    const nextEffects = replaceEffect(prevState.effects, {
      ...eff,
      status: nextStatus,
      reconcileCount: nextCount,
    });
    if (exhausted) {
      const haltedState: KernelState = {
        ...stateAfterRedact,
        effects: nextEffects,
        taskStatus: 'HALTED',
        haltReason: 'RECONCILE_EXHAUSTED',
      };
      return commitEntry(
        prevState,
        haltedState,
        cleanEnvelope,
        payloadHash,
        true,
        { code: 'HALT', reason: 'RECONCILE_EXHAUSTED' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }
    const nextState: KernelState = { ...stateAfterRedact, effects: nextEffects };
    const reconcileIntent: Intent = {
      kind: 'Reconcile',
      effectId: eff.effectId,
      recipientId: eff.recipientId,
      attemptNumber: nextCount,
    };
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      true,
      { code: 'ALLOW', reason: 'EFFECT_UNKNOWN_RECONCILE' },
      [reconcileIntent],
      effScope,
      effClass,
      eff.binding.diffHash,
      eff.binding.inputSnapshotHash,
    );
  }

  if (ev.outcome === 'APPLIED') {
    const validStates = eff.compensating
      ? eff.status === 'COMP_IN_FLIGHT' || eff.status === 'COMP_UNKNOWN'
      : eff.status === 'IN_FLIGHT' || eff.status === 'UNKNOWN';
    if (!validStates) {
      return commitEntry(
        prevState,
        stateAfterRedact,
        cleanEnvelope,
        payloadHash,
        false,
        { code: 'REJECT', reason: 'INVALID_EFFECT_TRANSITION' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }
    const nextStatus = eff.compensating ? 'COMPENSATED' : 'APPLIED';
    const nextState: KernelState = {
      ...stateAfterRedact,
      effects: replaceEffect(prevState.effects, { ...eff, status: nextStatus }),
    };
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      true,
      { code: 'ALLOW', reason: eff.compensating ? 'COMPENSATION_APPLIED' : 'EFFECT_APPLIED' },
      [],
      effScope,
      effClass,
      eff.binding.diffHash,
      eff.binding.inputSnapshotHash,
    );
  }

  if (ev.outcome === 'REFUSED') {
    const validStates = eff.compensating
      ? eff.status === 'COMP_IN_FLIGHT' || eff.status === 'COMP_UNKNOWN'
      : eff.status === 'IN_FLIGHT' || eff.status === 'UNKNOWN';
    if (!validStates) {
      return commitEntry(
        prevState,
        stateAfterRedact,
        cleanEnvelope,
        payloadHash,
        false,
        { code: 'REJECT', reason: 'INVALID_EFFECT_TRANSITION' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }
    if (eff.compensating) {
      const nextStatus = pauseUnlessHalted(prevState.taskStatus);
      const nextState: KernelState = {
        ...stateAfterRedact,
        taskStatus: nextStatus,
        pauseReason: nextStatus === 'PAUSED' ? 'COMPENSATION_FAILED' : prevState.pauseReason,
        effects: replaceEffect(prevState.effects, { ...eff, status: 'COMP_FAILED' }),
      };
      return commitEntry(
        prevState,
        nextState,
        cleanEnvelope,
        payloadHash,
        true,
        nextStatus === 'HALTED'
          ? { code: 'HALT', reason: prevState.haltReason ?? 'COMPENSATION_FAILED' }
          : { code: 'PAUSE', reason: 'COMPENSATION_FAILED' },
        [],
        effScope,
        effClass,
        eff.binding.diffHash,
        eff.binding.inputSnapshotHash,
      );
    }

    let nextEffects = replaceEffect(prevState.effects, { ...eff, status: 'DELIVERY_FAILED' });
    const appliedPrefix = nextEffects
      .filter(
        (e) =>
          e.batchId === eff.batchId &&
          !e.compensating &&
          e.status === 'APPLIED' &&
          e.orderIndex < eff.orderIndex,
      )
      .sort((a, b) => b.orderIndex - a.orderIndex);

    const compIntents: Intent[] = [];
    let requiresManual = false;
    for (const prevEff of appliedPrefix) {
      if (!prevEff.supportsCas) {
        requiresManual = true;
        nextEffects = replaceEffect(nextEffects, {
          ...prevEff,
          status: 'MANUAL_COMPENSATION_REQUIRED',
        });
      } else {
        const compId = hashCanonical('comp_effect', 1, { originalEffectId: prevEff.effectId });
        const compRec: EffectRecord = {
          effectId: compId,
          batchId: prevEff.batchId,
          attemptId: prevEff.attemptId,
          scopeId: prevEff.scopeId,
          classId: prevEff.classId,
          effectKey: `${prevEff.effectKey}/comp`,
          recipientId: prevEff.recipientId,
          supportsCas: prevEff.supportsCas,
          actionPayload: prevEff.inversePayload,
          inversePayload: null,
          binding: prevEff.binding,
          approvalId: null,
          approvalExpiresAtMs: null,
          status: 'COMP_INTENT',
          reconcileCount: 0,
          orderIndex: prevEff.orderIndex,
          compensating: true,
          originalEffectId: prevEff.effectId,
        };
        nextEffects = [...nextEffects, compRec];
        compIntents.push({
          kind: 'Compensate',
          compensationId: compId,
          effectKey: compRec.effectKey,
          originalEffectId: prevEff.effectId,
          recipientId: prevEff.recipientId,
          supportsCas: prevEff.supportsCas,
          inversePayload: prevEff.inversePayload,
        });
      }
    }

    const nextTaskStatus = requiresManual ? pauseUnlessHalted(prevState.taskStatus) : prevState.taskStatus;
    const nextState: KernelState = {
      ...stateAfterRedact,
      effects: nextEffects,
      taskStatus: nextTaskStatus,
      pauseReason:
        requiresManual && nextTaskStatus === 'PAUSED'
          ? 'MANUAL_COMPENSATION_REQUIRED'
          : prevState.pauseReason,
    };
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      true,
      requiresManual
        ? nextTaskStatus === 'HALTED'
          ? { code: 'HALT', reason: prevState.haltReason ?? 'MANUAL_COMPENSATION_REQUIRED' }
          : { code: 'PAUSE', reason: 'MANUAL_COMPENSATION_REQUIRED' }
        : { code: 'REJECT', reason: 'RECEIVER_REFUSED' },
      compIntents,
      effScope,
      effClass,
      eff.binding.diffHash,
      eff.binding.inputSnapshotHash,
    );
  }

  return commitEntry(
    prevState,
    stateAfterRedact,
    cleanEnvelope,
    payloadHash,
    false,
    { code: 'REJECT', reason: 'INVALID_EFFECT_OUTCOME' },
    [],
    effScope,
    effClass,
    eff.binding.diffHash,
    eff.binding.inputSnapshotHash,
  );
}
