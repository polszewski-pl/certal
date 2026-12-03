import { jcs } from './jcs.ts';
import type { EventEnvelope, KernelEvent, KernelState, PolicyConfig, WitnessStage } from './types.ts';

function isNonEmptyString(v: unknown): v is string {
  return typeof v === 'string' && v.length > 0;
}

function isNonNegSafeInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 0;
}

function isPosSafeInt(v: unknown): v is number {
  return typeof v === 'number' && Number.isSafeInteger(v) && v >= 1;
}

/** Optional field: absent or a non-negative safe integer. A negative value would lower the spent budget. */
function isOptionalNonNegSafeInt(v: unknown): boolean {
  return v === undefined || isNonNegSafeInt(v);
}

function isOptionalNonEmptyString(v: unknown): boolean {
  return v === undefined || isNonEmptyString(v);
}

/** Shape of one operation in a batch. A malformed operation must not reach the log. */
function isValidStateOp(op: unknown): boolean {
  if (op === null || typeof op !== 'object') return false;
  const o = op as Record<string, unknown>;
  if (
    !isNonNegSafeInt(o['opIndex']) ||
    !isNonEmptyString(o['objectId']) ||
    !isNonEmptyString(o['classId']) ||
    !isNonEmptyString(o['field']) ||
    !isNonNegSafeInt(o['expectedBeforeRev']) ||
    !(o['reversibility'] === 'REVERSIBLE' || o['reversibility'] === 'COMPENSABLE' || o['reversibility'] === 'IRREVERSIBLE') ||
    !isOptionalNonEmptyString(o['parentObjectId'])
  ) {
    return false;
  }
  const effect = o['externalEffect'];
  if (effect === undefined) return true;
  if (effect === null || typeof effect !== 'object') return false;
  const e = effect as Record<string, unknown>;
  return isNonEmptyString(e['effectKey']) && isNonEmptyString(e['recipientId']) && typeof e['supportsCas'] === 'boolean';
}

const VALID_STAGES: ReadonlySet<WitnessStage> = new Set(['L0', 'L1', 'L2', 'L3']);

/**
 * Pure validation of the envelope shape and the authenticated context. It runs before a serverSeq is assigned.
 */
export function validateEnvelopeShape(envelope: EventEnvelope): string | null {
  if (!envelope || typeof envelope !== 'object') return 'SCHEMA_INVALID';
  if (!isNonEmptyString(envelope.opId)) return 'SCHEMA_INVALID';
  if (!isNonNegSafeInt(envelope.nowMs)) return 'SCHEMA_INVALID';

  const auth = envelope.auth;
  if (!auth || typeof auth !== 'object' || !auth.origin || typeof auth.origin !== 'object') {
    return 'AUTH_INVALID';
  }
  if (!isNonEmptyString(auth.authMethod) || !Array.isArray(auth.roles)) {
    return 'AUTH_INVALID';
  }
  if (!isNonEmptyString(auth.origin.actorId)) return 'AUTH_INVALID';
  if (auth.origin.kind === 'Agent') {
    if (!isNonEmptyString(auth.origin.taskId) || !isNonEmptyString(auth.origin.attemptId)) {
      return 'AUTH_INVALID';
    }
  } else if (
    auth.origin.kind !== 'Human' &&
    auth.origin.kind !== 'Sensor' &&
    auth.origin.kind !== 'System'
  ) {
    return 'AUTH_INVALID';
  }

  const ev = envelope.event;
  if (!ev || typeof ev !== 'object' || !isNonEmptyString(ev.kind)) return 'SCHEMA_INVALID';

  // The whole envelope is hashed into the log entry, so a value without a canonical form is refused anywhere in it.
  try {
    jcs(envelope);
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.startsWith('FLOAT_NOT_ALLOWED_IN_HASH')) return 'FLOAT_NOT_ALLOWED';
    return 'SCHEMA_INVALID';
  }

  switch (ev.kind) {
    case 'PolicyUpdated':
      return ev.policy && typeof ev.policy === 'object' ? null : 'SCHEMA_INVALID';
    case 'HumanEdit':
      return isNonEmptyString(ev.scopeId) &&
        isNonEmptyString(ev.classId) &&
        isNonEmptyString(ev.objectId) &&
        isNonEmptyString(ev.field) &&
        isOptionalNonEmptyString(ev.parentObjectId) &&
        isOptionalNonNegSafeInt(ev.autoPinTtlMs)
        ? null
        : 'SCHEMA_INVALID';
    case 'SetPin':
      return ev.pin &&
        isNonEmptyString(ev.pin.pinId) &&
        (ev.pin.kind === 'H' || ev.pin.kind === 'T' || ev.pin.kind === 'N') &&
        isNonEmptyString(ev.pin.scopeId) &&
        isNonEmptyString(ev.pin.classId) &&
        isNonEmptyString(ev.pin.ruleId) &&
        isNonEmptyString(ev.pin.ownerId) &&
        isOptionalNonNegSafeInt(ev.pin.expiresAtMs) &&
        isOptionalNonNegSafeInt(ev.pin.contractVersion) &&
        isOptionalNonNegSafeInt(ev.pin.costPenaltyMicroUnits)
        ? null
        : 'SCHEMA_INVALID';
    case 'RemovePin':
      return isNonEmptyString(ev.pinId) && isNonEmptyString(ev.scopeId) && isNonEmptyString(ev.reason)
        ? null
        : 'SCHEMA_INVALID';
    case 'HumanHalt':
    case 'HumanReset':
      return isNonEmptyString(ev.scopeId) && isNonEmptyString(ev.reason) ? null : 'SCHEMA_INVALID';
    case 'HumanResume':
      return isNonEmptyString(ev.scopeId) &&
        isOptionalNonNegSafeInt(ev.extraAttempts) &&
        isOptionalNonNegSafeInt(ev.extraCpuMs) &&
        isOptionalNonNegSafeInt(ev.extraCostMicroUnits)
        ? null
        : 'SCHEMA_INVALID';
    case 'ExpireUndoWindow':
      return isNonEmptyString(ev.scopeId) ? null : 'SCHEMA_INVALID';
    case 'AcquireLease':
      return isNonEmptyString(ev.leaseId) &&
        isNonEmptyString(ev.scopeId) &&
        isNonEmptyString(ev.classId) &&
        isNonEmptyString(ev.attemptId) &&
        isOptionalNonNegSafeInt(ev.ttlMs) &&
        ev.units &&
        isNonNegSafeInt(ev.units.inferenceSlots) &&
        isNonNegSafeInt(ev.units.witnessSlots) &&
        isNonNegSafeInt(ev.units.mutationSlots)
        ? null
        : 'SCHEMA_INVALID';
    case 'RenewLease':
      return isNonEmptyString(ev.leaseId) && isNonNegSafeInt(ev.leaseEpoch) && isOptionalNonNegSafeInt(ev.ttlMs)
        ? null
        : 'SCHEMA_INVALID';
    case 'ReleaseLease':
      return isNonEmptyString(ev.leaseId) && isNonNegSafeInt(ev.leaseEpoch) ? null : 'SCHEMA_INVALID';
    case 'OpenAttempt':
      return isNonEmptyString(ev.attemptId) &&
        isNonEmptyString(ev.taskId) &&
        isNonEmptyString(ev.toolId) &&
        isNonEmptyString(ev.clusterId) &&
        isNonEmptyString(ev.executorId) &&
        isNonEmptyString(ev.scopeId) &&
        isNonEmptyString(ev.classId) &&
        isNonEmptyString(ev.expectedScopeHash)
        ? null
        : 'SCHEMA_INVALID';
    case 'SubmitBatch':
      return isNonEmptyString(ev.attemptId) &&
        isNonEmptyString(ev.executorId) &&
        isNonEmptyString(ev.leaseId) &&
        isNonNegSafeInt(ev.leaseEpoch) &&
        isNonEmptyString(ev.expectedScopeHash) &&
        Array.isArray(ev.ops) &&
        ev.ops.length > 0 &&
        ev.ops.every(isValidStateOp) &&
        ev.snapshot &&
        isNonEmptyString(ev.snapshot.hash) &&
        isOptionalNonNegSafeInt(ev.budgetCpuMs) &&
        isOptionalNonNegSafeInt(ev.costEstimateMicroUnits) &&
        (ev.snapshot.confidence === 'exact' ||
          ev.snapshot.confidence === 'partial' ||
          ev.snapshot.confidence === 'unknown')
        ? null
        : 'SCHEMA_INVALID';
    case 'WitnessVerdict':
      return isNonEmptyString(ev.attemptId) &&
        isNonEmptyString(ev.verifyId) &&
        isNonEmptyString(ev.scopeHash) &&
        isNonEmptyString(ev.inputSnapshotHash) &&
        isNonNegSafeInt(ev.epoch) &&
        isNonNegSafeInt(ev.cpuMs) &&
        typeof ev.nearMissPassed === 'boolean' &&
        (ev.verdict === 'PASS' || ev.verdict === 'FAIL' || ev.verdict === 'UNKNOWN')
        ? null
        : 'SCHEMA_INVALID';
    case 'GrantApproval':
      return ev.approval &&
        isNonEmptyString(ev.approval.approvalId) &&
        isNonEmptyString(ev.approval.humanId) &&
        isNonEmptyString(ev.approval.attemptId) &&
        ev.approval.singleUse === true &&
        isNonNegSafeInt(ev.approval.expiresAtMs) &&
        ev.approval.binding &&
        isNonEmptyString(ev.approval.binding.diffHash) &&
        isNonEmptyString(ev.approval.binding.scopeHash) &&
        isNonEmptyString(ev.approval.binding.inputSnapshotHash)
        ? null
        : 'SCHEMA_INVALID';
    case 'FinalizeBatch':
      return isNonEmptyString(ev.attemptId) ? null : 'SCHEMA_INVALID';
    case 'CancelAttempt':
      return isNonEmptyString(ev.attemptId) && isNonEmptyString(ev.reason) ? null : 'SCHEMA_INVALID';
    case 'EffectTransition':
      return isNonEmptyString(ev.effectId) && isNonEmptyString(ev.outcome) ? null : 'SCHEMA_INVALID';
    case 'OriginUndo':
      return isNonEmptyString(ev.batchId) &&
        isNonEmptyString(ev.scopeId) &&
        isNonEmptyString(ev.reason) &&
        (ev.compensationPolicy === undefined ||
          ev.compensationPolicy === 'ABORT_ON_CONFLICT' ||
          ev.compensationPolicy === 'COMPENSATE_ONLY_IF_ALL_REVERTED' ||
          ev.compensationPolicy === 'FORCE_COMPENSATE')
        ? null
        : 'SCHEMA_INVALID';
    case 'RuntimeBudgetReported':
      return isNonEmptyString(ev.scopeId) && isNonNegSafeInt(ev.cpuMs) && isNonNegSafeInt(ev.costMicroUnits)
        ? null
        : 'SCHEMA_INVALID';
    default:
      return 'SCHEMA_INVALID';
  }
}

/**
 * Validates safe bounds of the fields in a PolicyUpdated event.
 */
export function validatePolicyBounds(policy: Partial<PolicyConfig>): string | null {
  if (policy.schemaVersion !== undefined && !isPosSafeInt(policy.schemaVersion)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxAttempts !== undefined && !isPosSafeInt(policy.maxAttempts)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxFailStreak !== undefined && !isPosSafeInt(policy.maxFailStreak)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxConflictStreak !== undefined && !isPosSafeInt(policy.maxConflictStreak)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxCpuMs !== undefined && !isPosSafeInt(policy.maxCpuMs)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxCostMicroUnits !== undefined && !isNonNegSafeInt(policy.maxCostMicroUnits)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxReconcileAttempts !== undefined && !isPosSafeInt(policy.maxReconcileAttempts)) return 'INVALID_POLICY_BOUNDS';
  if (policy.undoWindowTtlMs !== undefined && !isNonNegSafeInt(policy.undoWindowTtlMs)) return 'INVALID_POLICY_BOUNDS';
  if (policy.autoPinTtlMs !== undefined && !isPosSafeInt(policy.autoPinTtlMs)) return 'INVALID_POLICY_BOUNDS';
  if (policy.defaultLeaseTtlMs !== undefined && !isPosSafeInt(policy.defaultLeaseTtlMs)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxConcurrentPerScope !== undefined && !isPosSafeInt(policy.maxConcurrentPerScope)) return 'INVALID_POLICY_BOUNDS';
  if (policy.minImprovementMicroUnits !== undefined && !isNonNegSafeInt(policy.minImprovementMicroUnits)) return 'INVALID_POLICY_BOUNDS';
  if (policy.maxEventBytes !== undefined && (!isPosSafeInt(policy.maxEventBytes) || policy.maxEventBytes < 1024)) {
    return 'INVALID_POLICY_BOUNDS';
  }
  if (policy.resourcePoolCapacity !== undefined) {
    const cap = policy.resourcePoolCapacity;
    if (
      !isNonNegSafeInt(cap.inferenceSlots) ||
      !isNonNegSafeInt(cap.witnessSlots) ||
      !isNonNegSafeInt(cap.mutationSlots)
    ) {
      return 'INVALID_POLICY_BOUNDS';
    }
  }
  if (policy.requiredWitnessStages !== undefined) {
    if (!Array.isArray(policy.requiredWitnessStages) || policy.requiredWitnessStages.length === 0) {
      return 'INVALID_POLICY_BOUNDS';
    }
    for (const s of policy.requiredWitnessStages) {
      if (!VALID_STAGES.has(s)) return 'INVALID_POLICY_BOUNDS';
    }
  }
  return null;
}

export function eventScopeAndClass(
  state: KernelState,
  ev: KernelEvent,
): { scopeId: string; classId: string } {
  switch (ev.kind) {
    case 'HumanEdit':
    case 'AcquireLease':
    case 'OpenAttempt':
      return { scopeId: ev.scopeId, classId: ev.classId };
    case 'SetPin':
      return { scopeId: ev.pin.scopeId, classId: ev.pin.classId };
    case 'RemovePin':
    case 'HumanHalt':
    case 'HumanResume':
    case 'HumanReset':
    case 'OriginUndo':
    case 'ExpireUndoWindow':
    case 'RuntimeBudgetReported':
      return { scopeId: ev.scopeId, classId: '*' };
    case 'PolicyUpdated':
      return { scopeId: ev.scopeId ?? '*', classId: '*' };
    case 'RenewLease':
    case 'ReleaseLease': {
      const l = state.leases.find((x) => x.leaseId === ev.leaseId);
      return l ? { scopeId: l.scopeId, classId: l.classId } : { scopeId: '*', classId: '*' };
    }
    case 'SubmitBatch':
    case 'WitnessVerdict':
    case 'FinalizeBatch':
    case 'CancelAttempt': {
      const a = state.activeAttempts.find((x) => x.attemptId === ev.attemptId);
      return a ? { scopeId: a.scopeId, classId: a.classId } : { scopeId: '*', classId: '*' };
    }
    case 'GrantApproval': {
      const a = state.activeAttempts.find((x) => x.attemptId === ev.approval.attemptId);
      return a ? { scopeId: a.scopeId, classId: a.classId } : { scopeId: '*', classId: '*' };
    }
    case 'EffectTransition': {
      const e = state.effects.find((x) => x.effectId === ev.effectId);
      if (!e) return { scopeId: '*', classId: '*' };
      return { scopeId: e.scopeId, classId: e.classId };
    }
  }
}
