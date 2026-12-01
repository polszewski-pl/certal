import {
  EMPTY_SNAPSHOT_HASH,
  activeLeasesAt,
  commitEntry,
  leaseMatches,
  recordConflictStreak,
  recordFailStreak,
} from './common.ts';
import { sortDeterministically } from './jcs.ts';
import type { EventEnvelope, KernelEvent, KernelState, Lease2D, ResourceUnits, StepResult } from './types.ts';

export function usedResourceUnits(leases: readonly Lease2D[]): ResourceUnits {
  let inferenceSlots = 0;
  let witnessSlots = 0;
  let mutationSlots = 0;
  for (const l of leases) {
    inferenceSlots += l.units.inferenceSlots;
    witnessSlots += l.units.witnessSlots;
    mutationSlots += l.units.mutationSlots;
  }
  return { inferenceSlots, witnessSlots, mutationSlots };
}

export function handleAcquireLease(
  prevState: KernelState,
  stateAfterRedact: KernelState,
  cleanEnvelope: EventEnvelope,
  payloadHash: string,
  ev: Extract<KernelEvent, { kind: 'AcquireLease' }>,
): StepResult {
  if (
    cleanEnvelope.auth.origin.kind !== 'Agent' ||
    cleanEnvelope.auth.origin.attemptId !== ev.attemptId
  ) {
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
      ev.classId,
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }
  const currentLeases = activeLeasesAt(prevState.leases, cleanEnvelope.nowMs);
  const duplicateId = currentLeases.find((l) => l.leaseId === ev.leaseId);
  const colliding = currentLeases.find((l) => leaseMatches(l, ev.scopeId, ev.classId));
  const sameScopeCount = currentLeases.filter((l) => l.scopeId === ev.scopeId).length;
  const used = usedResourceUnits(currentLeases);
  const cap = prevState.policy.resourcePoolCapacity;
  const overCapacity =
    used.inferenceSlots + ev.units.inferenceSlots > cap.inferenceSlots ||
    used.witnessSlots + ev.units.witnessSlots > cap.witnessSlots ||
    used.mutationSlots + ev.units.mutationSlots > cap.mutationSlots;

  if (duplicateId || colliding || sameScopeCount >= prevState.policy.maxConcurrentPerScope || overCapacity) {
    const { nextState, decision } = recordConflictStreak(
      { ...stateAfterRedact, leases: currentLeases },
      'LEASE_CONFLICT',
    );
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      ev.scopeId,
      ev.classId,
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }

  const ttl = ev.ttlMs ?? prevState.policy.defaultLeaseTtlMs;
  const lease: Lease2D = {
    leaseId: ev.leaseId,
    scopeId: ev.scopeId,
    classId: ev.classId,
    ownerId: cleanEnvelope.auth.origin.actorId,
    attemptId: ev.attemptId,
    leaseEpoch: prevState.nextLeaseEpoch,
    expiresAtMs: cleanEnvelope.nowMs + ttl,
    units: ev.units,
  };
  const nextState: KernelState = {
    ...stateAfterRedact,
    leases: sortDeterministically([...currentLeases, lease], (l) => l.leaseId),
    nextLeaseEpoch: prevState.nextLeaseEpoch + 1,
  };
  return commitEntry(
    prevState,
    nextState,
    cleanEnvelope,
    payloadHash,
    true,
    { code: 'ALLOW', reason: 'LEASE_ACQUIRED' },
    [],
    ev.scopeId,
    ev.classId,
    null,
    EMPTY_SNAPSHOT_HASH,
  );
}

export function handleRenewLease(
  prevState: KernelState,
  stateAfterRedact: KernelState,
  cleanEnvelope: EventEnvelope,
  payloadHash: string,
  ev: Extract<KernelEvent, { kind: 'RenewLease' }>,
  scopeId: string,
  classId: string,
): StepResult {
  const currentLeases = activeLeasesAt(prevState.leases, cleanEnvelope.nowMs);
  const lease = currentLeases.find((l) => l.leaseId === ev.leaseId);
  if (lease && lease.ownerId !== cleanEnvelope.auth.origin.actorId) {
    const { nextState, decision } = recordFailStreak(
      { ...stateAfterRedact, leases: currentLeases },
      'FORBIDDEN_LEASE_OWNER',
    );
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      lease.scopeId,
      lease.classId,
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }
  if (!lease || lease.leaseEpoch !== ev.leaseEpoch) {
    const { nextState, decision } = recordConflictStreak(
      { ...stateAfterRedact, leases: currentLeases },
      'LEASE_CONFLICT',
    );
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      scopeId,
      classId,
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }
  const ttl = ev.ttlMs ?? prevState.policy.defaultLeaseTtlMs;
  const renewed: Lease2D = { ...lease, expiresAtMs: cleanEnvelope.nowMs + ttl };
  const nextState: KernelState = {
    ...stateAfterRedact,
    leases: currentLeases.map((l) => (l.leaseId === lease.leaseId ? renewed : l)),
  };
  return commitEntry(
    prevState,
    nextState,
    cleanEnvelope,
    payloadHash,
    true,
    { code: 'ALLOW', reason: 'LEASE_RENEWED' },
    [],
    lease.scopeId,
    lease.classId,
    null,
    EMPTY_SNAPSHOT_HASH,
  );
}

export function handleReleaseLease(
  prevState: KernelState,
  stateAfterRedact: KernelState,
  cleanEnvelope: EventEnvelope,
  payloadHash: string,
  ev: Extract<KernelEvent, { kind: 'ReleaseLease' }>,
  scopeId: string,
  classId: string,
): StepResult {
  const currentLeases = activeLeasesAt(prevState.leases, cleanEnvelope.nowMs);
  const byId = currentLeases.find((l) => l.leaseId === ev.leaseId);
  if (byId && byId.ownerId !== cleanEnvelope.auth.origin.actorId) {
    const { nextState, decision } = recordFailStreak(
      { ...stateAfterRedact, leases: currentLeases },
      'FORBIDDEN_LEASE_OWNER',
    );
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      byId.scopeId,
      byId.classId,
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }
  const lease = byId && byId.leaseEpoch === ev.leaseEpoch ? byId : undefined;
  if (!lease) {
    return commitEntry(
      prevState,
      { ...stateAfterRedact, leases: currentLeases },
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'REJECT', reason: 'LEASE_NOT_FOUND' },
      [],
      scopeId,
      classId,
      null,
      EMPTY_SNAPSHOT_HASH,
    );
  }
  const nextState: KernelState = {
    ...stateAfterRedact,
    leases: currentLeases.filter((l) => l.leaseId !== ev.leaseId),
  };
  return commitEntry(
    prevState,
    nextState,
    cleanEnvelope,
    payloadHash,
    true,
    { code: 'ALLOW', reason: 'LEASE_RELEASED' },
    [],
    lease.scopeId,
    lease.classId,
    null,
    EMPTY_SNAPSHOT_HASH,
  );
}
