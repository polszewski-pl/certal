import {
  computeScopeHash,
  hashCanonical,
} from '../kernel/index.ts';
import type {
  DeterministicHooks,
  Grade,
  InputSnapshot,
  KernelState,
  Reversibility,
  StateOp,
  UndoDependencyPatch,
  WitnessStage,
} from '../kernel/index.ts';
import type { DeliveryAdapterOutcome, OutboxRecord, OutboxTransport } from '../runtime/index.ts';
import type {
  DeterministicEvaluator,
  EvaluationResult,
  ScopeReadResult,
  StateSubstrateAdapter,
  WitnessOracle,
  WitnessStageExecution,
} from './contracts.ts';

export interface SimulatedRecipientBehavior {
  /** When set, simulates a lost deliver response. The effect may still have been applied (appliedOnTimeout). */
  dropResponseTimes?: number;
  appliedOnTimeout?: boolean;
  refuseDeliver?: boolean;
  refuseCompensate?: boolean;
  unknownReconcile?: boolean;
}

export interface InMemoryExternalEntry {
  readonly effectId: string;
  readonly payload: unknown;
  readonly version: number;
  readonly compensated: boolean;
  readonly compensationPayload?: unknown;
}

/**
 * Reference in-memory adapter. It implements slots S1, S2, S4 and the S5 transport (OutboxTransport)
 * and the checkUndoDependencies hook, which finds dependent child objects owned by a human.
 */
export class InMemoryReferenceAdapter
  implements StateSubstrateAdapter, DeterministicEvaluator, WitnessOracle, OutboxTransport
{
  private readonly externalRecords = new Map<string, InMemoryExternalEntry>();
  private readonly behaviors = new Map<string, SimulatedRecipientBehavior>();
  private readonly witnessOverrides = new Map<WitnessStage, Partial<WitnessStageExecution>>();
  public deliverCalls = 0;
  public reconcileCalls = 0;
  public compensateCalls = 0;

  setRecipientBehavior(recipientId: string, behavior: SimulatedRecipientBehavior): void {
    this.behaviors.set(recipientId, behavior);
  }

  setWitnessOverride(stage: WitnessStage, override: Partial<WitnessStageExecution>): void {
    this.witnessOverrides.set(stage, override);
  }

  clearWitnessOverrides(): void {
    this.witnessOverrides.clear();
  }

  getExternalRecord(effectId: string): InMemoryExternalEntry | undefined {
    return this.externalRecords.get(effectId);
  }

  /**
   * Deterministic hook: blocks the undo of object A when an active child object B exists that
   * a human created or modified, with parentObjectId === A.
   */
  readonly hooks: DeterministicHooks = {
    checkUndoDependencies: (state: KernelState, patch: UndoDependencyPatch) => {
      for (const slot of Object.values(state.slots)) {
        if (
          slot.parentObjectId === patch.objectId &&
          slot.owner.kind === 'Human' &&
          slot.value !== null &&
          slot.value !== undefined
        ) {
          return {
            blocked: true,
            reason: `Dependent child object ${slot.objectId}.${slot.field} created by ${slot.owner.actorId}`,
          };
        }
      }
      return { blocked: false };
    },
  };

  readScope(state: KernelState, scopeId: string, classId: string): ScopeReadResult {
    const values: Record<string, unknown> = {};
    let maxRev = 0;
    const prefix = `${scopeId}\0`;
    for (const [k, slot] of Object.entries(state.slots)) {
      if (!k.startsWith(prefix)) continue;
      if (classId !== '*' && slot.classId !== classId) continue;
      values[`${slot.objectId}.${slot.field}`] = slot.value;
      if (slot.rev > maxRev) maxRev = slot.rev;
    }
    return {
      scopeId,
      classId,
      revision: maxRev,
      scopeHash: computeScopeHash(state, scopeId, classId),
      values,
    };
  }

  classifyReversibility(op: StateOp): Reversibility {
    return op.reversibility;
  }

  freezeInputs(scopeId: string, rawInputs: unknown, confidence: Grade, nowMs: number): InputSnapshot {
    return {
      schemaVersion: 1,
      dataRef: `mem://${scopeId}/${nowMs}`,
      hash: hashCanonical('input_snapshot', 1, { scopeId, rawInputs, confidence }),
      capturedAtMs: nowMs,
      confidence,
    };
  }

  evaluate(state: KernelState, snapshot: InputSnapshot): EvaluationResult {
    return {
      hardViolations: [],
      pinViolations: state.pins.filter((p) => p.kind === 'H').map((p) => p.ruleId),
      objectiveMicroUnits: 0,
      confidence: snapshot.confidence,
    };
  }

  async runStage(intent: {
    readonly verifyId: string;
    readonly attemptId: string;
    readonly stage: WitnessStage;
    readonly budgetCpuMs: number;
    readonly requireNearMiss: boolean;
  }): Promise<WitnessStageExecution> {
    const ov = this.witnessOverrides.get(intent.stage);
    return {
      verifyId: intent.verifyId,
      stage: intent.stage,
      verdict: ov?.verdict ?? 'PASS',
      cpuMs: ov?.cpuMs ?? 5,
      nearMissPassed: ov?.nearMissPassed ?? true,
      ...(ov?.optimization !== undefined ? { optimization: ov.optimization } : {}),
    };
  }

  async deliver(record: OutboxRecord): Promise<DeliveryAdapterOutcome> {
    this.deliverCalls += 1;
    const behavior = this.behaviors.get(record.recipientId);
    if (behavior?.refuseDeliver) {
      return { status: 'REFUSED', reason: 'RECIPIENT_REJECTED' };
    }
    if (behavior?.dropResponseTimes && behavior.dropResponseTimes > 0) {
      behavior.dropResponseTimes -= 1;
      if (behavior.appliedOnTimeout !== false) {
        this.externalRecords.set(record.effectId, {
          effectId: record.effectId,
          payload: JSON.parse(record.payloadJson),
          version: 1,
          compensated: false,
        });
      }
      return { status: 'UNKNOWN', reason: 'RESPONSE_TIMEOUT' };
    }
    this.externalRecords.set(record.effectId, {
      effectId: record.effectId,
      payload: JSON.parse(record.payloadJson),
      version: 1,
      compensated: false,
    });
    return { status: 'APPLIED' };
  }

  async reconcile(record: OutboxRecord): Promise<DeliveryAdapterOutcome> {
    this.reconcileCalls += 1;
    const behavior = this.behaviors.get(record.recipientId);
    if (behavior?.unknownReconcile) {
      return { status: 'UNKNOWN', reason: 'RECONCILE_TIMEOUT' };
    }
    if (record.effectKind === 'Compensate') {
      const orig = this.externalRecords.get(record.batchId);
      if (!orig) {
        return { status: 'REFUSED', reason: 'ORIGINAL_EFFECT_NOT_FOUND' };
      }
      return orig.compensated
        ? { status: 'APPLIED' }
        : { status: 'REFUSED', reason: 'COMPENSATION_NOT_APPLIED' };
    }
    const existing = this.externalRecords.get(record.effectId);
    if (existing) {
      return { status: 'APPLIED' };
    }
    return { status: 'REFUSED', reason: 'EFFECT_ABSENT_AT_RECIPIENT' };
  }

  async compensate(record: OutboxRecord): Promise<DeliveryAdapterOutcome> {
    this.compensateCalls += 1;
    const behavior = this.behaviors.get(record.recipientId);
    if (behavior?.refuseCompensate) {
      return { status: 'REFUSED', reason: 'COMPENSATION_REFUSED' };
    }
    const orig = this.externalRecords.get(record.batchId);
    if (!orig) {
      return { status: 'REFUSED', reason: 'ORIGINAL_EFFECT_NOT_FOUND' };
    }
    if (orig.version !== 1) {
      return { status: 'REFUSED', reason: 'CAS_VERSION_MISMATCH' };
    }
    this.externalRecords.set(record.batchId, {
      ...orig,
      version: orig.version + 1,
      compensated: true,
      compensationPayload: JSON.parse(record.payloadJson),
    });
    return { status: 'APPLIED' };
  }
}
