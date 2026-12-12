import type {
  Binding,
  EventEnvelope,
  Grade,
  InputSnapshot,
  KernelState,
  OptimizationVector,
  Reversibility,
  StateOp,
  StepResult,
  WitnessStage,
  WitnessVerdictCode,
} from '../kernel/index.ts';
import type { DeliveryAdapterOutcome, OutboxRecord } from '../runtime/index.ts';

export interface ScopeReadResult {
  readonly scopeId: string;
  readonly classId: string;
  readonly revision: number;
  readonly scopeHash: string;
  readonly values: Readonly<Record<string, unknown>>;
}

export interface StateSubstrateAdapter {
  readScope(state: KernelState, scopeId: string, classId: string): ScopeReadResult;
  classifyReversibility(op: StateOp): Reversibility;
}

export interface EvaluationResult {
  readonly hardViolations: readonly string[];
  readonly pinViolations: readonly string[];
  readonly objectiveMicroUnits: number;
  readonly confidence: Grade;
}

export interface DeterministicEvaluator {
  freezeInputs(scopeId: string, rawInputs: unknown, confidence: Grade, nowMs: number): InputSnapshot;
  evaluate(state: KernelState, snapshot: InputSnapshot): EvaluationResult;
}

export interface ExecutionActorPool {
  getExecutorMeta(): { readonly id: string; readonly tier: number; readonly version: string };
  propose(context: {
    readonly scopeId: string;
    readonly classId: string;
    readonly snapshot: InputSnapshot;
  }): Promise<readonly StateOp[]>;
}

export interface WitnessStageExecution {
  readonly verifyId: string;
  readonly stage: WitnessStage;
  readonly verdict: WitnessVerdictCode;
  readonly cpuMs: number;
  readonly nearMissPassed: boolean;
  readonly evidenceDigest?: string;
  readonly probeEvidenceDigest?: string;
  readonly applicability?: 'REQUIRED' | 'NOT_APPLICABLE';
  readonly optimization?: OptimizationVector;
}

export interface WitnessOracle {
  runStage(intent: {
    readonly verifyId: string;
    readonly attemptId: string;
    readonly stage: WitnessStage;
    readonly budgetCpuMs: number;
    readonly requireNearMiss: boolean;
    readonly binding: Binding;
  }): Promise<WitnessStageExecution>;
}

export interface DeploymentTransport {
  submit(envelope: EventEnvelope): Promise<StepResult>;
  deliver(record: OutboxRecord): Promise<DeliveryAdapterOutcome>;
  reconcile(record: OutboxRecord): Promise<DeliveryAdapterOutcome>;
  compensate(record: OutboxRecord): Promise<DeliveryAdapterOutcome>;
}
