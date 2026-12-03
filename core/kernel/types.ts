import type { SignatureAlgorithm, SignatureVerifier } from './crypto.ts';
import type { HashAlgorithm } from './jcs.ts';

export type Grade = 'exact' | 'partial' | 'unknown';
export type Reversibility = 'REVERSIBLE' | 'COMPENSABLE' | 'IRREVERSIBLE';
export type PinKind = 'H' | 'T' | 'N';
export type WitnessStage = 'L0' | 'L1' | 'L2' | 'L3';
export type WitnessVerdictCode = 'PASS' | 'FAIL' | 'UNKNOWN';
export type AttemptStatus = 'OPEN' | 'VERIFYING' | 'VERIFIED' | 'FINALIZED' | 'ABORTED' | 'HALTED';
export type AutonomyTier = 'SHADOW' | 'APPROVAL' | 'AUTO';

export type EffectStatus =
  | 'INTENT'
  | 'IN_FLIGHT'
  | 'APPLIED'
  | 'UNKNOWN'
  | 'RECONCILE_EXHAUSTED'
  | 'DELIVERY_FAILED'
  | 'ABORTED_EXPIRED'
  | 'COMP_INTENT'
  | 'COMP_IN_FLIGHT'
  | 'COMPENSATED'
  | 'COMP_UNKNOWN'
  | 'COMP_FAILED'
  | 'MANUAL_COMPENSATION_REQUIRED';

export type Origin =
  | { readonly kind: 'Human'; readonly actorId: string }
  | { readonly kind: 'Agent'; readonly actorId: string; readonly taskId: string; readonly attemptId: string }
  | { readonly kind: 'Sensor'; readonly actorId: string }
  | { readonly kind: 'System'; readonly actorId: string };

export interface AuthContext {
  readonly origin: Origin;
  readonly roles: readonly string[];
  readonly authMethod: string;
}

export interface Binding {
  readonly diffHash: string;
  readonly scopeHash: string;
  readonly inputSnapshotHash: string;
}

export interface InputSnapshot {
  readonly schemaVersion: number;
  readonly dataRef: string;
  readonly hash: string;
  readonly capturedAtMs: number;
  readonly confidence: Grade;
  readonly missingFields?: readonly string[];
}

export interface PinPolicy {
  readonly pinId: string;
  readonly kind: PinKind;
  readonly scopeId: string;
  readonly classId: string;
  readonly ruleId: string;
  readonly ownerId: string;
  readonly expiresAtMs?: number;
  readonly contractVersion?: number;
  readonly costPenaltyMicroUnits?: number;
}

export interface ApprovalToken {
  readonly approvalId: string;
  readonly humanId: string;
  readonly attemptId: string;
  readonly binding: Binding;
  readonly expiresAtMs: number;
  readonly singleUse: true;
  readonly signature?: {
    readonly algorithm: SignatureAlgorithm;
    readonly keyId: string;
    readonly value: string;
  };
}

export interface ResourceUnits {
  readonly inferenceSlots: number;
  readonly witnessSlots: number;
  readonly mutationSlots: number;
}

export interface Lease2D {
  readonly leaseId: string;
  readonly scopeId: string;
  readonly classId: string;
  readonly ownerId: string;
  readonly attemptId: string;
  readonly leaseEpoch: number;
  readonly expiresAtMs: number;
  readonly units: ResourceUnits;
}

export interface StateOp {
  readonly opIndex: number;
  readonly objectId: string;
  readonly classId: string;
  readonly field: string;
  readonly expectedBeforeRev: number;
  readonly beforeValue: unknown;
  readonly afterValue: unknown;
  readonly reversibility: Reversibility;
  readonly parentObjectId?: string;
  readonly externalEffect?: {
    readonly effectKey: string;
    readonly recipientId: string;
    readonly supportsCas: boolean;
    readonly actionPayload: unknown;
    readonly inversePayload?: unknown;
  };
}

export interface StateSlotValue {
  readonly objectId: string;
  readonly classId: string;
  readonly field: string;
  readonly rev: number;
  readonly value: unknown;
  readonly owner: Origin;
  readonly batchId: string | null;
  readonly parentObjectId?: string;
}

export interface OptimizationVector {
  readonly hardViolations: readonly string[];
  readonly pinViolations: readonly string[];
  readonly baselineViolations: readonly string[];
  readonly afterViolations: readonly string[];
  readonly costDeltaMicroUnits: number;
}

export interface PolicyConfig {
  readonly schemaVersion: number;
  readonly maxAttempts: number;
  readonly maxFailStreak: number;
  readonly maxConflictStreak: number;
  readonly maxCpuMs: number;
  readonly maxCostMicroUnits: number;
  readonly maxReconcileAttempts: number;
  readonly undoWindowTtlMs: number;
  /** How long the pin of a human edit holds its scope, when the edit names no time of its own. */
  readonly autoPinTtlMs: number;
  readonly defaultLeaseTtlMs: number;
  readonly maxConcurrentPerScope: number;
  readonly resourcePoolCapacity: ResourceUnits;
  readonly minImprovementMicroUnits: number;
  readonly escalatePartialToC2: boolean;
  readonly denyPartial: boolean;
  readonly escalateSoftPinToC2: boolean;
  readonly enforceApprovalSignature: boolean;
  readonly enforceAutonomyLadder: boolean;
  readonly maxEventBytes: number;
  readonly requiredWitnessStages: readonly WitnessStage[];
}

export interface WitnessStageRecord {
  readonly verifyId: string;
  readonly stage: WitnessStage;
  readonly verdict: WitnessVerdictCode;
  readonly cpuMs: number;
  readonly nearMissPassed: boolean;
  readonly optimization?: OptimizationVector;
}

export interface PendingVerify {
  readonly verifyId: string;
  readonly stage: WitnessStage;
  readonly attemptId: string;
  readonly epoch: number;
  readonly scopeHash: string;
  readonly inputSnapshotHash: string;
  readonly budgetCpuMs: number;
  readonly requireNearMiss: boolean;
}

export interface AttemptState {
  readonly attemptId: string;
  readonly taskId: string;
  readonly toolId: string;
  readonly clusterId: string;
  readonly executorId: string;
  readonly scopeId: string;
  readonly classId: string;
  readonly status: AttemptStatus;
  readonly openedAtEpoch: number;
  readonly openedScopeHash: string;
  readonly diffHash: string | null;
  readonly binding: Binding | null;
  readonly ops: readonly StateOp[];
  readonly snapshot: InputSnapshot | null;
  readonly needsApproval: boolean;
  readonly approvalReason: string | null;
  readonly approval: ApprovalToken | null;
  readonly pendingVerify: PendingVerify | null;
  readonly stages: readonly WitnessStageRecord[];
  readonly optimizationEnabled: boolean;
  readonly lastOptimization: OptimizationVector | null;
  readonly isRiskReducing: boolean;
}

export interface CommittedBatchRecord {
  readonly batchId: string;
  readonly attemptId: string;
  readonly taskId: string;
  readonly committedAtMs: number;
  readonly committedAtSeq: number;
  readonly scopeId: string;
  readonly reversibility: Reversibility;
  readonly ops: readonly StateOp[];
  readonly effectIds: readonly string[];
  readonly undone: boolean;
}

export interface EffectRecord {
  readonly effectId: string;
  readonly batchId: string;
  readonly attemptId: string;
  readonly scopeId: string;
  readonly classId: string;
  readonly effectKey: string;
  readonly recipientId: string;
  readonly supportsCas: boolean;
  readonly actionPayload: unknown;
  readonly inversePayload: unknown;
  readonly binding: Binding;
  readonly approvalId: string | null;
  readonly approvalExpiresAtMs: number | null;
  readonly status: EffectStatus;
  readonly reconcileCount: number;
  readonly orderIndex: number;
  readonly compensating: boolean;
  readonly originalEffectId: string | null;
}

export interface ClusterRecord {
  readonly toolId: string;
  readonly clusterId: string;
  readonly outcome: 'CLEAN' | 'VIOLATION';
  readonly firstSeq: number;
}

export interface ToolClusterStats {
  readonly cleanCount: number;
  readonly violationCount: number;
}

export interface ToolAutonomyStatus {
  readonly toolId: string;
  readonly cleanClusterCount: number;
  readonly violationCount: number;
  readonly tier: AutonomyTier;
  readonly downgraded: boolean;
}

/**
 * Policy for an undo that meets a field conflict (a later overwrite or a human-owned dependency).
 * - ABORT_ON_CONFLICT: change nothing and reject.
 * - COMPENSATE_ONLY_IF_ALL_REVERTED: if the batch has applied external effects, change nothing and pause for the operator.
 * - FORCE_COMPENSATE: restore what can be restored and compensate the external effects anyway.
 */
export type CompensationPolicy = 'ABORT_ON_CONFLICT' | 'COMPENSATE_ONLY_IF_ALL_REVERTED' | 'FORCE_COMPENSATE';

export type UndoConflictReason = 'HUMAN_OVERWRITE' | 'AGENT_OVERWRITE' | 'SKIPPED_DEPENDENT_REF';

export interface UndoConflict {
  readonly objectId: string;
  readonly field: string;
  readonly reason: UndoConflictReason;
  readonly detail: string;
}

export interface UndoReport {
  readonly batchId: string;
  readonly appliedFields: readonly { readonly objectId: string; readonly field: string }[];
  readonly skippedConflicts: readonly UndoConflict[];
  readonly compensationMode: 'NONE' | 'QUEUED' | 'MANUAL_REQUIRED';
}

export type Intent =
  | {
      readonly kind: 'Verify';
      readonly verifyId: string;
      readonly attemptId: string;
      readonly stage: WitnessStage;
      readonly budgetCpuMs: number;
      readonly requireNearMiss: boolean;
      readonly binding: Binding;
    }
  | {
      readonly kind: 'Deliver';
      readonly effectId: string;
      /** The key that the agent gave. One key of one recipient is delivered once. */
      readonly effectKey: string;
      readonly batchId: string;
      readonly scopeId: string;
      readonly classId: string;
      readonly recipientId: string;
      readonly supportsCas: boolean;
      readonly binding: Binding;
      readonly postCommitScopeHash: string;
      readonly approvalExpiresAtMs: number | null;
      readonly payload: unknown;
    }
  | {
      readonly kind: 'Reconcile';
      readonly effectId: string;
      readonly recipientId: string;
      readonly attemptNumber: number;
    }
  | {
      readonly kind: 'Compensate';
      readonly compensationId: string;
      /** The key of the compensation: the key of the original effect with a suffix. */
      readonly effectKey: string;
      readonly originalEffectId: string;
      readonly recipientId: string;
      readonly supportsCas: boolean;
      readonly inversePayload: unknown;
    };

export type Decision =
  | { readonly code: 'ALLOW'; readonly reason: string }
  | { readonly code: 'REJECT'; readonly reason: string }
  | { readonly code: 'PAUSE'; readonly reason: string }
  | { readonly code: 'HALT'; readonly reason: string };

export interface BudgetCounters {
  readonly attempts: number;
  readonly failStreak: number;
  readonly conflictStreak: number;
  readonly cpuMs: number;
  readonly costMicroUnits: number;
}

export interface KernelMetrics {
  readonly redactedSecretsTotal: number;
  readonly rejectedCount: number;
  readonly orphanVerdicts: number;
}

export type TaskStatus = 'ACTIVE' | 'PAUSED' | 'HALTED';

export interface LogEntry {
  readonly schemaVersion: number;
  readonly hashAlg: HashAlgorithm;
  readonly serverSeq: number;
  readonly opId: string;
  readonly payloadHash: string;
  /** Hash of the whole envelope as it is stored: the event, the time, the auth context and the ingress note. */
  readonly envelopeHash: string;
  readonly timestampMs: number;
  readonly origin: Origin;
  readonly scopeId: string;
  readonly classId: string;
  readonly epoch: number;
  readonly scopeHash: string;
  readonly inputSnapshotHash: string;
  readonly diffHash: string | null;
  readonly kind: KernelEvent['kind'];
  readonly applied: boolean;
  readonly decision: Decision;
  readonly prevEntryHash: string;
  readonly entryHash: string;
  readonly undoReport?: UndoReport;
}

export interface OpIndexRecord {
  readonly opId: string;
  readonly payloadHash: string;
  readonly decision: Decision;
  readonly applied: boolean;
  readonly serverSeq: number;
  readonly undoReport?: UndoReport;
}

export interface KernelState {
  readonly schemaVersion: number;
  readonly serverSeq: number;
  /** Global epoch. It grows on every human action, orders the log and governs scope `*`. */
  readonly epoch: number;
  /** Per-scope epochs. Key `*` counts human actions that affect every scope. */
  readonly scopeEpochs: Readonly<Record<string, number>>;
  readonly lastNowMs: number;
  readonly taskStatus: TaskStatus;
  readonly haltReason: string | null;
  readonly pauseReason: string | null;
  readonly policy: PolicyConfig;
  readonly policyHash: string;
  readonly slots: Readonly<Record<string, StateSlotValue>>;
  readonly pins: readonly PinPolicy[];
  readonly leases: readonly Lease2D[];
  readonly nextLeaseEpoch: number;
  readonly activeAttempts: readonly AttemptState[];
  readonly recentArchivedAttempts: readonly AttemptState[];
  readonly batches: readonly CommittedBatchRecord[];
  readonly effects: readonly EffectRecord[];
  readonly spentApprovals: readonly string[];
  readonly budgets: BudgetCounters;
  readonly undoExpiredScopes: readonly string[];
  readonly toolClusterStats: Readonly<Record<string, ToolClusterStats>>;
  readonly clusters: readonly ClusterRecord[];
  readonly recentOps: readonly OpIndexRecord[];
  readonly lastEntryHash: string;
  readonly metrics: KernelMetrics;
}

export type KernelEvent =
  | {
      readonly kind: 'PolicyUpdated';
      readonly policy: Partial<PolicyConfig>;
      readonly scopeId?: string;
    }
  | {
      readonly kind: 'HumanEdit';
      readonly scopeId: string;
      readonly classId: string;
      readonly objectId: string;
      readonly field: string;
      readonly value: unknown;
      readonly parentObjectId?: string;
      readonly autoPinTtlMs?: number;
    }
  | {
      readonly kind: 'SetPin';
      readonly pin: PinPolicy;
    }
  | {
      readonly kind: 'RemovePin';
      readonly pinId: string;
      readonly scopeId: string;
      readonly reason: string;
    }
  | {
      readonly kind: 'HumanHalt';
      readonly scopeId: string;
      readonly reason: string;
    }
  | {
      readonly kind: 'HumanResume';
      readonly scopeId: string;
      readonly extraAttempts?: number;
      readonly extraCpuMs?: number;
      readonly extraCostMicroUnits?: number;
    }
  | {
      readonly kind: 'HumanReset';
      readonly scopeId: string;
      readonly reason: string;
    }
  | {
      readonly kind: 'AcquireLease';
      readonly leaseId: string;
      readonly scopeId: string;
      readonly classId: string;
      readonly attemptId: string;
      readonly ttlMs?: number;
      readonly units: ResourceUnits;
    }
  | {
      readonly kind: 'RenewLease';
      readonly leaseId: string;
      readonly leaseEpoch: number;
      readonly ttlMs?: number;
    }
  | {
      readonly kind: 'ReleaseLease';
      readonly leaseId: string;
      readonly leaseEpoch: number;
    }
  | {
      readonly kind: 'OpenAttempt';
      readonly attemptId: string;
      readonly taskId: string;
      readonly toolId: string;
      readonly clusterId: string;
      readonly executorId: string;
      readonly scopeId: string;
      readonly classId: string;
      readonly expectedScopeHash: string;
      readonly isRiskReducing?: boolean;
    }
  | {
      readonly kind: 'SubmitBatch';
      readonly attemptId: string;
      readonly executorId: string;
      readonly leaseId: string;
      readonly leaseEpoch: number;
      readonly expectedScopeHash: string;
      readonly ops: readonly StateOp[];
      readonly snapshot: InputSnapshot;
      readonly optimizationEnabled?: boolean;
      readonly budgetCpuMs?: number;
      readonly requireNearMiss?: boolean;
      readonly costEstimateMicroUnits?: number;
      readonly blobRef?: { readonly blobHash: string; readonly byteSize: number };
    }
  | {
      readonly kind: 'WitnessVerdict';
      readonly attemptId: string;
      readonly verifyId: string;
      readonly stage: WitnessStage;
      readonly epoch: number;
      readonly scopeHash: string;
      readonly inputSnapshotHash: string;
      readonly verdict: WitnessVerdictCode;
      readonly cpuMs: number;
      readonly nearMissPassed: boolean;
      readonly optimization?: OptimizationVector;
    }
  | {
      readonly kind: 'GrantApproval';
      readonly approval: ApprovalToken;
    }
  | {
      readonly kind: 'FinalizeBatch';
      readonly attemptId: string;
      readonly approvalId?: string;
    }
  | {
      readonly kind: 'CancelAttempt';
      readonly attemptId: string;
      readonly reason: string;
    }
  | {
      readonly kind: 'EffectTransition';
      readonly effectId: string;
      readonly outcome: 'IN_FLIGHT' | 'APPLIED' | 'UNKNOWN' | 'REFUSED' | 'EXPIRED_BEFORE_SEND';
      readonly recoveredFromCrash?: boolean;
      readonly reason?: string;
    }
  | {
      readonly kind: 'OriginUndo';
      readonly batchId: string;
      readonly scopeId: string;
      readonly reason: string;
      /** What to do when some fields cannot be restored. Default: COMPENSATE_ONLY_IF_ALL_REVERTED. */
      readonly compensationPolicy?: CompensationPolicy;
    }
  | {
      readonly kind: 'ExpireUndoWindow';
      readonly scopeId: string;
    }
  | {
      readonly kind: 'RuntimeBudgetReported';
      readonly scopeId: string;
      readonly cpuMs: number;
      readonly costMicroUnits: number;
    };

export interface EventEnvelope {
  readonly opId: string;
  readonly nowMs: number;
  readonly auth: AuthContext;
  readonly event: KernelEvent;
  readonly dp1Meta?: {
    readonly redactedCount: number;
  };
}

export interface UndoDependencyPatch {
  readonly batchId: string;
  readonly objectId: string;
  readonly field: string;
  readonly restoreValue: unknown;
}

/** The first use of an effect key of one recipient. */
export interface EffectKeyRecord {
  readonly effectId: string;
  readonly payloadHash: string;
}

export interface DeterministicHooks {
  readonly signatureVerifier?: SignatureVerifier;
  readonly lookupOpId?: (opId: string) => OpIndexRecord | null;
  /** Answers for effects that the bounded list in the state no longer holds. */
  readonly lookupEffectKey?: (recipientId: string, effectKey: string) => EffectKeyRecord | null;
  readonly isApprovalSpent?: (approvalId: string) => boolean;
  readonly lookupClusterOutcome?: (toolId: string, clusterId: string) => 'CLEAN' | 'VIOLATION' | null;
  readonly checkUndoDependencies?: (
    state: KernelState,
    patch: UndoDependencyPatch,
  ) => { readonly blocked: boolean; readonly reason?: string };
}

export interface StepResult {
  readonly state: KernelState;
  readonly decision: Decision;
  readonly intents: readonly Intent[];
  readonly logEntry: LogEntry | null;
  readonly idempotentReplay: boolean;
  readonly schemaRejected: boolean;
  readonly undoReport?: UndoReport;
}

export interface CheckpointSnapshot {
  readonly schemaVersion: number;
  readonly hashAlg: HashAlgorithm;
  readonly serverSeq: number;
  readonly stateHash: string;
  readonly state: KernelState;
  readonly createdAtMs: number;
}
