namespace CertalKernel

inductive Grade where
  | exact
  | partialGrade
  | unknown
  deriving Repr, BEq, DecidableEq

inductive Reversibility where
  | REVERSIBLE
  | COMPENSABLE
  | IRREVERSIBLE
  deriving Repr, BEq, DecidableEq

inductive PinKind where
  | H
  | T
  | N
  deriving Repr, BEq, DecidableEq

inductive WitnessStage where
  | L0
  | L1
  | L2
  | L3
  deriving Repr, BEq, DecidableEq

inductive WitnessVerdictCode where
  | PASS
  | FAIL
  | UNKNOWN
  deriving Repr, BEq, DecidableEq

inductive AttemptStatus where
  | OPEN
  | VERIFYING
  | VERIFIED
  | FINALIZED
  | ABORTED
  | HALTED
  deriving Repr, BEq, DecidableEq

inductive AutonomyTier where
  | SHADOW
  | APPROVAL
  | AUTO
  deriving Repr, BEq, DecidableEq

inductive TaskStatus where
  | ACTIVE
  | PAUSED
  | HALTED
  deriving Repr, BEq, DecidableEq

inductive EffectStatus where
  | INTENT
  | IN_FLIGHT
  | APPLIED
  | UNKNOWN
  | RECONCILE_EXHAUSTED
  | DELIVERY_FAILED
  | ABORTED_EXPIRED
  | COMP_INTENT
  | COMP_IN_FLIGHT
  | COMPENSATED
  | COMP_UNKNOWN
  | COMP_FAILED
  | MANUAL_COMPENSATION_REQUIRED
  deriving Repr, BEq, DecidableEq

inductive EffectOutcome where
  | IN_FLIGHT
  | APPLIED
  | UNKNOWN
  | REFUSED
  | EXPIRED_BEFORE_SEND
  deriving Repr, BEq, DecidableEq

inductive DecisionCode where
  | ALLOW
  | REJECT
  | PAUSE
  | HALT
  deriving Repr, BEq, DecidableEq

inductive ClusterOutcome where
  | CLEAN
  | VIOLATION
  deriving Repr, BEq, DecidableEq

inductive UndoConflictReason where
  | HUMAN_OVERWRITE
  | AGENT_OVERWRITE
  | SKIPPED_DEPENDENT_REF
  deriving Repr, BEq, DecidableEq

inductive CompensationMode where
  | NONE
  | QUEUED
  | MANUAL_REQUIRED
  deriving Repr, BEq, DecidableEq

inductive CompensationPolicy where
  | ABORT_ON_CONFLICT
  | COMPENSATE_ONLY_IF_ALL_REVERTED
  | FORCE_COMPENSATE
  deriving Repr, BEq, DecidableEq

inductive Origin where
  | Human (actorId : String)
  | Agent (actorId : String) (taskId : String) (attemptId : String)
  | Sensor (actorId : String)
  | System (actorId : String)
  deriving Repr, BEq, DecidableEq

def Origin.actorId : Origin → String
  | .Human a => a
  | .Agent a _ _ => a
  | .Sensor a => a
  | .System a => a

def Origin.isHuman : Origin → Bool
  | .Human _ => true
  | _ => false

def Origin.isSystem : Origin → Bool
  | .System _ => true
  | _ => false

def Origin.isAgent : Origin → Bool
  | .Agent _ _ _ => true
  | _ => false

structure AuthContext where
  origin : Origin
  roles : List String
  authMethod : String
  deriving Repr, BEq, DecidableEq

structure Binding where
  diffHash : String
  scopeHash : String
  inputSnapshotHash : String
  deriving Repr, BEq, DecidableEq

structure InputSnapshot where
  schemaVersion : Nat
  dataRef : String
  hash : String
  capturedAtMs : Int
  confidence : Grade
  missingFields : Option (List String) := none
  deriving Repr, BEq, DecidableEq

structure PinPolicy where
  pinId : String
  kind : PinKind
  scopeId : String
  classId : String
  ruleId : String
  ownerId : String
  expiresAtMs : Option Int := none
  contractVersion : Option Nat := none
  costPenaltyMicroUnits : Option Nat := none
  deriving Repr, BEq, DecidableEq

structure ApprovalSignature where
  algorithm : String
  keyId : String
  value : String
  deriving Repr, BEq, DecidableEq

structure ApprovalToken where
  approvalId : String
  humanId : String
  attemptId : String
  binding : Binding
  expiresAtMs : Int
  singleUse : Bool := true
  signature : Option ApprovalSignature := none
  deriving Repr, BEq, DecidableEq

structure ResourceUnits where
  inferenceSlots : Nat
  witnessSlots : Nat
  mutationSlots : Nat
  deriving Repr, BEq, DecidableEq

structure Lease2D where
  leaseId : String
  scopeId : String
  classId : String
  ownerId : String
  attemptId : String
  leaseEpoch : Nat
  expiresAtMs : Int
  units : ResourceUnits
  deriving Repr, BEq, DecidableEq

structure ExternalEffectSpec where
  effectKey : String
  recipientId : String
  supportsCas : Bool
  actionPayload : String
  inversePayload : Option String := none
  deriving Repr, BEq, DecidableEq

structure StateOp where
  opIndex : Nat
  objectId : String
  classId : String
  field : String
  expectedBeforeRev : Nat
  beforeValue : String
  afterValue : String
  reversibility : Reversibility
  parentObjectId : Option String := none
  externalEffect : Option ExternalEffectSpec := none
  deriving Repr, BEq, DecidableEq

structure SlotKey where
  scopeId : String
  classId : String
  objectId : String
  field : String
  deriving Repr, BEq, DecidableEq

structure StateSlotValue where
  objectId : String
  classId : String
  field : String
  rev : Nat
  value : String
  owner : Origin
  batchId : Option String
  parentObjectId : Option String := none
  deriving Repr, BEq, DecidableEq

structure OptimizationVector where
  hardViolations : List String
  pinViolations : List String
  baselineViolations : List String
  afterViolations : List String
  costDeltaMicroUnits : Int
  deriving Repr, BEq, DecidableEq

structure PolicyConfig where
  schemaVersion : Nat
  maxAttempts : Nat
  maxFailStreak : Nat
  maxConflictStreak : Nat
  maxCpuMs : Nat
  maxCostMicroUnits : Nat
  maxReconcileAttempts : Nat
  undoWindowTtlMs : Int
  autoPinTtlMs : Int
  defaultLeaseTtlMs : Int
  maxConcurrentPerScope : Nat
  resourcePoolCapacity : ResourceUnits
  minImprovementMicroUnits : Nat
  escalatePartialToC2 : Bool
  denyPartial : Bool
  escalateSoftPinToC2 : Bool
  enforceApprovalSignature : Bool
  enforceAutonomyLadder : Bool
  maxEventBytes : Nat
  requiredWitnessStages : List WitnessStage
  deriving Repr, BEq, DecidableEq

structure ResourceUnitsPatch where
  inferenceSlots : Option Int := none
  witnessSlots : Option Int := none
  mutationSlots : Option Int := none
  hasValidShape : Bool := true
  deriving Repr, BEq, DecidableEq

structure PolicyPatch where
  schemaVersion : Option Int := none
  maxAttempts : Option Int := none
  maxFailStreak : Option Int := none
  maxConflictStreak : Option Int := none
  maxCpuMs : Option Int := none
  maxCostMicroUnits : Option Int := none
  maxReconcileAttempts : Option Int := none
  undoWindowTtlMs : Option Int := none
  autoPinTtlMs : Option Int := none
  defaultLeaseTtlMs : Option Int := none
  maxConcurrentPerScope : Option Int := none
  resourcePoolCapacity : Option ResourceUnitsPatch := none
  minImprovementMicroUnits : Option Int := none
  escalatePartialToC2 : Option Bool := none
  denyPartial : Option Bool := none
  escalateSoftPinToC2 : Option Bool := none
  enforceApprovalSignature : Option Bool := none
  enforceAutonomyLadder : Option Bool := none
  maxEventBytes : Option Int := none
  requiredWitnessStages : Option (List WitnessStage) := none
  hasValidShape : Bool := true
  deriving Repr, BEq, DecidableEq

structure WitnessStageRecord where
  verifyId : String
  stage : WitnessStage
  verdict : WitnessVerdictCode
  cpuMs : Nat
  nearMissPassed : Bool
  optimization : Option OptimizationVector := none
  deriving Repr, BEq, DecidableEq

structure PendingVerify where
  verifyId : String
  stage : WitnessStage
  attemptId : String
  epoch : Nat
  scopeHash : String
  inputSnapshotHash : String
  budgetCpuMs : Nat
  requireNearMiss : Bool
  deriving Repr, BEq, DecidableEq

structure AttemptState where
  attemptId : String
  taskId : String
  toolId : String
  clusterId : String
  executorId : String
  scopeId : String
  classId : String
  status : AttemptStatus
  openedAtEpoch : Nat
  openedScopeHash : String
  diffHash : Option String
  binding : Option Binding
  ops : List StateOp
  snapshot : Option InputSnapshot
  needsApproval : Bool
  approvalReason : Option String
  approval : Option ApprovalToken
  pendingVerify : Option PendingVerify
  stages : List WitnessStageRecord
  optimizationEnabled : Bool
  lastOptimization : Option OptimizationVector
  isRiskReducing : Bool
  deriving Repr, BEq, DecidableEq

structure CommittedBatchRecord where
  batchId : String
  attemptId : String
  taskId : String
  committedAtMs : Int
  committedAtSeq : Nat
  scopeId : String
  reversibility : Reversibility
  ops : List StateOp
  effectIds : List String
  undone : Bool
  deriving Repr, BEq, DecidableEq

structure EffectRecord where
  effectId : String
  batchId : String
  attemptId : String
  scopeId : String
  classId : String
  effectKey : String
  recipientId : String
  supportsCas : Bool
  actionPayload : String
  inversePayload : Option String
  binding : Binding
  approvalId : Option String
  approvalExpiresAtMs : Option Int
  status : EffectStatus
  reconcileCount : Nat
  orderIndex : Nat
  compensating : Bool
  originalEffectId : Option String
  deriving Repr, BEq, DecidableEq

structure ClusterRecord where
  toolId : String
  clusterId : String
  outcome : ClusterOutcome
  firstSeq : Nat
  deriving Repr, BEq, DecidableEq

structure ToolClusterStats where
  cleanCount : Nat
  violationCount : Nat
  deriving Repr, BEq, DecidableEq

structure ToolAutonomyStatus where
  toolId : String
  cleanClusterCount : Nat
  violationCount : Nat
  tier : AutonomyTier
  downgraded : Bool
  deriving Repr, BEq, DecidableEq

structure UndoFieldRef where
  objectId : String
  field : String
  deriving Repr, BEq, DecidableEq

structure UndoConflict where
  objectId : String
  field : String
  reason : UndoConflictReason
  detail : String
  deriving Repr, BEq, DecidableEq

structure UndoReport where
  batchId : String
  appliedFields : List UndoFieldRef
  skippedConflicts : List UndoConflict
  compensationMode : CompensationMode
  deriving Repr, BEq, DecidableEq

inductive Intent where
  | Verify
      (verifyId : String)
      (attemptId : String)
      (stage : WitnessStage)
      (budgetCpuMs : Nat)
      (requireNearMiss : Bool)
      (binding : Binding)
  | Deliver
      (effectId : String)
      (effectKey : String)
      (batchId : String)
      (scopeId : String)
      (classId : String)
      (recipientId : String)
      (supportsCas : Bool)
      (binding : Binding)
      (postCommitScopeHash : String)
      (approvalExpiresAtMs : Option Int)
      (payload : String)
  | Reconcile
      (effectId : String)
      (recipientId : String)
      (attemptNumber : Nat)
  | Compensate
      (compensationId : String)
      (effectKey : String)
      (originalEffectId : String)
      (recipientId : String)
      (supportsCas : Bool)
      (inversePayload : Option String)
  deriving Repr, BEq, DecidableEq

def Intent.isDeliver : Intent → Bool
  | .Deliver _ _ _ _ _ _ _ _ _ _ _ => true
  | _ => false

def Intent.sortKey : Intent → String
  | .Verify vid _ _ _ _ _ => "0:" ++ vid
  | .Deliver eid _ _ _ _ _ _ _ _ _ _ => "1:" ++ eid
  | .Reconcile eid _ _ => "2:" ++ eid
  | .Compensate cid _ _ _ _ _ => "3:" ++ cid

structure Decision where
  code : DecisionCode
  reason : String
  deriving Repr, BEq, DecidableEq

structure BudgetCounters where
  attempts : Nat
  failStreak : Nat
  conflictStreak : Nat
  cpuMs : Nat
  costMicroUnits : Nat
  deriving Repr, BEq, DecidableEq

structure KernelMetrics where
  redactedSecretsTotal : Nat
  rejectedCount : Nat
  orphanVerdicts : Nat
  deriving Repr, BEq, DecidableEq

inductive KernelEvent where
  | PolicyUpdated (policy : PolicyPatch) (scopeId : Option String := none)
  | HumanEdit
      (scopeId : String)
      (classId : String)
      (objectId : String)
      (field : String)
      (value : String)
      (parentObjectId : Option String := none)
      (autoPinTtlMs : Option Int := none)
  | SetPin (pin : PinPolicy)
  | RemovePin (pinId : String) (scopeId : String) (reason : String)
  | HumanHalt (scopeId : String) (reason : String)
  | HumanResume
      (scopeId : String)
      (extraAttempts : Option Nat := none)
      (extraCpuMs : Option Nat := none)
      (extraCostMicroUnits : Option Nat := none)
  | HumanReset (scopeId : String) (reason : String)
  | AcquireLease
      (leaseId : String)
      (scopeId : String)
      (classId : String)
      (attemptId : String)
      (ttlMs : Option Int := none)
      (units : ResourceUnits)
  | RenewLease (leaseId : String) (leaseEpoch : Nat) (ttlMs : Option Int := none)
  | ReleaseLease (leaseId : String) (leaseEpoch : Nat)
  | OpenAttempt
      (attemptId : String)
      (taskId : String)
      (toolId : String)
      (clusterId : String)
      (executorId : String)
      (scopeId : String)
      (classId : String)
      (expectedScopeHash : String)
      (isRiskReducing : Bool := false)
  | SubmitBatch
      (attemptId : String)
      (executorId : String)
      (leaseId : String)
      (leaseEpoch : Nat)
      (expectedScopeHash : String)
      (ops : List StateOp)
      (snapshot : InputSnapshot)
      (optimizationEnabled : Bool := false)
      (budgetCpuMs : Option Nat := none)
      (requireNearMiss : Option Bool := none)
      (costEstimateMicroUnits : Option Nat := none)
      (hasBlobRef : Bool := false)
  | WitnessVerdict
      (attemptId : String)
      (verifyId : String)
      (stage : WitnessStage)
      (epoch : Nat)
      (scopeHash : String)
      (inputSnapshotHash : String)
      (verdict : WitnessVerdictCode)
      (cpuMs : Nat)
      (nearMissPassed : Bool)
      (optimization : Option OptimizationVector := none)
  | GrantApproval (approval : ApprovalToken)
  | FinalizeBatch (attemptId : String) (approvalId : Option String := none)
  | CancelAttempt (attemptId : String) (reason : String)
  | EffectTransition
      (effectId : String)
      (outcome : EffectOutcome)
      (recoveredFromCrash : Bool := false)
      (reason : Option String := none)
  | OriginUndo (batchId : String) (scopeId : String) (reason : String) (policy : CompensationPolicy)
  | ExpireUndoWindow (scopeId : String)
  | RuntimeBudgetReported (scopeId : String) (cpuMs : Nat) (costMicroUnits : Nat)
  deriving Repr, BEq, DecidableEq

def KernelEvent.isHumanReset : KernelEvent → Bool
  | .HumanReset _ _ => true
  | _ => false

def KernelEvent.kindName : KernelEvent → String
  | .PolicyUpdated _ _ => "PolicyUpdated"
  | .HumanEdit _ _ _ _ _ _ _ => "HumanEdit"
  | .SetPin _ => "SetPin"
  | .RemovePin _ _ _ => "RemovePin"
  | .HumanHalt _ _ => "HumanHalt"
  | .HumanResume _ _ _ _ => "HumanResume"
  | .HumanReset _ _ => "HumanReset"
  | .AcquireLease _ _ _ _ _ _ => "AcquireLease"
  | .RenewLease _ _ _ => "RenewLease"
  | .ReleaseLease _ _ => "ReleaseLease"
  | .OpenAttempt _ _ _ _ _ _ _ _ _ => "OpenAttempt"
  | .SubmitBatch _ _ _ _ _ _ _ _ _ _ _ _ => "SubmitBatch"
  | .WitnessVerdict _ _ _ _ _ _ _ _ _ _ => "WitnessVerdict"
  | .GrantApproval _ => "GrantApproval"
  | .FinalizeBatch _ _ => "FinalizeBatch"
  | .CancelAttempt _ _ => "CancelAttempt"
  | .EffectTransition _ _ _ _ => "EffectTransition"
  | .OriginUndo _ _ _ _ => "OriginUndo"
  | .ExpireUndoWindow _ => "ExpireUndoWindow"
  | .RuntimeBudgetReported _ _ _ => "RuntimeBudgetReported"

structure LogEntry where
  schemaVersion : Nat
  hashAlg : String
  serverSeq : Nat
  opId : String
  payloadHash : String
  envelopeHash : String
  timestampMs : Int
  origin : Origin
  scopeId : String
  classId : String
  epoch : Nat
  scopeHash : String
  inputSnapshotHash : String
  diffHash : Option String
  kind : String
  applied : Bool
  decision : Decision
  prevEntryHash : String
  entryHash : String
  undoReport : Option UndoReport := none
  deriving Repr, BEq, DecidableEq

/-- The first use of an effect key of one recipient. -/
structure EffectKeyRecord where
  effectId : String
  payloadHash : String
  deriving Repr, BEq, DecidableEq

structure OpIndexRecord where
  opId : String
  payloadHash : String
  decision : Decision
  applied : Bool
  serverSeq : Nat
  undoReport : Option UndoReport := none
  deriving Repr, BEq, DecidableEq

structure KernelState where
  schemaVersion : Nat
  serverSeq : Nat
  epoch : Nat
  scopeEpochs : List (String × Nat)
  lastNowMs : Int
  taskStatus : TaskStatus
  haltReason : Option String
  pauseReason : Option String
  policy : PolicyConfig
  policyHash : String
  slots : List (SlotKey × StateSlotValue)
  pins : List PinPolicy
  leases : List Lease2D
  nextLeaseEpoch : Nat
  activeAttempts : List AttemptState
  recentArchivedAttempts : List AttemptState
  batches : List CommittedBatchRecord
  effects : List EffectRecord
  spentApprovals : List String
  budgets : BudgetCounters
  undoExpiredScopes : List String
  toolClusterStats : List (String × ToolClusterStats)
  clusters : List ClusterRecord
  recentOps : List OpIndexRecord
  lastEntryHash : String
  metrics : KernelMetrics
  deriving Repr, BEq, DecidableEq

structure EventEnvelope where
  opId : String
  nowMs : Int
  auth : AuthContext
  event : KernelEvent
  dp1RedactedCount : Nat := 0
  hasFloatInPayload : Bool := false
  hasValidEnvelopeShape : Bool := true
  deriving Repr, BEq, DecidableEq

structure StepResult where
  state : KernelState
  decision : Decision
  intents : List Intent
  logEntry : Option LogEntry
  idempotentReplay : Bool
  schemaRejected : Bool
  undoReport : Option UndoReport := none
  deriving Repr, BEq, DecidableEq

end CertalKernel
