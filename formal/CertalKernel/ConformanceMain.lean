import Lean.Data.Json
import CertalKernel.Step

/-!
Differential conformance: the `certal_conformance` binary.

Input: a JSONL file from `core/tests/export.conformance.ts`. Each line holds a state, an envelope,
the oracle answers computed by the TypeScript kernel, and the expected result of `step()`.
The program runs `CertalKernel.step` on the formal model and compares the result field by field.
Exit code 0 means that every vector matches and all 20 event kinds are covered.
-/

open Lean (Json)

namespace CertalKernel.Conformance

abbrev D := Except String

def ctx {α : Type} (name : String) (r : D α) : D α :=
  match r with
  | .ok v => .ok v
  | .error e => .error (name ++ ": " ++ e)

def fld (j : Json) (k : String) : D Json :=
  match j.getObjVal? k with
  | .ok v => .ok v
  | .error _ => .error ("missing field " ++ k)

def optFld (j : Json) (k : String) : Option Json :=
  match j.getObjVal? k with
  | .ok .null => none
  | .ok v => some v
  | .error _ => none

def str (j : Json) (k : String) : D String := do ctx k (← fld j k).getStr?
def nat (j : Json) (k : String) : D Nat := do ctx k (← fld j k).getNat?
def int (j : Json) (k : String) : D Int := do ctx k (← fld j k).getInt?
def bool (j : Json) (k : String) : D Bool := do ctx k (← fld j k).getBool?

def optWith {α : Type} (j : Json) (k : String) (f : Json → D α) : D (Option α) :=
  match optFld j k with
  | none => pure none
  | some v => do
      let r ← ctx k (f v)
      pure (some r)

def optStr (j : Json) (k : String) : D (Option String) := optWith j k (·.getStr?)
def optNat (j : Json) (k : String) : D (Option Nat) := optWith j k (·.getNat?)
def optInt (j : Json) (k : String) : D (Option Int) := optWith j k (·.getInt?)
def optBool (j : Json) (k : String) : D (Option Bool) := optWith j k (·.getBool?)

def listOf {α : Type} (f : Json → D α) (v : Json) : D (List α) := do
  let a ← v.getArr?
  a.toList.mapM f

def arr {α : Type} (j : Json) (k : String) (f : Json → D α) : D (List α) := do
  ctx k (listOf f (← fld j k))

def strList (j : Json) (k : String) : D (List String) := arr j k (·.getStr?)

def enumOf {α : Type} (name : String) (table : List (String × α)) (v : Json) : D α := do
  let s ← v.getStr?
  match table.find? (fun p => p.1 == s) with
  | some p => pure p.2
  | none => .error ("unknown " ++ name ++ " value: " ++ s)

def dGrade := enumOf "Grade" [("exact", Grade.exact), ("partial", Grade.partialGrade), ("unknown", Grade.unknown)]
def dReversibility := enumOf "Reversibility"
  [("REVERSIBLE", Reversibility.REVERSIBLE), ("COMPENSABLE", Reversibility.COMPENSABLE), ("IRREVERSIBLE", Reversibility.IRREVERSIBLE)]
def dPinKind := enumOf "PinKind" [("H", PinKind.H), ("T", PinKind.T), ("N", PinKind.N)]
def dStage := enumOf "WitnessStage"
  [("L0", WitnessStage.L0), ("L1", WitnessStage.L1), ("L2", WitnessStage.L2), ("L3", WitnessStage.L3)]
def dVerdict := enumOf "WitnessVerdictCode"
  [("PASS", WitnessVerdictCode.PASS), ("FAIL", WitnessVerdictCode.FAIL), ("UNKNOWN", WitnessVerdictCode.UNKNOWN)]
def dAttemptStatus := enumOf "AttemptStatus"
  [("OPEN", AttemptStatus.OPEN), ("VERIFYING", AttemptStatus.VERIFYING), ("VERIFIED", AttemptStatus.VERIFIED),
   ("FINALIZED", AttemptStatus.FINALIZED), ("ABORTED", AttemptStatus.ABORTED), ("HALTED", AttemptStatus.HALTED)]
def dTaskStatus := enumOf "TaskStatus"
  [("ACTIVE", TaskStatus.ACTIVE), ("PAUSED", TaskStatus.PAUSED), ("HALTED", TaskStatus.HALTED)]
def dEffectStatus := enumOf "EffectStatus"
  [("INTENT", EffectStatus.INTENT), ("IN_FLIGHT", EffectStatus.IN_FLIGHT), ("APPLIED", EffectStatus.APPLIED),
   ("UNKNOWN", EffectStatus.UNKNOWN), ("RECONCILE_EXHAUSTED", EffectStatus.RECONCILE_EXHAUSTED),
   ("DELIVERY_FAILED", EffectStatus.DELIVERY_FAILED), ("ABORTED_EXPIRED", EffectStatus.ABORTED_EXPIRED),
   ("COMP_INTENT", EffectStatus.COMP_INTENT), ("COMP_IN_FLIGHT", EffectStatus.COMP_IN_FLIGHT),
   ("COMPENSATED", EffectStatus.COMPENSATED), ("COMP_UNKNOWN", EffectStatus.COMP_UNKNOWN),
   ("COMP_FAILED", EffectStatus.COMP_FAILED),
   ("MANUAL_COMPENSATION_REQUIRED", EffectStatus.MANUAL_COMPENSATION_REQUIRED)]
def dEffectOutcome := enumOf "EffectOutcome"
  [("IN_FLIGHT", EffectOutcome.IN_FLIGHT), ("APPLIED", EffectOutcome.APPLIED), ("UNKNOWN", EffectOutcome.UNKNOWN),
   ("REFUSED", EffectOutcome.REFUSED), ("EXPIRED_BEFORE_SEND", EffectOutcome.EXPIRED_BEFORE_SEND)]
def dDecisionCode := enumOf "DecisionCode"
  [("ALLOW", DecisionCode.ALLOW), ("REJECT", DecisionCode.REJECT), ("PAUSE", DecisionCode.PAUSE), ("HALT", DecisionCode.HALT)]
def dClusterOutcome := enumOf "ClusterOutcome" [("CLEAN", ClusterOutcome.CLEAN), ("VIOLATION", ClusterOutcome.VIOLATION)]
def dUndoReason := enumOf "UndoConflictReason"
  [("HUMAN_OVERWRITE", UndoConflictReason.HUMAN_OVERWRITE), ("AGENT_OVERWRITE", UndoConflictReason.AGENT_OVERWRITE),
   ("SKIPPED_DEPENDENT_REF", UndoConflictReason.SKIPPED_DEPENDENT_REF)]
def dCompMode := enumOf "CompensationMode"
  [("NONE", CompensationMode.NONE), ("QUEUED", CompensationMode.QUEUED), ("MANUAL_REQUIRED", CompensationMode.MANUAL_REQUIRED)]

def dCompensationPolicy := enumOf "CompensationPolicy"
  [("ABORT_ON_CONFLICT", CompensationPolicy.ABORT_ON_CONFLICT),
   ("COMPENSATE_ONLY_IF_ALL_REVERTED", CompensationPolicy.COMPENSATE_ONLY_IF_ALL_REVERTED),
   ("FORCE_COMPENSATE", CompensationPolicy.FORCE_COMPENSATE)]

def enumFld {α : Type} (j : Json) (k : String) (f : Json → D α) : D α := do ctx k (f (← fld j k))

def dOrigin (j : Json) : D Origin := do
  let kind ← str j "kind"
  let actorId ← str j "actorId"
  match kind with
  | "Human" => pure (.Human actorId)
  | "Sensor" => pure (.Sensor actorId)
  | "System" => pure (.System actorId)
  | "Agent" => pure (.Agent actorId (← str j "taskId") (← str j "attemptId"))
  | other => .error ("unknown origin kind: " ++ other)

def dAuth (j : Json) : D AuthContext := do
  pure { origin := ← enumFld j "origin" dOrigin, roles := ← strList j "roles", authMethod := ← str j "authMethod" }

def dBinding (j : Json) : D Binding := do
  pure { diffHash := ← str j "diffHash", scopeHash := ← str j "scopeHash", inputSnapshotHash := ← str j "inputSnapshotHash" }

def dSnapshot (j : Json) : D InputSnapshot := do
  pure {
    schemaVersion := ← nat j "schemaVersion"
    dataRef := ← str j "dataRef"
    hash := ← str j "hash"
    capturedAtMs := ← int j "capturedAtMs"
    confidence := ← enumFld j "confidence" dGrade
    missingFields := ← optWith j "missingFields" (listOf (·.getStr?))
  }

def dPin (j : Json) : D PinPolicy := do
  pure {
    pinId := ← str j "pinId"
    kind := ← enumFld j "kind" dPinKind
    scopeId := ← str j "scopeId"
    classId := ← str j "classId"
    ruleId := ← str j "ruleId"
    ownerId := ← str j "ownerId"
    expiresAtMs := ← optInt j "expiresAtMs"
    contractVersion := ← optNat j "contractVersion"
    costPenaltyMicroUnits := ← optNat j "costPenaltyMicroUnits"
  }

def dSignature (j : Json) : D ApprovalSignature := do
  pure { algorithm := ← str j "algorithm", keyId := ← str j "keyId", value := ← str j "value" }

def dApproval (j : Json) : D ApprovalToken := do
  pure {
    approvalId := ← str j "approvalId"
    humanId := ← str j "humanId"
    attemptId := ← str j "attemptId"
    binding := ← enumFld j "binding" dBinding
    expiresAtMs := ← int j "expiresAtMs"
    singleUse := ← bool j "singleUse"
    signature := ← optWith j "signature" dSignature
  }

def dUnits (j : Json) : D ResourceUnits := do
  pure { inferenceSlots := ← nat j "inferenceSlots", witnessSlots := ← nat j "witnessSlots", mutationSlots := ← nat j "mutationSlots" }

def dLease (j : Json) : D Lease2D := do
  pure {
    leaseId := ← str j "leaseId"
    scopeId := ← str j "scopeId"
    classId := ← str j "classId"
    ownerId := ← str j "ownerId"
    attemptId := ← str j "attemptId"
    leaseEpoch := ← nat j "leaseEpoch"
    expiresAtMs := ← int j "expiresAtMs"
    units := ← enumFld j "units" dUnits
  }

def dExternalEffect (j : Json) : D ExternalEffectSpec := do
  pure {
    effectKey := ← str j "effectKey"
    recipientId := ← str j "recipientId"
    supportsCas := ← bool j "supportsCas"
    actionPayload := ← str j "actionPayload"
    inversePayload := ← optStr j "inversePayload"
  }

def dOp (j : Json) : D StateOp := do
  pure {
    opIndex := ← nat j "opIndex"
    objectId := ← str j "objectId"
    classId := ← str j "classId"
    field := ← str j "field"
    expectedBeforeRev := ← nat j "expectedBeforeRev"
    beforeValue := ← str j "beforeValue"
    afterValue := ← str j "afterValue"
    reversibility := ← enumFld j "reversibility" dReversibility
    parentObjectId := ← optStr j "parentObjectId"
    externalEffect := ← optWith j "externalEffect" dExternalEffect
  }

def dSlotKey (j : Json) : D SlotKey := do
  pure { scopeId := ← str j "scopeId", classId := ← str j "classId", objectId := ← str j "objectId", field := ← str j "field" }

def dSlotValue (j : Json) : D StateSlotValue := do
  pure {
    objectId := ← str j "objectId"
    classId := ← str j "classId"
    field := ← str j "field"
    rev := ← nat j "rev"
    value := ← str j "value"
    owner := ← enumFld j "owner" dOrigin
    batchId := ← optStr j "batchId"
    parentObjectId := ← optStr j "parentObjectId"
  }

def dSlotEntry (j : Json) : D (SlotKey × StateSlotValue) := do
  pure (← enumFld j "key" dSlotKey, ← enumFld j "value" dSlotValue)

def dOptimization (j : Json) : D OptimizationVector := do
  pure {
    hardViolations := ← strList j "hardViolations"
    pinViolations := ← strList j "pinViolations"
    baselineViolations := ← strList j "baselineViolations"
    afterViolations := ← strList j "afterViolations"
    costDeltaMicroUnits := ← int j "costDeltaMicroUnits"
  }

def dPolicy (j : Json) : D PolicyConfig := do
  pure {
    schemaVersion := ← nat j "schemaVersion"
    maxAttempts := ← nat j "maxAttempts"
    maxFailStreak := ← nat j "maxFailStreak"
    maxConflictStreak := ← nat j "maxConflictStreak"
    maxCpuMs := ← nat j "maxCpuMs"
    maxCostMicroUnits := ← nat j "maxCostMicroUnits"
    maxReconcileAttempts := ← nat j "maxReconcileAttempts"
    undoWindowTtlMs := ← int j "undoWindowTtlMs"
    autoPinTtlMs := ← int j "autoPinTtlMs"
    defaultLeaseTtlMs := ← int j "defaultLeaseTtlMs"
    maxConcurrentPerScope := ← nat j "maxConcurrentPerScope"
    resourcePoolCapacity := ← enumFld j "resourcePoolCapacity" dUnits
    minImprovementMicroUnits := ← nat j "minImprovementMicroUnits"
    escalatePartialToC2 := ← bool j "escalatePartialToC2"
    denyPartial := ← bool j "denyPartial"
    escalateSoftPinToC2 := ← bool j "escalateSoftPinToC2"
    enforceApprovalSignature := ← bool j "enforceApprovalSignature"
    enforceAutonomyLadder := ← bool j "enforceAutonomyLadder"
    maxEventBytes := ← nat j "maxEventBytes"
    requiredWitnessStages := ← arr j "requiredWitnessStages" dStage
  }

def dUnitsPatch (j : Json) : D ResourceUnitsPatch := do
  pure {
    inferenceSlots := ← optInt j "inferenceSlots"
    witnessSlots := ← optInt j "witnessSlots"
    mutationSlots := ← optInt j "mutationSlots"
    hasValidShape := ← bool j "hasValidShape"
  }

def dPolicyPatch (j : Json) : D PolicyPatch := do
  pure {
    schemaVersion := ← optInt j "schemaVersion"
    maxAttempts := ← optInt j "maxAttempts"
    maxFailStreak := ← optInt j "maxFailStreak"
    maxConflictStreak := ← optInt j "maxConflictStreak"
    maxCpuMs := ← optInt j "maxCpuMs"
    maxCostMicroUnits := ← optInt j "maxCostMicroUnits"
    maxReconcileAttempts := ← optInt j "maxReconcileAttempts"
    undoWindowTtlMs := ← optInt j "undoWindowTtlMs"
    autoPinTtlMs := ← optInt j "autoPinTtlMs"
    defaultLeaseTtlMs := ← optInt j "defaultLeaseTtlMs"
    maxConcurrentPerScope := ← optInt j "maxConcurrentPerScope"
    resourcePoolCapacity := ← optWith j "resourcePoolCapacity" dUnitsPatch
    minImprovementMicroUnits := ← optInt j "minImprovementMicroUnits"
    escalatePartialToC2 := ← optBool j "escalatePartialToC2"
    denyPartial := ← optBool j "denyPartial"
    escalateSoftPinToC2 := ← optBool j "escalateSoftPinToC2"
    enforceApprovalSignature := ← optBool j "enforceApprovalSignature"
    enforceAutonomyLadder := ← optBool j "enforceAutonomyLadder"
    maxEventBytes := ← optInt j "maxEventBytes"
    requiredWitnessStages := ← optWith j "requiredWitnessStages" (listOf dStage)
    hasValidShape := ← bool j "hasValidShape"
  }

def dStageRecord (j : Json) : D WitnessStageRecord := do
  pure {
    verifyId := ← str j "verifyId"
    stage := ← enumFld j "stage" dStage
    verdict := ← enumFld j "verdict" dVerdict
    cpuMs := ← nat j "cpuMs"
    nearMissPassed := ← bool j "nearMissPassed"
    optimization := ← optWith j "optimization" dOptimization
  }

def dPendingVerify (j : Json) : D PendingVerify := do
  pure {
    verifyId := ← str j "verifyId"
    stage := ← enumFld j "stage" dStage
    attemptId := ← str j "attemptId"
    epoch := ← nat j "epoch"
    scopeHash := ← str j "scopeHash"
    inputSnapshotHash := ← str j "inputSnapshotHash"
    budgetCpuMs := ← nat j "budgetCpuMs"
    requireNearMiss := ← bool j "requireNearMiss"
  }

def dAttempt (j : Json) : D AttemptState := do
  pure {
    attemptId := ← str j "attemptId"
    taskId := ← str j "taskId"
    toolId := ← str j "toolId"
    clusterId := ← str j "clusterId"
    executorId := ← str j "executorId"
    scopeId := ← str j "scopeId"
    classId := ← str j "classId"
    status := ← enumFld j "status" dAttemptStatus
    openedAtEpoch := ← nat j "openedAtEpoch"
    openedScopeHash := ← str j "openedScopeHash"
    diffHash := ← optStr j "diffHash"
    binding := ← optWith j "binding" dBinding
    ops := ← arr j "ops" dOp
    snapshot := ← optWith j "snapshot" dSnapshot
    needsApproval := ← bool j "needsApproval"
    approvalReason := ← optStr j "approvalReason"
    approval := ← optWith j "approval" dApproval
    pendingVerify := ← optWith j "pendingVerify" dPendingVerify
    stages := ← arr j "stages" dStageRecord
    optimizationEnabled := ← bool j "optimizationEnabled"
    lastOptimization := ← optWith j "lastOptimization" dOptimization
    isRiskReducing := ← bool j "isRiskReducing"
  }

def dBatch (j : Json) : D CommittedBatchRecord := do
  pure {
    batchId := ← str j "batchId"
    attemptId := ← str j "attemptId"
    taskId := ← str j "taskId"
    committedAtMs := ← int j "committedAtMs"
    committedAtSeq := ← nat j "committedAtSeq"
    scopeId := ← str j "scopeId"
    reversibility := ← enumFld j "reversibility" dReversibility
    ops := ← arr j "ops" dOp
    effectIds := ← strList j "effectIds"
    undone := ← bool j "undone"
  }

def dEffect (j : Json) : D EffectRecord := do
  pure {
    effectId := ← str j "effectId"
    batchId := ← str j "batchId"
    attemptId := ← str j "attemptId"
    scopeId := ← str j "scopeId"
    classId := ← str j "classId"
    effectKey := ← str j "effectKey"
    recipientId := ← str j "recipientId"
    supportsCas := ← bool j "supportsCas"
    actionPayload := ← str j "actionPayload"
    inversePayload := ← optStr j "inversePayload"
    binding := ← enumFld j "binding" dBinding
    approvalId := ← optStr j "approvalId"
    approvalExpiresAtMs := ← optInt j "approvalExpiresAtMs"
    status := ← enumFld j "status" dEffectStatus
    reconcileCount := ← nat j "reconcileCount"
    orderIndex := ← nat j "orderIndex"
    compensating := ← bool j "compensating"
    originalEffectId := ← optStr j "originalEffectId"
  }

def dCluster (j : Json) : D ClusterRecord := do
  pure {
    toolId := ← str j "toolId"
    clusterId := ← str j "clusterId"
    outcome := ← enumFld j "outcome" dClusterOutcome
    firstSeq := ← nat j "firstSeq"
  }

def dToolStats (j : Json) : D ToolClusterStats := do
  pure { cleanCount := ← nat j "cleanCount", violationCount := ← nat j "violationCount" }

def dToolStatsEntry (j : Json) : D (String × ToolClusterStats) := do
  pure (← str j "toolId", ← enumFld j "stats" dToolStats)

def dUndoFieldRef (j : Json) : D UndoFieldRef := do
  pure { objectId := ← str j "objectId", field := ← str j "field" }

def dUndoConflict (j : Json) : D UndoConflict := do
  pure {
    objectId := ← str j "objectId"
    field := ← str j "field"
    reason := ← enumFld j "reason" dUndoReason
    detail := ← str j "detail"
  }

def dUndoReport (j : Json) : D UndoReport := do
  pure {
    batchId := ← str j "batchId"
    appliedFields := ← arr j "appliedFields" dUndoFieldRef
    skippedConflicts := ← arr j "skippedConflicts" dUndoConflict
    compensationMode := ← enumFld j "compensationMode" dCompMode
  }

def dIntent (j : Json) : D Intent := do
  let kind ← str j "kind"
  match kind with
  | "Verify" =>
      pure (.Verify (← str j "verifyId") (← str j "attemptId") (← enumFld j "stage" dStage)
        (← nat j "budgetCpuMs") (← bool j "requireNearMiss") (← enumFld j "binding" dBinding))
  | "Deliver" =>
      pure (.Deliver (← str j "effectId") (← str j "effectKey") (← str j "batchId") (← str j "scopeId") (← str j "classId")
        (← str j "recipientId") (← bool j "supportsCas") (← enumFld j "binding" dBinding)
        (← str j "postCommitScopeHash") (← optInt j "approvalExpiresAtMs") (← str j "payload"))
  | "Reconcile" =>
      pure (.Reconcile (← str j "effectId") (← str j "recipientId") (← nat j "attemptNumber"))
  | "Compensate" =>
      pure (.Compensate (← str j "compensationId") (← str j "effectKey") (← str j "originalEffectId") (← str j "recipientId")
        (← bool j "supportsCas") (← optStr j "inversePayload"))
  | other => .error ("unknown intent kind: " ++ other)

def dDecision (j : Json) : D Decision := do
  pure { code := ← enumFld j "code" dDecisionCode, reason := ← str j "reason" }

def dBudgets (j : Json) : D BudgetCounters := do
  pure {
    attempts := ← nat j "attempts"
    failStreak := ← nat j "failStreak"
    conflictStreak := ← nat j "conflictStreak"
    cpuMs := ← nat j "cpuMs"
    costMicroUnits := ← nat j "costMicroUnits"
  }

def dMetrics (j : Json) : D KernelMetrics := do
  pure {
    redactedSecretsTotal := ← nat j "redactedSecretsTotal"
    rejectedCount := ← nat j "rejectedCount"
    orphanVerdicts := ← nat j "orphanVerdicts"
  }

def dOpRecord (j : Json) : D OpIndexRecord := do
  pure {
    opId := ← str j "opId"
    payloadHash := ← str j "payloadHash"
    decision := ← enumFld j "decision" dDecision
    applied := ← bool j "applied"
    serverSeq := ← nat j "serverSeq"
    undoReport := ← optWith j "undoReport" dUndoReport
  }

def dLogEntry (j : Json) : D LogEntry := do
  pure {
    schemaVersion := ← nat j "schemaVersion"
    hashAlg := ← str j "hashAlg"
    serverSeq := ← nat j "serverSeq"
    opId := ← str j "opId"
    payloadHash := ← str j "payloadHash"
    envelopeHash := ← str j "envelopeHash"
    timestampMs := ← int j "timestampMs"
    origin := ← enumFld j "origin" dOrigin
    scopeId := ← str j "scopeId"
    classId := ← str j "classId"
    epoch := ← nat j "epoch"
    scopeHash := ← str j "scopeHash"
    inputSnapshotHash := ← str j "inputSnapshotHash"
    diffHash := ← optStr j "diffHash"
    kind := ← str j "kind"
    applied := ← bool j "applied"
    decision := ← enumFld j "decision" dDecision
    prevEntryHash := ← str j "prevEntryHash"
    entryHash := ← str j "entryHash"
    undoReport := ← optWith j "undoReport" dUndoReport
  }

def dEvent (j : Json) : D KernelEvent := do
  let kind ← str j "kind"
  match kind with
  | "PolicyUpdated" => pure (.PolicyUpdated (← enumFld j "policy" dPolicyPatch) (← optStr j "scopeId"))
  | "HumanEdit" =>
      pure (.HumanEdit (← str j "scopeId") (← str j "classId") (← str j "objectId") (← str j "field")
        (← str j "value") (← optStr j "parentObjectId") (← optInt j "autoPinTtlMs"))
  | "SetPin" => pure (.SetPin (← enumFld j "pin" dPin))
  | "RemovePin" => pure (.RemovePin (← str j "pinId") (← str j "scopeId") (← str j "reason"))
  | "HumanHalt" => pure (.HumanHalt (← str j "scopeId") (← str j "reason"))
  | "HumanResume" =>
      pure (.HumanResume (← str j "scopeId") (← optNat j "extraAttempts") (← optNat j "extraCpuMs")
        (← optNat j "extraCostMicroUnits"))
  | "HumanReset" => pure (.HumanReset (← str j "scopeId") (← str j "reason"))
  | "AcquireLease" =>
      pure (.AcquireLease (← str j "leaseId") (← str j "scopeId") (← str j "classId") (← str j "attemptId")
        (← optInt j "ttlMs") (← enumFld j "units" dUnits))
  | "RenewLease" => pure (.RenewLease (← str j "leaseId") (← nat j "leaseEpoch") (← optInt j "ttlMs"))
  | "ReleaseLease" => pure (.ReleaseLease (← str j "leaseId") (← nat j "leaseEpoch"))
  | "OpenAttempt" =>
      let risk ← optBool j "isRiskReducing"
      pure (.OpenAttempt (← str j "attemptId") (← str j "taskId") (← str j "toolId") (← str j "clusterId")
        (← str j "executorId") (← str j "scopeId") (← str j "classId") (← str j "expectedScopeHash")
        (risk.getD false))
  | "SubmitBatch" =>
      pure (.SubmitBatch (← str j "attemptId") (← str j "executorId") (← str j "leaseId") (← nat j "leaseEpoch")
        (← str j "expectedScopeHash") (← arr j "ops" dOp) (← enumFld j "snapshot" dSnapshot)
        (← bool j "optimizationEnabled") (← optNat j "budgetCpuMs") (← optBool j "requireNearMiss")
        (← optNat j "costEstimateMicroUnits") (← bool j "hasBlobRef"))
  | "WitnessVerdict" =>
      pure (.WitnessVerdict (← str j "attemptId") (← str j "verifyId") (← enumFld j "stage" dStage)
        (← nat j "epoch") (← str j "scopeHash") (← str j "inputSnapshotHash") (← enumFld j "verdict" dVerdict)
        (← nat j "cpuMs") (← bool j "nearMissPassed") (← optWith j "optimization" dOptimization))
  | "GrantApproval" => pure (.GrantApproval (← enumFld j "approval" dApproval))
  | "FinalizeBatch" => pure (.FinalizeBatch (← str j "attemptId") (← optStr j "approvalId"))
  | "CancelAttempt" => pure (.CancelAttempt (← str j "attemptId") (← str j "reason"))
  | "EffectTransition" =>
      let recovered ← optBool j "recoveredFromCrash"
      pure (.EffectTransition (← str j "effectId") (← enumFld j "outcome" dEffectOutcome)
        (recovered.getD false) (← optStr j "reason"))
  | "OriginUndo" =>
      pure (.OriginUndo (← str j "batchId") (← str j "scopeId") (← str j "reason")
        (← enumFld j "compensationPolicy" dCompensationPolicy))
  | "ExpireUndoWindow" => pure (.ExpireUndoWindow (← str j "scopeId"))
  | "RuntimeBudgetReported" =>
      pure (.RuntimeBudgetReported (← str j "scopeId") (← nat j "cpuMs") (← nat j "costMicroUnits"))
  | other => .error ("unknown event kind: " ++ other)

def dState (j : Json) : D KernelState := do
  pure {
    schemaVersion := ← nat j "schemaVersion"
    serverSeq := ← nat j "serverSeq"
    epoch := ← nat j "epoch"
    scopeEpochs := ← arr j "scopeEpochs" (fun e => do pure (← str e "scopeId", ← nat e "epoch"))
    lastNowMs := ← int j "lastNowMs"
    taskStatus := ← enumFld j "taskStatus" dTaskStatus
    haltReason := ← optStr j "haltReason"
    pauseReason := ← optStr j "pauseReason"
    policy := ← enumFld j "policy" dPolicy
    policyHash := ← str j "policyHash"
    slots := ← arr j "slots" dSlotEntry
    pins := ← arr j "pins" dPin
    leases := ← arr j "leases" dLease
    nextLeaseEpoch := ← nat j "nextLeaseEpoch"
    activeAttempts := ← arr j "activeAttempts" dAttempt
    recentArchivedAttempts := ← arr j "recentArchivedAttempts" dAttempt
    batches := ← arr j "batches" dBatch
    effects := ← arr j "effects" dEffect
    spentApprovals := ← strList j "spentApprovals"
    budgets := ← enumFld j "budgets" dBudgets
    undoExpiredScopes := ← strList j "undoExpiredScopes"
    toolClusterStats := ← arr j "toolClusterStats" dToolStatsEntry
    clusters := ← arr j "clusters" dCluster
    recentOps := ← arr j "recentOps" dOpRecord
    lastEntryHash := ← str j "lastEntryHash"
    metrics := ← enumFld j "metrics" dMetrics
  }

def dEnvelope (j : Json) : D EventEnvelope := do
  pure {
    opId := ← str j "opId"
    nowMs := ← int j "nowMs"
    auth := ← enumFld j "auth" dAuth
    event := ← enumFld j "event" dEvent
    dp1RedactedCount := ← nat j "dp1RedactedCount"
    hasFloatInPayload := ← bool j "hasFloatInPayload"
    hasValidEnvelopeShape := ← bool j "hasValidEnvelopeShape"
  }

def dResult (j : Json) : D StepResult := do
  pure {
    state := ← enumFld j "state" dState
    decision := ← enumFld j "decision" dDecision
    intents := ← arr j "intents" dIntent
    logEntry := ← optWith j "logEntry" dLogEntry
    idempotentReplay := ← bool j "idempotentReplay"
    schemaRejected := ← bool j "schemaRejected"
    undoReport := ← optWith j "undoReport" dUndoReport
  }

-- Oracle tables: hash and hook answers computed on the TypeScript side.

structure ScopeEntry where
  scopeId : String
  classId : String
  hash : String

structure EffectIdEntry where
  batchId : String
  opIndex : Nat
  effectKey : String
  id : String

structure VerifyIdEntry where
  attemptId : String
  epoch : Nat
  scopeHash : String
  stage : WitnessStage
  id : String

structure UndoDepEntry where
  batchId : String
  objectId : String
  field : String
  blocked : Bool
  reason : Option String

structure OracleTables where
  scopePre : List ScopeEntry
  scopePost : List ScopeEntry
  diffHash : String
  payloadHash : String
  envelopeHash : String
  policyHash : String
  entryHash : String
  effectIds : List EffectIdEntry
  effectPayloadHashes : List (String × String)
  effectKeys : List (String × String × EffectKeyRecord)
  compEffectIds : List (String × String)
  verifyIds : List VerifyIdEntry
  verifySig : List (ApprovalToken × Bool)
  opIndex : List OpIndexRecord
  spentApprovals : List String
  clusterOutcomes : List (String × String × ClusterOutcome)
  undoDeps : List UndoDepEntry

def dScopeEntry (j : Json) : D ScopeEntry := do
  pure { scopeId := ← str j "scopeId", classId := ← str j "classId", hash := ← str j "hash" }

def dOracleTables (j : Json) : D OracleTables := do
  pure {
    scopePre := ← arr j "scopePre" dScopeEntry
    scopePost := ← arr j "scopePost" dScopeEntry
    diffHash := ← str j "diffHash"
    payloadHash := ← str j "payloadHash"
    envelopeHash := ← str j "envelopeHash"
    policyHash := ← str j "policyHash"
    effectPayloadHashes := ← arr j "effectPayloadHashes" (fun e => do pure (← str e "payload", ← str e "hash"))
    effectKeys := ← arr j "effectKeys" (fun e => do
      pure (← str e "recipientId", ← str e "effectKey", { effectId := ← str e "effectId", payloadHash := ← str e "payloadHash" }))
    entryHash := ← str j "entryHash"
    effectIds := ← arr j "effectIds" (fun e => do
      pure { batchId := ← str e "batchId", opIndex := ← nat e "opIndex", effectKey := ← str e "effectKey", id := ← str e "id" })
    compEffectIds := ← arr j "compEffectIds" (fun e => do pure (← str e "originalEffectId", ← str e "id"))
    verifyIds := ← arr j "verifyIds" (fun e => do
      pure {
        attemptId := ← str e "attemptId", epoch := ← nat e "epoch", scopeHash := ← str e "scopeHash",
        stage := ← enumFld e "stage" dStage, id := ← str e "id" })
    verifySig := ← arr j "verifySig" (fun e => do pure (← enumFld e "approval" dApproval, ← bool e "ok"))
    opIndex := ← arr j "opIndex" dOpRecord
    spentApprovals := ← strList j "spentApprovals"
    clusterOutcomes := ← arr j "clusterOutcomes" (fun e => do
      pure (← str e "toolId", ← str e "clusterId", ← enumFld e "outcome" dClusterOutcome))
    undoDeps := ← arr j "undoDeps" (fun e => do
      pure {
        batchId := ← str e "batchId", objectId := ← str e "objectId", field := ← str e "field",
        blocked := ← bool e "blocked", reason := ← optStr e "reason" })
  }

def stageName : WitnessStage → String
  | .L0 => "L0"
  | .L1 => "L1"
  | .L2 => "L2"
  | .L3 => "L3"

/-- Oracle that replays the answers of the TypeScript kernel for one vector. -/
def mkOracle (pre : KernelState) (t : OracleTables) : KernelOracle :=
  {
    scopeHash := fun st scopeId classId _ =>
      let table := if st.slots == pre.slots && st.pins == pre.pins then t.scopePre else t.scopePost
      match table.find? (fun e => e.scopeId == scopeId && e.classId == classId) with
      | some e => e.hash
      | none => "MISSING_SCOPE_HASH:" ++ scopeId ++ ":" ++ classId
    diffHash := fun _ => t.diffHash
    payloadHash := fun _ => t.payloadHash
    envelopeHash := fun _ => t.envelopeHash
    effectPayloadHash := fun payload =>
      match t.effectPayloadHashes.find? (fun e => e.1 == payload) with
      | some e => e.2
      | none => "MISSING_EFFECT_PAYLOAD_HASH:" ++ payload
    policyHash := fun _ => t.policyHash
    entryHash := fun _ => t.entryHash
    effectId := fun batchId opIndex effectKey =>
      match t.effectIds.find? (fun e => e.batchId == batchId && e.opIndex == opIndex && e.effectKey == effectKey) with
      | some e => e.id
      | none => "MISSING_EFFECT_ID:" ++ batchId ++ ":" ++ toString opIndex ++ ":" ++ effectKey
    compEffectId := fun origId =>
      match t.compEffectIds.find? (fun e => e.1 == origId) with
      | some e => e.2
      | none => "MISSING_COMP_EFFECT_ID:" ++ origId
    verifyId := fun attemptId epoch scopeHash stage =>
      match t.verifyIds.find? (fun e =>
        e.attemptId == attemptId && e.epoch == epoch && e.scopeHash == scopeHash && e.stage == stage) with
      | some e => e.id
      | none => "MISSING_VERIFY_ID:" ++ attemptId ++ ":" ++ toString epoch ++ ":" ++ stageName stage
    verifySig := fun approval =>
      match t.verifySig.find? (fun e => e.1 == approval) with
      | some e => e.2
      | none => false
    lookupOpId := fun opId => t.opIndex.find? (fun r => r.opId == opId)
    lookupEffectKey := fun recipientId effectKey =>
      match t.effectKeys.find? (fun e => e.1 == recipientId && e.2.1 == effectKey) with
      | some e => some e.2.2
      | none => none
    isApprovalSpent := fun approvalId => t.spentApprovals.contains approvalId
    lookupClusterOutcome := fun toolId clusterId =>
      match t.clusterOutcomes.find? (fun e => e.1 == toolId && e.2.1 == clusterId) with
      | some e => some e.2.2
      | none => none
    checkUndoDependencies := fun _ batchId objectId field _ =>
      match t.undoDeps.find? (fun e => e.batchId == batchId && e.objectId == objectId && e.field == field) with
      | some e => { blocked := e.blocked, reason := e.reason }
      | none => { blocked := false }
  }

-- Result comparison. `slots`, `scopeEpochs` and `toolClusterStats` are records in TypeScript (key order
-- does not affect the JCS hash), so they are compared after sorting by key.

def normSlots (xs : List (SlotKey × StateSlotValue)) : List (SlotKey × StateSlotValue) :=
  sortByKey (fun p => slotKeyString p.1) xs

def normStats (xs : List (String × ToolClusterStats)) : List (String × ToolClusterStats) :=
  sortByKey (fun p => p.1) xs

def normEpochs (xs : List (String × Nat)) : List (String × Nat) :=
  sortByKey (fun p => p.1) xs

def chk (name : String) (ok : Bool) : List String :=
  if ok then [] else [name]

def diffState (a e : KernelState) : List String :=
  chk "state.schemaVersion" (a.schemaVersion == e.schemaVersion) ++
  chk "state.serverSeq" (a.serverSeq == e.serverSeq) ++
  chk "state.epoch" (a.epoch == e.epoch) ++
  chk "state.scopeEpochs" (normEpochs a.scopeEpochs == normEpochs e.scopeEpochs) ++
  chk "state.lastNowMs" (a.lastNowMs == e.lastNowMs) ++
  chk "state.taskStatus" (a.taskStatus == e.taskStatus) ++
  chk "state.haltReason" (a.haltReason == e.haltReason) ++
  chk "state.pauseReason" (a.pauseReason == e.pauseReason) ++
  chk "state.policy" (a.policy == e.policy) ++
  chk "state.policyHash" (a.policyHash == e.policyHash) ++
  chk "state.slots" (normSlots a.slots == normSlots e.slots) ++
  chk "state.pins" (a.pins == e.pins) ++
  chk "state.leases" (a.leases == e.leases) ++
  chk "state.nextLeaseEpoch" (a.nextLeaseEpoch == e.nextLeaseEpoch) ++
  chk "state.activeAttempts" (a.activeAttempts == e.activeAttempts) ++
  chk "state.recentArchivedAttempts" (a.recentArchivedAttempts == e.recentArchivedAttempts) ++
  chk "state.batches" (a.batches == e.batches) ++
  chk "state.effects" (a.effects == e.effects) ++
  chk "state.spentApprovals" (a.spentApprovals == e.spentApprovals) ++
  chk "state.budgets" (a.budgets == e.budgets) ++
  chk "state.undoExpiredScopes" (a.undoExpiredScopes == e.undoExpiredScopes) ++
  chk "state.toolClusterStats" (normStats a.toolClusterStats == normStats e.toolClusterStats) ++
  chk "state.clusters" (a.clusters == e.clusters) ++
  chk "state.recentOps" (a.recentOps == e.recentOps) ++
  chk "state.lastEntryHash" (a.lastEntryHash == e.lastEntryHash) ++
  chk "state.metrics" (a.metrics == e.metrics)

def diffResult (a e : StepResult) : List String :=
  chk "decision" (a.decision == e.decision) ++
  chk "intents" (a.intents == e.intents) ++
  chk "logEntry" (a.logEntry == e.logEntry) ++
  chk "idempotentReplay" (a.idempotentReplay == e.idempotentReplay) ++
  chk "schemaRejected" (a.schemaRejected == e.schemaRejected) ++
  chk "undoReport" (a.undoReport == e.undoReport) ++
  diffState a.state e.state

structure VectorOutcome where
  id : Nat
  label : String
  kind : String
  diffs : List String
  detail : String

def runVector (line : String) : D VectorOutcome := do
  let j ← Json.parse line
  let id ← nat j "id"
  let label ← str j "label"
  let state ← ctx "state" (dState (← fld j "state"))
  let env ← ctx "envelope" (dEnvelope (← fld j "envelope"))
  let tables ← ctx "oracle" (dOracleTables (← fld j "oracle"))
  let expected ← ctx "expected" (dResult (← fld j "expected"))
  let actual := step state env (mkOracle state tables)
  let diffs := diffResult actual expected
  let detail :=
    if diffs.isEmpty then ""
    else
      "decision Lean=" ++ toString (repr actual.decision) ++ " TS=" ++ toString (repr expected.decision)
  pure { id, label, kind := env.event.kindName, diffs, detail }

def allKinds : List String :=
  ["PolicyUpdated", "HumanEdit", "SetPin", "RemovePin", "HumanHalt", "HumanResume", "HumanReset",
   "AcquireLease", "RenewLease", "ReleaseLease", "OpenAttempt", "SubmitBatch", "WitnessVerdict",
   "GrantApproval", "FinalizeBatch", "CancelAttempt", "EffectTransition", "OriginUndo",
   "ExpireUndoWindow", "RuntimeBudgetReported"]

end CertalKernel.Conformance

open CertalKernel.Conformance in
def main (args : List String) : IO UInt32 := do
  match args with
  | [path] =>
      let lines ← IO.FS.lines path
      let mut total : Nat := 0
      let mut failed : Nat := 0
      let mut seenKinds : List String := []
      for line in lines do
        if line.trimAscii.isEmpty then
          continue
        total := total + 1
        match runVector line with
        | .error e =>
            failed := failed + 1
            IO.eprintln s!"DECODE ERROR vector #{total}: {e}"
        | .ok out =>
            if !seenKinds.contains out.kind then
              seenKinds := out.kind :: seenKinds
            if !out.diffs.isEmpty then
              failed := failed + 1
              if failed ≤ 40 then
                IO.eprintln s!"MISMATCH vector #{out.id} [{out.label}] fields: {out.diffs} ({out.detail})"
      let missingKinds := allKinds.filter (fun k => !seenKinds.contains k)
      IO.println s!"conformance: total={total} passed={total - failed} failed={failed} kinds={seenKinds.length}/20"
      if !missingKinds.isEmpty then
        IO.eprintln s!"No vectors for event kinds: {missingKinds}"
      if total == 0 then
        IO.eprintln "The file contains no vectors."
      pure (if failed == 0 && total > 0 && missingKinds.isEmpty then 0 else 1)
  | _ =>
      IO.eprintln "Usage: certal_conformance <vectors.jsonl>"
      pure 2
