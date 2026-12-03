import CertalKernel.Types
import CertalKernel.Oracle
import CertalKernel.Common
import CertalKernel.Validation
import CertalKernel.Leases
import CertalKernel.Witness
import CertalKernel.Effects
import CertalKernel.Undo

namespace CertalKernel

def applyPolicyPatch (base : PolicyConfig) (patch : PolicyPatch) : PolicyConfig :=
  {
    schemaVersion := match patch.schemaVersion with | some v => v.toNat | none => base.schemaVersion
    maxAttempts := match patch.maxAttempts with | some v => v.toNat | none => base.maxAttempts
    maxFailStreak := match patch.maxFailStreak with | some v => v.toNat | none => base.maxFailStreak
    maxConflictStreak := match patch.maxConflictStreak with | some v => v.toNat | none => base.maxConflictStreak
    maxCpuMs := match patch.maxCpuMs with | some v => v.toNat | none => base.maxCpuMs
    maxCostMicroUnits := match patch.maxCostMicroUnits with | some v => v.toNat | none => base.maxCostMicroUnits
    maxReconcileAttempts := match patch.maxReconcileAttempts with | some v => v.toNat | none => base.maxReconcileAttempts
    undoWindowTtlMs := match patch.undoWindowTtlMs with | some v => v | none => base.undoWindowTtlMs
    autoPinTtlMs := match patch.autoPinTtlMs with | some v => v | none => base.autoPinTtlMs
    defaultLeaseTtlMs := match patch.defaultLeaseTtlMs with | some v => v | none => base.defaultLeaseTtlMs
    maxConcurrentPerScope := match patch.maxConcurrentPerScope with | some v => v.toNat | none => base.maxConcurrentPerScope
    resourcePoolCapacity := match patch.resourcePoolCapacity with
      | none => base.resourcePoolCapacity
      | some cap =>
          {
            inferenceSlots := match cap.inferenceSlots with | some v => v.toNat | none => base.resourcePoolCapacity.inferenceSlots
            witnessSlots := match cap.witnessSlots with | some v => v.toNat | none => base.resourcePoolCapacity.witnessSlots
            mutationSlots := match cap.mutationSlots with | some v => v.toNat | none => base.resourcePoolCapacity.mutationSlots
          }
    minImprovementMicroUnits := match patch.minImprovementMicroUnits with | some v => v.toNat | none => base.minImprovementMicroUnits
    escalatePartialToC2 := patch.escalatePartialToC2.getD base.escalatePartialToC2
    denyPartial := patch.denyPartial.getD base.denyPartial
    escalateSoftPinToC2 := patch.escalateSoftPinToC2.getD base.escalateSoftPinToC2
    enforceApprovalSignature := patch.enforceApprovalSignature.getD base.enforceApprovalSignature
    enforceAutonomyLadder := patch.enforceAutonomyLadder.getD base.enforceAutonomyLadder
    maxEventBytes := match patch.maxEventBytes with | some v => v.toNat | none => base.maxEventBytes
    requiredWitnessStages := patch.requiredWitnessStages.getD base.requiredWitnessStages
  }

def createInitialState (policy : PolicyConfig := DEFAULT_POLICY) (o : KernelOracle := dummyOracle) : KernelState :=
  {
    schemaVersion := SCHEMA_VERSION
    serverSeq := 0
    epoch := 0
    scopeEpochs := []
    lastNowMs := 0
    taskStatus := .ACTIVE
    haltReason := none
    pauseReason := none
    policy := policy
    policyHash := o.policyHash policy
    slots := []
    pins := []
    leases := []
    nextLeaseEpoch := 1
    activeAttempts := []
    recentArchivedAttempts := []
    batches := []
    effects := []
    spentApprovals := []
    budgets := { attempts := 0, failStreak := 0, conflictStreak := 0, cpuMs := 0, costMicroUnits := 0 }
    undoExpiredScopes := []
    toolClusterStats := []
    clusters := []
    recentOps := []
    lastEntryHash := GENESIS_HASH
    metrics := { redactedSecretsTotal := 0, rejectedCount := 0, orphanVerdicts := 0 }
  }

def checkOpsBaseConsistencyAux (state : KernelState) (scopeId : String) (seen : List SlotKey) : List StateOp → Bool
  | [] => true
  | op :: rest =>
      let key := mkSlotKey scopeId op.classId op.objectId op.field
      if seen.contains key then false
      else
        let currentRev := match lookupSlot state.slots key with | some s => s.rev | none => 0
        if currentRev != op.expectedBeforeRev then false
        else checkOpsBaseConsistencyAux state scopeId (key :: seen) rest

def checkOpsBaseConsistency (state : KernelState) (scopeId : String) (ops : List StateOp) : Bool :=
  checkOpsBaseConsistencyAux state scopeId [] ops

def hasOutOfLeaseClass (attemptClassId : String) (ops : List StateOp) : Bool :=
  if attemptClassId == "*" then false
  else ops.any (fun op => op.classId != attemptClassId)

inductive PinBlockKind where
  | none
  | hard
  | temp
  deriving Repr, BEq, DecidableEq

structure PinEvalResult where
  blockedBy : PinBlockKind
  softPenalty : Nat
  softEscalate : Bool
  deriving Repr, BEq, DecidableEq

def evalPinsForSingleOp
    (pins : List PinPolicy)
    (scopeId opClassId : String)
    (escalateSoftPin : Bool) :
    List PinPolicy → PinBlockKind → Nat → Bool → List String → (PinBlockKind × Nat × Bool × List String)
  | [], blk, pen, esc, counted => (blk, pen, esc, counted)
  | pin :: rest, blk, pen, esc, counted =>
      if !pinMatches pin scopeId opClassId then
        evalPinsForSingleOp pins scopeId opClassId escalateSoftPin rest blk pen esc counted
      else
        match pin.kind with
        | .H => (.hard, 0, false, counted)
        | .T =>
            evalPinsForSingleOp pins scopeId opClassId escalateSoftPin rest
              (if blk == .hard then .hard else .temp) pen esc counted
        | .N =>
            if !counted.contains pin.pinId then
              let pen' := pen + pin.costPenaltyMicroUnits.getD 0
              let esc' := esc || escalateSoftPin
              evalPinsForSingleOp pins scopeId opClassId escalateSoftPin rest blk pen' esc' (pin.pinId :: counted)
            else
              evalPinsForSingleOp pins scopeId opClassId escalateSoftPin rest blk pen esc counted

def evalPinsOpsLoop
    (pins : List PinPolicy)
    (scopeId : String)
    (escalateSoftPin : Bool) :
    List StateOp → Bool → Nat → Bool → List String → PinEvalResult
  | [], blkTemp, pen, esc, _ =>
      { blockedBy := if blkTemp then .temp else .none, softPenalty := pen, softEscalate := esc }
  | op :: rest, blkTemp, pen, esc, counted =>
      let (blk, pen', esc', counted') :=
        evalPinsForSingleOp pins scopeId op.classId escalateSoftPin pins (if blkTemp then .temp else .none) pen esc counted
      match blk with
      | .hard => { blockedBy := .hard, softPenalty := 0, softEscalate := false }
      | .temp => evalPinsOpsLoop pins scopeId escalateSoftPin rest true pen' esc' counted'
      | .none => evalPinsOpsLoop pins scopeId escalateSoftPin rest false pen' esc' counted'

def evaluatePinsForOps (state : KernelState) (scopeId : String) (ops : List StateOp) (nowMs : Int) : PinEvalResult :=
  let pins := activePinsAt state.pins nowMs
  evalPinsOpsLoop pins scopeId state.policy.escalateSoftPinToC2 ops false 0 false []

def checkApprovalValidity
    (state : KernelState)
    (approval : ApprovalToken)
    (expectedAttemptId : String)
    (expectedBinding : Binding)
    (nowMs : Int)
    (o : KernelOracle) : Option String :=
  if approval.attemptId != expectedAttemptId then some "APPROVAL_WRONG_ATTEMPT"
  else if o.isApprovalSpent approval.approvalId || state.spentApprovals.contains approval.approvalId then
    some "APPROVAL_ALREADY_SPENT"
  else if nowMs > approval.expiresAtMs then some "APPROVAL_EXPIRED"
  else if approval.binding.diffHash != expectedBinding.diffHash ||
          approval.binding.scopeHash != expectedBinding.scopeHash ||
          approval.binding.inputSnapshotHash != expectedBinding.inputSnapshotHash then
    some "APPROVAL_BINDING_MISMATCH"
  else if state.policy.enforceApprovalSignature || approval.signature.isSome then
    if approval.signature.isNone || !o.verifySig approval then some "INVALID_APPROVAL_SIGNATURE"
    else none
  else none

def appendSpentApproval (spent : List String) (approvalId : String) : List String :=
  takeLastN RECENT_SPENT_APPROVALS_LIMIT (spent ++ [approvalId])

private def pruneBatchesLoop
    (activeBatchIds : List String)
    (nowMs undoWindowTtlMs : Int)
    : List CommittedBatchRecord → Nat → List CommittedBatchRecord
  | [], _ => []
  | b :: rest, 0 => b :: rest
  | b :: rest, toDrop =>
      let expired := nowMs - b.committedAtMs > undoWindowTtlMs
      if !activeBatchIds.contains b.batchId && (b.undone || expired) then
        pruneBatchesLoop activeBatchIds nowMs undoWindowTtlMs rest (toDrop - 1)
      else
        b :: pruneBatchesLoop activeBatchIds nowMs undoWindowTtlMs rest toDrop

def pruneEffectsLoop
    (keptBatchIds : List String)
    : List EffectRecord → Nat → List EffectRecord
  | [], _ => []
  | e :: rest, 0 => e :: rest
  | e :: rest, toDrop =>
      if !isActiveEffectStatus e.status && !keptBatchIds.contains e.batchId then
        pruneEffectsLoop keptBatchIds rest (toDrop - 1)
      else
        e :: pruneEffectsLoop keptBatchIds rest toDrop

def pruneRetainedHistory
    (batches : List CommittedBatchRecord)
    (effects : List EffectRecord)
    (nowMs undoWindowTtlMs : Int) : (List CommittedBatchRecord × List EffectRecord) :=
  let activeBatchIds := (effects.filter (fun e => isActiveEffectStatus e.status)).map EffectRecord.batchId
  let nextBatches :=
    if batches.length > MAX_RETAINED_BATCHES then
      pruneBatchesLoop activeBatchIds nowMs undoWindowTtlMs batches (batches.length - MAX_RETAINED_BATCHES)
    else batches
  let keptBatchIds := nextBatches.map CommittedBatchRecord.batchId
  let nextEffects :=
    if effects.length > MAX_RETAINED_EFFECTS then
      pruneEffectsLoop keptBatchIds effects (effects.length - MAX_RETAINED_EFFECTS)
    else effects
  (nextBatches, nextEffects)

private def startsWithStr (s pref : String) : Bool :=
  pref.isPrefixOf s

def applyFinalizeOps
    (attempt : AttemptState)
    (agentOrigin : Origin)
    (consumedApproval : Option ApprovalToken)
    (o : KernelOracle)
    (slots : List (SlotKey × StateSlotValue))
    (effOrderBase : Nat)
    : List StateOp → (List (SlotKey × StateSlotValue) × List EffectRecord × List Intent × List String × Reversibility)
  | [] => (slots, [], [], [], .REVERSIBLE)
  | op :: rest =>
      let key := mkSlotKey attempt.scopeId op.classId op.objectId op.field
      let existing := lookupSlot slots key
      let nextSlot : StateSlotValue :=
        {
          objectId := op.objectId
          classId := op.classId
          field := op.field
          rev := (match existing with | some s => s.rev | none => 0) + 1
          value := op.afterValue
          owner := agentOrigin
          batchId := some attempt.attemptId
          parentObjectId := match op.parentObjectId with
            | some p => some p
            | none => match existing with | some s => s.parentObjectId | none => none
        }
      let slots' := upsertSlot slots key nextSlot
      let (newEffs, newInts, newIds, effOrderNext) :=
        match op.externalEffect with
        | none => ([], [], [], effOrderBase)
        | some ee =>
            let effId := o.effectId attempt.attemptId op.opIndex ee.effectKey
            let appId := consumedApproval.map ApprovalToken.approvalId
            let appExp := consumedApproval.map ApprovalToken.expiresAtMs
            let bindingVal := attempt.binding.getD { diffHash := "", scopeHash := "", inputSnapshotHash := "" }
            let effRec : EffectRecord :=
              {
                effectId := effId
                batchId := attempt.attemptId
                attemptId := attempt.attemptId
                scopeId := attempt.scopeId
                classId := attempt.classId
                effectKey := ee.effectKey
                recipientId := ee.recipientId
                supportsCas := ee.supportsCas
                actionPayload := ee.actionPayload
                inversePayload := ee.inversePayload
                binding := bindingVal
                approvalId := appId
                approvalExpiresAtMs := appExp
                status := .INTENT
                reconcileCount := 0
                orderIndex := effOrderBase
                compensating := false
                originalEffectId := none
              }
            let deliverInt : Intent :=
              .Deliver effId ee.effectKey attempt.attemptId attempt.scopeId attempt.classId ee.recipientId ee.supportsCas bindingVal "" appExp ee.actionPayload
            ([effRec], [deliverInt], [effId], effOrderBase + 1)
      let (slotsFin, restEffs, restInts, restIds, restRev) :=
        applyFinalizeOps attempt agentOrigin consumedApproval o slots' effOrderNext rest
      let combRev : Reversibility :=
        if op.reversibility == .IRREVERSIBLE || restRev == .IRREVERSIBLE then .IRREVERSIBLE
        else if op.reversibility == .COMPENSABLE || restRev == .COMPENSABLE then .COMPENSABLE
        else .REVERSIBLE
      (slotsFin, newEffs ++ restEffs, newInts ++ restInts, newIds ++ restIds, combRev)

def step (state : KernelState) (envelope : EventEnvelope) (o : KernelOracle) : StepResult :=
  match validateEnvelopeShape envelope with
  | some shapeErr =>
      {
        state := state
        decision := { code := .REJECT, reason := shapeErr }
        intents := []
        logEntry := none
        idempotentReplay := false
        schemaRejected := true
      }
  | none =>
      let redactedCount := envelope.dp1RedactedCount
      let stateAfterRedact : KernelState :=
        if redactedCount > 0 then
          {
            state with
            metrics := { state.metrics with redactedSecretsTotal := state.metrics.redactedSecretsTotal + redactedCount }
          }
        else state
      let ev := envelope.event
      let payloadHash := o.payloadHash ev
      let (scopeId, classId) := eventScopeAndClass state ev
      match lookupOp state envelope o with
      | some existingOp =>
          if existingOp.payloadHash == payloadHash then
            -- A repeated request writes no log entry, so it leaves the state as it is.
            {
              state := state
              decision := existingOp.decision
              intents := []
              logEntry := none
              idempotentReplay := true
              schemaRejected := false
              undoReport := existingOp.undoReport
            }
          else
            let (nextState, decision) := recordFailStreak stateAfterRedact "OP_ID_CONFLICT"
            commitEntry state nextState envelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o none true
      | none =>
          if envelope.nowMs < state.lastNowMs then
            commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "CLOCK_REGRESSION" } [] scopeId classId none EMPTY_SNAPSHOT_HASH o
          else
            let origin := envelope.auth.origin
            let isHuman := origin.isHuman
            let isSystem := origin.isSystem
            let haltCheckFailed :=
              state.taskStatus == .HALTED &&
              !(match ev with
                | .HumanReset _ _ => true
                | .OriginUndo _ _ _ _ => true
                | .ExpireUndoWindow _ => true
                | .EffectTransition _ _ _ _ => true
                | .PolicyUpdated _ _ => isHuman
                | _ => false)
            if haltCheckFailed then
              commitEntry state stateAfterRedact envelope payloadHash false { code := .HALT, reason := state.haltReason.getD "TASK_HALTED" } [] scopeId classId none EMPTY_SNAPSHOT_HASH o
            else
              let pauseCheckFailed :=
                state.taskStatus == .PAUSED &&
                !(match ev with
                  | .HumanResume _ _ _ _ => true
                  | .HumanHalt _ _ => true
                  | .HumanReset _ _ => true
                  | .HumanEdit _ _ _ _ _ _ _ => true
                  | .SetPin _ => isHuman
                  | .RemovePin _ _ _ => isHuman
                  | .GrantApproval _ => true
                  | .CancelAttempt _ _ => true
                  | .OriginUndo _ _ _ _ => true
                  | .ExpireUndoWindow _ => true
                  | .EffectTransition _ _ _ _ => true
                  | .PolicyUpdated _ _ => isHuman
                  | .FinalizeBatch _ _ => isPauseApprovalOrAutonomyReason state.pauseReason
                  | _ => false)
              if pauseCheckFailed then
                commitEntry state stateAfterRedact envelope payloadHash false { code := .PAUSE, reason := state.pauseReason.getD "TASK_PAUSED" } [] scopeId classId none EMPTY_SNAPSHOT_HASH o
              else
                match ev with
                | .PolicyUpdated patch _ =>
                    if !isHuman && !isSystem then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o
                    else
                      match validatePolicyBounds patch with
                      | some boundsErr =>
                          commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := boundsErr } [] scopeId classId none EMPTY_SNAPSHOT_HASH o
                      | none =>
                          let nextPolicy := applyPolicyPatch state.policy patch
                          let nextState : KernelState :=
                            {
                              stateAfterRedact with
                              policy := nextPolicy
                              policyHash := o.policyHash nextPolicy
                            }
                          commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "POLICY_UPDATED" } [] scopeId classId none EMPTY_SNAPSHOT_HASH o

                | .HumanEdit evScope evClass objId field value parentOpt autoPinTtlOpt =>
                    if !isHuman then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o
                    else
                      let nextEpoch := state.epoch + 1
                      let key := mkSlotKey evScope evClass objId field
                      let prevSlot := lookupSlot state.slots key
                      let nextSlot : StateSlotValue :=
                        {
                          objectId := objId
                          classId := evClass
                          field := field
                          rev := (match prevSlot with | some s => s.rev | none => 0) + 1
                          value := value
                          owner := origin
                          batchId := none
                          parentObjectId := match parentOpt with
                            | some p => some p
                            | none => match prevSlot with | some s => s.parentObjectId | none => none
                        }
                      let nextSlots := upsertSlot state.slots key nextSlot
                      let activeLeases :=
                        (activeLeasesAt state.leases envelope.nowMs).filter (fun l => !leaseMatches l evScope evClass)
                      let autoPinPrefix := "auto-t:" ++ evScope ++ ":" ++ evClass ++ ":"
                      let autoPinId := autoPinPrefix ++ toString nextEpoch
                      let remainingPins := state.pins.filter (fun p => !(p.kind == .T && startsWithStr p.pinId autoPinPrefix))
                      let autoPin : PinPolicy :=
                        {
                          pinId := autoPinId
                          kind := .T
                          scopeId := evScope
                          classId := evClass
                          ruleId := "human_touch"
                          ownerId := origin.actorId
                          expiresAtMs := some (envelope.nowMs + autoPinTtlOpt.getD state.policy.autoPinTtlMs)
                        }
                      let nextState : KernelState :=
                        {
                          stateAfterRedact with
                          epoch := nextEpoch
                          scopeEpochs := bumpScopeEpoch state.scopeEpochs evScope
                          slots := nextSlots
                          leases := activeLeases
                          pins := sortByKey PinPolicy.pinId (remainingPins ++ [autoPin])
                        }
                      commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "HUMAN_EDIT_APPLIED" } [] evScope evClass none EMPTY_SNAPSHOT_HASH o

                | .SetPin pin =>
                    if !isHuman && (pin.kind != .N || pin.ownerId != origin.actorId ||
                        touchesForeignPin state.pins pin.pinId origin.actorId) then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_PIN_OP"
                      commitEntry state nextState envelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o
                    else
                      let nextEpoch := if isHuman then state.epoch + 1 else state.epoch
                      let filtered := state.pins.filter (fun p => p.pinId != pin.pinId)
                      let nextPins := sortByKey PinPolicy.pinId (filtered ++ [pin])
                      let nextLeases :=
                        if isHuman then
                          (activeLeasesAt state.leases envelope.nowMs).filter (fun l => !leaseMatches l pin.scopeId pin.classId)
                        else state.leases
                      let nextState : KernelState :=
                        { stateAfterRedact with
                          epoch := nextEpoch
                          scopeEpochs := if isHuman then bumpScopeEpoch state.scopeEpochs pin.scopeId else state.scopeEpochs
                          pins := nextPins
                          leases := nextLeases }
                      commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "PIN_SET" } [] pin.scopeId pin.classId none EMPTY_SNAPSHOT_HASH o

                | .RemovePin pinId evScope _reason =>
                    match state.pins.find? (fun p => p.pinId == pinId) with
                    | none =>
                        commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "PIN_NOT_FOUND" } [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                    | some target =>
                        if !isHuman && touchesForeignPin state.pins pinId origin.actorId then
                          let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_PIN_OP"
                          commitEntry state nextState envelope payloadHash false decision [] evScope target.classId none EMPTY_SNAPSHOT_HASH o
                        else
                          let nextState : KernelState :=
                            {
                              stateAfterRedact with
                              epoch := if isHuman then state.epoch + 1 else state.epoch
                              scopeEpochs := if isHuman then bumpScopeEpoch state.scopeEpochs target.scopeId else state.scopeEpochs
                              pins := state.pins.filter (fun p => p.pinId != pinId)
                            }
                          commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "PIN_REMOVED" } [] evScope target.classId none EMPTY_SNAPSHOT_HASH o

                | .HumanHalt evScope reason =>
                    if !isHuman then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                    else
                      let nextState : KernelState :=
                        {
                          stateAfterRedact with
                          epoch := state.epoch + 1
                          scopeEpochs := bumpScopeEpoch state.scopeEpochs "*"
                          taskStatus := .HALTED
                          haltReason := some reason
                          leases := []
                        }
                      commitEntry state nextState envelope payloadHash true { code := .HALT, reason := reason } [] evScope "*" none EMPTY_SNAPSHOT_HASH o

                | .HumanResume evScope extraAttempts extraCpu extraCost =>
                    if !isHuman then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                    else if state.taskStatus != .PAUSED then
                      commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "NOT_PAUSED" } [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                    else
                      let nextPolicy : PolicyConfig :=
                        {
                          state.policy with
                          maxAttempts := state.policy.maxAttempts + extraAttempts.getD 0
                          maxCpuMs := state.policy.maxCpuMs + extraCpu.getD 0
                          maxCostMicroUnits := state.policy.maxCostMicroUnits + extraCost.getD 0
                        }
                      let nextState : KernelState :=
                        {
                          stateAfterRedact with
                          epoch := state.epoch + 1
                          scopeEpochs := bumpScopeEpoch state.scopeEpochs "*"
                          taskStatus := .ACTIVE
                          pauseReason := none
                          policy := nextPolicy
                          policyHash := o.policyHash nextPolicy
                          budgets := { state.budgets with conflictStreak := 0 }
                        }
                      commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "RESUMED" } [] evScope "*" none EMPTY_SNAPSHOT_HASH o

                | .HumanReset evScope _reason =>
                    if !isHuman then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                    else
                      let nextState : KernelState :=
                        {
                          stateAfterRedact with
                          epoch := state.epoch + 1
                          scopeEpochs := bumpScopeEpoch state.scopeEpochs "*"
                          taskStatus := .ACTIVE
                          haltReason := none
                          pauseReason := none
                          leases := []
                          budgets := { state.budgets with failStreak := 0, conflictStreak := 0 }
                        }
                      commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "RESET_BY_HUMAN" } [] evScope "*" none EMPTY_SNAPSHOT_HASH o

                | .AcquireLease leaseId evScope evClass attemptId ttlOpt units =>
                    handleAcquireLease state stateAfterRedact envelope payloadHash leaseId evScope evClass attemptId ttlOpt units o

                | .RenewLease leaseId leaseEpoch ttlOpt =>
                    handleRenewLease state stateAfterRedact envelope payloadHash leaseId leaseEpoch ttlOpt scopeId classId o

                | .ReleaseLease leaseId leaseEpoch =>
                    handleReleaseLease state stateAfterRedact envelope payloadHash leaseId leaseEpoch scopeId classId o

                | .OpenAttempt attemptId taskId toolId clusterId executorId evScope evClass expectedScopeHash isRiskReducing =>
                    let validOrigin :=
                      match origin with
                      | .Agent aId tId attId => aId == executorId && attId == attemptId && tId == taskId
                      | _ => false
                    if !validOrigin then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] evScope evClass none EMPTY_SNAPSHOT_HASH o
                    else if state.activeAttempts.any (fun a => a.attemptId == attemptId) then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "DUPLICATE_ATTEMPT_ID"
                      commitEntry state nextState envelope payloadHash false decision [] evScope evClass none EMPTY_SNAPSHOT_HASH o
                    else
                      let currentScopeHash := o.scopeHash state evScope evClass envelope.nowMs
                      if expectedScopeHash != currentScopeHash then
                        let (nextState, decision) := recordConflictStreak stateAfterRedact "STALE_SCOPE"
                        commitEntry state nextState envelope payloadHash false decision [] evScope evClass none EMPTY_SNAPSHOT_HASH o
                      else
                        let nextAttemptsCount := state.budgets.attempts + 1
                        if nextAttemptsCount > state.policy.maxAttempts then
                          let nextState : KernelState :=
                            { stateAfterRedact with taskStatus := .PAUSED, pauseReason := some "BUDGET_EXHAUSTED" }
                          commitEntry state nextState envelope payloadHash false { code := .PAUSE, reason := "BUDGET_EXHAUSTED" } [] evScope evClass none EMPTY_SNAPSHOT_HASH o
                        else
                          let attempt : AttemptState :=
                            {
                              attemptId, taskId, toolId, clusterId, executorId
                              scopeId := evScope
                              classId := evClass
                              status := .OPEN
                              openedAtEpoch := scopeEpochOf state evScope
                              openedScopeHash := currentScopeHash
                              diffHash := none
                              binding := none
                              ops := []
                              snapshot := none
                              needsApproval := false
                              approvalReason := none
                              approval := none
                              pendingVerify := none
                              stages := []
                              optimizationEnabled := false
                              lastOptimization := none
                              isRiskReducing := isRiskReducing
                            }
                          let nextState : KernelState :=
                            {
                              stateAfterRedact with
                              activeAttempts := state.activeAttempts ++ [attempt]
                              budgets := { state.budgets with attempts := nextAttemptsCount }
                            }
                          commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "ATTEMPT_OPENED" } [] evScope evClass none EMPTY_SNAPSHOT_HASH o

                | .SubmitBatch attemptId executorId leaseId leaseEpoch expectedScopeHash ops snap optEnabled budgetCpuOpt reqNearMissOpt costEstOpt _hasBlobRef =>
                    match state.activeAttempts.find? (fun a => a.attemptId == attemptId) with
                    | none =>
                        let (nextState, decision) := recordFailStreak stateAfterRedact "ATTEMPT_NOT_OPEN"
                        commitEntry state nextState envelope payloadHash false decision [] scopeId classId none snap.hash o
                    | some attempt =>
                        if attempt.status != .OPEN then
                          let (nextState, decision) := recordFailStreak stateAfterRedact "ATTEMPT_NOT_OPEN"
                          commitEntry state nextState envelope payloadHash false decision [] scopeId classId none snap.hash o
                        else
                          let validOrigin :=
                            match origin with
                            | .Agent aId _ attId => aId == executorId && attId == attemptId
                            | _ => false
                          if !validOrigin then
                            let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                            commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                          else if executorId != attempt.executorId then
                            let (nextActive, nextArchived) := archiveAttempt state { attempt with status := .HALTED }
                            let (nextClusters, nextStats) :=
                              recordClusterOutcome state attempt.toolId attempt.clusterId .VIOLATION (state.serverSeq + 1) o
                            let nextState : KernelState :=
                              {
                                stateAfterRedact with
                                taskStatus := .HALTED
                                haltReason := some "C6_ACTOR_DRIFT"
                                clusters := nextClusters
                                toolClusterStats := nextStats
                                activeAttempts := nextActive
                                recentArchivedAttempts := nextArchived
                              }
                            commitEntry state nextState envelope payloadHash false { code := .HALT, reason := "C6_ACTOR_DRIFT" } [] attempt.scopeId attempt.classId none snap.hash o
                          else if hasOutOfLeaseClass attempt.classId ops then
                            let (nextClusters, nextStats) :=
                              recordClusterOutcome state attempt.toolId attempt.clusterId .VIOLATION (state.serverSeq + 1) o
                            let (nextState, decision) :=
                              recordFailStreak { stateAfterRedact with clusters := nextClusters, toolClusterStats := nextStats } "OP_CLASS_OUT_OF_LEASE"
                            commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                          else
                            let currentLeases := activeLeasesAt state.leases envelope.nowMs
                            let hasLease := currentLeases.any (fun l =>
                              l.leaseId == leaseId &&
                              l.leaseEpoch == leaseEpoch &&
                              l.attemptId == attempt.attemptId &&
                              l.ownerId == attempt.executorId &&
                              leaseMatches l attempt.scopeId attempt.classId)
                            if !hasLease then
                              let (nextState, decision) := recordConflictStreak { stateAfterRedact with leases := currentLeases } "LEASE_CONFLICT"
                              commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                            else if attempt.openedAtEpoch != scopeEpochOf state attempt.scopeId then
                              let (nextState, decision) := recordConflictStreak stateAfterRedact "STALE_EPOCH"
                              commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                            else
                              let currentScopeHash := o.scopeHash state attempt.scopeId attempt.classId envelope.nowMs
                              if expectedScopeHash != currentScopeHash || attempt.openedScopeHash != currentScopeHash then
                                let (nextState, decision) := recordConflictStreak stateAfterRedact "STALE_SCOPE"
                                commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                              else if snap.confidence == .unknown && !attempt.isRiskReducing then
                                let (nextClusters, nextStats) :=
                                  recordClusterOutcome state attempt.toolId attempt.clusterId .VIOLATION (state.serverSeq + 1) o
                                let (nextState, decision) :=
                                  recordFailStreak { stateAfterRedact with clusters := nextClusters, toolClusterStats := nextStats } "DENY_UNKNOWN_INPUT"
                                commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                              else if snap.confidence == .partialGrade && state.policy.denyPartial && !attempt.isRiskReducing then
                                let (nextState, decision) := recordFailStreak stateAfterRedact "DENY_PARTIAL_INPUT"
                                commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                              else
                                let pinEval := evaluatePinsForOps state attempt.scopeId ops envelope.nowMs
                                if pinEval.blockedBy == .hard then
                                  let (nextClusters, nextStats) :=
                                    recordClusterOutcome state attempt.toolId attempt.clusterId .VIOLATION (state.serverSeq + 1) o
                                  let (nextState, decision) :=
                                    recordFailStreak { stateAfterRedact with clusters := nextClusters, toolClusterStats := nextStats } "PIN_HARD_BLOCKED"
                                  commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                                else if pinEval.blockedBy == .temp then
                                  let (nextState, decision) := recordConflictStreak stateAfterRedact "PIN_TEMP_BLOCKED"
                                  commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                                else
                                  let autonomyOpt : Option ToolAutonomyStatus :=
                                    if state.policy.enforceAutonomyLadder then some (computeToolAutonomy state attempt.toolId) else none
                                  let shadowBlocked :=
                                    match autonomyOpt with
                                    | some aut => aut.tier == AutonomyTier.SHADOW && ops.any (fun op => op.externalEffect.isSome)
                                    | none => false
                                  if shadowBlocked then
                                    let (nextState, decision) := recordFailStreak stateAfterRedact "AUTONOMY_SHADOW_EXTERNAL_BLOCKED"
                                    commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                                  else if (effectKeyProblem state ops o).isSome then
                                    commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := (effectKeyProblem state ops o).getD "" } [] attempt.scopeId attempt.classId none snap.hash o
                                  else if !checkOpsBaseConsistency state attempt.scopeId ops then
                                    let (nextState, decision) := recordConflictStreak stateAfterRedact "STALE_BASE"
                                    commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId none snap.hash o
                                  else
                                    let estCost := costEstOpt.getD 0 + pinEval.softPenalty
                                    if state.budgets.costMicroUnits + estCost > state.policy.maxCostMicroUnits || state.budgets.cpuMs ≥ state.policy.maxCpuMs then
                                      let nextState : KernelState := { stateAfterRedact with taskStatus := .PAUSED, pauseReason := some "BUDGET_EXHAUSTED" }
                                      commitEntry state nextState envelope payloadHash false { code := .PAUSE, reason := "BUDGET_EXHAUSTED" } [] attempt.scopeId attempt.classId none snap.hash o
                                    else
                                      let diffHash := o.diffHash ops
                                      let binding : Binding := { diffHash, scopeHash := currentScopeHash, inputSnapshotHash := snap.hash }
                                      let hasIrreversible := ops.any (fun op => op.reversibility == Reversibility.IRREVERSIBLE)
                                      let autonomyNeedsApproval :=
                                        match autonomyOpt with
                                        | some aut => aut.tier == AutonomyTier.SHADOW || aut.tier == AutonomyTier.APPROVAL
                                        | none => false
                                      let needsApproval :=
                                        hasIrreversible ||
                                        (snap.confidence == Grade.partialGrade && state.policy.escalatePartialToC2) ||
                                        pinEval.softEscalate ||
                                        autonomyNeedsApproval
                                      let approvalReason : Option String :=
                                        if hasIrreversible then some "IRREVERSIBLE_APPROVAL"
                                        else if snap.confidence == Grade.partialGrade then some "PARTIAL_INPUT_APPROVAL"
                                        else if pinEval.softEscalate then some "SOFT_PIN_APPROVAL"
                                        else if autonomyNeedsApproval then some "AUTONOMY_APPROVAL_REQUIRED"
                                        else none
                                      let firstStage := state.policy.requiredWitnessStages.headD .L0
                                      let verifyId := o.verifyId attempt.attemptId (scopeEpochOf state attempt.scopeId) currentScopeHash firstStage
                                      let remCpu := if state.policy.maxCpuMs ≥ state.budgets.cpuMs then state.policy.maxCpuMs - state.budgets.cpuMs else 0
                                      let budgetCpuMs := min (budgetCpuOpt.getD state.policy.maxCpuMs) remCpu
                                      let requireNearMiss := reqNearMissOpt.getD (firstStage == WitnessStage.L2)
                                      let updatedAttempt : AttemptState :=
                                        {
                                          attempt with
                                          status := .VERIFYING
                                          diffHash := some diffHash
                                          binding := some binding
                                          ops := ops
                                          snapshot := some snap
                                          needsApproval := needsApproval
                                          approvalReason := approvalReason
                                          optimizationEnabled := optEnabled
                                          pendingVerify := some
                                            {
                                              verifyId, stage := firstStage, attemptId := attempt.attemptId, epoch := scopeEpochOf state attempt.scopeId,
                                              scopeHash := currentScopeHash, inputSnapshotHash := snap.hash, budgetCpuMs, requireNearMiss
                                            }
                                        }
                                      let verifyIntent : Intent := .Verify verifyId attempt.attemptId firstStage budgetCpuMs requireNearMiss binding
                                      let nextState : KernelState :=
                                        {
                                          stateAfterRedact with
                                          activeAttempts := replaceAttempt state.activeAttempts updatedAttempt
                                          budgets := { state.budgets with costMicroUnits := state.budgets.costMicroUnits + estCost }
                                        }
                                      commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "VERIFY_DISPATCHED" } [verifyIntent] attempt.scopeId attempt.classId (some diffHash) snap.hash o

                | .WitnessVerdict attemptId verifyId stage ep scHash inpHash verdict cpuMs nearMissPassed optVec =>
                    handleWitnessVerdict state stateAfterRedact envelope payloadHash attemptId verifyId stage ep scHash inpHash verdict cpuMs nearMissPassed optVec o

                | .GrantApproval approval =>
                    if !isHuman || approval.humanId != origin.actorId then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o
                    else
                      match state.activeAttempts.find? (fun a => a.attemptId == approval.attemptId) with
                      | none =>
                          commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "ATTEMPT_NOT_APPROVABLE" } [] "*" "*" none approval.binding.inputSnapshotHash o
                      | some attempt =>
                          match attempt.binding with
                          | none =>
                              commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "ATTEMPT_NOT_APPROVABLE" } [] attempt.scopeId attempt.classId attempt.diffHash approval.binding.inputSnapshotHash o
                          | some bind =>
                              if attempt.status != .VERIFYING && attempt.status != .VERIFIED then
                                commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "ATTEMPT_NOT_APPROVABLE" } [] attempt.scopeId attempt.classId attempt.diffHash approval.binding.inputSnapshotHash o
                              else
                                let currentScopeHash := o.scopeHash state attempt.scopeId attempt.classId envelope.nowMs
                                if attempt.openedAtEpoch != scopeEpochOf state attempt.scopeId || bind.scopeHash != currentScopeHash then
                                  commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "STALE_SCOPE" } [] attempt.scopeId attempt.classId attempt.diffHash bind.inputSnapshotHash o
                                else
                                  match checkApprovalValidity state approval attempt.attemptId bind envelope.nowMs o with
                                  | some appErr =>
                                      commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := appErr } [] attempt.scopeId attempt.classId attempt.diffHash bind.inputSnapshotHash o
                                  | none =>
                                      let updatedAttempt : AttemptState := { attempt with approval := some approval }
                                      let shouldUnpause := state.taskStatus == .PAUSED && isPauseApprovalOrAutonomyReason state.pauseReason
                                      let nextState : KernelState :=
                                        {
                                          stateAfterRedact with
                                          taskStatus := if shouldUnpause then .ACTIVE else state.taskStatus
                                          pauseReason := if shouldUnpause then none else state.pauseReason
                                          activeAttempts := replaceAttempt state.activeAttempts updatedAttempt
                                        }
                                      commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "APPROVAL_GRANTED" } [] attempt.scopeId attempt.classId attempt.diffHash bind.inputSnapshotHash o

                | .FinalizeBatch attemptId approvalIdOpt =>
                    match state.activeAttempts.find? (fun a => a.attemptId == attemptId) with
                    | none =>
                        commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "NO_VALID_PROOF" } [] "*" "*" none EMPTY_SNAPSHOT_HASH o
                    | some attempt =>
                        match attempt.binding, attempt.snapshot with
                        | some bind, some snap =>
                            if attempt.status != .VERIFIED then
                              commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "NO_VALID_PROOF" } [] attempt.scopeId attempt.classId attempt.diffHash EMPTY_SNAPSHOT_HASH o
                            else
                              let validOrigin :=
                                match origin with
                                | .Agent aId _ attId => aId == attempt.executorId && attId == attemptId
                                | _ => false
                              if !validOrigin then
                                let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                                commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                              else if hasOutOfLeaseClass attempt.classId attempt.ops then
                                let (nextClusters, nextStats) :=
                                  recordClusterOutcome state attempt.toolId attempt.clusterId .VIOLATION (state.serverSeq + 1) o
                                let (nextState, decision) :=
                                  recordFailStreak { stateAfterRedact with clusters := nextClusters, toolClusterStats := nextStats } "OP_CLASS_OUT_OF_LEASE"
                                commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                              else if attempt.openedAtEpoch != scopeEpochOf state attempt.scopeId then
                                let (nextState, decision) := recordConflictStreak stateAfterRedact "STALE_EPOCH"
                                commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                              else
                                let currentScopeHash := o.scopeHash state attempt.scopeId attempt.classId envelope.nowMs
                                if bind.scopeHash != currentScopeHash then
                                  let (nextState, decision) := recordConflictStreak stateAfterRedact "STALE_SCOPE"
                                  commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                                else
                                  let pinEval := evaluatePinsForOps state attempt.scopeId attempt.ops envelope.nowMs
                                  if pinEval.blockedBy == .hard then
                                    let (nextClusters, nextStats) :=
                                      recordClusterOutcome state attempt.toolId attempt.clusterId .VIOLATION (state.serverSeq + 1) o
                                    let (nextState, decision) :=
                                      recordFailStreak { stateAfterRedact with clusters := nextClusters, toolClusterStats := nextStats } "PIN_HARD_BLOCKED"
                                    commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                                  else if pinEval.blockedBy == .temp then
                                    let (nextState, decision) := recordConflictStreak stateAfterRedact "PIN_TEMP_BLOCKED"
                                    commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                                  else
                                    let autonomyOpt : Option ToolAutonomyStatus :=
                                      if state.policy.enforceAutonomyLadder then some (computeToolAutonomy state attempt.toolId) else none
                                    let shadowBlocked :=
                                      match autonomyOpt with
                                      | some aut => aut.tier == AutonomyTier.SHADOW && attempt.ops.any (fun op => op.externalEffect.isSome)
                                      | none => false
                                    if shadowBlocked then
                                      let (nextState, decision) := recordFailStreak stateAfterRedact "AUTONOMY_SHADOW_EXTERNAL_BLOCKED"
                                      commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                                    else if (effectKeyProblem state attempt.ops o).isSome then
                                      commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := (effectKeyProblem state attempt.ops o).getD "" } [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                                    else
                                      let requiresApproval :=
                                        attempt.needsApproval ||
                                        attempt.ops.any (fun op => op.reversibility == Reversibility.IRREVERSIBLE) ||
                                        (match autonomyOpt with
                                          | some aut => aut.tier == AutonomyTier.SHADOW || aut.tier == AutonomyTier.APPROVAL
                                          | none => false) ||
                                        approvalIdOpt.isSome
                                      let approvalPhaseErr : Option (Decision × Bool) :=
                                        if !requiresApproval then none
                                        else
                                          match attempt.approval with
                                          | none =>
                                              some ({ code := .PAUSE, reason := attempt.approvalReason.getD "APPROVAL_REQUIRED" }, true)
                                          | some app =>
                                              if match approvalIdOpt with | some aid => app.approvalId != aid | none => false then
                                                some ({ code := .PAUSE, reason := attempt.approvalReason.getD "APPROVAL_REQUIRED" }, true)
                                              else
                                                match checkApprovalValidity state app attempt.attemptId bind envelope.nowMs o with
                                                | some err => some ({ code := .REJECT, reason := err }, false)
                                                | none => none
                                      match approvalPhaseErr with
                                      | some (dec, isPause) =>
                                          let errState : KernelState :=
                                            if isPause then
                                              { stateAfterRedact with taskStatus := .PAUSED, pauseReason := some (attempt.approvalReason.getD "APPROVAL_REQUIRED") }
                                            else stateAfterRedact
                                          commitEntry state errState envelope payloadHash false dec [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                                      | none =>
                                          if !checkOpsBaseConsistency state attempt.scopeId attempt.ops then
                                            let (nextState, decision) := recordConflictStreak stateAfterRedact "STALE_BASE"
                                            commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                                          else
                                            let consumedApproval := if requiresApproval then attempt.approval else none
                                            let nextSpent :=
                                              match consumedApproval with
                                              | some app => appendSpentApproval state.spentApprovals app.approvalId
                                              | none => state.spentApprovals
                                            let agentOrigin : Origin := .Agent attempt.executorId attempt.taskId attempt.attemptId
                                            let (nextSlots, newEffects, rawIntents, effectIds, batchRev) :=
                                              applyFinalizeOps attempt agentOrigin consumedApproval o state.slots 0 attempt.ops
                                            let (nextActive, nextArchived) := archiveAttempt state { attempt with status := .FINALIZED, approval := none }
                                            let (nextClusters, nextStats) :=
                                              recordClusterOutcome state attempt.toolId attempt.clusterId .CLEAN (state.serverSeq + 1) o
                                            let batchRecord : CommittedBatchRecord :=
                                              {
                                                batchId := attempt.attemptId
                                                attemptId := attempt.attemptId
                                                taskId := attempt.taskId
                                                committedAtMs := envelope.nowMs
                                                committedAtSeq := state.serverSeq + 1
                                                scopeId := attempt.scopeId
                                                reversibility := batchRev
                                                ops := attempt.ops
                                                effectIds := effectIds
                                                undone := false
                                              }
                                            let (retBatches, retEffects) :=
                                              pruneRetainedHistory (state.batches ++ [batchRecord]) (state.effects ++ newEffects) envelope.nowMs state.policy.undoWindowTtlMs
                                            let unpause := state.taskStatus == TaskStatus.PAUSED && isPauseApprovalOrAutonomyReason state.pauseReason
                                            let nextStateDraft : KernelState :=
                                              {
                                                stateAfterRedact with
                                                taskStatus := if unpause then .ACTIVE else state.taskStatus
                                                pauseReason := if unpause then none else state.pauseReason
                                                slots := nextSlots
                                                spentApprovals := nextSpent
                                                leases := (activeLeasesAt state.leases envelope.nowMs).filter (fun l => l.attemptId != attempt.attemptId)
                                                activeAttempts := nextActive
                                                recentArchivedAttempts := nextArchived
                                                batches := retBatches
                                                effects := retEffects
                                                clusters := nextClusters
                                                toolClusterStats := nextStats
                                                budgets := { state.budgets with failStreak := 0, conflictStreak := 0 }
                                              }
                                            let postScopeHash := o.scopeHash nextStateDraft attempt.scopeId attempt.classId envelope.nowMs
                                            let intentsWithPostScope :=
                                              rawIntents.map (fun intent =>
                                                match intent with
                                                | Intent.Deliver eid key bid sid cid rid cas b _ exp p =>
                                                    Intent.Deliver eid key bid sid cid rid cas b postScopeHash exp p
                                                | other => other)
                                            commitEntry state nextStateDraft envelope payloadHash true { code := .ALLOW, reason := "BATCH_FINALIZED" } intentsWithPostScope attempt.scopeId attempt.classId attempt.diffHash snap.hash o
                        | _, _ =>
                            commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "NO_VALID_PROOF" } [] attempt.scopeId attempt.classId attempt.diffHash EMPTY_SNAPSHOT_HASH o

                | .CancelAttempt attemptId _reason =>
                    match state.activeAttempts.find? (fun a => a.attemptId == attemptId) with
                    | none =>
                        commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "ATTEMPT_NOT_CANCELLABLE" } [] "*" "*" none EMPTY_SNAPSHOT_HASH o
                    | some attempt =>
                        if attempt.status != .OPEN && attempt.status != .VERIFYING && attempt.status != .VERIFIED then
                          commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "ATTEMPT_NOT_CANCELLABLE" } [] attempt.scopeId attempt.classId attempt.diffHash EMPTY_SNAPSHOT_HASH o
                        else
                          let isAttemptOwner :=
                            match origin with
                            | .Agent aId _ attId => aId == attempt.executorId && attId == attemptId
                            | _ => false
                          if !isHuman && !isAttemptOwner then
                            let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                            commitEntry state nextState envelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash EMPTY_SNAPSHOT_HASH o
                          else
                            let (nextActive, nextArchived) := archiveAttempt state { attempt with status := .ABORTED, pendingVerify := none }
                            let nextState : KernelState :=
                              {
                                stateAfterRedact with
                                activeAttempts := nextActive
                                recentArchivedAttempts := nextArchived
                                leases := (activeLeasesAt state.leases envelope.nowMs).filter (fun l => l.attemptId != attempt.attemptId)
                              }
                            let snapHash := match attempt.snapshot with | some s => s.hash | none => EMPTY_SNAPSHOT_HASH
                            commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "ATTEMPT_CANCELLED" } [] attempt.scopeId attempt.classId attempt.diffHash snapHash o

                | .EffectTransition effId outcome recovered reasonOpt =>
                    handleEffectTransition state stateAfterRedact envelope payloadHash effId outcome recovered reasonOpt o

                | .OriginUndo batchId evScope reason policy =>
                    handleOriginUndo state stateAfterRedact envelope payloadHash batchId evScope reason policy o

                | .ExpireUndoWindow evScope =>
                    if !isHuman && !isSystem then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                    else
                      let hasExpired := state.batches.any (fun b =>
                        b.scopeId == evScope && !b.undone && envelope.nowMs - b.committedAtMs > state.policy.undoWindowTtlMs)
                      if !hasExpired then
                        commitEntry state stateAfterRedact envelope payloadHash false { code := .REJECT, reason := "NO_EXPIRED_UNDO_WINDOW" } [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                      else
                        let nextUndoExpiredScopes :=
                          if state.undoExpiredScopes.contains evScope then state.undoExpiredScopes
                          else sortByKey id (state.undoExpiredScopes ++ [evScope])
                        let nextState : KernelState :=
                          {
                            stateAfterRedact with
                            taskStatus := state.taskStatus
                            undoExpiredScopes := nextUndoExpiredScopes
                          }
                        commitEntry state nextState envelope payloadHash true { code := .ALLOW, reason := "UNDO_WINDOW_EXPIRED" } [] evScope "*" none EMPTY_SNAPSHOT_HASH o

                | .RuntimeBudgetReported evScope cpuMs costMicroUnits =>
                    if !isSystem then
                      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
                      commitEntry state nextState envelope payloadHash false decision [] evScope "*" none EMPTY_SNAPSHOT_HASH o
                    else
                      let nextCpu := state.budgets.cpuMs + cpuMs
                      let nextCost := state.budgets.costMicroUnits + costMicroUnits
                      let exhausted := nextCpu > state.policy.maxCpuMs || nextCost > state.policy.maxCostMicroUnits
                      let active := state.taskStatus == .ACTIVE
                      let nextState : KernelState :=
                        {
                          stateAfterRedact with
                          taskStatus := if exhausted && active then .PAUSED else state.taskStatus
                          pauseReason := if exhausted && active then some "BUDGET_EXHAUSTED" else state.pauseReason
                          budgets := { state.budgets with cpuMs := nextCpu, costMicroUnits := nextCost }
                        }
                      let dec : Decision :=
                        if exhausted then { code := .PAUSE, reason := "BUDGET_EXHAUSTED" }
                        else { code := .ALLOW, reason := "BUDGET_RECORDED" }
                      commitEntry state nextState envelope payloadHash true dec [] evScope "*" none EMPTY_SNAPSHOT_HASH o

end CertalKernel
