import CertalKernel.Types
import CertalKernel.Oracle
import CertalKernel.Common

namespace CertalKernel

def isActiveEffectStatus : EffectStatus → Bool
  | .INTENT => true
  | .IN_FLIGHT => true
  | .UNKNOWN => true
  | .RECONCILE_EXHAUSTED => true
  | .COMP_INTENT => true
  | .COMP_IN_FLIGHT => true
  | .COMP_UNKNOWN => true
  | _ => false

private def conflictSortKey (c : UndoConflict) : String :=
  c.objectId ++ "\x00" ++ c.field ++ "\x00" ++
    (match c.reason with
     | .HUMAN_OVERWRITE => "HUMAN_OVERWRITE"
     | .AGENT_OVERWRITE => "AGENT_OVERWRITE"
     | .SKIPPED_DEPENDENT_REF => "SKIPPED_DEPENDENT_REF")

private def fieldSortKey (f : UndoFieldRef) : String :=
  f.objectId ++ "\x00" ++ f.field

private def originLabel : Origin → String
  | .Human a => "Human:" ++ a
  | .Agent a _ _ => "Agent:" ++ a
  | .Sensor a => "Sensor:" ++ a
  | .System a => "System:" ++ a

def applyUndoOps
    (prevState : KernelState)
    (batch : CommittedBatchRecord)
    (humanOrigin : Origin)
    (o : KernelOracle)
    (slots : List (SlotKey × StateSlotValue)) :
    List StateOp → (List (SlotKey × StateSlotValue) × List UndoFieldRef × List UndoConflict)
  | [] => (slots, [], [])
  | op :: rest =>
      let key := mkSlotKey batch.scopeId op.classId op.objectId op.field
      match lookupSlot slots key with
      | none =>
          applyUndoOps prevState batch humanOrigin o slots rest
      | some currentSlot =>
          if currentSlot.batchId != some batch.batchId then
            let reason : UndoConflictReason :=
              if currentSlot.owner.isHuman then .HUMAN_OVERWRITE else .AGENT_OVERWRITE
            let conf : UndoConflict :=
              {
                objectId := op.objectId
                field := op.field
                reason := reason
                detail := "Overwritten by " ++ originLabel currentSlot.owner
              }
            let (s', f', c') := applyUndoOps prevState batch humanOrigin o slots rest
            (s', f', conf :: c')
          else
            let dep := o.checkUndoDependencies prevState batch.batchId op.objectId op.field op.beforeValue
            if dep.blocked then
              let conf : UndoConflict :=
                {
                  objectId := op.objectId
                  field := op.field
                  reason := .SKIPPED_DEPENDENT_REF
                  detail := dep.reason.getD "Dependent object created by a human"
                }
              let (s', f', c') := applyUndoOps prevState batch humanOrigin o slots rest
              (s', f', conf :: c')
            else
              let restored : StateSlotValue :=
                {
                  currentSlot with
                  rev := currentSlot.rev + 1
                  value := op.beforeValue
                  owner := humanOrigin
                  batchId := none
                }
              let nextSlots := upsertSlot slots key restored
              let ref : UndoFieldRef := { objectId := op.objectId, field := op.field }
              let (s', f', c') := applyUndoOps prevState batch humanOrigin o nextSlots rest
              (s', ref :: f', c')

private def insertEffOrderDesc (e : EffectRecord) : List EffectRecord → List EffectRecord
  | [] => [e]
  | x :: xs => if e.orderIndex ≥ x.orderIndex then e :: x :: xs else x :: insertEffOrderDesc e xs

private def sortEffOrderDesc : List EffectRecord → List EffectRecord
  | [] => []
  | x :: xs => insertEffOrderDesc x (sortEffOrderDesc xs)

def handleOriginUndo
    (prevState stateAfterRedact : KernelState)
    (cleanEnvelope : EventEnvelope)
    (payloadHash : String)
    (batchId scopeId _reason : String)
    (policy : CompensationPolicy)
    (o : KernelOracle) : StepResult :=
  if !cleanEnvelope.auth.origin.isHuman then
    let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
    commitEntry prevState nextState cleanEnvelope payloadHash false decision [] scopeId "*" none EMPTY_SNAPSHOT_HASH o
  else
    match prevState.batches.find? (fun b => b.batchId == batchId) with
    | none =>
        commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "BATCH_NOT_UNDOABLE" } [] scopeId "*" none EMPTY_SNAPSHOT_HASH o
    | some batch =>
        if batch.undone then
          commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "BATCH_NOT_UNDOABLE" } [] scopeId "*" none EMPTY_SNAPSHOT_HASH o
        else if cleanEnvelope.nowMs - batch.committedAtMs > prevState.policy.undoWindowTtlMs then
          let nextExpiredScopes :=
            if prevState.undoExpiredScopes.contains scopeId then prevState.undoExpiredScopes
            else sortByKey id (prevState.undoExpiredScopes ++ [scopeId])
          let expiredState : KernelState :=
            {
              stateAfterRedact with
              taskStatus := prevState.taskStatus
              undoExpiredScopes := nextExpiredScopes
            }
          commitEntry prevState expiredState cleanEnvelope payloadHash false { code := .REJECT, reason := "UNDO_EXPIRED" } [] scopeId "*" none EMPTY_SNAPSHOT_HASH o
        else if batch.reversibility == .IRREVERSIBLE then
          commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "IRREVERSIBLE" } [] scopeId "*" none EMPTY_SNAPSHOT_HASH o
        else
          let hasActiveEffect :=
            prevState.effects.any (fun e => e.batchId == batch.batchId && isActiveEffectStatus e.status)
          if hasActiveEffect then
            commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .PAUSE, reason := "UNDO_BLOCKED_ACTIVE_EFFECT" } [] batch.scopeId "*" none EMPTY_SNAPSHOT_HASH o
          else
            let (nextSlots, appliedFields, skippedConflicts) :=
              applyUndoOps prevState batch cleanEnvelope.auth.origin o prevState.slots batch.ops.reverse
            let hasConflict := !skippedConflicts.isEmpty
            let hasCompensableEffect :=
              batch.reversibility == .COMPENSABLE &&
              prevState.effects.any (fun e => e.batchId == batch.batchId && !e.compensating && e.status == .APPLIED)
            let conflictReport : UndoReport :=
              {
                batchId := batch.batchId
                appliedFields := []
                skippedConflicts := sortByKey conflictSortKey skippedConflicts
                compensationMode := .NONE
              }
            if hasConflict && policy == .ABORT_ON_CONFLICT then
              commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "UNDO_ABORTED_ON_CONFLICT" } [] batch.scopeId "*" none EMPTY_SNAPSHOT_HASH o (some conflictReport) false
            else if hasConflict && hasCompensableEffect && policy == .COMPENSATE_ONLY_IF_ALL_REVERTED then
              let pausedStatus := pauseUnlessHalted prevState.taskStatus
              let pausedState : KernelState :=
                {
                  stateAfterRedact with
                  taskStatus := pausedStatus
                  pauseReason := if pausedStatus == .PAUSED then some "UNDO_PARTIAL_CONFLICT_APPROVAL" else prevState.pauseReason
                }
              commitEntry prevState pausedState cleanEnvelope payloadHash false { code := .PAUSE, reason := "UNDO_PARTIAL_CONFLICT_APPROVAL" } [] batch.scopeId "*" none EMPTY_SNAPSHOT_HASH o (some conflictReport) false
            else
              let (nextEffects, compIntents, compMode, needsManual) :=
                if batch.reversibility == .COMPENSABLE then
                  let batchEffects := sortEffOrderDesc
                    (prevState.effects.filter (fun e => e.batchId == batch.batchId && !e.compensating && e.status == .APPLIED))
                  -- fold in descending orderIndex
                  let stepEff := fun (acc : List EffectRecord × List Intent × CompensationMode × Bool) (eff : EffectRecord) =>
                    let (effs, ints, mode, man) := acc
                    if !eff.supportsCas then
                      (replaceEffect effs { eff with status := .MANUAL_COMPENSATION_REQUIRED }, ints, .MANUAL_REQUIRED, true)
                    else
                      let compId := o.compEffectId eff.effectId
                      let compRec : EffectRecord :=
                        {
                          effectId := compId
                          batchId := eff.batchId
                          attemptId := eff.attemptId
                          scopeId := eff.scopeId
                          classId := eff.classId
                          effectKey := eff.effectKey ++ "/undo"
                          recipientId := eff.recipientId
                          supportsCas := eff.supportsCas
                          actionPayload := eff.inversePayload.getD "null"
                          inversePayload := none
                          binding := eff.binding
                          approvalId := none
                          approvalExpiresAtMs := none
                          status := .COMP_INTENT
                          reconcileCount := 0
                          orderIndex := eff.orderIndex
                          compensating := true
                          originalEffectId := some eff.effectId
                        }
                      let compInt : Intent := .Compensate compId eff.effectId eff.recipientId eff.supportsCas eff.inversePayload
                      (effs ++ [compRec], ints ++ [compInt], (if man then mode else .QUEUED), man)
                  batchEffects.foldl stepEff (prevState.effects, [], .NONE, false)
                else
                  (prevState.effects, [], .NONE, false)
              let undoReport : UndoReport :=
                {
                  batchId := batch.batchId
                  appliedFields := sortByKey fieldSortKey appliedFields
                  skippedConflicts := sortByKey conflictSortKey skippedConflicts
                  compensationMode := compMode
                }
              let nextBatches := prevState.batches.map (fun b => if b.batchId == batch.batchId then { b with undone := true } else b)
              let nextTaskStatus := if needsManual then pauseUnlessHalted prevState.taskStatus else prevState.taskStatus
              let nextState : KernelState :=
                {
                  stateAfterRedact with
                  epoch := prevState.epoch + 1
                  scopeEpochs := bumpScopeEpoch prevState.scopeEpochs batch.scopeId
                  slots := nextSlots
                  batches := nextBatches
                  effects := nextEffects
                  taskStatus := nextTaskStatus
                  pauseReason := if needsManual && nextTaskStatus == .PAUSED then some "MANUAL_COMPENSATION_REQUIRED" else prevState.pauseReason
                }
              let dec : Decision :=
                if needsManual then
                  if nextTaskStatus == .HALTED then { code := .HALT, reason := prevState.haltReason.getD "MANUAL_COMPENSATION_REQUIRED" }
                  else { code := .PAUSE, reason := "MANUAL_COMPENSATION_REQUIRED" }
                else { code := .ALLOW, reason := "ORIGIN_UNDO_APPLIED" }
              commitEntry prevState nextState cleanEnvelope payloadHash true dec compIntents batch.scopeId "*" none EMPTY_SNAPSHOT_HASH o (some undoReport) false

end CertalKernel
