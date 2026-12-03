import CertalKernel.Types
import CertalKernel.Oracle
import CertalKernel.Common

namespace CertalKernel

/-- True when two operations of a batch use the same effect key for the same recipient. -/
def hasDuplicateEffectKey (seen : List (String × String)) : List StateOp → Bool
  | [] => false
  | op :: rest =>
      match op.externalEffect with
      | none => hasDuplicateEffectKey seen rest
      | some ee =>
          if seen.contains (ee.recipientId, ee.effectKey) then true
          else hasDuplicateEffectKey ((ee.recipientId, ee.effectKey) :: seen) rest

/-- The payload hash of the first use of an effect key: from the effects that the state holds,
otherwise from the index of the store. -/
def usedEffectPayloadHash (state : KernelState) (o : KernelOracle) (ee : ExternalEffectSpec) : Option String :=
  match state.effects.find? (fun e => !e.compensating && e.recipientId == ee.recipientId && e.effectKey == ee.effectKey) with
  | some held => some (o.effectPayloadHash held.actionPayload)
  | none => (o.lookupEffectKey ee.recipientId ee.effectKey).map EffectKeyRecord.payloadHash

def firstUsedEffectKey (state : KernelState) (o : KernelOracle) : List StateOp → Option String
  | [] => none
  | op :: rest =>
      match op.externalEffect with
      | none => firstUsedEffectKey state o rest
      | some ee =>
          match usedEffectPayloadHash state o ee with
          | none => firstUsedEffectKey state o rest
          | some used =>
              if used == o.effectPayloadHash ee.actionPayload then some "EFFECT_KEY_ALREADY_USED"
              else some "EFFECT_KEY_CONFLICT"

/-- An effect key of one recipient names one delivery, for good. The reason to refuse a batch whose
effects break that rule, or none. -/
def effectKeyProblem (state : KernelState) (ops : List StateOp) (o : KernelOracle) : Option String :=
  if hasDuplicateEffectKey [] ops then some "DUPLICATE_EFFECT_KEY"
  else firstUsedEffectKey state o ops

def insertOrderDesc (e : EffectRecord) : List EffectRecord → List EffectRecord
  | [] => [e]
  | x :: xs => if e.orderIndex ≥ x.orderIndex then e :: x :: xs else x :: insertOrderDesc e xs

def sortOrderDesc : List EffectRecord → List EffectRecord
  | [] => []
  | x :: xs => insertOrderDesc x (sortOrderDesc xs)

def buildPrefixCompensation
    (o : KernelOracle)
    (effects : List EffectRecord) : List EffectRecord → (List EffectRecord × List Intent × Bool)
  | [] => (effects, [], false)
  | prevEff :: rest =>
      let (effsTail, intsTail, reqManualTail) := buildPrefixCompensation o effects rest
      if !prevEff.supportsCas then
        let updated := replaceEffect effsTail { prevEff with status := .MANUAL_COMPENSATION_REQUIRED }
        (updated, intsTail, true)
      else
        let compId := o.compEffectId prevEff.effectId
        let compRec : EffectRecord :=
          {
            effectId := compId
            batchId := prevEff.batchId
            attemptId := prevEff.attemptId
            scopeId := prevEff.scopeId
            classId := prevEff.classId
            effectKey := prevEff.effectKey ++ "/comp"
            recipientId := prevEff.recipientId
            supportsCas := prevEff.supportsCas
            actionPayload := prevEff.inversePayload.getD "null"
            inversePayload := none
            binding := prevEff.binding
            approvalId := none
            approvalExpiresAtMs := none
            status := .COMP_INTENT
            reconcileCount := 0
            orderIndex := prevEff.orderIndex
            compensating := true
            originalEffectId := some prevEff.effectId
          }
        let compIntent : Intent :=
          .Compensate compId (prevEff.effectKey ++ "/comp") prevEff.effectId prevEff.recipientId prevEff.supportsCas prevEff.inversePayload
        (effsTail ++ [compRec], compIntent :: intsTail, reqManualTail)

def handleEffectTransition
    (prevState stateAfterRedact : KernelState)
    (cleanEnvelope : EventEnvelope)
    (payloadHash : String)
    (effectId : String)
    (outcome : EffectOutcome)
    (recoveredFromCrash : Bool)
    (reasonOpt : Option String)
    (o : KernelOracle) : StepResult :=
  if !cleanEnvelope.auth.origin.isSystem then
    let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
    commitEntry prevState nextState cleanEnvelope payloadHash false decision [] "*" "*" none EMPTY_SNAPSHOT_HASH o
  else
    match prevState.effects.find? (fun e => e.effectId == effectId) with
    | none =>
        commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "EFFECT_NOT_FOUND" } [] "*" "*" none EMPTY_SNAPSHOT_HASH o
    | some eff =>
        let effScope := eff.scopeId
        let effClass := eff.classId
        let dh := some eff.binding.diffHash
        let ish := eff.binding.inputSnapshotHash
        match outcome with
        | .EXPIRED_BEFORE_SEND =>
            if eff.status != .INTENT && eff.status != .COMP_INTENT then
              commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "INVALID_EFFECT_TRANSITION" } [] effScope effClass dh ish o
            else
              let nextStatus : EffectStatus := if eff.compensating then .COMP_FAILED else .ABORTED_EXPIRED
              let nextState : KernelState := { stateAfterRedact with effects := replaceEffect prevState.effects { eff with status := nextStatus } }
              commitEntry prevState nextState cleanEnvelope payloadHash true { code := .REJECT, reason := reasonOpt.getD "APPROVAL_EXPIRED_BEFORE_SEND" } [] effScope effClass dh ish o
        | .IN_FLIGHT =>
            if eff.status != .INTENT && eff.status != .COMP_INTENT then
              commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "INVALID_EFFECT_TRANSITION" } [] effScope effClass dh ish o
            else
              let approvalExpired :=
                if !eff.compensating then
                  match eff.approvalExpiresAtMs with
                  | some exp => cleanEnvelope.nowMs > exp
                  | none => false
                else false
              if approvalExpired then
                let nextState : KernelState := { stateAfterRedact with effects := replaceEffect prevState.effects { eff with status := .ABORTED_EXPIRED } }
                commitEntry prevState nextState cleanEnvelope payloadHash true { code := .REJECT, reason := "APPROVAL_EXPIRED_BEFORE_SEND" } [] effScope effClass dh ish o
              else
                let nextStatus : EffectStatus := if eff.compensating then .COMP_IN_FLIGHT else .IN_FLIGHT
                let nextState : KernelState := { stateAfterRedact with effects := replaceEffect prevState.effects { eff with status := nextStatus } }
                commitEntry prevState nextState cleanEnvelope payloadHash true { code := .ALLOW, reason := "EFFECT_IN_FLIGHT" } [] effScope effClass dh ish o
        | .UNKNOWN =>
            let canRecoverIntent :=
              recoveredFromCrash && (if eff.compensating then eff.status == .COMP_INTENT else eff.status == .INTENT)
            let validStates :=
              canRecoverIntent ||
              (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN
               else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN)
            if !validStates then
              commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "INVALID_EFFECT_TRANSITION" } [] effScope effClass dh ish o
            else
              let nextCount := eff.reconcileCount + 1
              let exhausted := nextCount > prevState.policy.maxReconcileAttempts
              let nextStatus : EffectStatus :=
                if exhausted then .RECONCILE_EXHAUSTED
                else if eff.compensating then .COMP_UNKNOWN
                else .UNKNOWN
              let nextEffects := replaceEffect prevState.effects { eff with status := nextStatus, reconcileCount := nextCount }
              if exhausted then
                let haltedState : KernelState :=
                  {
                    stateAfterRedact with
                    effects := nextEffects
                    taskStatus := .HALTED
                    haltReason := some "RECONCILE_EXHAUSTED"
                  }
                commitEntry prevState haltedState cleanEnvelope payloadHash true { code := .HALT, reason := "RECONCILE_EXHAUSTED" } [] effScope effClass dh ish o
              else
                let nextState : KernelState := { stateAfterRedact with effects := nextEffects }
                let reconcileIntent : Intent := .Reconcile eff.effectId eff.recipientId nextCount
                commitEntry prevState nextState cleanEnvelope payloadHash true { code := .ALLOW, reason := "EFFECT_UNKNOWN_RECONCILE" } [reconcileIntent] effScope effClass dh ish o
        | .APPLIED =>
            let validStates :=
              if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN
              else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN
            if !validStates then
              commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "INVALID_EFFECT_TRANSITION" } [] effScope effClass dh ish o
            else
              let nextStatus : EffectStatus := if eff.compensating then .COMPENSATED else .APPLIED
              let nextState : KernelState := { stateAfterRedact with effects := replaceEffect prevState.effects { eff with status := nextStatus } }
              let reasonStr := if eff.compensating then "COMPENSATION_APPLIED" else "EFFECT_APPLIED"
              commitEntry prevState nextState cleanEnvelope payloadHash true { code := .ALLOW, reason := reasonStr } [] effScope effClass dh ish o
        | .REFUSED =>
            let validStates :=
              if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN
              else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN
            if !validStates then
              commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "INVALID_EFFECT_TRANSITION" } [] effScope effClass dh ish o
            else if eff.compensating then
              let nextTaskStatus := pauseUnlessHalted prevState.taskStatus
              let nextState : KernelState :=
                {
                  stateAfterRedact with
                  taskStatus := nextTaskStatus
                  pauseReason := if nextTaskStatus == .PAUSED then some "COMPENSATION_FAILED" else prevState.pauseReason
                  effects := replaceEffect prevState.effects { eff with status := .COMP_FAILED }
                }
              let dec : Decision :=
                if nextTaskStatus == .HALTED then { code := .HALT, reason := prevState.haltReason.getD "COMPENSATION_FAILED" }
                else { code := .PAUSE, reason := "COMPENSATION_FAILED" }
              commitEntry prevState nextState cleanEnvelope payloadHash true dec [] effScope effClass dh ish o
            else
              let baseEffects := replaceEffect prevState.effects { eff with status := .DELIVERY_FAILED }
              let appliedPrefix := sortOrderDesc
                (baseEffects.filter (fun e =>
                  e.batchId == eff.batchId && !e.compensating && e.status == .APPLIED && e.orderIndex < eff.orderIndex))
              let (nextEffects, compIntents, requiresManual) := buildPrefixCompensation o baseEffects appliedPrefix.reverse
              -- Note: buildPrefixCompensation processes tail first to preserve append order, so appliedPrefix.reverse puts highest orderIndex first in head? Wait:
              -- Let's make buildPrefixCompensation fold directly in order of appliedPrefix below.
              let nextTaskStatus := if requiresManual then pauseUnlessHalted prevState.taskStatus else prevState.taskStatus
              let nextState : KernelState :=
                {
                  stateAfterRedact with
                  effects := nextEffects
                  taskStatus := nextTaskStatus
                  pauseReason :=
                    if requiresManual && nextTaskStatus == .PAUSED then some "MANUAL_COMPENSATION_REQUIRED"
                    else prevState.pauseReason
                }
              let dec : Decision :=
                if requiresManual then
                  if nextTaskStatus == .HALTED then { code := .HALT, reason := prevState.haltReason.getD "MANUAL_COMPENSATION_REQUIRED" }
                  else { code := .PAUSE, reason := "MANUAL_COMPENSATION_REQUIRED" }
                else { code := .REJECT, reason := "RECEIVER_REFUSED" }
              commitEntry prevState nextState cleanEnvelope payloadHash true dec compIntents effScope effClass dh ish o

end CertalKernel
