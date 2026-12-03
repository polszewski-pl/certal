import CertalKernel.Types

namespace CertalKernel

structure UndoDepResult where
  blocked : Bool
  reason : Option String := none
  deriving Repr, BEq, DecidableEq

structure LogEntryPreHash where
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
  undoReport : Option UndoReport
  deriving Repr, BEq, DecidableEq

structure KernelOracle where
  scopeHash : KernelState → String → String → Int → String
  diffHash : List StateOp → String
  payloadHash : KernelEvent → String
  envelopeHash : EventEnvelope → String
  effectPayloadHash : String → String
  policyHash : PolicyConfig → String
  entryHash : LogEntryPreHash → String
  effectId : String → Nat → String → String
  compEffectId : String → String
  verifyId : String → Nat → String → WitnessStage → String
  verifySig : ApprovalToken → Bool
  lookupOpId : String → Option OpIndexRecord
  lookupEffectKey : String → String → Option EffectKeyRecord
  isApprovalSpent : String → Bool
  lookupClusterOutcome : String → String → Option ClusterOutcome
  checkUndoDependencies : KernelState → String → String → String → String → UndoDepResult

def dummyOracle : KernelOracle :=
  {
    scopeHash := fun st scopeId classId _ =>
      if scopeId == "*" then "scope_global"
      else s!"scope:{scopeId}:{classId}:{st.slots.length}:{st.pins.length}"
    diffHash := fun ops => s!"diff:{ops.length}"
    payloadHash := fun ev => s!"payload:{ev.kindName}"
    envelopeHash := fun env => s!"envelope:{env.opId}"
    effectPayloadHash := fun payload => payload
    policyHash := fun pol => s!"policy:{pol.schemaVersion}"
    entryHash := fun pre => s!"entry:{pre.serverSeq}:{pre.opId}"
    effectId := fun batchId opIndex effectKey => s!"eff:{batchId}:{opIndex}:{effectKey}"
    compEffectId := fun origId => s!"comp:{origId}"
    verifyId := fun attemptId epoch scopeHash stage =>
      let stStr := match stage with
        | .L0 => "L0"
        | .L1 => "L1"
        | .L2 => "L2"
        | .L3 => "L3"
      s!"ver:{attemptId}:{epoch}:{scopeHash}:{stStr}"
    verifySig := fun _ => true
    lookupOpId := fun _ => none
    lookupEffectKey := fun _ _ => none
    isApprovalSpent := fun _ => false
    lookupClusterOutcome := fun _ _ => none
    checkUndoDependencies := fun _ _ _ _ _ => { blocked := false }
  }

end CertalKernel
