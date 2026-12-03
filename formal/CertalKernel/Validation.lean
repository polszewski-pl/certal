import CertalKernel.Types
import CertalKernel.Common

namespace CertalKernel

def nonEmpty (s : String) : Bool := !s.isEmpty

def originValid : Origin → Bool
  | .Human a => nonEmpty a
  | .Agent a t att => nonEmpty a && nonEmpty t && nonEmpty att
  | .Sensor a => nonEmpty a
  | .System a => nonEmpty a

def approvalValid (a : ApprovalToken) : Bool :=
  nonEmpty a.approvalId &&
  nonEmpty a.humanId &&
  nonEmpty a.attemptId &&
  a.singleUse &&
  a.expiresAtMs ≥ 0 &&
  nonEmpty a.binding.diffHash &&
  nonEmpty a.binding.scopeHash &&
  nonEmpty a.binding.inputSnapshotHash

def optNonNegInt : Option Int → Bool
  | none => true
  | some v => v ≥ 0

def optNonEmpty : Option String → Bool
  | none => true
  | some v => nonEmpty v

/-- Shape of one operation in a batch. Type errors are covered by `hasValidEnvelopeShape`. -/
def opValid (op : StateOp) : Bool :=
  nonEmpty op.objectId && nonEmpty op.classId && nonEmpty op.field && optNonEmpty op.parentObjectId &&
  (match op.externalEffect with
    | none => true
    | some e => nonEmpty e.effectKey && nonEmpty e.recipientId)

def validateEnvelopeShape (env : EventEnvelope) : Option String :=
  if !env.hasValidEnvelopeShape then some "SCHEMA_INVALID"
  else if !nonEmpty env.opId then some "SCHEMA_INVALID"
  else if env.nowMs < 0 then some "SCHEMA_INVALID"
  else if !nonEmpty env.auth.authMethod then some "AUTH_INVALID"
  else if !originValid env.auth.origin then some "AUTH_INVALID"
  else if env.hasFloatInPayload then some "FLOAT_NOT_ALLOWED"
  else
    match env.event with
    | .PolicyUpdated patch _ =>
        if patch.hasValidShape then none else some "SCHEMA_INVALID"
    | .HumanEdit scopeId classId objectId field _ parentOpt ttlOpt =>
        if nonEmpty scopeId && nonEmpty classId && nonEmpty objectId && nonEmpty field &&
           optNonEmpty parentOpt && optNonNegInt ttlOpt
        then none else some "SCHEMA_INVALID"
    | .SetPin pin =>
        if nonEmpty pin.pinId && nonEmpty pin.scopeId && nonEmpty pin.classId &&
           nonEmpty pin.ruleId && nonEmpty pin.ownerId && optNonNegInt pin.expiresAtMs
        then none else some "SCHEMA_INVALID"
    | .RemovePin pinId scopeId reason =>
        if nonEmpty pinId && nonEmpty scopeId && nonEmpty reason then none else some "SCHEMA_INVALID"
    | .HumanHalt scopeId reason =>
        if nonEmpty scopeId && nonEmpty reason then none else some "SCHEMA_INVALID"
    | .HumanReset scopeId reason =>
        if nonEmpty scopeId && nonEmpty reason then none else some "SCHEMA_INVALID"
    | .HumanResume scopeId _ _ _ =>
        if nonEmpty scopeId then none else some "SCHEMA_INVALID"
    | .ExpireUndoWindow scopeId =>
        if nonEmpty scopeId then none else some "SCHEMA_INVALID"
    | .AcquireLease leaseId scopeId classId attemptId ttlOpt _ =>
        if nonEmpty leaseId && nonEmpty scopeId && nonEmpty classId && nonEmpty attemptId && optNonNegInt ttlOpt
        then none else some "SCHEMA_INVALID"
    | .RenewLease leaseId _ ttlOpt =>
        if nonEmpty leaseId && optNonNegInt ttlOpt then none else some "SCHEMA_INVALID"
    | .ReleaseLease leaseId _ =>
        if nonEmpty leaseId then none else some "SCHEMA_INVALID"
    | .OpenAttempt attemptId taskId toolId clusterId executorId scopeId classId expectedScopeHash _ =>
        if nonEmpty attemptId && nonEmpty taskId && nonEmpty toolId && nonEmpty clusterId &&
           nonEmpty executorId && nonEmpty scopeId && nonEmpty classId && nonEmpty expectedScopeHash
        then none else some "SCHEMA_INVALID"
    | .SubmitBatch attemptId executorId leaseId _ expectedScopeHash ops snap _ _ _ _ _ =>
        if nonEmpty attemptId && nonEmpty executorId && nonEmpty leaseId &&
           nonEmpty expectedScopeHash && !ops.isEmpty && nonEmpty snap.hash && ops.all opValid
        then none else some "SCHEMA_INVALID"
    | .WitnessVerdict attemptId verifyId _ _ scopeHash inputSnapshotHash _ _ _ _ =>
        if nonEmpty attemptId && nonEmpty verifyId && nonEmpty scopeHash && nonEmpty inputSnapshotHash
        then none else some "SCHEMA_INVALID"
    | .GrantApproval approval =>
        if approvalValid approval then none else some "SCHEMA_INVALID"
    | .FinalizeBatch attemptId _ =>
        if nonEmpty attemptId then none else some "SCHEMA_INVALID"
    | .CancelAttempt attemptId reason =>
        if nonEmpty attemptId && nonEmpty reason then none else some "SCHEMA_INVALID"
    | .EffectTransition effectId _ _ _ =>
        if nonEmpty effectId then none else some "SCHEMA_INVALID"
    | .OriginUndo batchId scopeId reason _ =>
        if nonEmpty batchId && nonEmpty scopeId && nonEmpty reason then none else some "SCHEMA_INVALID"
    | .RuntimeBudgetReported scopeId _ _ =>
        if nonEmpty scopeId then none else some "SCHEMA_INVALID"

private def invalidPosInt : Option Int → Bool
  | none => false
  | some v => v < 1

private def invalidNonNegInt : Option Int → Bool
  | none => false
  | some v => v < 0

def validatePolicyBounds (patch : PolicyPatch) : Option String :=
  if invalidPosInt patch.schemaVersion then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.maxAttempts then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.maxFailStreak then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.maxConflictStreak then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.maxCpuMs then some "INVALID_POLICY_BOUNDS"
  else if invalidNonNegInt patch.maxCostMicroUnits then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.maxReconcileAttempts then some "INVALID_POLICY_BOUNDS"
  else if invalidNonNegInt patch.undoWindowTtlMs then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.autoPinTtlMs then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.defaultLeaseTtlMs then some "INVALID_POLICY_BOUNDS"
  else if invalidPosInt patch.maxConcurrentPerScope then some "INVALID_POLICY_BOUNDS"
  else if invalidNonNegInt patch.minImprovementMicroUnits then some "INVALID_POLICY_BOUNDS"
  else if match patch.maxEventBytes with
    | none => false
    | some v => v < 1024
    then some "INVALID_POLICY_BOUNDS"
  else if match patch.resourcePoolCapacity with
    | none => false
    | some cap =>
        !cap.hasValidShape ||
        invalidNonNegInt cap.inferenceSlots ||
        invalidNonNegInt cap.witnessSlots ||
        invalidNonNegInt cap.mutationSlots
    then some "INVALID_POLICY_BOUNDS"
  else if match patch.requiredWitnessStages with
    | none => false
    | some stages => stages.isEmpty
    then some "INVALID_POLICY_BOUNDS"
  else none

def eventScopeAndClass (state : KernelState) : KernelEvent → (String × String)
  | .HumanEdit scopeId classId _ _ _ _ _ => (scopeId, classId)
  | .AcquireLease _ scopeId classId _ _ _ => (scopeId, classId)
  | .OpenAttempt _ _ _ _ _ scopeId classId _ _ => (scopeId, classId)
  | .SetPin pin => (pin.scopeId, pin.classId)
  | .RemovePin _ scopeId _ => (scopeId, "*")
  | .HumanHalt scopeId _ => (scopeId, "*")
  | .HumanResume scopeId _ _ _ => (scopeId, "*")
  | .HumanReset scopeId _ => (scopeId, "*")
  | .OriginUndo _ scopeId _ _ => (scopeId, "*")
  | .ExpireUndoWindow scopeId => (scopeId, "*")
  | .RuntimeBudgetReported scopeId _ _ => (scopeId, "*")
  | .PolicyUpdated _ scopeOpt => (scopeOpt.getD "*", "*")
  | .RenewLease leaseId _ _ =>
      match state.leases.find? (fun x => x.leaseId == leaseId) with
      | some l => (l.scopeId, l.classId)
      | none => ("*", "*")
  | .ReleaseLease leaseId _ =>
      match state.leases.find? (fun x => x.leaseId == leaseId) with
      | some l => (l.scopeId, l.classId)
      | none => ("*", "*")
  | .SubmitBatch attemptId _ _ _ _ _ _ _ _ _ _ _ =>
      match state.activeAttempts.find? (fun x => x.attemptId == attemptId) with
      | some a => (a.scopeId, a.classId)
      | none => ("*", "*")
  | .WitnessVerdict attemptId _ _ _ _ _ _ _ _ _ =>
      match state.activeAttempts.find? (fun x => x.attemptId == attemptId) with
      | some a => (a.scopeId, a.classId)
      | none => ("*", "*")
  | .FinalizeBatch attemptId _ =>
      match state.activeAttempts.find? (fun x => x.attemptId == attemptId) with
      | some a => (a.scopeId, a.classId)
      | none => ("*", "*")
  | .CancelAttempt attemptId _ =>
      match state.activeAttempts.find? (fun x => x.attemptId == attemptId) with
      | some a => (a.scopeId, a.classId)
      | none => ("*", "*")
  | .GrantApproval approval =>
      match state.activeAttempts.find? (fun x => x.attemptId == approval.attemptId) with
      | some a => (a.scopeId, a.classId)
      | none => ("*", "*")
  | .EffectTransition effectId _ _ _ =>
      match state.effects.find? (fun x => x.effectId == effectId) with
      | some e => (e.scopeId, e.classId)
      | none => ("*", "*")

end CertalKernel
