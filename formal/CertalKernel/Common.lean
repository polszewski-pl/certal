import CertalKernel.Types
import CertalKernel.Oracle

namespace CertalKernel

def HASH_ALG : String := "sha256-jcs-v1"
/-- Version of the state, of a log entry and of a checkpoint. -/
def SCHEMA_VERSION : Nat := 2
def GENESIS_HASH : String := "0000000000000000000000000000000000000000000000000000000000000000"
def EMPTY_SNAPSHOT_HASH : String := "empty_snapshot_v1"

def RECENT_OPS_LIMIT : Nat := 64
def RECENT_ARCHIVED_ATTEMPTS_LIMIT : Nat := 32
def RECENT_SPENT_APPROVALS_LIMIT : Nat := 64
def RECENT_CLUSTERS_LIMIT : Nat := 64
def MAX_RETAINED_BATCHES : Nat := 128
def MAX_RETAINED_EFFECTS : Nat := 256

def DEFAULT_POLICY : PolicyConfig :=
  {
    schemaVersion := 1
    maxAttempts := 20
    maxFailStreak := 3
    maxConflictStreak := 5
    maxCpuMs := 60000
    maxCostMicroUnits := 10000000
    maxReconcileAttempts := 3
    undoWindowTtlMs := 3600000
    autoPinTtlMs := 600000
    defaultLeaseTtlMs := 30000
    maxConcurrentPerScope := 4
    resourcePoolCapacity := { inferenceSlots := 4, witnessSlots := 4, mutationSlots := 6 }
    minImprovementMicroUnits := 1
    escalatePartialToC2 := true
    denyPartial := false
    escalateSoftPinToC2 := false
    enforceApprovalSignature := true
    enforceAutonomyLadder := true
    maxEventBytes := 65536
    requiredWitnessStages := [.L0, .L1, .L2, .L3]
  }

def mkSlotKey (scopeId classId objectId field : String) : SlotKey :=
  { scopeId, classId, objectId, field }

def slotKeyString (k : SlotKey) : String :=
  k.scopeId ++ "\x00" ++ k.classId ++ "\x00" ++ k.objectId ++ "\x00" ++ k.field

def lookupSlot : List (SlotKey × StateSlotValue) → SlotKey → Option StateSlotValue
  | [], _ => none
  | (k, v) :: rest, target => if k = target then some v else lookupSlot rest target

def upsertSlot : List (SlotKey × StateSlotValue) → SlotKey → StateSlotValue → List (SlotKey × StateSlotValue)
  | [], target, val => [(target, val)]
  | (k, v) :: rest, target, val =>
      if k = target then (target, val) :: rest
      else (k, v) :: upsertSlot rest target val

def lookupToolStats : List (String × ToolClusterStats) → String → ToolClusterStats
  | [], _ => { cleanCount := 0, violationCount := 0 }
  | (k, v) :: rest, target =>
      if k == target then v else lookupToolStats rest target

def upsertToolStats : List (String × ToolClusterStats) → String → ToolClusterStats → List (String × ToolClusterStats)
  | [], target, val => [(target, val)]
  | (k, v) :: rest, target, val =>
      if k == target then (target, val) :: rest
      else (k, v) :: upsertToolStats rest target val

def lookupScopeEpoch : List (String × Nat) → String → Nat
  | [], _ => 0
  | (k, v) :: rest, target => if k == target then v else lookupScopeEpoch rest target

def bumpScopeEpoch : List (String × Nat) → String → List (String × Nat)
  | [], target => [(target, 1)]
  | (k, v) :: rest, target =>
      if k == target then (k, v + 1) :: rest
      else (k, v) :: bumpScopeEpoch rest target

/-- Epoch that decides whether agent work in a scope is still valid. Scope "*" uses the global epoch. -/
def scopeEpochOf (state : KernelState) (scopeId : String) : Nat :=
  if scopeId == "*" then state.epoch
  else lookupScopeEpoch state.scopeEpochs scopeId + lookupScopeEpoch state.scopeEpochs "*"

def insertByKey {α : Type} (key : α → String) (x : α) : List α → List α
  | [] => [x]
  | y :: ys =>
      if key x ≤ key y then x :: y :: ys
      else y :: insertByKey key x ys

def sortByKey {α : Type} (key : α → String) : List α → List α
  | [] => []
  | x :: xs => insertByKey key x (sortByKey key xs)

def takeLastN {α : Type} (limit : Nat) (xs : List α) : List α :=
  if xs.length > limit then xs.drop (xs.length - limit) else xs

def maxInt (a b : Int) : Int :=
  if a ≥ b then a else b

def pinMatches (pin : PinPolicy) (scopeId classId : String) : Bool :=
  let scopeOk := pin.scopeId == scopeId || pin.scopeId == "*"
  let classOk := pin.classId == classId || pin.classId == "*"
  scopeOk && classOk

def leaseMatches (lease : Lease2D) (scopeId classId : String) : Bool :=
  if lease.scopeId != scopeId then false
  else lease.classId == "*" || classId == "*" || lease.classId == classId

def activeLeasesAt (leases : List Lease2D) (nowMs : Int) : List Lease2D :=
  leases.filter (fun l => l.expiresAtMs > nowMs)

def activePinsAt (pins : List PinPolicy) (nowMs : Int) : List PinPolicy :=
  pins.filter (fun p => match p.expiresAtMs with
    | none => true
    | some exp => nowMs < exp)

/-- True when a pin with this id exists that the actor may not replace or remove:
a hard pin, a timed pin, or a soft pin owned by someone else. -/
def touchesForeignPin (pins : List PinPolicy) (pinId actorId : String) : Bool :=
  pins.any (fun p => p.pinId == pinId && (p.kind != .N || p.ownerId != actorId))

def pauseUnlessHalted : TaskStatus → TaskStatus
  | .HALTED => .HALTED
  | _ => .PAUSED

def sortIntents (intents : List Intent) : List Intent :=
  sortByKey Intent.sortKey intents

def appendRecentOp (recentOps : List OpIndexRecord) (rec : OpIndexRecord) : List OpIndexRecord :=
  takeLastN RECENT_OPS_LIMIT (recentOps ++ [rec])

def findOpInList (opId : String) : List OpIndexRecord → Option OpIndexRecord
  | [] => none
  | r :: rest => if r.opId == opId then some r else findOpInList opId rest

def lookupOp (state : KernelState) (env : EventEnvelope) (o : KernelOracle) : Option OpIndexRecord :=
  match o.lookupOpId env.opId with
  | some r => some r
  | none => findOpInList env.opId state.recentOps

def commitEntry
    (prevState : KernelState)
    (nextStateDraft : KernelState)
    (envelope : EventEnvelope)
    (payloadHash : String)
    (applied : Bool)
    (decision : Decision)
    (intents : List Intent)
    (scopeId : String)
    (classId : String)
    (diffHash : Option String)
    (inputSnapshotHash : String)
    (o : KernelOracle)
    (undoReport : Option UndoReport := none)
    (skipOpIndex : Bool := false) : StepResult :=
  let nextSeq := prevState.serverSeq + 1
  let scopeHash := o.scopeHash nextStateDraft scopeId classId envelope.nowMs
  let preHash : LogEntryPreHash :=
    {
      schemaVersion := SCHEMA_VERSION
      hashAlg := HASH_ALG
      serverSeq := nextSeq
      opId := envelope.opId
      payloadHash := payloadHash
      envelopeHash := o.envelopeHash envelope
      timestampMs := envelope.nowMs
      origin := envelope.auth.origin
      scopeId := scopeId
      classId := classId
      epoch := nextStateDraft.epoch
      scopeHash := scopeHash
      inputSnapshotHash := inputSnapshotHash
      diffHash := diffHash
      kind := envelope.event.kindName
      applied := applied
      decision := decision
      prevEntryHash := prevState.lastEntryHash
      undoReport := undoReport
    }
  let entryHash := o.entryHash preHash
  let logEntry : LogEntry :=
    {
      schemaVersion := SCHEMA_VERSION
      hashAlg := HASH_ALG
      serverSeq := nextSeq
      opId := envelope.opId
      payloadHash := payloadHash
      envelopeHash := o.envelopeHash envelope
      timestampMs := envelope.nowMs
      origin := envelope.auth.origin
      scopeId := scopeId
      classId := classId
      epoch := nextStateDraft.epoch
      scopeHash := scopeHash
      inputSnapshotHash := inputSnapshotHash
      diffHash := diffHash
      kind := envelope.event.kindName
      applied := applied
      decision := decision
      prevEntryHash := prevState.lastEntryHash
      entryHash := entryHash
      undoReport := undoReport
    }
  let nextRecentOps :=
    if skipOpIndex then nextStateDraft.recentOps
    else appendRecentOp nextStateDraft.recentOps
      {
        opId := envelope.opId
        payloadHash := payloadHash
        decision := decision
        applied := applied
        serverSeq := nextSeq
        undoReport := undoReport
      }
  let finalState : KernelState :=
    {
      nextStateDraft with
      serverSeq := nextSeq
      lastNowMs := maxInt prevState.lastNowMs envelope.nowMs
      lastEntryHash := entryHash
      recentOps := nextRecentOps
      metrics :=
        {
          nextStateDraft.metrics with
          rejectedCount := nextStateDraft.metrics.rejectedCount + (if applied then 0 else 1)
        }
    }
  {
    state := finalState
    decision := decision
    intents := sortIntents intents
    logEntry := some logEntry
    idempotentReplay := false
    schemaRejected := false
    undoReport := undoReport
  }

def recordFailStreak (state : KernelState) (reason : String) : (KernelState × Decision) :=
  let nextFail := state.budgets.failStreak + 1
  let shouldHalt := nextFail ≥ state.policy.maxFailStreak
  let decision : Decision :=
    if shouldHalt then { code := .HALT, reason := "FAIL_STREAK_EXCEEDED:" ++ reason }
    else { code := .REJECT, reason := reason }
  let nextState : KernelState :=
    {
      state with
      taskStatus := if shouldHalt then .HALTED else state.taskStatus
      haltReason := if shouldHalt then some ("FAIL_STREAK_EXCEEDED:" ++ reason) else state.haltReason
      budgets := { state.budgets with failStreak := nextFail }
    }
  (nextState, decision)

def recordConflictStreak (state : KernelState) (reason : String) : (KernelState × Decision) :=
  let nextConflict := state.budgets.conflictStreak + 1
  let shouldPause := nextConflict ≥ state.policy.maxConflictStreak
  let decision : Decision :=
    if shouldPause then { code := .PAUSE, reason := "CONTENTION_LIMIT:" ++ reason }
    else { code := .REJECT, reason := reason }
  let active := state.taskStatus == .ACTIVE
  let nextState : KernelState :=
    {
      state with
      taskStatus := if shouldPause && active then .PAUSED else state.taskStatus
      pauseReason := if shouldPause && active then some ("CONTENTION_LIMIT:" ++ reason) else state.pauseReason
      budgets := { state.budgets with conflictStreak := nextConflict }
    }
  (nextState, decision)

def replaceAttempt (attempts : List AttemptState) (updated : AttemptState) : List AttemptState :=
  attempts.map (fun a => if a.attemptId == updated.attemptId then updated else a)

def archiveAttempt (state : KernelState) (archived : AttemptState) : (List AttemptState × List AttemptState) :=
  let active := state.activeAttempts.filter (fun a => a.attemptId != archived.attemptId)
  let recent := takeLastN RECENT_ARCHIVED_ATTEMPTS_LIMIT (state.recentArchivedAttempts ++ [archived])
  (active, recent)

def replaceEffect (effects : List EffectRecord) (updated : EffectRecord) : List EffectRecord :=
  effects.map (fun e => if e.effectId == updated.effectId then updated else e)

def isPauseApprovalReason : Option String → Bool
  | some "APPROVAL_REQUIRED" => true
  | some "IRREVERSIBLE_APPROVAL" => true
  | some "PARTIAL_INPUT_APPROVAL" => true
  | some "SOFT_PIN_APPROVAL" => true
  | some "COST_REGRESSION_APPROVAL" => true
  | _ => false

def isPauseApprovalOrAutonomyReason (r : Option String) : Bool :=
  isPauseApprovalReason r || r == some "AUTONOMY_APPROVAL_REQUIRED"

-- Lemmas used in Proofs.lean

theorem pauseUnlessHalted_halted : pauseUnlessHalted .HALTED = .HALTED := rfl

theorem recordFailStreak_halted (s : KernelState) (reason : String)
    (hs : s.taskStatus = .HALTED) :
    (recordFailStreak s reason).1.taskStatus = .HALTED := by
  unfold recordFailStreak
  dsimp only
  split <;> simp [hs]

theorem recordConflictStreak_halted_iff (s : KernelState) (reason : String) :
    (recordConflictStreak s reason).1.taskStatus = .HALTED ↔ s.taskStatus = .HALTED := by
  unfold recordConflictStreak
  dsimp only
  cases h : s.taskStatus
  · split <;> simp
  · split <;> simp
  · have hb : (TaskStatus.HALTED == TaskStatus.ACTIVE) = false := rfl
    simp [hb]

theorem recordConflictStreak_keeps_halted (s : KernelState) (reason : String)
    (hs : s.taskStatus = .HALTED) :
    (recordConflictStreak s reason).1.taskStatus = .HALTED :=
  (recordConflictStreak_halted_iff s reason).mpr hs

theorem commitEntry_taskStatus (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.taskStatus = n.taskStatus := by
  rfl

theorem commitEntry_undoReport (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).undoReport = ur := by
  rfl

theorem commitEntry_applied (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).logEntry.map LogEntry.applied = some app := by
  rfl

theorem commitEntry_decision (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).decision = dec := by
  rfl

theorem commitEntry_intents (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).intents = sortIntents ints := by
  rfl

theorem commitEntry_slots (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.slots = n.slots := by
  rfl

theorem commitEntry_pins (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.pins = n.pins := by
  rfl

theorem commitEntry_epoch (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.epoch = n.epoch := by
  rfl

theorem commitEntry_scopeEpochs (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.scopeEpochs = n.scopeEpochs := by
  rfl

theorem commitEntry_leases (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.leases = n.leases := by
  rfl

theorem commitEntry_effects (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.effects = n.effects := by
  rfl

theorem commitEntry_spentApprovals (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.spentApprovals = n.spentApprovals := by
  rfl

theorem commitEntry_activeAttempts (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.activeAttempts = n.activeAttempts := by
  rfl

theorem commitEntry_nextLeaseEpoch (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.nextLeaseEpoch = n.nextLeaseEpoch := by
  rfl

theorem commitEntry_budgets (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.budgets = n.budgets := by
  rfl

theorem commitEntry_toolClusterStats (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.toolClusterStats = n.toolClusterStats := by
  rfl

theorem commitEntry_clusters (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.clusters = n.clusters := by
  rfl

theorem commitEntry_lastNowMs (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.lastNowMs = maxInt p.lastNowMs env.nowMs := by
  rfl

theorem commitEntry_policy (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.policy = n.policy := by
  rfl

theorem commitEntry_pauseReason (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.pauseReason = n.pauseReason := by
  rfl

theorem commitEntry_haltReason (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.haltReason = n.haltReason := by
  rfl

theorem commitEntry_recentOps (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.recentOps =
      if skip then n.recentOps
      else appendRecentOp n.recentOps
        { opId := env.opId, payloadHash := ph, decision := dec, applied := app,
          serverSeq := p.serverSeq + 1, undoReport := ur } := by
  rfl

theorem commitEntry_recentArchivedAttempts (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.recentArchivedAttempts = n.recentArchivedAttempts := by
  rfl

theorem commitEntry_batches (p n : KernelState) (env : EventEnvelope) (ph : String)
    (app : Bool) (dec : Decision) (ints : List Intent) (sid cid : String)
    (dh : Option String) (sh : String) (o : KernelOracle)
    (ur : Option UndoReport) (skip : Bool) :
    (commitEntry p n env ph app dec ints sid cid dh sh o ur skip).state.batches = n.batches := by
  rfl

theorem lookupSlot_upsertSlot_eq (slots : List (SlotKey × StateSlotValue)) (k : SlotKey) (v : StateSlotValue) :
    lookupSlot (upsertSlot slots k v) k = some v := by
  induction slots with
  | nil => simp [upsertSlot, lookupSlot]
  | cons hd tl ih =>
      rcases hd with ⟨hk, hv⟩
      by_cases h : hk = k
      · simp [upsertSlot, lookupSlot, h]
      · simp [upsertSlot, lookupSlot, h, ih]

theorem lookupSlot_upsertSlot_ne (slots : List (SlotKey × StateSlotValue)) (k target : SlotKey)
    (v : StateSlotValue) (hne : target ≠ k) :
    lookupSlot (upsertSlot slots k v) target = lookupSlot slots target := by
  induction slots with
  | nil =>
      simp [upsertSlot, lookupSlot, Ne.symm hne]
  | cons hd tl ih =>
      rcases hd with ⟨hk, hv⟩
      by_cases h1 : hk = k
      · simp [upsertSlot, lookupSlot, h1, Ne.symm hne]
      · by_cases h2 : hk = target
        · simp [upsertSlot, lookupSlot, h2, hne]
        · simp [upsertSlot, lookupSlot, h1, h2, ih]

end CertalKernel
