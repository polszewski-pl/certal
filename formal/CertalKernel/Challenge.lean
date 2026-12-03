import CertalKernel.Types
import CertalKernel.Oracle
import CertalKernel.Common
import CertalKernel.Validation
import CertalKernel.Leases
import CertalKernel.Witness
import CertalKernel.Effects
import CertalKernel.Undo
import CertalKernel.Step

namespace CertalKernel

-- Statements of theorems T01–T27 and R01, and of the non-vacuity lemmas V01–V04.
-- T05 and T06 state freshness in terms of the scope epoch (`scopeEpochOf`), not the global epoch.

abbrev T01_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle),
    s.taskStatus = .HALTED →
    ¬(env.event.isHumanReset = true ∧ env.auth.origin.isHuman = true) →
    (step s env o).state.taskStatus = .HALTED

abbrev T02_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.nowMs < s.lastNowMs →
    let r := step s env o
    r.logEntry.map LogEntry.applied = some false ∧
    r.decision = { code := .REJECT, reason := "CLOCK_REGRESSION" } ∧
    r.state.slots = s.slots ∧
    r.state.taskStatus = s.taskStatus ∧
    r.state.epoch = s.epoch ∧
    r.state.batches = s.batches ∧
    r.state.effects = s.effects

abbrev T03_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle) (rec : OpIndexRecord),
    validateEnvelopeShape env = none →
    lookupOp s env o = some rec →
    rec.payloadHash = o.payloadHash env.event →
    let r := step s env o
    r.idempotentReplay = true ∧
    r.logEntry = none ∧
    r.intents = [] ∧
    r.state = s

abbrev T04_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle) (rec : OpIndexRecord),
    validateEnvelopeShape env = none →
    lookupOp s env o = some rec →
    rec.payloadHash ≠ o.payloadHash env.event →
    let r := step s env o
    r.logEntry.map LogEntry.applied = some false ∧
    (r.decision.code = .REJECT ∨ r.decision.code = .HALT)

abbrev T05_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (attemptId : String) (approvalIdOpt : Option String),
    lookupOp s env o = none →
    env.event = .FinalizeBatch attemptId approvalIdOpt →
    (step s env o).decision.code = .ALLOW →
    ∃ a ∈ s.activeAttempts,
      a.attemptId = attemptId ∧
      a.status = .VERIFIED ∧
      a.openedAtEpoch = scopeEpochOf s a.scopeId ∧
      (∃ bind snap,
        a.binding = some bind ∧
        a.snapshot = some snap ∧
        bind.scopeHash = o.scopeHash s a.scopeId a.classId env.nowMs) ∧
      (∀ op ∈ a.ops, a.classId = "*" ∨ op.classId = a.classId) ∧
      checkOpsBaseConsistency s a.scopeId a.ops = true

abbrev T06_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (attemptId verifyId : String) (stage : WitnessStage) (ep : Nat)
    (scHash inpHash : String) (verdict : WitnessVerdictCode) (cpuMs : Nat)
    (nearMissPassed : Bool) (opt : Option OptimizationVector),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    s.taskStatus = .ACTIVE →
    env.auth.origin.isSystem = true →
    env.event = .WitnessVerdict attemptId verifyId stage ep scHash inpHash verdict cpuMs nearMissPassed opt →
    (∀ a ∈ s.activeAttempts,
      a.attemptId = attemptId →
      a.status = .VERIFYING →
      ∀ pv, a.pendingVerify = some pv →
        ¬(pv.verifyId = verifyId ∧
          pv.stage = stage ∧
          pv.epoch = ep ∧
          pv.epoch = scopeEpochOf s a.scopeId ∧
          pv.scopeHash = scHash ∧
          pv.scopeHash = o.scopeHash s a.scopeId a.classId env.nowMs ∧
          pv.inputSnapshotHash = inpHash)) →
    let r := step s env o
    r.decision = { code := .REJECT, reason := "ORPHAN_VERDICT" } ∧
    r.logEntry.map LogEntry.applied = some false

abbrev T07_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (attemptId : String) (approvalIdOpt : Option String),
    lookupOp s env o = none →
    env.event = .FinalizeBatch attemptId approvalIdOpt →
    (step s env o).decision.code = .ALLOW →
    ∃ a ∈ s.activeAttempts,
      a.attemptId = attemptId ∧
      ((∃ op ∈ a.ops, op.reversibility = .IRREVERSIBLE) →
        ∃ appr bind,
          a.approval = some appr ∧
          a.binding = some bind ∧
          appr.attemptId = a.attemptId ∧
          env.nowMs ≤ appr.expiresAtMs ∧
          o.isApprovalSpent appr.approvalId = false ∧
          appr.approvalId ∉ s.spentApprovals ∧
          appr.binding = bind ∧
          (s.policy.enforceApprovalSignature = true →
            appr.signature.isSome = true ∧ o.verifySig appr = true) ∧
          appr.approvalId ∈ (step s env o).state.spentApprovals)

abbrev T08_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle) (appr : ApprovalToken),
    lookupOp s env o = none →
    (o.isApprovalSpent appr.approvalId = true ∨ appr.approvalId ∈ s.spentApprovals) →
    ((env.event = .GrantApproval appr → (step s env o).decision.code ≠ .ALLOW) ∧
     (∀ attemptId, env.event = .FinalizeBatch attemptId (some appr.approvalId) →
       (step s env o).decision.code ≠ .ALLOW))

abbrev T09_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle) (attemptId : String),
    lookupOp s env o = none →
    s.policy.enforceAutonomyLadder = true →
    (∀ a ∈ s.activeAttempts, a.attemptId = attemptId → (computeToolAutonomy s a.toolId).tier = .SHADOW) →
    ((∀ execId lId lEp expSh ops snap opt bCpu reqNm cost hb,
        env.event = .SubmitBatch attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb →
        (∃ op ∈ ops, op.externalEffect.isSome = true) →
        (step s env o).decision.code ≠ .ALLOW) ∧
     (∀ a, s.activeAttempts.find? (fun x => x.attemptId == attemptId) = some a →
        ∀ appIdOpt, env.event = .FinalizeBatch attemptId appIdOpt →
        (∃ op ∈ a.ops, op.externalEffect.isSome = true) →
        (step s env o).decision.code ≠ .ALLOW))

abbrev T10_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (attemptId : String) (appIdOpt : Option String),
    lookupOp s env o = none →
    s.policy.enforceAutonomyLadder = true →
    env.event = .FinalizeBatch attemptId appIdOpt →
    (∀ a ∈ s.activeAttempts,
      a.attemptId = attemptId →
      ((computeToolAutonomy s a.toolId).tier = .SHADOW ∨
       (computeToolAutonomy s a.toolId).tier = .APPROVAL) ∧
      a.approval = none) →
    (step s env o).decision.code ≠ .ALLOW

abbrev T11_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle) (attemptId : String),
    lookupOp s env o = none →
    ((∀ execId lId lEp expSh ops snap opt bCpu reqNm cost hb a,
        s.activeAttempts.find? (fun x => x.attemptId == attemptId) = some a →
        env.event = .SubmitBatch attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb →
        (∃ op ∈ ops, ∃ p ∈ activePinsAt s.pins env.nowMs,
          pinMatches p a.scopeId op.classId = true ∧ (p.kind = .H ∨ p.kind = .T)) →
        (step s env o).decision.code ≠ .ALLOW) ∧
     (∀ appIdOpt a,
        s.activeAttempts.find? (fun x => x.attemptId == attemptId) = some a →
        env.event = .FinalizeBatch attemptId appIdOpt →
        (∃ op ∈ a.ops, ∃ p ∈ activePinsAt s.pins env.nowMs,
          pinMatches p a.scopeId op.classId = true ∧ (p.kind = .H ∨ p.kind = .T)) →
        (step s env o).decision.code ≠ .ALLOW))

abbrev T12_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.auth.origin.isHuman = false →
    ((∀ pin, env.event = .SetPin pin → (pin.kind = .H ∨ pin.kind = .T) →
        (step s env o).logEntry.map LogEntry.applied = some false ∧
        (step s env o).state.pins = s.pins) ∧
     (∀ pinId evScope reason, env.event = .RemovePin pinId evScope reason →
        (∀ p ∈ s.pins, p.pinId = pinId → p.kind = .H ∨ p.kind = .T) →
        (step s env o).logEntry.map LogEntry.applied = some false ∧
        (step s env o).state.pins = s.pins) ∧
     -- No SetPin and no RemovePin from a non-human origin removes or changes an existing hard or timed pin.
     (∀ pin, env.event = .SetPin pin →
        ∀ p ∈ s.pins, (p.kind = .H ∨ p.kind = .T) → p ∈ (step s env o).state.pins) ∧
     (∀ pinId evScope reason, env.event = .RemovePin pinId evScope reason →
        ∀ p ∈ s.pins, (p.kind = .H ∨ p.kind = .T) → p ∈ (step s env o).state.pins))

abbrev T13_stmt : Prop :=
  ∀ (s : KernelState) (reason : String),
    (recordConflictStreak s reason).1.taskStatus = .HALTED ↔ s.taskStatus = .HALTED

abbrev T14_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (attemptId execId lId : String) (lEp : Nat) (expSh : String)
    (ops : List StateOp) (snap : InputSnapshot) (opt : Bool)
    (bCpu : Option Nat) (reqNm : Option Bool) (cost : Option Nat) (hb : Bool)
    (a : AttemptState) (tid : String),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    s.taskStatus = .ACTIVE →
    s.activeAttempts.find? (fun x => x.attemptId == attemptId) = some a →
    a.status = .OPEN →
    env.auth.origin = .Agent execId tid attemptId →
    execId ≠ a.executorId →
    env.event = .SubmitBatch attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb →
    let r := step s env o
    r.decision = { code := .HALT, reason := "C6_ACTOR_DRIFT" } ∧
    r.state.taskStatus = .HALTED ∧
    r.intents = []

abbrev T15_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle),
    lookupOp s env o = none →
    ((∀ lId lEp ttlOpt,
        env.event = .RenewLease lId lEp ttlOpt →
        (∀ l ∈ activeLeasesAt s.leases env.nowMs, l.leaseId = lId →
          l.ownerId ≠ env.auth.origin.actorId ∨ l.leaseEpoch ≠ lEp) →
        (step s env o).decision.code ≠ .ALLOW) ∧
     (∀ lId lEp,
        env.event = .ReleaseLease lId lEp →
        (∀ l ∈ activeLeasesAt s.leases env.nowMs, l.leaseId = lId →
          l.ownerId ≠ env.auth.origin.actorId ∨ l.leaseEpoch ≠ lEp) →
        (step s env o).decision.code ≠ .ALLOW) ∧
     (∀ a attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb,
        s.activeAttempts.find? (fun x => x.attemptId == attemptId) = some a →
        env.event = .SubmitBatch attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb →
        (∀ l ∈ activeLeasesAt s.leases env.nowMs, l.leaseId = lId →
          l.ownerId ≠ a.executorId ∨ l.leaseEpoch ≠ lEp ∨ l.attemptId ≠ a.attemptId) →
        (step s env o).decision.code ≠ .ALLOW))

abbrev T16_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (sc cl obj fld val : String) (par : Option String) (ttl : Option Int),
    validateEnvelopeShape env = none →
    env.auth.origin.isHuman = true →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    s.taskStatus ≠ .HALTED →
    env.event = .HumanEdit sc cl obj fld val par ttl →
    let r := step s env o
    r.decision.code = .ALLOW ∧
    r.state.epoch = s.epoch + 1 ∧
    (∀ l ∈ r.state.leases, leaseMatches l sc cl = false)

abbrev T17_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (attemptId execId lId : String) (lEp : Nat) (expSh : String)
    (ops : List StateOp) (snap : InputSnapshot) (opt : Bool)
    (bCpu : Option Nat) (reqNm : Option Bool) (cost : Option Nat) (hb : Bool),
    lookupOp s env o = none →
    env.event = .SubmitBatch attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb →
    snap.confidence = .unknown →
    (∀ a ∈ s.activeAttempts, a.attemptId = attemptId → a.isRiskReducing = false) →
    (step s env o).decision.code ≠ .ALLOW

abbrev T18_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (effId : String) (outcome : EffectOutcome) (rec : Bool) (rOpt : Option String),
    env.event = .EffectTransition effId outcome rec rOpt →
    (∀ eff ∈ s.effects, eff.effectId = effId → eff.status = .UNKNOWN ∨ eff.status = .COMP_UNKNOWN) →
    ∀ i ∈ (step s env o).intents, i.isDeliver = false

abbrev T19_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (effId : String) (rec : Bool) (rOpt : Option String) (eff : EffectRecord),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    env.auth.origin.isSystem = true →
    s.effects.find? (fun e => e.effectId == effId) = some eff →
    (eff.status = .INTENT ∨ eff.status = .COMP_INTENT) →
    rec ≠ true →
    env.event = .EffectTransition effId .UNKNOWN rec rOpt →
    (step s env o).logEntry.map LogEntry.applied = some false

abbrev T20_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (effId : String) (rec : Bool) (rOpt : Option String) (eff : EffectRecord),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    env.auth.origin.isSystem = true →
    s.effects.find? (fun e => e.effectId == effId) = some eff →
    ((eff.compensating = false ∧ (eff.status = .IN_FLIGHT ∨ eff.status = .UNKNOWN ∨ (rec = true ∧ eff.status = .INTENT))) ∨
     (eff.compensating = true ∧ (eff.status = .COMP_IN_FLIGHT ∨ eff.status = .COMP_UNKNOWN ∨ (rec = true ∧ eff.status = .COMP_INTENT)))) →
    eff.reconcileCount + 1 > s.policy.maxReconcileAttempts →
    env.event = .EffectTransition effId .UNKNOWN rec rOpt →
    let r := step s env o
    r.state.taskStatus = .HALTED ∧
    r.intents = [] ∧
    (∀ e' ∈ r.state.effects, e'.effectId = effId → e'.status = .RECONCILE_EXHAUSTED)

abbrev T21_stmt : Prop :=
  (∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (bid sid reason : String) (pol : CompensationPolicy) (batch : CommittedBatchRecord),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    env.auth.origin.isHuman = true →
    env.event = .OriginUndo bid sid reason pol →
    s.batches.find? (fun b => b.batchId == bid) = some batch →
    batch.undone = false →
    env.nowMs - batch.committedAtMs ≤ s.policy.undoWindowTtlMs →
    batch.reversibility ≠ .IRREVERSIBLE →
    (∃ e ∈ s.effects, e.batchId = batch.batchId ∧ isActiveEffectStatus e.status = true) →
    let r := step s env o
    r.logEntry.map LogEntry.applied = some false ∧ r.decision.code = .PAUSE) ∧
  (∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (bid sid reason : String) (pol : CompensationPolicy) (batch : CommittedBatchRecord) (k : SlotKey),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.event = .OriginUndo bid sid reason pol →
    s.batches.find? (fun b => b.batchId == bid) = some batch →
    (step s env o).logEntry.map LogEntry.applied = some true →
    ((match lookupSlot s.slots k with | some sv => sv.batchId ≠ some batch.batchId | none => True) ∨
     (∀ op ∈ batch.ops, mkSlotKey batch.scopeId op.classId op.objectId op.field = k →
       (o.checkUndoDependencies s batch.batchId op.objectId op.field op.beforeValue).blocked = true)) →
    lookupSlot (step s env o).state.slots k = lookupSlot s.slots k)

abbrev T22_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    ((env.auth.origin.isSystem = false →
        ((∃ a v st e sh ih vd c nm opt, env.event = .WitnessVerdict a v st e sh ih vd c nm opt) ∨
         (∃ eid out rec rOpt, env.event = .EffectTransition eid out rec rOpt) ∨
         (∃ sid c cm, env.event = .RuntimeBudgetReported sid c cm)) →
        (step s env o).logEntry.map LogEntry.applied = some false) ∧
     (env.auth.origin.isHuman = false →
        ((∃ sc cl ob fd v p t, env.event = .HumanEdit sc cl ob fd v p t) ∨
         (∃ sc r, env.event = .HumanHalt sc r) ∨
         (∃ sc ea ec em, env.event = .HumanResume sc ea ec em) ∨
         (∃ sc r, env.event = .HumanReset sc r) ∨
         (∃ appr, env.event = .GrantApproval appr) ∨
         (∃ bid sc r pol, env.event = .OriginUndo bid sc r pol)) →
        (step s env o).logEntry.map LogEntry.applied = some false) ∧
     (∀ appr, env.event = .GrantApproval appr → appr.humanId ≠ env.auth.origin.actorId →
        (step s env o).logEntry.map LogEntry.applied = some false))

-- Per-scope epoch. An accepted human edit in scope `sc` does not change the epoch
-- of another scope `sc'` (T23) and raises the epoch of its own scope by 1 (T24).

abbrev T23_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (sc cl obj fld val : String) (par : Option String) (ttl : Option Int) (sc' : String),
    validateEnvelopeShape env = none →
    env.auth.origin.isHuman = true →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    s.taskStatus ≠ .HALTED →
    env.event = .HumanEdit sc cl obj fld val par ttl →
    sc ≠ sc' →
    sc ≠ "*" →
    sc' ≠ "*" →
    scopeEpochOf (step s env o).state sc' = scopeEpochOf s sc'

abbrev T24_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (sc cl obj fld val : String) (par : Option String) (ttl : Option Int),
    validateEnvelopeShape env = none →
    env.auth.origin.isHuman = true →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    s.taskStatus ≠ .HALTED →
    env.event = .HumanEdit sc cl obj fld val par ttl →
    sc ≠ "*" →
    scopeEpochOf (step s env o).state sc = scopeEpochOf s sc + 1

-- A property over an arbitrary event trace (induction on the list of envelopes).

def runTrace (s : KernelState) (o : KernelOracle) : List EventEnvelope → KernelState
  | [] => s
  | env :: rest => runTrace (step s env o).state o rest

/-- HALTED holds along any trace that contains no `HumanReset` from a human. -/
abbrev R01_stmt : Prop :=
  ∀ (s : KernelState) (o : KernelOracle) (envs : List EventEnvelope),
    s.taskStatus = .HALTED →
    (∀ env ∈ envs, ¬(env.event.isHumanReset = true ∧ env.auth.origin.isHuman = true)) →
    (runTrace s o envs).taskStatus = .HALTED

-- Non-vacuity lemmas V01–V04

def runSteps (s : KernelState) (envs : List EventEnvelope) (o : KernelOracle) : (KernelState × Option StepResult) :=
  envs.foldl (fun (st, _) env => let res := step st env o; (res.state, some res)) (s, none)

/-- Some operation of `ops` uses an effect key that an effect of the state already holds for the same
recipient. A compensation has a key of its own and does not count. -/
abbrev usesHeldEffectKey (s : KernelState) (ops : List StateOp) : Prop :=
  ∃ op ∈ ops, ∃ ee, op.externalEffect = some ee ∧
    ∃ held ∈ s.effects, held.compensating = false ∧
      held.recipientId = ee.recipientId ∧ held.effectKey = ee.effectKey

-- T25. An effect key of one recipient is delivered once: a batch that uses a key that the state
-- already holds is not finalized, whatever the state of the first delivery.
abbrev T25_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (attemptId : String) (appIdOpt : Option String),
    lookupOp s env o = none →
    env.event = .FinalizeBatch attemptId appIdOpt →
    (∀ a ∈ s.activeAttempts, a.attemptId = attemptId → usesHeldEffectKey s a.ops) →
    (step s env o).decision.code ≠ .ALLOW

-- T26. The pin that an accepted human edit sets has an end: the time of the event, otherwise the
-- time of the policy.
abbrev T26_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (sc cl obj fld val : String) (par : Option String) (ttl : Option Int),
    validateEnvelopeShape env = none →
    env.auth.origin.isHuman = true →
    lookupOp s env o = none →
    env.nowMs ≥ s.lastNowMs →
    s.taskStatus ≠ .HALTED →
    env.event = .HumanEdit sc cl obj fld val par ttl →
    ∃ p ∈ (step s env o).state.pins,
      p.kind = .T ∧ p.scopeId = sc ∧ p.classId = cl ∧
      p.expiresAtMs = some (env.nowMs + ttl.getD s.policy.autoPinTtlMs)

-- T27. An applied undo of a batch with a delivered effect does not report `NONE`: the compensation
-- is queued or handed to the operator, whatever reversibility the batch declared.
abbrev T27_stmt : Prop :=
  ∀ (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (bid sid reason : String) (pol : CompensationPolicy) (batch : CommittedBatchRecord) (eff : EffectRecord),
    validateEnvelopeShape env = none →
    lookupOp s env o = none →
    env.event = .OriginUndo bid sid reason pol →
    s.batches.find? (fun b => b.batchId == bid) = some batch →
    eff ∈ s.effects →
    eff.batchId = batch.batchId →
    eff.compensating = false →
    eff.status = .APPLIED →
    (step s env o).logEntry.map LogEntry.applied = some true →
    ∃ ur, (step s env o).undoReport = some ur ∧ ur.compensationMode ≠ .NONE

abbrev V01_stmt : Prop :=
  (∃ (o : KernelOracle) (p : PolicyConfig) (envs : List EventEnvelope) (lastEnv : EventEnvelope) (aid : String),
    p.enforceAutonomyLadder = true ∧
    lastEnv.event = .FinalizeBatch aid none ∧
    let mid := (runSteps (createInitialState p o) envs o).1
    let fin := step mid lastEnv o
    mid.taskStatus = .ACTIVE ∧
    fin.decision.code = .ALLOW ∧
    (∃ t ∈ mid.activeAttempts, t.attemptId = aid ∧ (computeToolAutonomy mid t.toolId).tier = .AUTO)) ∧
  (∃ (o : KernelOracle) (p : PolicyConfig) (envs : List EventEnvelope) (grantEnv finEnv : EventEnvelope)
      (appr : ApprovalToken) (aid : String),
    p.enforceAutonomyLadder = true ∧
    p.enforceApprovalSignature = true ∧
    grantEnv.event = .GrantApproval appr ∧
    appr.signature.isSome = true ∧
    finEnv.event = .FinalizeBatch aid (some appr.approvalId) ∧
    let s1 := (runSteps (createInitialState p o) envs o).1
    let gRes := step s1 grantEnv o
    let fin := step gRes.state finEnv o
    gRes.decision.code = .ALLOW ∧
    fin.decision.code = .ALLOW ∧
    appr.approvalId ∈ fin.state.spentApprovals)

abbrev V02_stmt : Prop :=
  ∃ (o : KernelOracle) (s0 : KernelState) (envRec envApp : EventEnvelope) (eid : String),
    (∃ eff ∈ s0.effects, eff.effectId = eid ∧ eff.status = .INTENT) ∧
    envRec.event = .EffectTransition eid .UNKNOWN true (some "boot") ∧
    envApp.event = .EffectTransition eid .APPLIED false none ∧
    let r1 := step s0 envRec o
    let r2 := step r1.state envApp o
    r1.decision.code = .ALLOW ∧
    (∃ rec ∈ r1.intents, match rec with | .Reconcile id _ _ => id = eid | _ => False) ∧
    (∀ i ∈ r1.intents, i.isDeliver = false) ∧
    r2.decision.code = .ALLOW ∧
    (∃ eff2 ∈ r2.state.effects, eff2.effectId = eid ∧ eff2.status = .APPLIED)

abbrev V03_stmt : Prop :=
  ∃ (o : KernelOracle) (s0 : KernelState) (envUndo : EventEnvelope) (bid sid : String) (f1 f2 : String),
    f1 ≠ f2 ∧
    envUndo.event = .OriginUndo bid sid "undo" .COMPENSATE_ONLY_IF_ALL_REVERTED ∧
    let r := step s0 envUndo o
    r.decision.code = .ALLOW ∧
    (∃ ur, r.undoReport = some ur ∧
      (∃ a ∈ ur.appliedFields, a.field = f1) ∧
      (∃ c ∈ ur.skippedConflicts, c.field = f2 ∧ c.reason = .HUMAN_OVERWRITE))

abbrev V04_stmt : Prop :=
  ∃ (o : KernelOracle) (s0 : KernelState) (eHalt eReset : EventEnvelope),
    s0.taskStatus = .ACTIVE ∧
    (let r1 := step s0 eHalt o
     let r2 := step r1.state eReset o
     r1.state.taskStatus = .HALTED ∧ r2.state.taskStatus = .ACTIVE)

end CertalKernel
