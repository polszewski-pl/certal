import CertalKernel.Proofs

namespace CertalKernel

-- Properties of whole event traces: I01–I05.
--
-- T01–T24 speak about one call of `step`. This module carries them over finite traces of
-- arbitrary length. A trace is a list of envelopes applied in order, under one fixed oracle.
-- `ghostTrace` records, for every position, the state before the step, the envelope and the
-- result, so a statement can speak about every step of the trace.
--
-- Limits. The oracle is one fixed value for the whole trace. The kernel keeps a bounded window
-- of spent approvals and of retained batches, so statements that reach further back than this
-- window depend on the oracle (the durable store) and say so in their hypotheses.

/-- States that a finite sequence of kernel steps reaches from `s0` under oracle `o`. -/
inductive Reachable (o : KernelOracle) (s0 : KernelState) : KernelState → Prop
  | start : Reachable o s0 s0
  | next {s : KernelState} (env : EventEnvelope) : Reachable o s0 s → Reachable o s0 (step s env o).state

/-- One position of a trace: the state before the step, the envelope and the result. -/
structure GhostStep where
  pre : KernelState
  env : EventEnvelope
  result : StepResult

/-- The history of a trace. It is a proof device only and is not part of the kernel state. -/
def ghostTrace (s : KernelState) (o : KernelOracle) : List EventEnvelope → List GhostStep
  | [] => []
  | env :: rest => { pre := s, env := env, result := step s env o } :: ghostTrace (step s env o).state o rest

theorem reachable_trans {o : KernelOracle} {s0 s1 s2 : KernelState}
    (h1 : Reachable o s0 s1) (h2 : Reachable o s1 s2) : Reachable o s0 s2 := by
  induction h2 with
  | start => exact h1
  | next env _ ih => exact Reachable.next env ih

theorem runTrace_append (s : KernelState) (o : KernelOracle) (xs : List EventEnvelope) (e : EventEnvelope) :
    runTrace s o (xs ++ [e]) = (step (runTrace s o xs) e o).state := by
  induction xs generalizing s with
  | nil => rfl
  | cons x rest ih => exact ih (step s x o).state

theorem reachable_runTrace (o : KernelOracle) (s : KernelState) (envs : List EventEnvelope) :
    Reachable o s (runTrace s o envs) := by
  induction envs generalizing s with
  | nil => exact Reachable.start
  | cons env rest ih =>
      exact reachable_trans (Reachable.next env Reachable.start) (ih (step s env o).state)

/-- `Reachable` and `runTrace` describe the same set of states. -/
theorem reachable_iff_runTrace (o : KernelOracle) (s0 s : KernelState) :
    Reachable o s0 s ↔ ∃ envs, runTrace s0 o envs = s := by
  constructor
  · intro h
    induction h with
    | start => exact ⟨[], rfl⟩
    | next env _ ih =>
        obtain ⟨envs, henvs⟩ := ih
        exact ⟨envs ++ [env], by rw [runTrace_append, henvs]⟩
  · rintro ⟨envs, rfl⟩
    exact reachable_runTrace o s0 envs

/-- Every recorded position holds the real step result, and its pre-state is reachable. -/
theorem ghost_sound (o : KernelOracle) (s : KernelState) (envs : List EventEnvelope) :
    ∀ g ∈ ghostTrace s o envs, g.result = step g.pre g.env o ∧ Reachable o s g.pre := by
  induction envs generalizing s with
  | nil => intro g hg; cases hg
  | cons env rest ih =>
      intro g hg
      simp only [ghostTrace, List.mem_cons] at hg
      rcases hg with rfl | hg
      · exact ⟨rfl, Reachable.start⟩
      · have h := ih (step s env o).state g hg
        exact ⟨h.1, reachable_trans (Reachable.next env Reachable.start) h.2⟩

/-- Events that the kernel still processes in `HALTED`. All other events stop at the halt guard. -/
def haltExempt (env : EventEnvelope) : Bool :=
  match env.event with
  | .HumanReset _ _ => true
  | .OriginUndo _ _ _ _ => true
  | .ExpireUndoWindow _ => true
  | .EffectTransition _ _ _ _ => true
  | .PolicyUpdated _ _ => env.auth.origin.isHuman
  | _ => false

private theorem sortIntents_nil' : sortIntents [] = [] := rfl

/-- In `HALTED`, an event outside `haltExempt` is logged as not applied, emits no intent and changes no slot. -/
theorem halted_blocks (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (hs : s.taskStatus = .HALTED)
    (hval : validateEnvelopeShape env = none)
    (hlu : lookupOp s env o = none)
    (hclk : env.nowMs ≥ s.lastNowMs)
    (hex : haltExempt env = false) :
    (step s env o).logEntry.map LogEntry.applied = some false ∧
    (step s env o).intents = [] ∧
    (step s env o).state.slots = s.slots ∧
    (step s env o).decision.code = .HALT := by
  have hH : (s.taskStatus == TaskStatus.HALTED) = true := by rw [hs]; rfl
  have hnlt : ¬ env.nowMs < s.lastNowMs := by omega
  unfold step
  simp only [hval, hlu, hnlt, ↓reduceIte]
  cases hev : env.event with
  | HumanReset sc rsn => simp [haltExempt, hev] at hex
  | OriginUndo bid sc rsn pol => simp [haltExempt, hev] at hex
  | ExpireUndoWindow evScope => simp [haltExempt, hev] at hex
  | EffectTransition effId out rec rOpt => simp [haltExempt, hev] at hex
  | PolicyUpdated patch scOpt =>
      have hh : env.auth.origin.isHuman = false := by simpa [haltExempt, hev] using hex
      simp only [hH, hh, Bool.not_false, Bool.and_true, ↓reduceIte, commitEntry_applied,
        commitEntry_decision, commitEntry_slots, commitEntry_intents, sortIntents_nil']
      by_cases hred : env.dp1RedactedCount > 0 <;> simp [hred]
  | _ =>
      simp only [hH, Bool.not_false, Bool.and_true, ↓reduceIte, commitEntry_applied,
        commitEntry_decision, commitEntry_slots, commitEntry_intents, sortIntents_nil']
      by_cases hred : env.dp1RedactedCount > 0 <;> simp [hred]

-- I01. Every batch that a trace finalizes had a passed witness verdict that was fresh at the
-- moment of the finalize: the attempt was VERIFIED, opened in the current epoch of its scope,
-- and bound to the current scope hash.

abbrev I01_stmt : Prop :=
  ∀ (p : PolicyConfig) (o : KernelOracle) (envs : List EventEnvelope),
    ∀ g ∈ ghostTrace (createInitialState p o) o envs,
      ∀ (attemptId : String) (approvalIdOpt : Option String),
        lookupOp g.pre g.env o = none →
        g.env.event = .FinalizeBatch attemptId approvalIdOpt →
        g.result.decision.code = .ALLOW →
        ∃ a ∈ g.pre.activeAttempts,
          a.attemptId = attemptId ∧
          a.status = .VERIFIED ∧
          a.openedAtEpoch = scopeEpochOf g.pre a.scopeId ∧
          (∃ bind snap,
            a.binding = some bind ∧
            a.snapshot = some snap ∧
            bind.scopeHash = o.scopeHash g.pre a.scopeId a.classId g.env.nowMs)

theorem I01 : I01_stmt := by
  intro p o envs g hg attemptId approvalIdOpt hlu hev hallow
  rw [(ghost_sound o _ envs g hg).1] at hallow
  obtain ⟨a, ha, h1, h2, h3, h4, _⟩ := T05 g.pre g.env o attemptId approvalIdOpt hlu hev hallow
  exact ⟨a, ha, h1, h2, h3, h4⟩

-- I02. Approvals along a trace.
-- (a) A finalize with an IRREVERSIBLE operation passes only with a valid, unspent approval,
--     and the step records the approval as spent.
-- (b) With the autonomy ladder on, a finalize in tier SHADOW or APPROVAL without an approval does not pass.
-- (c) The approval that such a finalize consumed does not pass again in the next step,
--     neither in a new grant nor in another finalize. No oracle assumption is needed here.
-- (d) At every later step the same holds while the approval is in the kernel window
--     or the oracle reports it as spent.

abbrev I02_stmt : Prop :=
  ∀ (p : PolicyConfig) (o : KernelOracle) (envs : List EventEnvelope),
    (∀ g ∈ ghostTrace (createInitialState p o) o envs,
      ∀ (attemptId : String) (approvalIdOpt : Option String),
        lookupOp g.pre g.env o = none →
        g.env.event = .FinalizeBatch attemptId approvalIdOpt →
        g.result.decision.code = .ALLOW →
        ∃ a ∈ g.pre.activeAttempts,
          a.attemptId = attemptId ∧
          ((∃ op ∈ a.ops, op.reversibility = .IRREVERSIBLE) →
            ∃ appr bind,
              a.approval = some appr ∧
              a.binding = some bind ∧
              appr.attemptId = a.attemptId ∧
              g.env.nowMs ≤ appr.expiresAtMs ∧
              o.isApprovalSpent appr.approvalId = false ∧
              appr.approvalId ∉ g.pre.spentApprovals ∧
              appr.binding = bind ∧
              (g.pre.policy.enforceApprovalSignature = true →
                appr.signature.isSome = true ∧ o.verifySig appr = true) ∧
              appr.approvalId ∈ g.result.state.spentApprovals ∧
              (∀ next : EventEnvelope,
                lookupOp g.result.state next o = none →
                (next.event = .GrantApproval appr →
                  (step g.result.state next o).decision.code ≠ .ALLOW) ∧
                (∀ other, next.event = .FinalizeBatch other (some appr.approvalId) →
                  (step g.result.state next o).decision.code ≠ .ALLOW)))) ∧
    (∀ g ∈ ghostTrace (createInitialState p o) o envs,
      ∀ (attemptId : String) (approvalIdOpt : Option String),
        lookupOp g.pre g.env o = none →
        g.pre.policy.enforceAutonomyLadder = true →
        g.env.event = .FinalizeBatch attemptId approvalIdOpt →
        (∀ a ∈ g.pre.activeAttempts,
          a.attemptId = attemptId →
          ((computeToolAutonomy g.pre a.toolId).tier = .SHADOW ∨
           (computeToolAutonomy g.pre a.toolId).tier = .APPROVAL) ∧
          a.approval = none) →
        g.result.decision.code ≠ .ALLOW) ∧
    (∀ g ∈ ghostTrace (createInitialState p o) o envs,
      ∀ (appr : ApprovalToken),
        lookupOp g.pre g.env o = none →
        (o.isApprovalSpent appr.approvalId = true ∨ appr.approvalId ∈ g.pre.spentApprovals) →
        (g.env.event = .GrantApproval appr → g.result.decision.code ≠ .ALLOW) ∧
        (∀ attemptId, g.env.event = .FinalizeBatch attemptId (some appr.approvalId) →
          g.result.decision.code ≠ .ALLOW))

theorem I02 : I02_stmt := by
  intro p o envs
  refine ⟨?_, ?_, ?_⟩
  · intro g hg attemptId approvalIdOpt hlu hev hallow
    have hres := (ghost_sound o _ envs g hg).1
    rw [hres] at hallow
    obtain ⟨a, ha, hid, hirr⟩ := T07 g.pre g.env o attemptId approvalIdOpt hlu hev hallow
    refine ⟨a, ha, hid, ?_⟩
    intro hop
    obtain ⟨appr, bind, h1, h2, h3, h4, h5, h6, h7, h8, h9⟩ := hirr hop
    rw [hres]
    refine ⟨appr, bind, h1, h2, h3, h4, h5, h6, h7, h8, h9, ?_⟩
    intro next hlu2
    exact T08 (step g.pre g.env o).state next o appr hlu2 (Or.inr h9)
  · intro g hg attemptId approvalIdOpt hlu hladder hev hall
    rw [(ghost_sound o _ envs g hg).1]
    exact T10 g.pre g.env o attemptId approvalIdOpt hlu hladder hev hall
  · intro g hg appr hlu hspent
    rw [(ghost_sound o _ envs g hg).1]
    exact T08 g.pre g.env o appr hlu hspent

-- I03. A trace that starts in HALTED and holds no HumanReset from a human.
-- At every position the state before and after the step is HALTED. An event outside
-- `haltExempt` (every lease, attempt, batch and pin event, and a policy update from a
-- non-human) is logged as not applied, emits no intent and changes no slot.
-- An EffectTransition, which is exempt, emits no Deliver intent.

abbrev I03_stmt : Prop :=
  ∀ (s : KernelState) (o : KernelOracle) (envs : List EventEnvelope),
    s.taskStatus = .HALTED →
    (∀ env ∈ envs, ¬(env.event.isHumanReset = true ∧ env.auth.origin.isHuman = true)) →
    ∀ g ∈ ghostTrace s o envs,
      g.pre.taskStatus = .HALTED ∧
      g.result.state.taskStatus = .HALTED ∧
      (validateEnvelopeShape g.env = none →
        lookupOp g.pre g.env o = none →
        g.env.nowMs ≥ g.pre.lastNowMs →
        haltExempt g.env = false →
        g.result.logEntry.map LogEntry.applied = some false ∧
        g.result.intents = [] ∧
        g.result.state.slots = g.pre.slots ∧
        g.result.decision.code = .HALT) ∧
      (∀ (effId : String) (outcome : EffectOutcome) (rec : Bool) (rOpt : Option String),
        g.env.event = .EffectTransition effId outcome rec rOpt →
        ∀ i ∈ g.result.intents, i.isDeliver = false)

theorem I03 : I03_stmt := by
  intro s o envs
  induction envs generalizing s with
  | nil => intro _ _ g hg; cases hg
  | cons env rest ih =>
      intro hs hall g hg
      have hnext := T01 s env o hs (hall env (by simp))
      simp only [ghostTrace, List.mem_cons] at hg
      rcases hg with rfl | hg
      · refine ⟨hs, hnext, ?_, ?_⟩
        · intro hval hlu hclk hex
          exact halted_blocks s env o hs hval hlu hclk hex
        · intro effId outcome rec rOpt hev i hi
          exact effectTransition_no_deliver s env o effId outcome rec rOpt hev i hi
      · exact ih (step s env o).state hnext (fun e he => hall e (by simp [he])) g hg

-- I04. No EffectTransition in a trace emits a Deliver intent. EffectTransition is the only
-- event that addresses an existing effect by its id, and it carries the results of sends and
-- of reconciliation. An effect in UNKNOWN or COMP_UNKNOWN is therefore never delivered again
-- on this path, and only a Reconcile intent can follow it.
-- Outside I04: FinalizeBatch and OriginUndo emit Deliver intents for effect ids that the
-- oracle issues. That these ids are new is a property of the oracle, not of the kernel.

abbrev I04_stmt : Prop :=
  ∀ (s : KernelState) (o : KernelOracle) (envs : List EventEnvelope),
    ∀ g ∈ ghostTrace s o envs,
      ∀ (effId : String) (outcome : EffectOutcome) (rec : Bool) (rOpt : Option String),
        g.env.event = .EffectTransition effId outcome rec rOpt →
        ∀ i ∈ g.result.intents, i.isDeliver = false

theorem I04 : I04_stmt := by
  intro s o envs g hg effId outcome rec rOpt hev i hi
  rw [(ghost_sound o s envs g hg).1] at hi
  exact effectTransition_no_deliver g.pre g.env o effId outcome rec rOpt hev i hi

-- I05. No applied OriginUndo in a trace changes a slot that a human wrote last.
-- A human edit writes a slot without a batch id. The first part covers every slot that the
-- undone batch does not own, the second part is the human case.

abbrev I05_stmt : Prop :=
  ∀ (s : KernelState) (o : KernelOracle) (envs : List EventEnvelope),
    ∀ g ∈ ghostTrace s o envs,
      ∀ (bid sid reason : String) (pol : CompensationPolicy) (batch : CommittedBatchRecord)
        (k : SlotKey) (sv : StateSlotValue),
        validateEnvelopeShape g.env = none →
        lookupOp g.pre g.env o = none →
        g.env.event = .OriginUndo bid sid reason pol →
        g.pre.batches.find? (fun b => b.batchId == bid) = some batch →
        g.result.logEntry.map LogEntry.applied = some true →
        lookupSlot g.pre.slots k = some sv →
        (sv.batchId ≠ some batch.batchId → lookupSlot g.result.state.slots k = some sv) ∧
        (sv.batchId = none → lookupSlot g.result.state.slots k = some sv)

theorem I05 : I05_stmt := by
  intro s o envs g hg bid sid reason pol batch k sv hval hlu hev hfind happ hslot
  rw [(ghost_sound o s envs g hg).1] at happ ⊢
  have hkeep : sv.batchId ≠ some batch.batchId → lookupSlot (step g.pre g.env o).state.slots k = some sv := by
    intro hne
    have h := T21.2 g.pre g.env o bid sid reason pol batch k hval hlu hev hfind happ
      (Or.inl (by rw [hslot]; exact hne))
    rw [h, hslot]
  refine ⟨hkeep, ?_⟩
  intro hnone
  exact hkeep (by rw [hnone]; intro h; cases h)

end CertalKernel
