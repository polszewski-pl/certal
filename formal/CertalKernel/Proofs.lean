import CertalKernel.Challenge

namespace CertalKernel

-- Helper BEq / equality / guard lemmas (zero sorry, zero native_decide)

private theorem witnessStage_beq_true {a b : WitnessStage} : (a == b) = true → a = b := by
  cases a <;> cases b <;> decide

private theorem mem_takeLastN_append_last {α : Type} (limit : Nat) (hlim : limit ≥ 1) (pref : List α) (x : α) :
    x ∈ takeLastN limit (pref ++ [x]) := by
  unfold takeLastN
  split
  · rename_i hlen
    have hle : (pref ++ [x]).length - limit ≤ pref.length := by
      simp [List.length_append]
      omega
    rw [List.drop_append_of_le_length hle]
    simp
  · simp

private theorem mem_insertByKey_iff {α : Type} (k : α → String) (a : α) (l : List α) (z : α) :
    z ∈ insertByKey k a l → z = a ∨ z ∈ l := by
  induction l with
  | nil =>
      intro hz
      unfold insertByKey at hz
      simp only [List.mem_cons, List.not_mem_nil, or_false] at hz
      exact Or.inl hz
  | cons w ws ih =>
      intro hz
      unfold insertByKey at hz
      split at hz
      · simp only [List.mem_cons] at hz
        rcases hz with rfl | rfl | hws
        · exact Or.inl rfl
        · exact Or.inr List.mem_cons_self
        · exact Or.inr (List.mem_cons_of_mem w hws)
      · simp only [List.mem_cons] at hz
        rcases hz with rfl | hrest
        · exact Or.inr List.mem_cons_self
        · rcases ih hrest with rfl | hws
          · exact Or.inl rfl
          · exact Or.inr (List.mem_cons_of_mem w hws)

private theorem mem_sortByKey_iff {α : Type} (k : α → String) (l : List α) (z : α) :
    z ∈ sortByKey k l → z ∈ l := by
  induction l with
  | nil => intro hz; exact hz
  | cons y ys ih =>
      intro hz
      simp only [sortByKey] at hz
      rcases mem_insertByKey_iff k y (sortByKey k ys) z hz with rfl | htl
      · exact List.mem_cons_self
      · exact List.mem_cons_of_mem y (ih htl)

private theorem mem_takeLastN {α : Type} (limit : Nat) (xs : List α) (z : α) :
    z ∈ takeLastN limit xs → z ∈ xs := by
  intro hz
  unfold takeLastN at hz
  split at hz
  · exact List.mem_of_mem_drop hz
  · exact hz

private theorem lookupToolStats_upsertToolStats_eq
    (xs : List (String × ToolClusterStats)) (k : String) (v : ToolClusterStats) :
    lookupToolStats (upsertToolStats xs k v) k = v := by
  induction xs with
  | nil => simp [upsertToolStats, lookupToolStats]
  | cons hd tl ih =>
      rcases hd with ⟨hk, hv⟩
      by_cases h : hk = k
      · simp [upsertToolStats, lookupToolStats, h]
      · have hb : (hk == k) = false := by simp [BEq.beq, h]
        simp [upsertToolStats, lookupToolStats, hb, ih]

private theorem map_replaceEffect_preserves_target
    (effects : List EffectRecord) (eid : String) (updated : EffectRecord) (hup : updated.effectId = eid) :
    ∀ e' ∈ replaceEffect effects updated, e'.effectId = eid → e' = updated := by
  intro e' he heid
  unfold replaceEffect at he
  simp only [List.mem_map] at he
  rcases he with ⟨e, _, rfl⟩
  by_cases hc : (e.effectId == updated.effectId) = true
  · simp [hc]
  · simp only [hc, Bool.false_eq_true, ↓reduceIte] at heid
    exfalso
    apply hc
    simp [BEq.beq, heid, hup]

private theorem recordFailStreak_ne_allow (s : KernelState) (r : String) :
    (recordFailStreak s r).2.code ≠ .ALLOW := by
  unfold recordFailStreak; dsimp only; split <;> intro h <;> cases h

private theorem recordConflictStreak_ne_allow (s : KernelState) (r : String) :
    (recordConflictStreak s r).2.code ≠ .ALLOW := by
  unfold recordConflictStreak; dsimp only; split <;> intro h <;> cases h

private theorem ite_ne_allow_of_left {c : Prop} [Decidable c] {a b : StepResult}
    (ha : a.decision.code ≠ .ALLOW) (hb : b.decision.code ≠ .ALLOW) :
    (if c then a else b).decision.code ≠ .ALLOW := by
  by_cases h : c <;> simp [h, ha, hb]

private theorem ite_allow_elim {c : Prop} [Decidable c] {a b : StepResult}
    (ha : a.decision.code ≠ .ALLOW) (h : (if c then a else b).decision.code = .ALLOW) :
    ¬c ∧ b.decision.code = .ALLOW := by
  by_cases hc : c
  · simp [hc] at h; exact absurd h ha
  · simp [hc] at h; exact ⟨hc, h⟩

private theorem commit_halt_ne_allow {p d : KernelState} {env : EventEnvelope} {ph : String}
    {app : Bool} {r : String} {ints : List Intent} {s c : String} {dh : Option String}
    {ish : String} {o : KernelOracle} :
    (commitEntry p d env ph app { code := .HALT, reason := r } ints s c dh ish o).decision.code ≠ .ALLOW := by
  simp only [commitEntry_decision]; decide

private theorem commit_pause_ne_allow {p d : KernelState} {env : EventEnvelope} {ph : String}
    {app : Bool} {r : String} {ints : List Intent} {s c : String} {dh : Option String}
    {ish : String} {o : KernelOracle} :
    (commitEntry p d env ph app { code := .PAUSE, reason := r } ints s c dh ish o).decision.code ≠ .ALLOW := by
  simp only [commitEntry_decision]; decide

private theorem commit_reject_ne_allow {p d : KernelState} {env : EventEnvelope} {ph : String}
    {app : Bool} {r : String} {ints : List Intent} {s c : String} {dh : Option String}
    {ish : String} {o : KernelOracle} :
    (commitEntry p d env ph app { code := .REJECT, reason := r } ints s c dh ish o).decision.code ≠ .ALLOW := by
  simp only [commitEntry_decision]; decide

private theorem commit_fail_ne_allow {p sa : KernelState} {env : EventEnvelope} {ph r s c : String}
    {dh : Option String} {ish : String} {o : KernelOracle} :
    (commitEntry p (recordFailStreak sa r).1 env ph false (recordFailStreak sa r).2 [] s c dh ish o).decision.code ≠ .ALLOW := by
  simp only [commitEntry_decision]; exact recordFailStreak_ne_allow sa r

private theorem commit_conflict_ne_allow {p sa : KernelState} {env : EventEnvelope} {ph r s c : String}
    {dh : Option String} {ish : String} {o : KernelOracle} :
    (commitEntry p (recordConflictStreak sa r).1 env ph false (recordConflictStreak sa r).2 [] s c dh ish o).decision.code ≠ .ALLOW := by
  simp only [commitEntry_decision]; exact recordConflictStreak_ne_allow sa r

-- Helper: OriginUndo and EffectTransition preserve HALTED

private theorem handleOriginUndo_preserves_halted
    (p sa : KernelState) (env : EventEnvelope) (ph bid sid rsn : String) (pol : CompensationPolicy) (o : KernelOracle)
    (hp : p.taskStatus = .HALTED) (hsa : sa.taskStatus = .HALTED) :
    (handleOriginUndo p sa env ph bid sid rsn pol o).state.taskStatus = .HALTED := by
  unfold handleOriginUndo
  cases hhum : env.auth.origin.isHuman with
  | false =>
      simp only [Bool.not_false, ↓reduceIte, commitEntry_taskStatus]
      exact recordFailStreak_halted sa "FORBIDDEN_ORIGIN" hsa
  | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      cases hbf : p.batches.find? (fun b => b.batchId == bid) with
      | none => simp only [commitEntry_taskStatus]; exact hsa
      | some batch =>
          dsimp only
          by_cases hund : batch.undone = true
          · simp only [hund, ↓reduceIte, commitEntry_taskStatus]; exact hsa
          · simp only [hund, Bool.false_eq_true, ↓reduceIte]
            by_cases hwin : env.nowMs - batch.committedAtMs > p.policy.undoWindowTtlMs
            · simp only [hwin, ↓reduceIte, commitEntry_taskStatus]; exact hp
            · simp only [hwin, ↓reduceIte]
              by_cases hirr : (batch.reversibility == Reversibility.IRREVERSIBLE) = true
              · simp only [hirr, ↓reduceIte, commitEntry_taskStatus]; exact hsa
              · simp only [hirr, Bool.false_eq_true, ↓reduceIte]
                by_cases hact : (p.effects.any (fun e => e.batchId == batch.batchId && isActiveEffectStatus e.status)) = true
                · simp only [hact, ↓reduceIte, commitEntry_taskStatus]; exact hsa
                · simp only [hact, Bool.false_eq_true, ↓reduceIte]
                  repeat' split
                  all_goals simp [commitEntry_taskStatus, hsa, hp, pauseUnlessHalted_halted]

private theorem handleEffectTransition_preserves_halted
    (p sa : KernelState) (env : EventEnvelope) (ph eid : String)
    (out : EffectOutcome) (rec : Bool) (rOpt : Option String) (o : KernelOracle)
    (hp : p.taskStatus = .HALTED) (hsa : sa.taskStatus = .HALTED) :
    (handleEffectTransition p sa env ph eid out rec rOpt o).state.taskStatus = .HALTED := by
  unfold handleEffectTransition
  cases hsys : env.auth.origin.isSystem with
  | false =>
      simp only [Bool.not_false, ↓reduceIte, commitEntry_taskStatus]
      exact recordFailStreak_halted sa "FORBIDDEN_ORIGIN" hsa
  | true =>
      simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
      cases heff : p.effects.find? (fun e => e.effectId == eid) with
      | none => simp only [commitEntry_taskStatus]; exact hsa
      | some eff =>
          cases out with
          | EXPIRED_BEFORE_SEND =>
              dsimp only
              by_cases hst : (eff.status != .INTENT && eff.status != .COMP_INTENT) = true
              · simp only [hst, ↓reduceIte, commitEntry_taskStatus]; exact hsa
              · simp only [hst, Bool.false_eq_true, ↓reduceIte, commitEntry_taskStatus]; exact hsa
          | IN_FLIGHT =>
              dsimp only
              by_cases hst : (eff.status != .INTENT && eff.status != .COMP_INTENT) = true
              · simp only [hst, ↓reduceIte, commitEntry_taskStatus]; exact hsa
              · have hstf : (eff.status != .INTENT && eff.status != .COMP_INTENT) = false := by
                  cases hb : (eff.status != .INTENT && eff.status != .COMP_INTENT) <;> simp_all
                simp only [hstf, Bool.false_eq_true, ↓reduceIte]
                cases hcomp : eff.compensating with
                | true =>
                    simp only [hcomp, Bool.not_true, Bool.false_eq_true, ↓reduceIte, commitEntry_taskStatus]
                    exact hsa
                | false =>
                    cases happ : eff.approvalExpiresAtMs with
                    | none =>
                        simp only [hcomp, happ, Bool.not_false, Bool.false_eq_true, ↓reduceIte, commitEntry_taskStatus]
                        exact hsa
                    | some exp =>
                        simp only [hcomp, happ, Bool.not_false, ↓reduceIte]
                        by_cases hexp : env.nowMs > exp <;> simp only [hexp, ↓reduceIte, commitEntry_taskStatus] <;> exact hsa
          | UNKNOWN =>
              dsimp only
              by_cases hval : ((rec && (if eff.compensating then eff.status == .COMP_INTENT else eff.status == .INTENT)) ||
                               (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN)) = true
              · simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                by_cases hevh : (eff.reconcileCount + 1 > p.policy.maxReconcileAttempts)
                · simp only [hevh, ↓reduceIte, commitEntry_taskStatus]
                · simp only [hevh, ↓reduceIte, commitEntry_taskStatus]; exact hsa
              · simp only [hval, Bool.not_false, ↓reduceIte, commitEntry_taskStatus]; exact hsa
          | APPLIED =>
              dsimp only
              by_cases hval : (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN) = true
              · simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte, commitEntry_taskStatus]; exact hsa
              · simp only [hval, Bool.not_false, ↓reduceIte, commitEntry_taskStatus]; exact hsa
          | REFUSED =>
              dsimp only
              by_cases hval : (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN) = true
              · simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                by_cases hcomp : eff.compensating = true
                · simp only [hcomp, ↓reduceIte, commitEntry_taskStatus, hp, pauseUnlessHalted_halted]
                · simp only [hcomp, Bool.false_eq_true, ↓reduceIte, commitEntry_taskStatus]
                  split <;> simp [hp, pauseUnlessHalted_halted]
              · simp only [hval, Bool.not_false, ↓reduceIte, commitEntry_taskStatus]; exact hsa

-- Helper: no EffectTransition emits Intent.Deliver

private theorem buildPrefixCompensation_no_deliver
    (o : KernelOracle) (effects : List EffectRecord) (xs : List EffectRecord) :
    ∀ i ∈ (buildPrefixCompensation o effects xs).2.1, i.isDeliver = false := by
  induction xs with
  | nil => simp [buildPrefixCompensation]
  | cons hd tl ih =>
      intro i hi
      unfold buildPrefixCompensation at hi
      dsimp only at hi
      split at hi
      · exact ih i hi
      · simp only [List.mem_cons] at hi
        rcases hi with rfl | hrest
        · rfl
        · exact ih i hrest

private theorem sortIntents_nil : sortIntents [] = [] := rfl

private theorem handleEffectTransition_no_deliver
    (p sa : KernelState) (env : EventEnvelope) (ph eid : String)
    (out : EffectOutcome) (rec : Bool) (rOpt : Option String) (o : KernelOracle) :
    ∀ i ∈ (handleEffectTransition p sa env ph eid out rec rOpt o).intents, i.isDeliver = false := by
  unfold handleEffectTransition
  intro i hi
  cases hsys : env.auth.origin.isSystem with
  | false =>
      simp only [hsys, Bool.not_false, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi
      cases hi
  | true =>
      simp only [hsys, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hi
      cases heff : p.effects.find? (fun e => e.effectId == eid) with
      | none =>
          rw [heff] at hi
          simp only [commitEntry_intents, sortIntents_nil] at hi
          cases hi
      | some eff =>
          rw [heff] at hi
          cases out with
          | EXPIRED_BEFORE_SEND =>
              dsimp only at hi
              by_cases hst : (eff.status != .INTENT && eff.status != .COMP_INTENT) = true
              · simp only [hst, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
              · simp only [hst, Bool.false_eq_true, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
          | IN_FLIGHT =>
              dsimp only at hi
              by_cases hst : (eff.status != .INTENT && eff.status != .COMP_INTENT) = true
              · simp only [hst, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
              · have hstf : (eff.status != .INTENT && eff.status != .COMP_INTENT) = false := by
                  cases hb : (eff.status != .INTENT && eff.status != .COMP_INTENT) <;> simp_all
                simp only [hstf, Bool.false_eq_true, ↓reduceIte] at hi
                cases hcomp : eff.compensating with
                | true =>
                    simp only [hcomp, Bool.not_true, Bool.false_eq_true, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi
                    cases hi
                | false =>
                    cases happ : eff.approvalExpiresAtMs with
                    | none =>
                        simp only [hcomp, happ, Bool.not_false, Bool.false_eq_true, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi
                        cases hi
                    | some exp =>
                        simp only [hcomp, happ, Bool.not_false, ↓reduceIte] at hi
                        by_cases hexp : env.nowMs > exp <;> simp only [hexp, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi <;> cases hi
          | UNKNOWN =>
              dsimp only at hi
              by_cases hval : ((rec && (if eff.compensating then eff.status == .COMP_INTENT else eff.status == .INTENT)) ||
                               (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN)) = true
              · simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hi
                by_cases hexh : (eff.reconcileCount + 1 > p.policy.maxReconcileAttempts)
                · simp only [hexh, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
                · simp only [hexh, ↓reduceIte, commitEntry_intents, sortIntents] at hi
                  have hmem := mem_sortByKey_iff Intent.sortKey _ i hi
                  simp only [List.mem_cons, List.not_mem_nil, or_false] at hmem
                  rw [hmem]; rfl
              · simp only [hval, Bool.not_false, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
          | APPLIED =>
              dsimp only at hi
              by_cases hval : (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN) = true
              · simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
              · simp only [hval, Bool.not_false, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
          | REFUSED =>
              dsimp only at hi
              by_cases hval : (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN) = true
              · simp only [hval, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hi
                by_cases hcomp : eff.compensating = true
                · simp only [hcomp, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi
                · simp only [hcomp, Bool.false_eq_true, ↓reduceIte, commitEntry_intents, sortIntents] at hi
                  have hmem := mem_sortByKey_iff Intent.sortKey _ i hi
                  exact buildPrefixCompensation_no_deliver _ _ _ i hmem
              · simp only [hval, Bool.not_false, ↓reduceIte, commitEntry_intents, sortIntents_nil] at hi; cases hi

-- Helper lemmas for evalPinsForOps

private theorem evalPinsForSingleOp_preserves_blocked
    (allPins : List PinPolicy) (scopeId opClassId : String) (esc : Bool)
    (pinsTail : List PinPolicy) (blk : PinBlockKind) (pen : Nat) (se : Bool) (cnt : List String)
    (hblk : blk ≠ PinBlockKind.none) :
    (evalPinsForSingleOp allPins scopeId opClassId esc pinsTail blk pen se cnt).1 ≠ PinBlockKind.none := by
  induction pinsTail generalizing blk pen se cnt with
  | nil => exact hblk
  | cons p ps ih =>
      unfold evalPinsForSingleOp
      split
      · exact ih blk pen se cnt hblk
      · cases hp : p.kind with
        | H => simp
        | T =>
            dsimp only
            apply ih
            cases blk <;> decide
        | N =>
            dsimp only
            split <;> exact ih blk _ _ _ hblk

private theorem evalPinsForSingleOp_finds_ht
    (allPins : List PinPolicy) (scopeId opClassId : String) (esc : Bool)
    (pinsTail : List PinPolicy) (blk : PinBlockKind) (pen : Nat) (se : Bool) (cnt : List String)
    (p : PinPolicy) (hpMem : p ∈ pinsTail) (hpMatch : pinMatches p scopeId opClassId = true)
    (hpKind : p.kind = .H ∨ p.kind = .T) :
    (evalPinsForSingleOp allPins scopeId opClassId esc pinsTail blk pen se cnt).1 ≠ PinBlockKind.none := by
  induction pinsTail generalizing blk pen se cnt with
  | nil => cases hpMem
  | cons hd tl ih =>
      unfold evalPinsForSingleOp
      simp only [List.mem_cons] at hpMem
      rcases hpMem with rfl | htl
      · have hnot : (!pinMatches p scopeId opClassId) = false := by simp [hpMatch]
        simp only [hnot, Bool.false_eq_true, ↓reduceIte]
        rcases hpKind with hk | hk
        · simp [hk]
        · rw [hk]
          dsimp only
          apply evalPinsForSingleOp_preserves_blocked
          cases blk <;> decide
      · split
        · exact ih blk pen se cnt htl
        · cases hd.kind with
          | H => simp
          | T =>
              dsimp only
              apply evalPinsForSingleOp_preserves_blocked
              cases blk <;> decide
          | N =>
              dsimp only
              split <;> exact ih blk _ _ _ htl

private theorem evalPinsOpsLoop_preserves_temp
    (pins : List PinPolicy) (scopeId : String) (esc : Bool)
    (ops : List StateOp) (pen : Nat) (se : Bool) (cnt : List String) :
    (evalPinsOpsLoop pins scopeId esc ops true pen se cnt).blockedBy ≠ PinBlockKind.none := by
  induction ops generalizing pen se cnt with
  | nil => simp [evalPinsOpsLoop]
  | cons op rest ih =>
      unfold evalPinsOpsLoop
      dsimp only
      have hsub : (evalPinsForSingleOp pins scopeId op.classId esc pins PinBlockKind.temp pen se cnt).1 ≠ PinBlockKind.none :=
        evalPinsForSingleOp_preserves_blocked pins scopeId op.classId esc pins PinBlockKind.temp pen se cnt (by decide)
      split
      · decide
      · exact ih _ _ _
      · rename_i hres; exact absurd hres hsub

private theorem evalPinsOpsLoop_finds_ht
    (pins : List PinPolicy) (scopeId : String) (esc : Bool)
    (ops : List StateOp) (blkTemp : Bool) (pen : Nat) (se : Bool) (cnt : List String)
    (op : StateOp) (hop : op ∈ ops) (p : PinPolicy) (hp : p ∈ pins)
    (hmatch : pinMatches p scopeId op.classId = true) (hkind : p.kind = .H ∨ p.kind = .T) :
    (evalPinsOpsLoop pins scopeId esc ops blkTemp pen se cnt).blockedBy ≠ PinBlockKind.none := by
  induction ops generalizing blkTemp pen se cnt with
  | nil => cases hop
  | cons hd tl ih =>
      unfold evalPinsOpsLoop
      simp only [List.mem_cons] at hop
      rcases hop with rfl | htl
      · dsimp only
        have hsub : (evalPinsForSingleOp pins scopeId op.classId esc pins (if blkTemp then PinBlockKind.temp else PinBlockKind.none) pen se cnt).1 ≠ PinBlockKind.none :=
          evalPinsForSingleOp_finds_ht pins scopeId op.classId esc pins (if blkTemp then PinBlockKind.temp else PinBlockKind.none) pen se cnt p hp hmatch hkind
        split
        · decide
        · exact evalPinsOpsLoop_preserves_temp pins scopeId esc tl _ _ _
        · rename_i hres; exact absurd hres hsub
      · dsimp only
        split
        · decide
        · exact evalPinsOpsLoop_preserves_temp pins scopeId esc tl _ _ _
        · exact ih false _ _ _ htl

-- Helper for T21(b): applyUndoOps preserves untouched / blocked slots

private theorem applyUndoOps_preserves_slot
    (prevState : KernelState) (batch : CommittedBatchRecord) (hum : Origin) (o : KernelOracle)
    (k : SlotKey) (ops : List StateOp) (slots : List (SlotKey × StateSlotValue))
    (hcond : (match lookupSlot slots k with | some sv => sv.batchId ≠ some batch.batchId | none => True) ∨
             (∀ op ∈ ops, mkSlotKey batch.scopeId op.classId op.objectId op.field = k →
               (o.checkUndoDependencies prevState batch.batchId op.objectId op.field op.beforeValue).blocked = true)) :
    lookupSlot (applyUndoOps prevState batch hum o slots ops).1 k = lookupSlot slots k := by
  induction ops generalizing slots with
  | nil => rfl
  | cons op rest ih =>
      unfold applyUndoOps
      dsimp only
      have hcondRest :
          ∀ slots',
            lookupSlot slots' k = lookupSlot slots k →
            (match lookupSlot slots' k with | some sv => sv.batchId ≠ some batch.batchId | none => True) ∨
            (∀ op' ∈ rest, mkSlotKey batch.scopeId op'.classId op'.objectId op'.field = k →
              (o.checkUndoDependencies prevState batch.batchId op'.objectId op'.field op'.beforeValue).blocked = true) := by
        intro slots' hsame
        rcases hcond with hslot | hdep
        · left; rw [hsame]; exact hslot
        · right; intro op' hop' hk'; exact hdep op' (List.mem_cons_of_mem op hop') hk'
      cases hlu : lookupSlot slots (mkSlotKey batch.scopeId op.classId op.objectId op.field) with
      | none =>
          exact ih slots (hcondRest slots rfl)
      | some currentSlot =>
          dsimp only
          split
          · exact ih slots (hcondRest slots rfl)
          · split
            · exact ih slots (hcondRest slots rfl)
            · have hne : k ≠ mkSlotKey batch.scopeId op.classId op.objectId op.field := by
                intro heq
                subst heq
                rcases hcond with hslot | hdep
                · rw [hlu] at hslot
                  rename_i hnb _
                  have heqBid : currentSlot.batchId = some batch.batchId := by
                    cases csb : currentSlot.batchId with
                    | none => simp [csb, bne_iff_ne] at hnb
                    | some s =>
                        simp [csb, bne_iff_ne] at hnb
                        exact congrArg some hnb
                  exact hslot heqBid
                · rename_i hnotblock
                  have hblk := hdep op List.mem_cons_self rfl
                  exact absurd hblk (by simp [hnotblock])
              have hsame :
                  lookupSlot (upsertSlot slots (mkSlotKey batch.scopeId op.classId op.objectId op.field)
                    { currentSlot with rev := currentSlot.rev + 1, value := op.beforeValue, owner := hum, batchId := none }) k =
                  lookupSlot slots k :=
                lookupSlot_upsertSlot_ne slots (mkSlotKey batch.scopeId op.classId op.objectId op.field) k _ hne
              rw [ih _ (hcondRest _ hsame), hsame]

-- =============================================================================
-- Theorems T01–T24 and R01
-- =============================================================================

private theorem redact_halted (s : KernelState) (n : Nat) (h : s.taskStatus = .HALTED) :
    (if n > 0 then { s with metrics := { s.metrics with redactedSecretsTotal := s.metrics.redactedSecretsTotal + n } } else s).taskStatus = .HALTED := by
  split <;> exact h

theorem T01 : T01_stmt := by
  intro s env o hs hnot
  unfold step
  cases hval : validateEnvelopeShape env with
  | some _ => exact hs
  | none =>
      dsimp only
      cases hlu : lookupOp s env o with
      | some rec =>
          dsimp only
          by_cases hph : (rec.payloadHash == o.payloadHash env.event) = true
          · simp only [hph, ↓reduceIte]; exact hs
          · simp only [hph, Bool.false_eq_true, ↓reduceIte, commitEntry_taskStatus]
            exact recordFailStreak_halted _ _ (redact_halted s env.dp1RedactedCount hs)
      | none =>
          dsimp only
          by_cases hclk : env.nowMs < s.lastNowMs
          · simp only [hclk, ↓reduceIte, commitEntry_taskStatus]; exact redact_halted s env.dp1RedactedCount hs
          · simp only [hclk, ↓reduceIte]
            have hH : (s.taskStatus == TaskStatus.HALTED) = true := by rw [hs]; rfl
            by_cases hred : env.dp1RedactedCount > 0
            · simp only [hred, ↓reduceIte]
              have hsa : ({ s with metrics := { s.metrics with redactedSecretsTotal := s.metrics.redactedSecretsTotal + env.dp1RedactedCount } }).taskStatus = .HALTED := hs
              cases hev : env.event with
              | HumanReset sc rsn =>
                  have hNotHum : env.auth.origin.isHuman = false := by
                    cases hh : env.auth.origin.isHuman
                    · rfl
                    · exfalso; exact hnot ⟨by rw [hev]; rfl, hh⟩
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
                    hNotHum, Bool.not_false, commitEntry_taskStatus]
                  exact recordFailStreak_halted _ _ hsa
              | OriginUndo bid sc rsn pol =>
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  exact handleOriginUndo_preserves_halted s _ env _ bid sc rsn pol o hs hsa
              | ExpireUndoWindow evScope =>
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  split
                  · simp only [commitEntry_taskStatus]; exact recordFailStreak_halted _ _ hsa
                  · split <;> simp only [commitEntry_taskStatus] <;> exact hsa
              | EffectTransition effId out rec rOpt =>
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  exact handleEffectTransition_preserves_halted s _ env _ effId out rec rOpt o hs hsa
              | PolicyUpdated patch scOpt =>
                  cases hh : env.auth.origin.isHuman with
                  | false =>
                      simp only [hH, hh, Bool.not_false, Bool.and_true, ↓reduceIte, commitEntry_taskStatus]
                      exact hsa
                  | true =>
                      simp only [hH, hh, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                      split
                      · simp only [commitEntry_taskStatus]; exact recordFailStreak_halted _ _ hsa
                      · split <;> simp only [commitEntry_taskStatus] <;> exact hsa
              | _ =>
                  simp only [hH, Bool.not_false, Bool.and_true, ↓reduceIte, commitEntry_taskStatus]
                  exact hsa
            · simp only [hred, ↓reduceIte]
              cases hev : env.event with
              | HumanReset sc rsn =>
                  have hNotHum : env.auth.origin.isHuman = false := by
                    cases hh : env.auth.origin.isHuman
                    · rfl
                    · exfalso; exact hnot ⟨by rw [hev]; rfl, hh⟩
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte,
                    hNotHum, Bool.not_false, commitEntry_taskStatus]
                  exact recordFailStreak_halted _ _ hs
              | OriginUndo bid sc rsn pol =>
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  exact handleOriginUndo_preserves_halted s s env _ bid sc rsn pol o hs hs
              | ExpireUndoWindow evScope =>
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  split
                  · simp only [commitEntry_taskStatus]; exact recordFailStreak_halted _ _ hs
                  · split <;> simp only [commitEntry_taskStatus] <;> exact hs
              | EffectTransition effId out rec rOpt =>
                  simp only [hH, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                  exact handleEffectTransition_preserves_halted s s env _ effId out rec rOpt o hs hs
              | PolicyUpdated patch scOpt =>
                  cases hh : env.auth.origin.isHuman with
                  | false =>
                      simp only [hH, hh, Bool.not_false, Bool.and_true, ↓reduceIte, commitEntry_taskStatus]
                      exact hs
                  | true =>
                      simp only [hH, hh, Bool.not_true, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
                      split
                      · simp only [commitEntry_taskStatus]; exact recordFailStreak_halted _ _ hs
                      · split <;> simp only [commitEntry_taskStatus] <;> exact hs
              | _ =>
                  simp only [hH, Bool.not_false, Bool.and_true, ↓reduceIte, commitEntry_taskStatus]
                  exact hs

theorem T02 : T02_stmt := by
  intro s env o hval hlu hclock
  unfold step
  simp only [hval, hlu, hclock, ↓reduceIte, commitEntry_applied, commitEntry_decision,
    commitEntry_slots, commitEntry_taskStatus, commitEntry_epoch, commitEntry_effects]
  by_cases hred : env.dp1RedactedCount > 0 <;> simp [hred, commitEntry]

theorem T03 : T03_stmt := by
  intro s env o rec hval hlu hph
  unfold step
  simp only [hval, hlu, hph, BEq.beq, beq_self_eq_true, ↓reduceIte]
  by_cases hred : env.dp1RedactedCount > 0 <;> simp [hred]

theorem T04 : T04_stmt := by
  intro s env o rec hval hlu hph
  unfold step
  simp only [hval, hlu]
  have hbeq : (rec.payloadHash == o.payloadHash env.event) = false := by
    cases hb : (rec.payloadHash == o.payloadHash env.event)
    · rfl
    · exfalso; exact hph (by simp [BEq.beq] at hb; exact hb)
  simp only [hbeq, Bool.false_eq_true, ↓reduceIte, commitEntry_applied, commitEntry_decision, true_and]
  unfold recordFailStreak
  dsimp only
  by_cases hred : env.dp1RedactedCount > 0
  · simp only [hred, ↓reduceIte]
    split <;> simp
  · simp only [hred, ↓reduceIte]
    split <;> simp

private theorem ite_not_none_eq_some {α : Type} {req : Bool} {rest : Option α} {x : α}
    (h : (if (!req) = true then none else rest) = some x) : rest = some x := by
  cases req <;> simp at h
  exact h

theorem T05 : T05_stmt := by
  intro s env o attemptId appIdOpt hlu hev hallow
  unfold step at hallow
  cases hval : validateEnvelopeShape env with
  | some _ => simp [hval] at hallow
  | none =>
      simp only [hval] at hallow
      rw [hlu] at hallow; dsimp only at hallow
      by_cases hclk : env.nowMs < s.lastNowMs
      · simp [hclk, commitEntry_decision] at hallow
      · simp only [hclk, ↓reduceIte, hev] at hallow
        obtain ⟨_, hallow⟩ := ite_allow_elim commit_halt_ne_allow hallow
        obtain ⟨_, hallow⟩ := ite_allow_elim commit_pause_ne_allow hallow
        cases hfind : s.activeAttempts.find? (fun a => a.attemptId == attemptId) with
        | none => rw [hfind] at hallow; simp [commitEntry_decision] at hallow
        | some attempt =>
            rw [hfind] at hallow; dsimp only at hallow
            have hmem : attempt ∈ s.activeAttempts := List.mem_of_find?_eq_some hfind
            have haid : attempt.attemptId = attemptId := by
              have hb := List.find?_some hfind
              simpa [BEq.beq] using hb
            cases hbind : attempt.binding <;> cases hsnap : attempt.snapshot
            · rw [hbind, hsnap] at hallow; simp [commitEntry_decision] at hallow
            · rw [hbind, hsnap] at hallow; simp [commitEntry_decision] at hallow
            · rw [hbind, hsnap] at hallow; simp [commitEntry_decision] at hallow
            · rename_i bind snap
              rw [hbind, hsnap] at hallow; dsimp only at hallow
              obtain ⟨hnotVer, hallow⟩ := ite_allow_elim commit_reject_ne_allow hallow
              have hstat : attempt.status = .VERIFIED := by
                cases hs : attempt.status <;> rw [hs] at hnotVer <;> (try exact absurd (by decide) hnotVer) <;> rfl
              obtain ⟨_, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              obtain ⟨hnoLeaseClass, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              have hopsClass : ∀ op ∈ attempt.ops, attempt.classId = "*" ∨ op.classId = attempt.classId := by
                intro op hop
                by_cases hc : attempt.classId = "*"
                · exact Or.inl hc
                · right
                  by_cases hoc : op.classId = attempt.classId
                  · exact hoc
                  · exfalso
                    apply hnoLeaseClass
                    simp [hasOutOfLeaseClass, hc, List.any_eq_true]
                    exact ⟨op, hop, by simp [BEq.beq, hoc]⟩
              obtain ⟨hneEpoch, hallow⟩ := ite_allow_elim commit_conflict_ne_allow hallow
              have hepoch : attempt.openedAtEpoch = scopeEpochOf s attempt.scopeId := by
                by_cases heq : attempt.openedAtEpoch = scopeEpochOf s attempt.scopeId
                · exact heq
                · exfalso; apply hneEpoch; simp [BEq.beq, heq]
              obtain ⟨hneSc, hallow⟩ := ite_allow_elim commit_conflict_ne_allow hallow
              have hscope : bind.scopeHash = o.scopeHash s attempt.scopeId attempt.classId env.nowMs := by
                by_cases heq : bind.scopeHash = o.scopeHash s attempt.scopeId attempt.classId env.nowMs
                · exact heq
                · exfalso; apply hneSc; simp [BEq.beq, heq]
              obtain ⟨_, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              obtain ⟨_, hallow⟩ := ite_allow_elim commit_conflict_ne_allow hallow
              obtain ⟨_, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              obtain ⟨_, hallow⟩ := ite_allow_elim commit_reject_ne_allow hallow
              have hbase : checkOpsBaseConsistency s attempt.scopeId attempt.ops = true := by
                split at hallow
                · rename_i dec isPause heq
                  simp only [commitEntry_decision] at hallow
                  exfalso
                  have hrest := ite_not_none_eq_some heq
                  cases hApp : attempt.approval <;> simp only [hApp] at hrest
                  · simp only [Option.some.injEq, Prod.mk.injEq] at hrest
                    rcases hrest with ⟨rfl, _⟩; cases hallow
                  · rename_i app
                    cases hAid : appIdOpt <;> simp only [hAid, Bool.false_eq_true, ↓reduceIte] at hrest
                    · cases hchk : checkApprovalValidity s app attempt.attemptId bind env.nowMs o with
                      | none => simp only [hchk] at hrest; cases hrest
                      | some err =>
                          simp only [hchk, Option.some.injEq, Prod.mk.injEq] at hrest
                          rcases hrest with ⟨rfl, _⟩; cases hallow
                    · rename_i aid
                      by_cases hne : (app.approvalId != aid) = true
                      · simp only [hne, ↓reduceIte, Option.some.injEq, Prod.mk.injEq] at hrest
                        rcases hrest with ⟨rfl, _⟩; cases hallow
                      · simp only [hne, ↓reduceIte] at hrest
                        cases hchk : checkApprovalValidity s app attempt.attemptId bind env.nowMs o with
                        | none => simp only [hchk] at hrest; cases hrest
                        | some err =>
                            simp only [hchk, Option.some.injEq, Prod.mk.injEq] at hrest
                            rcases hrest with ⟨rfl, _⟩; cases hallow
                · obtain ⟨hstaleBase, _⟩ := ite_allow_elim commit_conflict_ne_allow hallow
                  cases hcb : checkOpsBaseConsistency s attempt.scopeId attempt.ops
                  · simp [hcb] at hstaleBase
                  · rfl
              exact ⟨attempt, hmem, haid, hstat, hepoch, ⟨bind, snap, hbind, hsnap, hscope⟩, hopsClass, hbase⟩

theorem T06 : T06_stmt := by
  intro s env o attemptId verifyId stage ep scHash inpHash verdict cpuMs nm opt hval hlu hclk hact hsys hev hmis
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  have hH : (TaskStatus.ACTIVE == TaskStatus.HALTED) = false := rfl
  have hP : (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false := rfl
  simp only [hval, hlu, hnotclk, ↓reduceIte, hact, hev, hH, hP, Bool.false_and, Bool.false_eq_true]
  unfold handleWitnessVerdict
  simp only [hsys, ↓reduceIte, Bool.not_true, Bool.false_eq_true]
  cases hf : s.activeAttempts.find? (fun a => a.attemptId == attemptId) with
  | none =>
      simp only [hf, Bool.not_false, ↓reduceIte, commitEntry_decision, commitEntry_applied]
      exact ⟨trivial, trivial⟩
  | some attempt =>
      simp only [hf]
      have hmem := List.mem_of_find?_eq_some hf
      have haid : attempt.attemptId = attemptId := by
        have hb := List.find?_some hf; simpa [BEq.beq] using hb
      cases hpv : attempt.pendingVerify with
      | none =>
          simp only [hpv, Bool.not_false, ↓reduceIte, commitEntry_decision, commitEntry_applied]
          exact ⟨trivial, trivial⟩
      | some pv =>
          dsimp only
          have hbad :
              (attempt.status == AttemptStatus.VERIFYING &&
               pv.verifyId == verifyId &&
               pv.stage == stage &&
               pv.epoch == ep &&
               pv.epoch == scopeEpochOf s attempt.scopeId &&
               pv.scopeHash == scHash &&
               pv.scopeHash == o.scopeHash s attempt.scopeId attempt.classId env.nowMs &&
               pv.inputSnapshotHash == inpHash) = false := by
            by_cases hst : attempt.status = .VERIFYING
            · have hnotAll := hmis attempt hmem haid hst pv hpv
              cases hb :
                (attempt.status == AttemptStatus.VERIFYING &&
                 pv.verifyId == verifyId &&
                 pv.stage == stage &&
                 pv.epoch == ep &&
                 pv.epoch == scopeEpochOf s attempt.scopeId &&
                 pv.scopeHash == scHash &&
                 pv.scopeHash == o.scopeHash s attempt.scopeId attempt.classId env.nowMs &&
                 pv.inputSnapshotHash == inpHash)
              · rfl
              · exfalso
                simp only [Bool.and_eq_true] at hb
                rcases hb with ⟨⟨⟨⟨⟨⟨⟨_, h1⟩, h2⟩, h3⟩, h4⟩, h5⟩, h6⟩, h7⟩
                exact hnotAll ⟨beq_iff_eq.mp h1, witnessStage_beq_true h2,
                  beq_iff_eq.mp h3, beq_iff_eq.mp h4,
                  beq_iff_eq.mp h5, beq_iff_eq.mp h6, beq_iff_eq.mp h7⟩
            · have hbf : (attempt.status == AttemptStatus.VERIFYING) = false := by
                cases h : attempt.status <;> (try contradiction) <;> rfl
              rw [hbf]; rfl
          simp only [hbad, Bool.not_false, ↓reduceIte, commitEntry_decision, commitEntry_applied]
          exact ⟨trivial, trivial⟩

private theorem checkApprovalValidity_ok (s : KernelState) (appr : ApprovalToken)
    (attId : String) (bind : Binding) (nowMs : Int) (o : KernelOracle)
    (h : checkApprovalValidity s appr attId bind nowMs o = none) :
    appr.attemptId = attId ∧
    o.isApprovalSpent appr.approvalId = false ∧
    appr.approvalId ∉ s.spentApprovals ∧
    nowMs ≤ appr.expiresAtMs ∧
    appr.binding = bind ∧
    (s.policy.enforceApprovalSignature = true → appr.signature.isSome = true ∧ o.verifySig appr = true) := by
  unfold checkApprovalValidity at h
  split at h
  · cases h
  · next h1 =>
    split at h
    · cases h
    · next h2 =>
      split at h
      · cases h
      · next h3 =>
        split at h
        · cases h
        · next h4 =>
          have hAttEq : appr.attemptId = attId := by
            simp only [bne_iff_ne, ne_eq, Classical.not_not] at h1; exact h1
          have hSpentNot : o.isApprovalSpent appr.approvalId = false ∧ appr.approvalId ∉ s.spentApprovals := by
            simp only [Bool.or_eq_true, not_or, Bool.not_eq_true] at h2
            refine ⟨h2.1, ?_⟩
            intro hmem
            have : s.spentApprovals.contains appr.approvalId = true := List.contains_iff_mem.mpr hmem
            exact absurd this (by rw [h2.2]; decide)
          have hExpLe : nowMs ≤ appr.expiresAtMs := by omega
          have hBindEq : appr.binding = bind := by
            rcases appr with ⟨_, _, _, ab, _, _, _⟩
            rcases bind with ⟨bd, bs, bi⟩
            rcases ab with ⟨ad, as', ai⟩
            simp only [Bool.or_eq_true, bne_iff_ne, ne_eq, not_or, Classical.not_not] at h4
            rcases h4 with ⟨⟨rfl, rfl⟩, rfl⟩
            rfl
          refine ⟨hAttEq, hSpentNot.1, hSpentNot.2, hExpLe, hBindEq, ?_⟩
          intro hEnf
          simp only [hEnf, Bool.true_or, ↓reduceIte] at h
          split at h
          · cases h
          · next h5 =>
            simp only [Bool.or_eq_true, Bool.not_eq_true'] at h5
            rcases (not_or.mp h5) with ⟨hsig, hvs⟩
            refine ⟨?_, ?_⟩
            · cases hsg : appr.signature <;> simp [hsg, Option.isNone] at hsig ⊢
            · cases hvb : o.verifySig appr
              · exact absurd hvb hvs
              · rfl

theorem T07 : T07_stmt := by
  intro s env o attemptId appIdOpt hlu hev hallow
  unfold step at hallow
  cases hval : validateEnvelopeShape env with
  | some _ => simp [hval] at hallow
  | none =>
      simp only [hval] at hallow
      rw [hlu] at hallow; dsimp only at hallow
      by_cases hclk : env.nowMs < s.lastNowMs
      · simp [hclk, commitEntry_decision] at hallow
      · simp only [hclk, ↓reduceIte, hev] at hallow
        obtain ⟨hNotHalt, hallow⟩ := ite_allow_elim commit_halt_ne_allow hallow
        obtain ⟨hNotPause, hallow⟩ := ite_allow_elim commit_pause_ne_allow hallow
        cases hfind : s.activeAttempts.find? (fun a => a.attemptId == attemptId) with
        | none => rw [hfind] at hallow; simp [commitEntry_decision] at hallow
        | some attempt =>
            rw [hfind] at hallow; dsimp only at hallow
            have hmem := List.mem_of_find?_eq_some hfind
            have haid : attempt.attemptId = attemptId := by
              have hb := List.find?_some hfind; simpa [BEq.beq] using hb
            cases hbind : attempt.binding <;> cases hsnap : attempt.snapshot
            · rw [hbind, hsnap] at hallow; simp [commitEntry_decision] at hallow
            · rw [hbind, hsnap] at hallow; simp [commitEntry_decision] at hallow
            · rw [hbind, hsnap] at hallow; simp [commitEntry_decision] at hallow
            · rename_i bind snap
              rw [hbind, hsnap] at hallow; dsimp only at hallow
              obtain ⟨hNotVer, hallow⟩ := ite_allow_elim commit_reject_ne_allow hallow
              obtain ⟨hNotOrig, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              obtain ⟨hNotClass, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              obtain ⟨hNotEpoch, hallow⟩ := ite_allow_elim commit_conflict_ne_allow hallow
              obtain ⟨hNotScope, hallow⟩ := ite_allow_elim commit_conflict_ne_allow hallow
              obtain ⟨hNotHard, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              obtain ⟨hNotTemp, hallow⟩ := ite_allow_elim commit_conflict_ne_allow hallow
              obtain ⟨hNotShadow, hallow⟩ := ite_allow_elim commit_fail_ne_allow hallow
              obtain ⟨hNotKey, hallow⟩ := ite_allow_elim commit_reject_ne_allow hallow
              refine ⟨attempt, hmem, haid, ?_⟩
              intro ⟨op, hopMem, hopIrrev⟩
              have hAny : attempt.ops.any (fun op => op.reversibility == Reversibility.IRREVERSIBLE) = true := by
                rw [List.any_eq_true]
                exact ⟨op, hopMem, by rw [hopIrrev]; decide⟩
              simp only [hAny, Bool.true_or, Bool.or_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte] at hallow
              cases happ : attempt.approval with
              | none => simp only [happ, commitEntry_decision] at hallow; exact absurd hallow (by decide)
              | some appr =>
                  simp only [happ] at hallow
                  have hAppIdOk : appIdOpt = none ∨ ∃ aid, appIdOpt = some aid ∧ (appr.approvalId != aid) = false := by
                    cases hAppId : appIdOpt with
                    | none => exact Or.inl rfl
                    | some aid =>
                        by_cases heq : appr.approvalId = aid
                        · exact Or.inr ⟨aid, rfl, by simp [heq, BEq.beq]⟩
                        · have hne : (appr.approvalId != aid) = true := by simp [heq, BEq.beq]
                          simp only [hAppId, hne, ↓reduceIte, commitEntry_decision] at hallow
                          exact absurd hallow (by decide)
                  have hchk : checkApprovalValidity s appr attempt.attemptId bind env.nowMs o = none := by
                    rcases hAppIdOk with rfl | ⟨aid, rfl, hne⟩
                    · simp only [Bool.false_eq_true, ↓reduceIte] at hallow
                      cases hchk' : checkApprovalValidity s appr attempt.attemptId bind env.nowMs o
                      · rfl
                      · rw [hchk'] at hallow; simp [commitEntry_decision] at hallow
                    · simp only [hne, Bool.false_eq_true, ↓reduceIte] at hallow
                      cases hchk' : checkApprovalValidity s appr attempt.attemptId bind env.nowMs o
                      · rfl
                      · rw [hchk'] at hallow; simp [commitEntry_decision] at hallow
                  have hNotStaleBase : ¬((!checkOpsBaseConsistency s attempt.scopeId attempt.ops) = true) := by
                    rcases hAppIdOk with rfl | ⟨aid, rfl, hne⟩
                    · simp only [Bool.false_eq_true, ↓reduceIte, hchk] at hallow
                      exact (ite_allow_elim commit_conflict_ne_allow hallow).1
                    · simp only [hne, Bool.false_eq_true, ↓reduceIte, hchk] at hallow
                      exact (ite_allow_elim commit_conflict_ne_allow hallow).1
                  have ⟨hAttEq, hSpentNotOracle, hSpentNotList, hExpLe, hBindEq, hSigProp⟩ :=
                    checkApprovalValidity_ok s appr attempt.attemptId bind env.nowMs o hchk
                  refine ⟨appr, bind, rfl, hbind, hAttEq, hExpLe, hSpentNotOracle, hSpentNotList, hBindEq, hSigProp, ?_⟩
                  unfold step
                  simp only [hval, hlu, hclk, ↓reduceIte, hev, hNotHalt, hNotPause, hfind, hbind, hsnap,
                    hNotVer, hNotOrig, hNotClass, hNotEpoch, hNotScope, hNotHard, hNotTemp, hNotShadow, hNotKey,
                    hAny, Bool.true_or, Bool.or_true, Bool.not_true, Bool.false_eq_true, happ]
                  rcases hAppIdOk with rfl | ⟨aid, rfl, hne⟩
                  · simp only [Bool.false_eq_true, ↓reduceIte, hchk, hNotStaleBase, commitEntry_spentApprovals, appendSpentApproval]
                    exact mem_takeLastN_append_last RECENT_SPENT_APPROVALS_LIMIT (by decide) s.spentApprovals appr.approvalId
                  · simp only [hne, Bool.false_eq_true, ↓reduceIte, hchk, hNotStaleBase, commitEntry_spentApprovals, appendSpentApproval]
                    exact mem_takeLastN_append_last RECENT_SPENT_APPROVALS_LIMIT (by decide) s.spentApprovals appr.approvalId

theorem T08 : T08_stmt := by
  intro s env o appr hlu hspent
  constructor
  · intro hev
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_pause_ne_allow ?_
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          cases hfind : s.activeAttempts.find? (fun a => a.attemptId == appr.attemptId) with
          | none => simp only [commitEntry_decision]; decide
          | some att =>
              dsimp only
              cases hbind : att.binding with
              | none => simp only [commitEntry_decision]; decide
              | some bind =>
                  refine ite_ne_allow_of_left commit_reject_ne_allow ?_
                  refine ite_ne_allow_of_left commit_reject_ne_allow ?_
                  have hAppErr : ∃ e, checkApprovalValidity s appr att.attemptId bind env.nowMs o = some e := by
                    unfold checkApprovalValidity
                    split
                    · exact ⟨_, rfl⟩
                    · have hsp : (o.isApprovalSpent appr.approvalId || s.spentApprovals.contains appr.approvalId) = true := by
                        rcases hspent with h1 | h2
                        · simp [h1]
                        · simp [h2]
                      rw [if_pos hsp]
                      exact ⟨_, rfl⟩
                  rcases hAppErr with ⟨e, he⟩
                  rw [he]
                  simp only [commitEntry_decision]; decide
  · intro attemptId hev
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_pause_ne_allow ?_
          cases hf : s.activeAttempts.find? (fun a => a.attemptId == attemptId) with
          | none => simp only [commitEntry_decision]; decide
          | some att =>
              dsimp only
              cases hbind : att.binding <;> cases hsnap : att.snapshot
              · simp only [commitEntry_decision]; decide
              · simp only [commitEntry_decision]; decide
              · simp only [commitEntry_decision]; decide
              · rename_i bind snap
                dsimp only
                refine ite_ne_allow_of_left commit_reject_ne_allow ?_
                refine ite_ne_allow_of_left commit_fail_ne_allow ?_
                refine ite_ne_allow_of_left commit_fail_ne_allow ?_
                refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
                refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
                refine ite_ne_allow_of_left commit_fail_ne_allow ?_
                refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
                refine ite_ne_allow_of_left commit_fail_ne_allow ?_
                refine ite_ne_allow_of_left commit_reject_ne_allow ?_
                simp only [Option.isSome, Bool.or_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
                cases happ : att.approval with
                | none => simp [happ, commitEntry_decision]
                | some app2 =>
                    dsimp only
                    by_cases hid : app2.approvalId = appr.approvalId
                    · have hne : (app2.approvalId != appr.approvalId) = false := by simp [hid, BEq.beq]
                      rw [if_neg (by simp [hne])]
                      have hsp : (o.isApprovalSpent app2.approvalId || s.spentApprovals.contains app2.approvalId) = true := by
                        rw [hid]
                        rcases hspent with h1 | h2
                        · simp [h1]
                        · simp [h2]
                      have hchk : ∃ err, checkApprovalValidity s app2 att.attemptId bind env.nowMs o = some err := by
                        unfold checkApprovalValidity
                        split
                        · exact ⟨_, rfl⟩
                        · (try rw [if_pos hsp]); exact ⟨_, rfl⟩
                      rcases hchk with ⟨err, herr⟩
                      rw [herr]
                      simp [commitEntry_decision]
                    · have hne : (app2.approvalId != appr.approvalId) = true := by simp [hid, BEq.beq]
                      rw [if_pos hne]
                      simp [commitEntry_decision]

theorem T09 : T09_stmt := by
  intro s env o attemptId hlu henf hshadow
  constructor
  · intro execId lId lEp expSh ops snap opt bCpu reqNm cost hb hev ⟨op, hop, hee⟩
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_pause_ne_allow ?_
          cases hf : s.activeAttempts.find? (fun a => a.attemptId == attemptId) with
          | none => simp only [commitEntry_decision]; exact recordFailStreak_ne_allow _ _
          | some att =>
              have hmem := List.mem_of_find?_eq_some hf
              have haid : att.attemptId = attemptId := by
                have h := List.find?_some hf; simpa [BEq.beq] using h
              have hSh := hshadow att hmem haid
              dsimp only
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_halt_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              have hany : ops.any (fun op => op.externalEffect.isSome) = true := by
                rw [List.any_eq_true]; exact ⟨op, hop, hee⟩
              simp only [henf, ↓reduceIte, hSh, hany,
                show (AutonomyTier.SHADOW == AutonomyTier.SHADOW) = true by rfl,
                Bool.true_and, commitEntry_decision]
              exact recordFailStreak_ne_allow _ _
  · intro a hfind appIdOpt hev ⟨op, hop, hee⟩
    have hmem := List.mem_of_find?_eq_some hfind
    have haid : a.attemptId = attemptId := by
      have h := List.find?_some hfind; simpa [BEq.beq] using h
    have hSh := hshadow a hmem haid
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_pause_ne_allow ?_
          rw [hfind]; dsimp only
          cases a.binding <;> cases a.snapshot
          · simp only [commitEntry_decision]; decide
          · simp only [commitEntry_decision]; decide
          · simp only [commitEntry_decision]; decide
          · dsimp only
            refine ite_ne_allow_of_left commit_reject_ne_allow ?_
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            have hany : a.ops.any (fun op => op.externalEffect.isSome) = true := by
              rw [List.any_eq_true]; exact ⟨op, hop, hee⟩
            simp only [henf, ↓reduceIte, hSh, hany,
              show (AutonomyTier.SHADOW == AutonomyTier.SHADOW) = true by rfl,
              Bool.true_and, commitEntry_decision]
            exact recordFailStreak_ne_allow _ _

theorem T10 : T10_stmt := by
  intro s env o attemptId appIdOpt hlu henf hev hnoapp
  unfold step
  cases hval : validateEnvelopeShape env with
  | some _ => simp only [↓reduceIte]; decide
  | none =>
      dsimp only; rw [hlu]; dsimp only
      by_cases hclk : env.nowMs < s.lastNowMs
      · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
      · simp only [hclk, ↓reduceIte, hev]
        refine ite_ne_allow_of_left commit_halt_ne_allow ?_
        refine ite_ne_allow_of_left commit_pause_ne_allow ?_
        cases hf : s.activeAttempts.find? (fun x => x.attemptId == attemptId) with
        | none => simp only [commitEntry_decision]; decide
        | some att =>
            have hmem := List.mem_of_find?_eq_some hf
            have haid : att.attemptId = attemptId := by
              have h := List.find?_some hf; simpa [BEq.beq] using h
            dsimp only
            cases att.binding <;> cases att.snapshot
            · simp only [commitEntry_decision]; decide
            · simp only [commitEntry_decision]; decide
            · simp only [commitEntry_decision]; decide
            · refine ite_ne_allow_of_left commit_reject_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_reject_ne_allow ?_
              have hTierOr := (hnoapp att hmem haid).1
              have hNone := (hnoapp att hmem haid).2
              rcases hTierOr with hsh | hap
              · have hEq : (AutonomyTier.SHADOW == AutonomyTier.SHADOW) = true := rfl
                simp only [henf, ↓reduceIte, hsh, hEq, Bool.true_or, Bool.or_true, Bool.not_true, Bool.false_eq_true]
                rw [hNone]; simp only [commitEntry_decision]; decide
              · have hEq : (AutonomyTier.APPROVAL == AutonomyTier.APPROVAL) = true := rfl
                simp only [henf, ↓reduceIte, hap, hEq, Bool.or_true, Bool.true_or, Bool.not_true, Bool.false_eq_true]
                rw [hNone]; simp only [commitEntry_decision]; decide

theorem T11 : T11_stmt := by
  intro s env o attemptId hlu
  constructor
  · intro execId lId lEp expSh ops snap opt bCpu reqNm cost hb a hfind hev ⟨op, hop, p, hpMem, hpMatch, hpKind⟩
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_pause_ne_allow ?_
          rw [hfind]; dsimp only
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
          refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
          refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          have hPinNotNone : (evaluatePinsForOps s a.scopeId ops env.nowMs).blockedBy ≠ PinBlockKind.none := by
            unfold evaluatePinsForOps
            exact evalPinsOpsLoop_finds_ht (activePinsAt s.pins env.nowMs) a.scopeId s.policy.escalateSoftPinToC2 ops false 0 false [] op hop p hpMem hpMatch hpKind
          cases hblk : (evaluatePinsForOps s a.scopeId ops env.nowMs).blockedBy with
          | none => exact absurd hblk hPinNotNone
          | hard =>
              have hbeq : (PinBlockKind.hard == PinBlockKind.hard) = true := rfl
              simp [hblk, hbeq, commitEntry_decision]
              exact recordFailStreak_ne_allow _ _
          | temp =>
              have hbh : (PinBlockKind.temp == PinBlockKind.hard) = false := rfl
              have hbt : (PinBlockKind.temp == PinBlockKind.temp) = true := rfl
              simp [hblk, hbh, hbt, commitEntry_decision]
              exact recordConflictStreak_ne_allow _ _
  · intro appIdOpt a hfind hev ⟨op, hop, p, hpMem, hpMatch, hpKind⟩
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_pause_ne_allow ?_
          rw [hfind]; dsimp only
          cases a.binding <;> cases a.snapshot
          · simp only [commitEntry_decision]; decide
          · simp only [commitEntry_decision]; decide
          · simp only [commitEntry_decision]; decide
          · dsimp only
            refine ite_ne_allow_of_left commit_reject_ne_allow ?_
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            have hPinNotNone : (evaluatePinsForOps s a.scopeId a.ops env.nowMs).blockedBy ≠ PinBlockKind.none := by
              unfold evaluatePinsForOps
              exact evalPinsOpsLoop_finds_ht (activePinsAt s.pins env.nowMs) a.scopeId s.policy.escalateSoftPinToC2 a.ops false 0 false [] op hop p hpMem hpMatch hpKind
            cases hblk : (evaluatePinsForOps s a.scopeId a.ops env.nowMs).blockedBy with
            | none => exact absurd hblk hPinNotNone
            | hard =>
                have hbeq : (PinBlockKind.hard == PinBlockKind.hard) = true := rfl
                simp [hblk, hbeq, commitEntry_decision]
                exact recordFailStreak_ne_allow _ _
            | temp =>
                have hbh : (PinBlockKind.temp == PinBlockKind.hard) = false := rfl
                have hbt : (PinBlockKind.temp == PinBlockKind.temp) = true := rfl
                simp [hblk, hbh, hbt, commitEntry_decision]
                exact recordConflictStreak_ne_allow _ _

private theorem recordFailStreak_pins (s : KernelState) (r : String) :
    (recordFailStreak s r).1.pins = s.pins := rfl

private theorem touchesForeignPin_of_mem (pins : List PinPolicy) (p : PinPolicy) (pinId actor : String)
    (hp : p ∈ pins) (hid : p.pinId = pinId) (hk : p.kind = .H ∨ p.kind = .T) :
    touchesForeignPin pins pinId actor = true := by
  unfold touchesForeignPin
  rw [List.any_eq_true]
  refine ⟨p, hp, ?_⟩
  have hkN : (p.kind != PinKind.N) = true := by
    rcases hk with h | h <;> rw [h] <;> decide
  simp [hid, hkN]

private theorem mem_insertByKey_of {α : Type} (k : α → String) (a : α) (l : List α) (z : α)
    (h : z = a ∨ z ∈ l) : z ∈ insertByKey k a l := by
  induction l with
  | nil =>
      rcases h with h | h
      · simp [insertByKey, h]
      · cases h
  | cons y ys ih =>
      unfold insertByKey
      split
      · rcases h with h | h
        · simp [h]
        · exact List.mem_cons_of_mem _ h
      · rcases h with h | h
        · exact List.mem_cons_of_mem _ (ih (Or.inl h))
        · rcases List.mem_cons.mp h with h' | h'
          · simp [h']
          · exact List.mem_cons_of_mem _ (ih (Or.inr h'))

private theorem mem_sortByKey_of_mem {α : Type} (k : α → String) (l : List α) (z : α)
    (h : z ∈ l) : z ∈ sortByKey k l := by
  induction l with
  | nil => cases h
  | cons y ys ih =>
      unfold sortByKey
      rcases List.mem_cons.mp h with h' | h'
      · exact mem_insertByKey_of k _ _ _ (Or.inl h')
      · exact mem_insertByKey_of k _ _ _ (Or.inr (ih h'))

private theorem pinId_ne_of_not_foreign (pins : List PinPolicy) (p : PinPolicy) (pinId actor : String)
    (hp : p ∈ pins) (hk : p.kind = .H ∨ p.kind = .T)
    (htf : touchesForeignPin pins pinId actor = false) :
    (p.pinId != pinId) = true := by
  cases hpe : (p.pinId == pinId) with
  | false => simp [bne, hpe]
  | true =>
      have h := touchesForeignPin_of_mem pins p pinId actor hp (by simpa using hpe) hk
      rw [htf] at h
      cases h

theorem T12 : T12_stmt := by
  intro s env o hval hlu hnh
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro pin hev hkind
    unfold step
    simp only [hval, hlu, hev, hnh, Bool.not_false]
    split
    · simp only [commitEntry_applied, commitEntry_pins]; split <;> simp
    · split
      · simp only [commitEntry_applied, commitEntry_pins]; split <;> simp
      · split
        · simp only [commitEntry_applied, commitEntry_pins]; split <;> simp
        · have hNotN : (pin.kind != PinKind.N) = true := by
            rcases hkind with hk | hk <;> rw [hk] <;> decide
          simp only [hNotN, Bool.true_or, Bool.true_and, ↓reduceIte, commitEntry_applied, commitEntry_pins]
          unfold recordFailStreak; dsimp only
          by_cases hred : env.dp1RedactedCount > 0 <;> simp [hred, commitEntry_applied, commitEntry_pins]
  · intro pinId evScope reason hev hkind
    unfold step
    simp only [hval, hlu, hev, hnh, Bool.not_false]
    split
    · simp only [commitEntry_applied, commitEntry_pins]; split <;> simp
    · split
      · simp only [commitEntry_applied, commitEntry_pins]; split <;> simp
      · split
        · simp only [commitEntry_applied, commitEntry_pins]; split <;> simp
        · cases hf : s.pins.find? (fun p => p.pinId == pinId) with
          | none => simp only [hf, commitEntry_applied, commitEntry_pins]; split <;> simp
          | some target =>
              have hmem := List.mem_of_find?_eq_some hf
              have hpid : target.pinId = pinId := by
                have h := List.find?_some hf; simpa [BEq.beq] using h
              have hT := touchesForeignPin_of_mem s.pins target pinId env.auth.origin.actorId hmem hpid (hkind target hmem hpid)
              simp only [hf, hT, Bool.true_and, ↓reduceIte, commitEntry_applied, commitEntry_pins]
              unfold recordFailStreak; dsimp only
              by_cases hred : env.dp1RedactedCount > 0 <;> simp [hred, commitEntry_applied, commitEntry_pins]
  · intro pin hev p hp hk
    unfold step
    simp only [hval, hlu, hev, hnh, Bool.not_false]
    split
    · simp only [commitEntry_pins]; split <;> exact hp
    · split
      · simp only [commitEntry_pins]; split <;> exact hp
      · split
        · simp only [commitEntry_pins]; split <;> exact hp
        · cases htf : touchesForeignPin s.pins pin.pinId env.auth.origin.actorId with
          | true =>
              simp only [htf, Bool.or_true, Bool.true_and, ↓reduceIte, commitEntry_pins, recordFailStreak_pins]
              split <;> exact hp
          | false =>
              have hne := pinId_ne_of_not_foreign s.pins p pin.pinId env.auth.origin.actorId hp hk htf
              simp only [htf, Bool.or_false, Bool.true_and]
              split
              · simp only [commitEntry_pins, recordFailStreak_pins]; split <;> exact hp
              · simp only [commitEntry_pins]
                apply mem_sortByKey_of_mem
                apply List.mem_append_left
                rw [List.mem_filter]
                exact ⟨hp, by simpa using hne⟩
  · intro pinId evScope reason hev p hp hk
    unfold step
    simp only [hval, hlu, hev, hnh, Bool.not_false]
    split
    · simp only [commitEntry_pins]; split <;> exact hp
    · split
      · simp only [commitEntry_pins]; split <;> exact hp
      · split
        · simp only [commitEntry_pins]; split <;> exact hp
        · cases hf : s.pins.find? (fun p => p.pinId == pinId) with
          | none => simp only [hf, commitEntry_pins]; split <;> exact hp
          | some target =>
              cases htf : touchesForeignPin s.pins pinId env.auth.origin.actorId with
              | true =>
                  simp only [hf, htf, Bool.true_and, ↓reduceIte, commitEntry_pins, recordFailStreak_pins]
                  split <;> exact hp
              | false =>
                  have hne := pinId_ne_of_not_foreign s.pins p pinId env.auth.origin.actorId hp hk htf
                  simp only [hf, htf, Bool.true_and, Bool.false_eq_true, ↓reduceIte, commitEntry_pins]
                  rw [List.mem_filter]
                  exact ⟨hp, by simpa using hne⟩

theorem T13 : T13_stmt := by
  intro s reason
  exact recordConflictStreak_halted_iff s reason

theorem T14 : T14_stmt := by
  intro s env o attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb a tid hval hlu hclk hact hfind hostat horig hne hev
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  have hH : (TaskStatus.ACTIVE == TaskStatus.HALTED) = false := rfl
  have hP : (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false := rfl
  simp only [hval, hlu, hnotclk, ↓reduceIte, hact, hev, hfind, hH, hP, Bool.false_and, Bool.false_eq_true]
  have hstFalse : (a.status != AttemptStatus.OPEN) = false := by rw [hostat]; decide
  have hOrigValid : (match env.auth.origin with | .Agent aId _ attId => aId == execId && attId == attemptId | _ => false) = true := by
    simp [horig, BEq.beq]
  have hNeExec : (execId != a.executorId) = true := by simp [BEq.beq, hne]
  by_cases hred : env.dp1RedactedCount > 0 <;>
    simp [horig, hred, hstFalse, hNeExec, commitEntry_decision, commitEntry_taskStatus, commitEntry_intents, sortIntents_nil, BEq.beq]

theorem T15 : T15_stmt := by
  intro s env o hlu
  constructor
  · intro lId lEp ttlOpt hev hbad
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          split; · simp only [commitEntry_decision]; decide
          split; · simp only [commitEntry_decision]; decide
          unfold handleRenewLease; dsimp only
          cases hf : (activeLeasesAt s.leases env.nowMs).find? (fun l => l.leaseId == lId) with
          | none => simp only [commitEntry_decision]; exact recordConflictStreak_ne_allow _ _
          | some l =>
              dsimp only
              have hmem := List.mem_of_find?_eq_some hf
              have hlid : l.leaseId = lId := by
                have h := List.find?_some hf; simpa [BEq.beq] using h
              rcases hbad l hmem hlid with hown | hep
              · have h1 : (l.ownerId != env.auth.origin.actorId) = true := by simp [BEq.beq, hown]
                rw [if_pos h1]; simp only [commitEntry_decision]; exact recordFailStreak_ne_allow _ _
              · split
                · simp only [commitEntry_decision]; exact recordFailStreak_ne_allow _ _
                · have h2 : (l.leaseEpoch != lEp) = true := by simp [BEq.beq, hep]
                  rw [if_pos h2]; simp only [commitEntry_decision]; exact recordConflictStreak_ne_allow _ _
  constructor
  · intro lId lEp hev hbad
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          split; · simp only [commitEntry_decision]; decide
          split; · simp only [commitEntry_decision]; decide
          unfold handleReleaseLease; dsimp only
          cases hf : (activeLeasesAt s.leases env.nowMs).find? (fun l => l.leaseId == lId) with
          | none => simp [commitEntry_decision]
          | some l =>
              dsimp only
              have hmem := List.mem_of_find?_eq_some hf
              have hlid : l.leaseId = lId := by
                have h := List.find?_some hf; simpa [BEq.beq] using h
              rcases hbad l hmem hlid with hown | hep
              · have h1 : (l.ownerId != env.auth.origin.actorId) = true := by simp [BEq.beq, hown]
                rw [if_pos h1]; simp only [commitEntry_decision]; exact recordFailStreak_ne_allow _ _
              · split
                · simp only [commitEntry_decision]; exact recordFailStreak_ne_allow _ _
                · have h2 : (l.leaseEpoch != lEp) = true := by simp [BEq.beq, hep]
                  rw [if_pos h2]; simp [commitEntry_decision]
  · intro a attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb hfind hev hbad
    unfold step
    cases hval : validateEnvelopeShape env with
    | some _ => simp only [↓reduceIte]; decide
    | none =>
        dsimp only; rw [hlu]; dsimp only
        by_cases hclk : env.nowMs < s.lastNowMs
        · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
        · simp only [hclk, ↓reduceIte, hev]
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_pause_ne_allow ?_
          rw [hfind]; dsimp only
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          refine ite_ne_allow_of_left commit_halt_ne_allow ?_
          refine ite_ne_allow_of_left commit_fail_ne_allow ?_
          have hNoLease : (activeLeasesAt s.leases env.nowMs).any (fun l =>
                  l.leaseId == lId && l.leaseEpoch == lEp && l.attemptId == a.attemptId &&
                  l.ownerId == a.executorId && leaseMatches l a.scopeId a.classId) = false := by
            cases hAny : (activeLeasesAt s.leases env.nowMs).any (fun l =>
                l.leaseId == lId && l.leaseEpoch == lEp && l.attemptId == a.attemptId &&
                l.ownerId == a.executorId && leaseMatches l a.scopeId a.classId)
            · rfl
            · exfalso
              rw [List.any_eq_true] at hAny
              rcases hAny with ⟨l, hlMem, hlCond⟩
              simp only [Bool.and_eq_true, BEq.beq] at hlCond
              rcases hlCond with ⟨⟨⟨⟨hlid, hlep⟩, hlatt⟩, hlown⟩, _⟩
              have hlidEq : l.leaseId = lId := decide_eq_true_iff.mp hlid
              rcases hbad l hlMem hlidEq with hneOwn | hneEp | hneAtt
              · exact hneOwn (decide_eq_true_iff.mp hlown)
              · exact hneEp (Nat.beq_eq.mp (by simpa using hlep))
              · exact hneAtt (decide_eq_true_iff.mp hlatt)
          simp only [hNoLease, Bool.not_false, ↓reduceIte, commitEntry_decision]
          exact recordConflictStreak_ne_allow _ _

theorem T16 : T16_stmt := by
  intro s env o sc cl obj fld val par ttl hval hhum hlu hclk hnotHalt hev
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  have hbh : (s.taskStatus == TaskStatus.HALTED) = false := by
    cases hs : s.taskStatus with
    | ACTIVE => rfl
    | PAUSED => rfl
    | HALTED => exact absurd hs hnotHalt
  simp only [hval, hlu, hnotclk, ↓reduceIte, hbh, Bool.false_and, hev, Bool.not_true, Bool.and_false,
    Bool.false_eq_true, hhum, commitEntry_decision, commitEntry_epoch, commitEntry_leases]
  refine ⟨trivial, trivial, ?_⟩
  intro l hl
  simp only [List.mem_filter] at hl
  cases hm : leaseMatches l sc cl <;> simp_all

private theorem lookupScopeEpoch_bump_ne (l : List (String × Nat)) (k k' : String) (h : k ≠ k') :
    lookupScopeEpoch (bumpScopeEpoch l k) k' = lookupScopeEpoch l k' := by
  induction l with
  | nil => simp [bumpScopeEpoch, lookupScopeEpoch, h]
  | cons hd tl ih =>
      rcases hd with ⟨a, v⟩
      by_cases h1 : a = k
      · subst h1; simp [bumpScopeEpoch, lookupScopeEpoch, h]
      · by_cases h2 : a = k'
        · subst h2; simp [bumpScopeEpoch, lookupScopeEpoch, h1]
        · simp [bumpScopeEpoch, lookupScopeEpoch, h1, h2, ih]

private theorem lookupScopeEpoch_bump_eq (l : List (String × Nat)) (k : String) :
    lookupScopeEpoch (bumpScopeEpoch l k) k = lookupScopeEpoch l k + 1 := by
  induction l with
  | nil => simp [bumpScopeEpoch, lookupScopeEpoch]
  | cons hd tl ih =>
      rcases hd with ⟨a, v⟩
      by_cases h1 : a = k
      · subst h1; simp [bumpScopeEpoch, lookupScopeEpoch]
      · simp [bumpScopeEpoch, lookupScopeEpoch, h1, ih]

theorem T23 : T23_stmt := by
  intro s env o sc cl obj fld val par ttl sc' hval hhum hlu hclk hnotHalt hev hne hsc hsc'
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  have hbh : (s.taskStatus == TaskStatus.HALTED) = false := by
    cases hs : s.taskStatus with
    | ACTIVE => rfl
    | PAUSED => rfl
    | HALTED => exact absurd hs hnotHalt
  have hb : (sc' == "*") = false := by simp [hsc']
  simp only [hval, hlu, hnotclk, ↓reduceIte, hbh, Bool.false_and, hev, Bool.not_true, Bool.and_false,
    Bool.false_eq_true, hhum, scopeEpochOf, hb, commitEntry_scopeEpochs]
  rw [lookupScopeEpoch_bump_ne _ _ _ hne, lookupScopeEpoch_bump_ne _ _ _ hsc]

theorem T24 : T24_stmt := by
  intro s env o sc cl obj fld val par ttl hval hhum hlu hclk hnotHalt hev hsc
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  have hbh : (s.taskStatus == TaskStatus.HALTED) = false := by
    cases hs : s.taskStatus with
    | ACTIVE => rfl
    | PAUSED => rfl
    | HALTED => exact absurd hs hnotHalt
  have hb : (sc == "*") = false := by simp [hsc]
  simp only [hval, hlu, hnotclk, ↓reduceIte, hbh, Bool.false_and, hev, Bool.not_true, Bool.and_false,
    Bool.false_eq_true, hhum, scopeEpochOf, hb, commitEntry_scopeEpochs]
  rw [lookupScopeEpoch_bump_eq, lookupScopeEpoch_bump_ne _ _ _ hsc]
  omega

theorem R01 : R01_stmt := by
  intro s o envs
  induction envs generalizing s with
  | nil =>
      intro hs _
      exact hs
  | cons env rest ih =>
      intro hs hall
      exact ih (step s env o).state
        (T01 s env o hs (hall env (by simp)))
        (fun e he => hall e (by simp [he]))

theorem T17 : T17_stmt := by
  intro s env o attemptId execId lId lEp expSh ops snap opt bCpu reqNm cost hb hlu hev hunk hnotrr
  unfold step
  cases hval : validateEnvelopeShape env with
  | some _ => simp only [↓reduceIte]; decide
  | none =>
      dsimp only; rw [hlu]; dsimp only
      by_cases hclk : env.nowMs < s.lastNowMs
      · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
      · simp only [hclk, ↓reduceIte, hev]
        refine ite_ne_allow_of_left commit_halt_ne_allow ?_
        refine ite_ne_allow_of_left commit_pause_ne_allow ?_
        cases hf : s.activeAttempts.find? (fun a => a.attemptId == attemptId) with
        | none => simp only [commitEntry_decision]; exact recordFailStreak_ne_allow _ _
        | some att =>
            have hmem := List.mem_of_find?_eq_some hf
            have haid : att.attemptId = attemptId := by
              have h := List.find?_some hf; simpa [BEq.beq] using h
            have hrr := hnotrr att hmem haid
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_halt_ne_allow ?_
            refine ite_ne_allow_of_left commit_fail_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
            have hUnkCond : (snap.confidence == Grade.unknown && !att.isRiskReducing) = true := by
              have hEq : (Grade.unknown == Grade.unknown) = true := rfl
              simp [hunk, hrr, hEq]
            rw [if_pos hUnkCond]
            simp only [commitEntry_decision]; exact recordFailStreak_ne_allow _ _

/-- `EffectTransition` emits no `Deliver` intent, whatever the status of the effect. -/
theorem effectTransition_no_deliver (s : KernelState) (env : EventEnvelope) (o : KernelOracle)
    (effId : String) (out : EffectOutcome) (rec : Bool) (rOpt : Option String)
    (hev : env.event = .EffectTransition effId out rec rOpt) :
    ∀ i ∈ (step s env o).intents, i.isDeliver = false := by
  intro i hi
  unfold step at hi
  cases hval : validateEnvelopeShape env with
  | some _ => simp [hval] at hi
  | none =>
      simp only [hval] at hi
      cases hlu : lookupOp s env o with
      | some rec =>
          rw [hlu] at hi; dsimp only at hi
          by_cases hmatch : (rec.payloadHash == o.payloadHash env.event) = true
          · simp [hmatch] at hi
          · simp [hmatch, commitEntry_intents, sortIntents_nil] at hi
      | none =>
          rw [hlu] at hi; dsimp only at hi
          by_cases hclk : env.nowMs < s.lastNowMs
          · simp [hclk, commitEntry_intents, sortIntents_nil] at hi
          · simp only [hclk, ↓reduceIte, hev, Bool.not_true, Bool.and_false, Bool.false_eq_true] at hi
            exact handleEffectTransition_no_deliver _ _ _ _ effId out rec rOpt o i hi

theorem T18 : T18_stmt := by
  intro s env o effId out rec rOpt hev _
  exact effectTransition_no_deliver s env o effId out rec rOpt hev

theorem T19 : T19_stmt := by
  intro s env o effId rec rOpt eff hval hlu hclk hsys hfind hstat hnotrec hev
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  simp only [hval, hlu, hnotclk, ↓reduceIte, hev, Bool.not_true, Bool.and_false, Bool.false_eq_true]
  unfold handleEffectTransition
  simp only [hsys, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfind]
  have hrecf : rec = false := by cases rec <;> simp_all
  have hCanRec : (rec && (if eff.compensating then eff.status == .COMP_INTENT else eff.status == .INTENT)) = false := by
    simp [hrecf]
  have hValidStates : (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN) = false := by
    rcases hstat with hst | hst <;> cases eff.compensating <;> (rw [hst]; decide)
  simp only [hCanRec, hValidStates, Bool.false_or, Bool.not_false, ↓reduceIte, commitEntry_applied]

theorem T20 : T20_stmt := by
  intro s env o effId rec rOpt eff hval hlu hclk hsys hfind hvalid hexh hev
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  simp only [hval, hlu, hnotclk, ↓reduceIte, hev, Bool.not_true, Bool.and_false, Bool.false_eq_true]
  unfold handleEffectTransition
  simp only [hsys, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfind]
  have hValidTrue :
      ((rec && (if eff.compensating then eff.status == .COMP_INTENT else eff.status == .INTENT)) ||
       (if eff.compensating then eff.status == .COMP_IN_FLIGHT || eff.status == .COMP_UNKNOWN
        else eff.status == .IN_FLIGHT || eff.status == .UNKNOWN)) = true := by
    have e1 : (EffectStatus.IN_FLIGHT == EffectStatus.IN_FLIGHT) = true := rfl
    have e2 : (EffectStatus.UNKNOWN == EffectStatus.UNKNOWN) = true := rfl
    have e3 : (EffectStatus.INTENT == EffectStatus.INTENT) = true := rfl
    have e4 : (EffectStatus.COMP_IN_FLIGHT == EffectStatus.COMP_IN_FLIGHT) = true := rfl
    have e5 : (EffectStatus.COMP_UNKNOWN == EffectStatus.COMP_UNKNOWN) = true := rfl
    have e6 : (EffectStatus.COMP_INTENT == EffectStatus.COMP_INTENT) = true := rfl
    rcases hvalid with ⟨hc, hs⟩ | ⟨hc, hs⟩
    · rcases hs with h1 | h2 | ⟨hrec, h3⟩
      · simp [hc, h1, e1]
      · simp [hc, h2, e2]
      · simp [hc, hrec, h3, e3]
    · rcases hs with h1 | h2 | ⟨hrec, h3⟩
      · simp [hc, h1, e4]
      · simp [hc, h2, e5]
      · simp [hc, hrec, h3, e6]
  have hexhBool : (eff.reconcileCount + 1 > s.policy.maxReconcileAttempts) := hexh
  simp only [hValidTrue, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hexhBool,
    commitEntry_taskStatus, commitEntry_intents, commitEntry_effects, sortIntents_nil]
  refine ⟨trivial, trivial, ?_⟩
  intro e' he' heid'
  have heq := map_replaceEffect_preserves_target s.effects effId
    { eff with status := .RECONCILE_EXHAUSTED, reconcileCount := eff.reconcileCount + 1 }
    (by have h := List.find?_some hfind; simpa [BEq.beq] using h) e' he' heid'
  rw [heq]

private theorem handleOriginUndo_applied_slots
    (p sa : KernelState) (env : EventEnvelope) (ph bid sid rsn : String) (pol : CompensationPolicy)
    (batch : CommittedBatchRecord) (k : SlotKey) (o : KernelOracle)
    (hfind : p.batches.find? (fun b => b.batchId == bid) = some batch)
    (happ : (handleOriginUndo p sa env ph bid sid rsn pol o).logEntry.map LogEntry.applied = some true)
    (hcond : (match lookupSlot p.slots k with | some sv => sv.batchId ≠ some batch.batchId | none => True) ∨
             (∀ op ∈ batch.ops, mkSlotKey batch.scopeId op.classId op.objectId op.field = k →
               (o.checkUndoDependencies p batch.batchId op.objectId op.field op.beforeValue).blocked = true)) :
    lookupSlot (handleOriginUndo p sa env ph bid sid rsn pol o).state.slots k = lookupSlot p.slots k := by
  unfold handleOriginUndo at happ ⊢
  cases hhum : env.auth.origin.isHuman
  · simp [hhum, commitEntry_applied] at happ
  · simp only [hhum, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfind] at happ ⊢
    by_cases hund : batch.undone = true
    · simp [hund, commitEntry_applied] at happ
    · simp only [hund, Bool.false_eq_true, ↓reduceIte] at happ ⊢
      by_cases hwin : env.nowMs - batch.committedAtMs > p.policy.undoWindowTtlMs
      · simp [hwin, commitEntry_applied] at happ
      · simp only [hwin, ↓reduceIte] at happ ⊢
        by_cases hirr : (batch.reversibility == Reversibility.IRREVERSIBLE) = true
        · simp [hirr, commitEntry_applied] at happ
        · simp only [hirr, Bool.false_eq_true, ↓reduceIte] at happ ⊢
          by_cases hact : (p.effects.any (fun e => e.batchId == batch.batchId && isActiveEffectStatus e.status)) = true
          · simp [hact, commitEntry_applied] at happ
          · simp only [hact, Bool.false_eq_true, ↓reduceIte] at happ ⊢
            split at happ
            · simp [commitEntry_applied] at happ
            · rename_i hAbort
              split at happ
              · simp [commitEntry_applied] at happ
              · rename_i hPause
                simp only [hAbort, hPause, ↓reduceIte, commitEntry_slots]
                apply applyUndoOps_preserves_slot p batch env.auth.origin o k batch.ops.reverse p.slots
                rcases hcond with h1 | h2
                · exact Or.inl h1
                · right; intro op hop hk; exact h2 op (List.mem_reverse.mp hop) hk

theorem T21 : T21_stmt := by
  constructor
  · intro s env o bid sid reason pol batch hval hlu hclk hhum hev hfind hundone hwin hrev hact
    unfold step
    have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
    simp only [hval, hlu, hnotclk, ↓reduceIte, hev, Bool.not_true, Bool.and_false, Bool.false_eq_true]
    unfold handleOriginUndo
    simp only [hhum, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfind]
    have hnotWin : ¬(env.nowMs - batch.committedAtMs > s.policy.undoWindowTtlMs) := by omega
    have hnotIrrev : (batch.reversibility == Reversibility.IRREVERSIBLE) = false := by
      cases hr : batch.reversibility with
      | IRREVERSIBLE => exact absurd hr hrev
      | REVERSIBLE => rfl
      | COMPENSABLE => rfl
    have hHasAct : s.effects.any (fun e => e.batchId == batch.batchId && isActiveEffectStatus e.status) = true := by
      rw [List.any_eq_true]
      rcases hact with ⟨e, heMem, heBid, heAct⟩
      exact ⟨e, heMem, by simp [heBid, heAct, BEq.beq]⟩
    simp [hundone, hnotWin, hnotIrrev, hHasAct, commitEntry_applied, commitEntry_decision]
  · intro s env o bid sid reason pol batch k hval hlu hev hfind happ hcond
    unfold step at happ ⊢
    simp only [hval, hlu] at happ ⊢
    by_cases hclk : env.nowMs < s.lastNowMs
    · simp [hclk, commitEntry_applied] at happ
    · simp only [hclk, ↓reduceIte, hev, Bool.not_true, Bool.and_false, Bool.false_eq_true] at happ ⊢
      exact handleOriginUndo_applied_slots s _ env _ bid sid reason pol batch k o hfind happ hcond

theorem T22 : T22_stmt := by
  intro s env o hval hlu hclk
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  constructor
  · intro hnotSys hEv
    unfold step
    simp only [hval, hlu, hnotclk, ↓reduceIte]
    rcases hEv with ⟨a, v, st, e, sh, ih, vd, c, nm, opt, hev⟩ | ⟨eid, out, rec, rOpt, hev⟩ | ⟨sid, c, cm, hev⟩
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      unfold handleWitnessVerdict; simp [hnotSys, commitEntry_applied]
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      unfold handleEffectTransition; simp [hnotSys, commitEntry_applied]
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      simp [hnotSys, commitEntry_applied]
  constructor
  · intro hnotHum hEv
    unfold step
    simp only [hval, hlu, hnotclk, ↓reduceIte]
    rcases hEv with ⟨sc, cl, ob, fd, v, p, t, hev⟩ | ⟨sc, r, hev⟩ | ⟨sc, ea, ec, em, hev⟩ | ⟨sc, r, hev⟩ | ⟨appr, hev⟩ | ⟨bid, sc, r, pol, hev⟩
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      simp [hnotHum, commitEntry_applied]
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      simp [hnotHum, commitEntry_applied]
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      simp [hnotHum, commitEntry_applied]
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      simp [hnotHum, commitEntry_applied]
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      simp [hnotHum, commitEntry_applied]
    · rw [hev]; dsimp only
      split; simp [commitEntry_applied]
      split; simp [commitEntry_applied]
      unfold handleOriginUndo; simp [hnotHum, commitEntry_applied]
  · intro appr hev hneActor
    unfold step
    simp only [hval, hlu, hnotclk, ↓reduceIte, hev]
    split; simp [commitEntry_applied]
    split; simp [commitEntry_applied]
    have hbad : (!env.auth.origin.isHuman || appr.humanId != env.auth.origin.actorId) = true := by
      simp [BEq.beq, hneActor]
    simp [hbad, commitEntry_applied]

-- =============================================================================
-- T25–T27: effect keys, the pin of a human edit, undo of a delivered effect
-- =============================================================================

private theorem ite_ne_allow_of_pos {c : Prop} [Decidable c] {a b : StepResult}
    (hc : c) (ha : a.decision.code ≠ .ALLOW) :
    (if c then a else b).decision.code ≠ .ALLOW := by
  simp [hc, ha]

private theorem firstUsedEffectKey_of_held (s : KernelState) (o : KernelOracle) :
    ∀ (ops : List StateOp), usesHeldEffectKey s ops → (firstUsedEffectKey s o ops).isSome = true
  | [], h => by
      obtain ⟨op, hop, _⟩ := h
      cases hop
  | op :: rest, h => by
      simp only [firstUsedEffectKey]
      cases hee : op.externalEffect with
      | none =>
          dsimp only
          apply firstUsedEffectKey_of_held s o rest
          obtain ⟨op', hop', ee, hee', hrest⟩ := h
          rcases List.mem_cons.mp hop' with heq | hin
          · subst heq; rw [hee] at hee'; cases hee'
          · exact ⟨op', hin, ee, hee', hrest⟩
      | some ee0 =>
          dsimp only
          cases hused : usedEffectPayloadHash s o ee0 with
          | some used => dsimp only; split <;> rfl
          | none =>
              dsimp only
              apply firstUsedEffectKey_of_held s o rest
              obtain ⟨op', hop', ee, hee', held, hheld, hc, hr, hk⟩ := h
              rcases List.mem_cons.mp hop' with heq | hin
              · exfalso
                subst heq
                have hfindNone : s.effects.find? (fun e => !e.compensating && e.recipientId == ee0.recipientId && e.effectKey == ee0.effectKey) = none := by
                  unfold usedEffectPayloadHash at hused
                  split at hused
                  · cases hused
                  · assumption
                have heeEq : ee = ee0 := by
                  rw [hee] at hee'; exact (Option.some.inj hee').symm
                subst heeEq
                have hall := List.find?_eq_none.mp hfindNone held hheld
                simp [hc, hr, hk] at hall
              · exact ⟨op', hin, ee, hee', held, hheld, hc, hr, hk⟩

private theorem effectKeyProblem_of_held (s : KernelState) (o : KernelOracle) (ops : List StateOp)
    (h : usesHeldEffectKey s ops) : (effectKeyProblem s ops o).isSome = true := by
  unfold effectKeyProblem
  split
  · rfl
  · exact firstUsedEffectKey_of_held s o ops h

theorem T25 : T25_stmt := by
  intro s env o attemptId appIdOpt hlu hev hused
  unfold step
  cases hval : validateEnvelopeShape env with
  | some _ => simp only [↓reduceIte]; decide
  | none =>
      dsimp only; rw [hlu]; dsimp only
      by_cases hclk : env.nowMs < s.lastNowMs
      · simp only [hclk, ↓reduceIte, commitEntry_decision]; decide
      · simp only [hclk, ↓reduceIte, hev]
        refine ite_ne_allow_of_left commit_halt_ne_allow ?_
        refine ite_ne_allow_of_left commit_pause_ne_allow ?_
        cases hf : s.activeAttempts.find? (fun x => x.attemptId == attemptId) with
        | none => simp only [commitEntry_decision]; decide
        | some att =>
            have hmem := List.mem_of_find?_eq_some hf
            have haid : att.attemptId = attemptId := by
              have h := List.find?_some hf; simpa [BEq.beq] using h
            have hkey : (effectKeyProblem s att.ops o).isSome = true :=
              effectKeyProblem_of_held s o att.ops (hused att hmem haid)
            dsimp only
            cases att.binding <;> cases att.snapshot
            · simp only [commitEntry_decision]; decide
            · simp only [commitEntry_decision]; decide
            · simp only [commitEntry_decision]; decide
            · refine ite_ne_allow_of_left commit_reject_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              refine ite_ne_allow_of_left commit_conflict_ne_allow ?_
              refine ite_ne_allow_of_left commit_fail_ne_allow ?_
              exact ite_ne_allow_of_pos hkey commit_reject_ne_allow

theorem T26 : T26_stmt := by
  intro s env o sc cl obj fld val par ttl hval hhum hlu hclk hnotHalt hev
  unfold step
  have hnotclk : ¬(env.nowMs < s.lastNowMs) := by omega
  have hbh : (s.taskStatus == TaskStatus.HALTED) = false := by
    cases hs : s.taskStatus with
    | ACTIVE => rfl
    | PAUSED => rfl
    | HALTED => exact absurd hs hnotHalt
  simp only [hval, hlu, hnotclk, ↓reduceIte, hbh, Bool.false_and, hev, Bool.not_true, Bool.and_false,
    Bool.false_eq_true, hhum, commitEntry_pins]
  exact ⟨_, mem_sortByKey_of_mem _ _ _ (List.mem_append_right _ (List.mem_singleton.mpr rfl)), rfl, rfl, rfl, rfl⟩

private theorem undoCompStep_spec (o : KernelOracle)
    (acc : List EffectRecord × List Intent × CompensationMode × Bool) (e : EffectRecord)
    (hinv : acc.2.2.2 = true → acc.2.2.1 ≠ .NONE) :
    (undoCompStep o acc e).2.2.1 ≠ .NONE ∧
    ((undoCompStep o acc e).2.2.2 = true → (undoCompStep o acc e).2.2.1 ≠ .NONE) := by
  obtain ⟨effs, ints, mode, man⟩ := acc
  unfold undoCompStep
  cases hcas : e.supportsCas
  · simp
  · cases man
    · simp
    · have hm : mode ≠ .NONE := hinv rfl
      simp [hm]

private theorem undoComp_foldl_ne_none (o : KernelOracle) :
    ∀ (l : List EffectRecord) (acc : List EffectRecord × List Intent × CompensationMode × Bool),
      acc.2.2.1 ≠ .NONE → (acc.2.2.2 = true → acc.2.2.1 ≠ .NONE) →
      (l.foldl (undoCompStep o) acc).2.2.1 ≠ .NONE
  | [], _, h, _ => h
  | e :: rest, acc, _, hinv => by
      have hs := undoCompStep_spec o acc e hinv
      exact undoComp_foldl_ne_none o rest (undoCompStep o acc e) hs.1 hs.2

private theorem insertEffOrderDesc_ne_nil (e : EffectRecord) (l : List EffectRecord) :
    insertEffOrderDesc e l ≠ [] := by
  cases l with
  | nil => simp [insertEffOrderDesc]
  | cons x xs => unfold insertEffOrderDesc; split <;> simp

private theorem sortEffOrderDesc_ne_nil : ∀ (l : List EffectRecord), l ≠ [] → sortEffOrderDesc l ≠ []
  | [], h => absurd rfl h
  | x :: xs, _ => by unfold sortEffOrderDesc; exact insertEffOrderDesc_ne_nil _ _

private theorem undoCompensation_ne_none (o : KernelOracle) (effects : List EffectRecord) (bid : String)
    (eff : EffectRecord) (hmem : eff ∈ effects) (hb : eff.batchId = bid)
    (hc : eff.compensating = false) (hs : eff.status = .APPLIED) :
    (undoCompensation o effects bid).2.2.1 ≠ .NONE := by
  unfold undoCompensation
  have hne : sortEffOrderDesc (effects.filter (fun e => e.batchId == bid && !e.compensating && e.status == .APPLIED)) ≠ [] := by
    apply sortEffOrderDesc_ne_nil
    intro hnil
    have hin : eff ∈ effects.filter (fun e => e.batchId == bid && !e.compensating && e.status == .APPLIED) := by
      rw [List.mem_filter]
      refine ⟨hmem, ?_⟩
      simp [hb, hc, hs, show (EffectStatus.APPLIED == EffectStatus.APPLIED) = true from rfl]
    rw [hnil] at hin
    cases hin
  generalize sortEffOrderDesc (effects.filter (fun e => e.batchId == bid && !e.compensating && e.status == .APPLIED)) = l at hne ⊢
  cases l with
  | nil => exact absurd rfl hne
  | cons e rest =>
      have hs0 := undoCompStep_spec o (effects, [], .NONE, false) e (by intro h; cases h)
      exact undoComp_foldl_ne_none o rest _ hs0.1 hs0.2

private theorem handleOriginUndo_applied_mode
    (p sa : KernelState) (env : EventEnvelope) (ph bid sid rsn : String) (pol : CompensationPolicy)
    (batch : CommittedBatchRecord) (eff : EffectRecord) (o : KernelOracle)
    (hfind : p.batches.find? (fun b => b.batchId == bid) = some batch)
    (hmem : eff ∈ p.effects) (hb : eff.batchId = batch.batchId)
    (hc : eff.compensating = false) (hst : eff.status = .APPLIED)
    (happ : (handleOriginUndo p sa env ph bid sid rsn pol o).logEntry.map LogEntry.applied = some true) :
    ∃ ur, (handleOriginUndo p sa env ph bid sid rsn pol o).undoReport = some ur ∧ ur.compensationMode ≠ .NONE := by
  unfold handleOriginUndo at happ ⊢
  cases hhum : env.auth.origin.isHuman
  · simp [hhum, commitEntry_applied] at happ
  · simp only [hhum, Bool.not_true, Bool.false_eq_true, ↓reduceIte, hfind] at happ ⊢
    by_cases hund : batch.undone = true
    · simp [hund, commitEntry_applied] at happ
    · simp only [hund, Bool.false_eq_true, ↓reduceIte] at happ ⊢
      by_cases hwin : env.nowMs - batch.committedAtMs > p.policy.undoWindowTtlMs
      · simp [hwin, commitEntry_applied] at happ
      · simp only [hwin, ↓reduceIte] at happ ⊢
        by_cases hirr : (batch.reversibility == Reversibility.IRREVERSIBLE) = true
        · simp [hirr, commitEntry_applied] at happ
        · simp only [hirr, Bool.false_eq_true, ↓reduceIte] at happ ⊢
          by_cases hact : (p.effects.any (fun e => e.batchId == batch.batchId && isActiveEffectStatus e.status)) = true
          · simp [hact, commitEntry_applied] at happ
          · simp only [hact, Bool.false_eq_true, ↓reduceIte] at happ ⊢
            split at happ
            · simp [commitEntry_applied] at happ
            · rename_i hAbort
              split at happ
              · simp [commitEntry_applied] at happ
              · rename_i hPause
                simp only [hAbort, hPause, ↓reduceIte, commitEntry_undoReport]
                exact ⟨_, rfl, undoCompensation_ne_none o p.effects batch.batchId eff hmem hb hc hst⟩

theorem T27 : T27_stmt := by
  intro s env o bid sid reason pol batch eff hval hlu hev hfind hmem hb hc hst happ
  unfold step at happ ⊢
  simp only [hval, hlu] at happ ⊢
  by_cases hclk : env.nowMs < s.lastNowMs
  · simp [hclk, commitEntry_applied] at happ
  · simp only [hclk, ↓reduceIte, hev, Bool.not_true, Bool.and_false, Bool.false_eq_true] at happ ⊢
    exact handleOriginUndo_applied_mode s _ env _ bid sid reason pol batch eff o hfind hmem hb hc hst happ

-- =============================================================================
-- Anti-Vacuity Lemmas V01–V04 (zero sorry, zero native_decide)
-- =============================================================================

private def tagStr : Nat → String
  | 0 => "a"
  | k + 1 => tagStr k ++ "a"

private theorem tagStr_length (k : Nat) : (tagStr k).length = k + 1 := by
  induction k with
  | zero => rfl
  | succ m ih =>
      simp only [tagStr, String.length_append, ih]
      rfl

private theorem tagStr_ne_empty (k : Nat) : (tagStr k).isEmpty = false := by
  cases k <;> simp [tagStr, String.isEmpty]

private def cycleOracle : KernelOracle :=
  {
    scopeHash := fun _ _ _ _ => "sh"
    diffHash := fun _ => "dh"
    payloadHash := fun _ => "ph"
    envelopeHash := fun _ => "env"
    effectPayloadHash := fun payload => payload
    policyHash := fun _ => "pol"
    entryHash := fun pre => "e:" ++ toString pre.serverSeq
    effectId := fun b i k => b ++ ":" ++ toString i ++ ":" ++ k
    compEffectId := fun x => "c:" ++ x
    verifyId := fun aid _ _ _ => aid
    verifySig := fun _ => true
    lookupOpId := fun _ => none
    lookupEffectKey := fun _ _ => none
    isApprovalSpent := fun _ => false
    lookupClusterOutcome := fun _ _ => none
    checkUndoDependencies := fun _ _ _ _ _ => { blocked := false }
  }

private def pAuto (signAppr : Bool) : PolicyConfig :=
  { DEFAULT_POLICY with
    maxAttempts := 500
    requiredWitnessStages := [.L0]
    enforceAutonomyLadder := true
    enforceApprovalSignature := signAppr
  }

private def envL (n : Nat) : EventEnvelope :=
  let t := tagStr n
  let aAuth : AuthContext := { origin := .Agent "e1" "t1" t, roles := ["exec"], authMethod := "sdk" }
  { opId := tagStr (6 * n), nowMs := 0, auth := aAuth, event := .AcquireLease t "s1" "style" t none { inferenceSlots := 1, witnessSlots := 1, mutationSlots := 1 } }

private def envO (n : Nat) : EventEnvelope :=
  let t := tagStr n
  let aAuth : AuthContext := { origin := .Agent "e1" "t1" t, roles := ["exec"], authMethod := "sdk" }
  { opId := tagStr (6 * n + 1), nowMs := 0, auth := aAuth, event := .OpenAttempt t "t1" "sdk" t "e1" "s1" "style" "sh" false }

private def envS (n : Nat) : EventEnvelope :=
  let t := tagStr n
  let aAuth : AuthContext := { origin := .Agent "e1" "t1" t, roles := ["exec"], authMethod := "sdk" }
  let snap : InputSnapshot := { schemaVersion := 1, dataRef := "m", hash := "snap", capturedAtMs := 0, confidence := .exact }
  let op : StateOp := { opIndex := 0, objectId := t, classId := "style", field := "f", expectedBeforeRev := 0, beforeValue := "0", afterValue := "1", reversibility := .REVERSIBLE }
  { opId := tagStr (6 * n + 2), nowMs := 0, auth := aAuth, event := .SubmitBatch t "e1" t (n + 1) "sh" [op] snap }

private def envW (n : Nat) : EventEnvelope :=
  let t := tagStr n
  let sAuth : AuthContext := { origin := .System "oracle", roles := ["wit"], authMethod := "int" }
  { opId := tagStr (6 * n + 3), nowMs := 0, auth := sAuth, event := .WitnessVerdict t t .L0 0 "sh" "snap" .PASS 0 true none }

private def mkAppr (n : Nat) (signAppr : Bool) : ApprovalToken :=
  let t := tagStr n
  let sig : Option ApprovalSignature :=
    if signAppr then some { algorithm := "hmac-sha256", keyId := "k1", value := "sig" } else none
  {
    approvalId := t, humanId := "pawel", attemptId := t,
    binding := { diffHash := "dh", scopeHash := "sh", inputSnapshotHash := "snap" },
    expiresAtMs := 1000, singleUse := true, signature := sig
  }

private def envG (n : Nat) (signAppr : Bool) : EventEnvelope :=
  let hAuth : AuthContext := { origin := .Human "pawel", roles := ["op"], authMethod := "ses" }
  { opId := tagStr (6 * n + 4), nowMs := 0, auth := hAuth, event := .GrantApproval (mkAppr n signAppr) }

private def envF (n : Nat) (appOpt : Option String) : EventEnvelope :=
  let t := tagStr n
  let aAuth : AuthContext := { origin := .Agent "e1" "t1" t, roles := ["exec"], authMethod := "sdk" }
  { opId := tagStr (6 * n + 5), nowMs := 0, auth := aAuth, event := .FinalizeBatch t appOpt }

private def mkCycleEnvs (k : Nat) : List EventEnvelope :=
  [envL k, envO k, envS k, envW k, envG k false, envF k (some (tagStr k))]

private def genCycles : Nat → List EventEnvelope
  | 0 => []
  | m + 1 => genCycles m ++ mkCycleEnvs m

private theorem foldl_steps_fst_indep (s : KernelState) (r1 r2 : Option StepResult) (ys : List EventEnvelope) (o : KernelOracle) :
    (ys.foldl (fun (st, _) env => let res := step st env o; (res.state, some res)) (s, r1)).1 =
    (ys.foldl (fun (st, _) env => let res := step st env o; (res.state, some res)) (s, r2)).1 := by
  induction ys generalizing s r1 r2 with
  | nil => rfl
  | cons y ys _ => simp only [List.foldl_cons]

private theorem runSteps_append (s : KernelState) (xs ys : List EventEnvelope) (o : KernelOracle) :
    (runSteps s (xs ++ ys) o).1 = (runSteps (runSteps s xs o).1 ys o).1 := by
  unfold runSteps
  rw [List.foldl_append]
  exact foldl_steps_fst_indep _ _ _ ys o

private theorem findOpInList_none_of_len (opId : String) (ops : List OpIndexRecord)
    (hlt : ∀ r ∈ ops, r.opId.length < opId.length) :
    findOpInList opId ops = none := by
  induction ops with
  | nil => rfl
  | cons r rs ih =>
      unfold findOpInList
      have hne : r.opId ≠ opId := by
        intro heq
        have h1 := hlt r List.mem_cons_self
        rw [heq] at h1
        omega
      have hb : (r.opId == opId) = false := by simp [BEq.beq, hne]
      simp only [hb, Bool.false_eq_true, ↓reduceIte]
      exact ih (fun x hx => hlt x (List.mem_cons_of_mem r hx))

private theorem not_mem_spent_of_len (aid : String) (spent : List String)
    (hlt : ∀ x ∈ spent, x.length < aid.length) :
    spent.contains aid = false := by
  induction spent with
  | nil => rfl
  | cons x xs ih =>
      have hne : aid ≠ x := by
        intro heq; have h1 := hlt x List.mem_cons_self; rw [← heq] at h1; omega
      have hb : (aid == x) = false := by simp [BEq.beq, hne]
      simp only [List.contains, List.elem_cons, hb]
      exact ih (fun y hy => hlt y (List.mem_cons_of_mem x hy))

private theorem findCluster_none_of_len (cid : String) (cls : List ClusterRecord)
    (hlt : ∀ c ∈ cls, c.clusterId.length < cid.length) :
    cls.find? (fun c => c.toolId == "sdk" && c.clusterId == cid) = none := by
  induction cls with
  | nil => rfl
  | cons c cs ih =>
      unfold List.find?
      have hne : c.clusterId ≠ cid := by
        intro heq; have h1 := hlt c List.mem_cons_self; rw [heq] at h1; omega
      have hb : (c.toolId == "sdk" && c.clusterId == cid) = false := by simp [BEq.beq, hne]
      simp only [hb, Bool.false_eq_true, ↓reduceIte]
      exact ih (fun x hx => hlt x (List.mem_cons_of_mem c hx))

private structure CycleInv (st : KernelState) (n : Nat) (signAppr : Bool) : Prop where
  statusOk : st.taskStatus = .ACTIVE
  epochOk : st.scopeEpochs = []
  lastNowOk : st.lastNowMs = 0
  pauseOk : st.pauseReason = none
  haltOk : st.haltReason = none
  pinsOk : st.pins = []
  leasesOk : st.leases = []
  nextLeaseOk : st.nextLeaseEpoch = n + 1
  attemptsListOk : st.activeAttempts = []
  effectsOk : st.effects = []
  attemptsBudgetOk : st.budgets.attempts = n
  cpuOk : st.budgets.cpuMs = 0
  costOk : st.budgets.costMicroUnits = 0
  statsOk : lookupToolStats st.toolClusterStats "sdk" = { cleanCount := n, violationCount := 0 }
  slotsFresh : ∀ (m : Nat), m ≥ n → lookupSlot st.slots (mkSlotKey "s1" "style" (tagStr m) "f") = none
  opsFresh : ∀ rec ∈ st.recentOps, rec.opId.length < 6 * n + 1
  spentFresh : ∀ aid ∈ st.spentApprovals, aid.length < n + 1
  clustersFresh : ∀ cl ∈ st.clusters, cl.clusterId.length < n + 1
  policyEq : st.policy = pAuto signAppr

-- Helper: running L -> O -> S -> W starting from any CycleInv st n signAppr with n ≤ 299
private theorem preWitness_of_inv
    (st : KernelState) (n : Nat) (signAppr : Bool)
    (hn : n ≤ 299)
    (h : CycleInv st n signAppr) :
    let t := tagStr n
    let mid := (runSteps st [envL n, envO n, envS n, envW n] cycleOracle).1
    let needApp := n < 299
    let ls : Lease2D := { leaseId := t, scopeId := "s1", classId := "style", ownerId := "e1", attemptId := t, leaseEpoch := n + 1, expiresAtMs := 30000, units := { inferenceSlots := 1, witnessSlots := 1, mutationSlots := 1 } }
    let snap : InputSnapshot := { schemaVersion := 1, dataRef := "m", hash := "snap", capturedAtMs := 0, confidence := .exact }
    let op : StateOp := { opIndex := 0, objectId := t, classId := "style", field := "f", expectedBeforeRev := 0, beforeValue := "0", afterValue := "1", reversibility := .REVERSIBLE }
    let bind : Binding := { diffHash := "dh", scopeHash := "sh", inputSnapshotHash := "snap" }
    let att : AttemptState :=
      {
        attemptId := t, taskId := "t1", toolId := "sdk", clusterId := t, executorId := "e1",
        scopeId := "s1", classId := "style", status := .VERIFIED, openedAtEpoch := 0, openedScopeHash := "sh",
        diffHash := some "dh", binding := some bind, ops := [op], snapshot := some snap,
        needsApproval := needApp, approvalReason := if needApp then some "AUTONOMY_APPROVAL_REQUIRED" else none,
        approval := none, pendingVerify := none,
        stages := [{ verifyId := t, stage := .L0, verdict := .PASS, cpuMs := 0, nearMissPassed := true, optimization := none }],
        optimizationEnabled := false, lastOptimization := none, isRiskReducing := false
      }
    mid.taskStatus = (if needApp then .PAUSED else .ACTIVE) ∧
    mid.pauseReason = (if needApp then some "AUTONOMY_APPROVAL_REQUIRED" else none) ∧
    mid.scopeEpochs = [] ∧
    mid.lastNowMs = 0 ∧
    mid.haltReason = none ∧
    mid.pins = [] ∧
    mid.leases = [ls] ∧
    mid.nextLeaseEpoch = n + 2 ∧
    mid.activeAttempts = [att] ∧
    mid.effects = [] ∧
    mid.slots = st.slots ∧
    mid.spentApprovals = st.spentApprovals ∧
    mid.toolClusterStats = st.toolClusterStats ∧
    mid.clusters = st.clusters ∧
    mid.policy = st.policy ∧
    mid.budgets = { st.budgets with attempts := n + 1 } ∧
    (∀ rec ∈ mid.recentOps, rec.opId.length < 6 * n + 5) := by
  have htNe : (tagStr n).isEmpty = false := tagStr_ne_empty n
  have hOp0Ne : (tagStr (6 * n)).isEmpty = false := tagStr_ne_empty (6 * n)
  have hOp1Ne : (tagStr (6 * n + 1)).isEmpty = false := tagStr_ne_empty (6 * n + 1)
  have hOp2Ne : (tagStr (6 * n + 2)).isEmpty = false := tagStr_ne_empty (6 * n + 2)
  have hOp3Ne : (tagStr (6 * n + 3)).isEmpty = false := tagStr_ne_empty (6 * n + 3)
  have hNotLt0 : ¬((0 : Int) < 0) := by omega
  have hvL : validateEnvelopeShape (envL n) = none := by
    simp only [validateEnvelopeShape, envL, nonEmpty, originValid, hOp0Ne, htNe,
      Bool.not_false, Bool.not_true, Bool.false_eq_true, Bool.and_true, Bool.true_and, ↓reduceIte]
    rfl
  have hvO : validateEnvelopeShape (envO n) = none := by
    simp only [validateEnvelopeShape, envO, nonEmpty, originValid, hOp1Ne, htNe,
      Bool.not_false, Bool.not_true, Bool.false_eq_true, Bool.and_true, Bool.true_and, ↓reduceIte]
    rfl
  have hvS : validateEnvelopeShape (envS n) = none := by
    simp only [validateEnvelopeShape, envS, nonEmpty, originValid, hOp2Ne, htNe, opValid, optNonEmpty,
      List.all_cons, List.all_nil,
      Bool.not_false, Bool.not_true, Bool.false_eq_true, Bool.and_true, Bool.true_and, ↓reduceIte]
    rfl
  have hvW : validateEnvelopeShape (envW n) = none := by
    simp only [validateEnvelopeShape, envW, nonEmpty, originValid, hOp3Ne, htNe,
      Bool.not_false, Bool.not_true, Bool.false_eq_true, Bool.and_true, Bool.true_and, ↓reduceIte]
    rfl
  -- Step 1: AcquireLease
  have hluL : lookupOp st (envL n) cycleOracle = none := by
    unfold lookupOp envL cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; exact h.opsFresh r hr)
  let ls : Lease2D := { leaseId := tagStr n, scopeId := "s1", classId := "style", ownerId := "e1", attemptId := tagStr n, leaseEpoch := n + 1, expiresAtMs := 30000, units := { inferenceSlots := 1, witnessSlots := 1, mutationSlots := 1 } }
  let draft1 : KernelState := { st with leases := [ls], nextLeaseEpoch := n + 2 }
  have hStep1 : step st (envL n) cycleOracle =
      commitEntry st draft1 (envL n) "ph" true { code := .ALLOW, reason := "LEASE_ACQUIRED" } [] "s1" "style" none EMPTY_SNAPSHOT_HASH cycleOracle := by
    unfold step
    rw [hvL]; dsimp only; rw [hluL]
    simp only [h.lastNowOk, hNotLt0, ↓reduceIte, h.statusOk,
      show (TaskStatus.ACTIVE == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false by rfl,
      Bool.false_and, Bool.false_eq_true, envL, handleAcquireLease, h.leasesOk, h.nextLeaseOk, h.policyEq,
      pAuto, DEFAULT_POLICY, activeLeasesAt, usedResourceUnits, List.filter_nil, List.any_nil,
      List.length_nil]
    simp only [cycleOracle, Bool.not_true, Bool.false_eq_true, Bool.not_false, Bool.and_true, Bool.or_false,
      Nat.not_lt_zero, Option.isSome, Option.getD]
    have hl1 : ¬((0 : Int) + 30000 - 0 > 30000) := by omega
    have hl2 : ¬((0 : Int) + 30000 < 0) := by omega
    have hpool : ¬(1 > 4 ∨ 1 > 4 ∨ 1 > 6) := by omega
    simp [hl1, hl2, hpool, sortByKey, insertByKey, Origin.actorId, ls, draft1]
  let s1 := (step st (envL n) cycleOracle).state
  have hs1Now : s1.lastNowMs = 0 := by rw [show s1 = (step st (envL n) cycleOracle).state from rfl, hStep1, commitEntry_lastNowMs]; simp [draft1, envL, h.lastNowOk, maxInt]
  have hs1Status : s1.taskStatus = .ACTIVE := by simp [s1, hStep1, commitEntry_taskStatus, draft1, h.statusOk]
  have hs1Epoch : s1.scopeEpochs = [] := by simp [s1, hStep1, commitEntry_scopeEpochs, draft1, h.epochOk]
  have hs1Pause : s1.pauseReason = none := by simp [s1, hStep1, commitEntry_pauseReason, draft1, h.pauseOk]
  have hs1Halt : s1.haltReason = none := by simp [s1, hStep1, commitEntry_haltReason, draft1, h.haltOk]
  have hs1Pins : s1.pins = [] := by simp [s1, hStep1, commitEntry_pins, draft1, h.pinsOk]
  have hs1Leases : s1.leases = [ls] := by simp [s1, hStep1, commitEntry_leases, draft1]
  have hs1NextLs : s1.nextLeaseEpoch = n + 2 := by simp [s1, hStep1, commitEntry_nextLeaseEpoch, draft1]
  have hs1Atts : s1.activeAttempts = [] := by simp [s1, hStep1, commitEntry_activeAttempts, draft1, h.attemptsListOk]
  have hs1Effs : s1.effects = [] := by simp [s1, hStep1, commitEntry_effects, draft1, h.effectsOk]
  have hs1Slots : s1.slots = st.slots := by simp [s1, hStep1, commitEntry_slots, draft1]
  have hs1Spent : s1.spentApprovals = st.spentApprovals := by simp [s1, hStep1, commitEntry_spentApprovals, draft1]
  have hs1Stats : s1.toolClusterStats = st.toolClusterStats := by simp [s1, hStep1, commitEntry_toolClusterStats, draft1]
  have hs1Clusters : s1.clusters = st.clusters := by simp [s1, hStep1, commitEntry_clusters, draft1]
  have hs1Pol : s1.policy = st.policy := by simp [s1, hStep1, commitEntry_policy, draft1]
  have hs1Bdg : s1.budgets = st.budgets := by simp [s1, hStep1, commitEntry_budgets, draft1]
  have hOps1 : ∀ rec ∈ s1.recentOps, rec.opId.length < 6 * n + 2 := by
    intro rec hrec
    simp only [s1, hStep1, commitEntry_recentOps, Bool.false_eq_true, ↓reduceIte, appendRecentOp] at hrec
    have hm := mem_takeLastN RECENT_OPS_LIMIT _ rec hrec
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with hold | heq
    · have := h.opsFresh rec hold; omega
    · rw [heq]; change (tagStr (6 * n)).length < 6 * n + 2; rw [tagStr_length]; omega
  -- Step 2: OpenAttempt
  have hluO : lookupOp s1 (envO n) cycleOracle = none := by
    unfold lookupOp envO cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; exact hOps1 r hr)
  let attO : AttemptState :=
    {
      attemptId := tagStr n, taskId := "t1", toolId := "sdk", clusterId := tagStr n, executorId := "e1",
      scopeId := "s1", classId := "style", status := .OPEN, openedAtEpoch := 0, openedScopeHash := "sh",
      diffHash := none, binding := none, ops := [], snapshot := none,
      needsApproval := false, approvalReason := none, approval := none, pendingVerify := none,
      stages := [], optimizationEnabled := false, lastOptimization := none, isRiskReducing := false
    }
  let draft2 : KernelState := { s1 with activeAttempts := [attO], budgets := { st.budgets with attempts := n + 1 } }
  have hStep2 : step s1 (envO n) cycleOracle =
      commitEntry s1 draft2 (envO n) "ph" true { code := .ALLOW, reason := "ATTEMPT_OPENED" } [] "s1" "style" none EMPTY_SNAPSHOT_HASH cycleOracle := by
    unfold step
    rw [hvO]; dsimp only; rw [hluO]
    simp only [draft2, hs1Now, maxInt, ↓reduceIte, hNotLt0, hs1Status,
      show (TaskStatus.ACTIVE == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false by rfl,
      Bool.false_and, Bool.false_eq_true, envO, Nat.not_lt_zero,
      hs1Atts, List.any_nil, hs1Epoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hs1Bdg, h.attemptsBudgetOk,
      hs1Pol, h.policyEq, pAuto, DEFAULT_POLICY, cycleOracle]
    have hAttBnd : ¬(n + 1 > 500) := by omega
    simp [hAttBnd, attO]
  let s2 := (step s1 (envO n) cycleOracle).state
  have hs2Now : s2.lastNowMs = 0 := by rw [show s2 = (step s1 (envO n) cycleOracle).state from rfl, hStep2, commitEntry_lastNowMs]; simp [draft2, envO, hs1Now, maxInt]
  have hs2Status : s2.taskStatus = .ACTIVE := by simp [s2, hStep2, commitEntry_taskStatus, draft2, hs1Status]
  have hs2Epoch : s2.scopeEpochs = [] := by simp [s2, hStep2, commitEntry_scopeEpochs, draft2, hs1Epoch]
  have hs2Pause : s2.pauseReason = none := by simp [s2, hStep2, commitEntry_pauseReason, draft2, hs1Pause]
  have hs2Halt : s2.haltReason = none := by simp [s2, hStep2, commitEntry_haltReason, draft2, hs1Halt]
  have hs2Pins : s2.pins = [] := by simp [s2, hStep2, commitEntry_pins, draft2, hs1Pins]
  have hs2Leases : s2.leases = [ls] := by simp [s2, hStep2, commitEntry_leases, draft2, hs1Leases]
  have hs2NextLs : s2.nextLeaseEpoch = n + 2 := by simp [s2, hStep2, commitEntry_nextLeaseEpoch, draft2, hs1NextLs]
  have hs2Atts : s2.activeAttempts = [attO] := by simp [s2, hStep2, commitEntry_activeAttempts, draft2]
  have hs2Effs : s2.effects = [] := by simp [s2, hStep2, commitEntry_effects, draft2, hs1Effs]
  have hs2Slots : s2.slots = st.slots := by simp [s2, hStep2, commitEntry_slots, draft2, hs1Slots]
  have hs2Spent : s2.spentApprovals = st.spentApprovals := by simp [s2, hStep2, commitEntry_spentApprovals, draft2, hs1Spent]
  have hs2Stats : s2.toolClusterStats = st.toolClusterStats := by simp [s2, hStep2, commitEntry_toolClusterStats, draft2, hs1Stats]
  have hs2Clusters : s2.clusters = st.clusters := by simp [s2, hStep2, commitEntry_clusters, draft2, hs1Clusters]
  have hs2Pol : s2.policy = st.policy := by simp [s2, hStep2, commitEntry_policy, draft2, hs1Pol]
  have hs2Bdg : s2.budgets = { st.budgets with attempts := n + 1 } := by simp [s2, hStep2, commitEntry_budgets, draft2]
  have hOps2 : ∀ rec ∈ s2.recentOps, rec.opId.length < 6 * n + 3 := by
    intro rec hrec
    simp only [s2, hStep2, commitEntry_recentOps, Bool.false_eq_true, ↓reduceIte, appendRecentOp] at hrec
    have hm := mem_takeLastN RECENT_OPS_LIMIT _ rec hrec
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with hold | heq
    · have := hOps1 rec hold; omega
    · rw [heq]; change (tagStr (6 * n + 1)).length < 6 * n + 3; rw [tagStr_length]; omega
  -- Step 3: SubmitBatch
  have hluS : lookupOp s2 (envS n) cycleOracle = none := by
    unfold lookupOp envS cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; exact hOps2 r hr)
  let snap : InputSnapshot := { schemaVersion := 1, dataRef := "m", hash := "snap", capturedAtMs := 0, confidence := .exact }
  let op : StateOp := { opIndex := 0, objectId := tagStr n, classId := "style", field := "f", expectedBeforeRev := 0, beforeValue := "0", afterValue := "1", reversibility := .REVERSIBLE }
  let bind : Binding := { diffHash := "dh", scopeHash := "sh", inputSnapshotHash := "snap" }
  let needApp := decide (n < 299)
  let attS : AttemptState :=
    {
      attO with
      status := .VERIFYING
      diffHash := some "dh"
      binding := some bind
      ops := [op]
      snapshot := some snap
      needsApproval := needApp
      approvalReason := if needApp then some "AUTONOMY_APPROVAL_REQUIRED" else none
      pendingVerify := some { verifyId := tagStr n, stage := .L0, attemptId := tagStr n, epoch := 0, scopeHash := "sh", inputSnapshotHash := "snap", budgetCpuMs := 60000, requireNearMiss := false }
    }
  let vIntent : Intent := .Verify (tagStr n) (tagStr n) .L0 60000 false bind
  let draft3 : KernelState := { s2 with activeAttempts := [attS] }
  have hStep3 : step s2 (envS n) cycleOracle =
      commitEntry s2 draft3 (envS n) "ph" true { code := .ALLOW, reason := "VERIFY_DISPATCHED" } [vIntent] "s1" "style" (some "dh") "snap" cycleOracle := by
    unfold step
    have hSlotNone : lookupSlot st.slots (mkSlotKey "s1" "style" (tagStr n) "f") = none := h.slotsFresh n (Nat.le_refl n)
    rw [hvS]; dsimp only; rw [hluS]
    simp only [draft3, hs2Now, maxInt, ↓reduceIte, hNotLt0, hs2Status,
      show (TaskStatus.ACTIVE == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false by rfl,
      Bool.false_and, Bool.false_eq_true, envS, Nat.not_lt_zero,
      hs2Atts, attO, List.find?, beq_self_eq_true,
      hasOutOfLeaseClass, hs2Leases, activeLeasesAt, List.filter, leaseMatches,
      hs2Epoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hs2Pins, activePinsAt, evaluatePinsForOps, evalPinsOpsLoop, evalPinsForSingleOp,
      hs2Pol, h.policyEq, pAuto, DEFAULT_POLICY,
      hs2Stats, h.statsOk, computeToolAutonomy,
      effectKeyProblem, hasDuplicateEffectKey, firstUsedEffectKey, checkOpsBaseConsistency, checkOpsBaseConsistencyAux, List.contains, List.elem, List.contains_nil, List.elem_nil,
      hs2Slots, hSlotNone, hs2Bdg, h.costOk, h.cpuOk, ls, op, snap, bind]
    simp only [cycleOracle, bne,
      Nat.not_lt_zero, Bool.or_false, Bool.and_true, Bool.not_true, Bool.not_false, Bool.false_or,
      beq_self_eq_true, List.any_cons, List.any_nil, List.all_cons, List.all_nil, List.map,
      show ¬(0 > 10000000) by omega, show ¬(0 ≥ 60000) by omega,
      show ¬((0 : Int) > 30000) by omega,
      show (AttemptStatus.OPEN == AttemptStatus.OPEN) = true by rfl,
      show ("style" == "style") = true by rfl,
      show ("sh" == "sh") = true by rfl,
      show ("e1" == "e1") = true by rfl,
      show ("style" == "*") = false by rfl,
      show (PinBlockKind.none == PinBlockKind.hard) = false by rfl,
      show (PinBlockKind.none == PinBlockKind.temp) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.IRREVERSIBLE) = false by rfl,
      show (Grade.exact == Grade.unknown) = false by rfl,
      show (Grade.exact == Grade.partialGrade) = false by rfl,
      Option.isSome, Option.getD, Bool.false_eq_true, ↓reduceIte,
      List.headD, Nat.zero_le,
      show min 60000 (60000 - 0) = 60000 by rfl,
      show (WitnessStage.L0 == WitnessStage.L2) = false by rfl,
      replaceAttempt, List.map_cons, List.map_nil]
    by_cases h299 : 299 ≤ n
    · have hlt : ¬(n < 299) := by omega
      simp [h299, hlt, attO, attS, bind, op, snap, draft3, vIntent, needApp,
        show (AutonomyTier.AUTO == AutonomyTier.SHADOW) = false by rfl,
        show (AutonomyTier.AUTO == AutonomyTier.APPROVAL) = false by rfl]
    · by_cases h59 : 59 ≤ n
      · have hlt : n < 299 := by omega
        simp [h299, h59, hlt, attO, attS, bind, op, snap, draft3, vIntent, needApp,
          show (AutonomyTier.APPROVAL == AutonomyTier.SHADOW) = false by rfl,
          show (AutonomyTier.APPROVAL == AutonomyTier.APPROVAL) = true by rfl]
      · have hlt : n < 299 := by omega
        simp [h299, h59, hlt, attO, attS, bind, op, snap, draft3, vIntent, needApp,
          show (AutonomyTier.SHADOW == AutonomyTier.SHADOW) = true by rfl,
          show (AutonomyTier.SHADOW == AutonomyTier.APPROVAL) = false by rfl]
  let s3 := (step s2 (envS n) cycleOracle).state
  have hs3Now : s3.lastNowMs = 0 := by rw [show s3 = (step s2 (envS n) cycleOracle).state from rfl, hStep3, commitEntry_lastNowMs]; simp [draft3, envS, hs2Now, maxInt]
  have hs3Status : s3.taskStatus = .ACTIVE := by simp [s3, hStep3, commitEntry_taskStatus, draft3, hs2Status]
  have hs3Epoch : s3.scopeEpochs = [] := by simp [s3, hStep3, commitEntry_scopeEpochs, draft3, hs2Epoch]
  have hs3Pause : s3.pauseReason = none := by simp [s3, hStep3, commitEntry_pauseReason, draft3, hs2Pause]
  have hs3Halt : s3.haltReason = none := by simp [s3, hStep3, commitEntry_haltReason, draft3, hs2Halt]
  have hs3Pins : s3.pins = [] := by simp [s3, hStep3, commitEntry_pins, draft3, hs2Pins]
  have hs3Leases : s3.leases = [ls] := by simp [s3, hStep3, commitEntry_leases, draft3, hs2Leases]
  have hs3NextLs : s3.nextLeaseEpoch = n + 2 := by simp [s3, hStep3, commitEntry_nextLeaseEpoch, draft3, hs2NextLs]
  have hs3Atts : s3.activeAttempts = [attS] := by simp [s3, hStep3, commitEntry_activeAttempts, draft3]
  have hs3Effs : s3.effects = [] := by simp [s3, hStep3, commitEntry_effects, draft3, hs2Effs]
  have hs3Slots : s3.slots = st.slots := by simp [s3, hStep3, commitEntry_slots, draft3, hs2Slots]
  have hs3Spent : s3.spentApprovals = st.spentApprovals := by simp [s3, hStep3, commitEntry_spentApprovals, draft3, hs2Spent]
  have hs3Stats : s3.toolClusterStats = st.toolClusterStats := by simp [s3, hStep3, commitEntry_toolClusterStats, draft3, hs2Stats]
  have hs3Clusters : s3.clusters = st.clusters := by simp [s3, hStep3, commitEntry_clusters, draft3, hs2Clusters]
  have hs3Pol : s3.policy = st.policy := by simp [s3, hStep3, commitEntry_policy, draft3, hs2Pol]
  have hs3Bdg : s3.budgets = { st.budgets with attempts := n + 1 } := by simp [s3, hStep3, commitEntry_budgets, draft3, hs2Bdg]
  have hOps3 : ∀ rec ∈ s3.recentOps, rec.opId.length < 6 * n + 4 := by
    intro rec hrec
    simp only [s3, hStep3, commitEntry_recentOps, Bool.false_eq_true, ↓reduceIte, appendRecentOp] at hrec
    have hm := mem_takeLastN RECENT_OPS_LIMIT _ rec hrec
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with hold | heq
    · have := hOps2 rec hold; omega
    · rw [heq]; change (tagStr (6 * n + 2)).length < 6 * n + 4; rw [tagStr_length]; omega
  -- Step 4: WitnessVerdict
  have hluW : lookupOp s3 (envW n) cycleOracle = none := by
    unfold lookupOp envW cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; exact hOps3 r hr)
  let attW : AttemptState :=
    {
      attS with
      status := .VERIFIED
      pendingVerify := none
      stages := [{ verifyId := tagStr n, stage := .L0, verdict := .PASS, cpuMs := 0, nearMissPassed := true, optimization := none }]
    }
  let draft4 : KernelState :=
    {
      s3 with
      taskStatus := if needApp then .PAUSED else .ACTIVE
      pauseReason := if needApp then some "AUTONOMY_APPROVAL_REQUIRED" else none
      activeAttempts := [attW]
      budgets := { st.budgets with attempts := n + 1, cpuMs := 0 }
    }
  have hStep4 : step s3 (envW n) cycleOracle =
      commitEntry s3 draft4 (envW n) "ph" true
        { code := if needApp then .PAUSE else .ALLOW, reason := if needApp then "AUTONOMY_APPROVAL_REQUIRED" else "WITNESS_VERIFIED" }
        [] "s1" "style" (some "dh") "snap" cycleOracle := by
    unfold step
    rw [hvW]; dsimp only; rw [hluW]
    simp only [draft4, hs3Now, maxInt, ↓reduceIte, hNotLt0, hs3Status, hs3Pause,
      show (TaskStatus.ACTIVE == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false by rfl,
      Bool.false_and, Bool.false_eq_true, envW, Nat.not_lt_zero,
      handleWitnessVerdict, Origin.isSystem, hs3Atts, attS, attO,
      hs3Epoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hs3Pol, h.policyEq, pAuto, DEFAULT_POLICY,
      hs3Bdg, h.cpuOk, h.costOk, findNextStage,
      List.find?, beq_self_eq_true, Bool.true_and, Bool.and_true, Bool.not_true, Bool.false_eq_true, ↓reduceIte,
      replaceAttempt, List.map_cons, List.map_nil]
    simp only [cycleOracle, bne,
      show (AttemptStatus.VERIFYING == AttemptStatus.VERIFYING) = true by rfl,
      show (WitnessStage.L0 == WitnessStage.L0) = true by rfl,
      show (WitnessVerdictCode.PASS == WitnessVerdictCode.PASS) = true by rfl,
      show ("sh" == "sh") = true by rfl,
      show ("snap" == "snap") = true by rfl,
      show (0 == 0) = true by rfl]
    have hCpuMax : ¬(0 + 0 > 60000) := by omega
    simp [hCpuMax, attW, attS, attO, bind, snap, op]
    by_cases hlt : n < 299 <;> simp [needApp, hlt]
  let mid := (step s3 (envW n) cycleOracle).state
  have hOps4 : ∀ rec ∈ mid.recentOps, rec.opId.length < 6 * n + 5 := by
    intro rec hrec
    simp only [mid, hStep4, commitEntry_recentOps, Bool.false_eq_true, ↓reduceIte, appendRecentOp] at hrec
    have hm := mem_takeLastN RECENT_OPS_LIMIT _ rec hrec
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with hold | heq
    · have := hOps3 rec hold; omega
    · rw [heq]; change (tagStr (6 * n + 3)).length < 6 * n + 5; rw [tagStr_length]; omega
  -- Assemble all 17 conjuncts for mid
  have hRun4 : (runSteps st [envL n, envO n, envS n, envW n] cycleOracle).1 = mid := rfl
  rw [hRun4]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · simp only [mid, hStep4, commitEntry_taskStatus, draft4, needApp]; by_cases hlt : n < 299 <;> simp [hlt]
  · simp only [mid, hStep4, commitEntry_pauseReason, draft4, needApp]; by_cases hlt : n < 299 <;> simp [hlt]
  · simp [mid, hStep4, commitEntry_scopeEpochs, draft4, hs3Epoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide]
  · rw [show mid = (step s3 (envW n) cycleOracle).state from rfl, hStep4, commitEntry_lastNowMs]; simp [draft4, envW, hs3Now, maxInt]
  · simp [mid, hStep4, commitEntry_haltReason, draft4, hs3Halt]
  · simp [mid, hStep4, commitEntry_pins, draft4, hs3Pins]
  · simp [mid, hStep4, commitEntry_leases, draft4, hs3Leases, ls]
  · simp [mid, hStep4, commitEntry_nextLeaseEpoch, draft4, hs3NextLs]
  · simp [mid, hStep4, commitEntry_activeAttempts, draft4, attW, attS, attO, bind, snap, op, needApp]
  · simp [mid, hStep4, commitEntry_effects, draft4, hs3Effs]
  · simp [mid, hStep4, commitEntry_slots, draft4, hs3Slots]
  · simp [mid, hStep4, commitEntry_spentApprovals, draft4, hs3Spent]
  · simp [mid, hStep4, commitEntry_toolClusterStats, draft4, hs3Stats]
  · simp [mid, hStep4, commitEntry_clusters, draft4, hs3Clusters]
  · simp [mid, hStep4, commitEntry_policy, draft4, hs3Pol]
  · simp [mid, hStep4, commitEntry_budgets, draft4, h.cpuOk]
  · exact hOps4

private theorem oneCycle_preserves
    (st : KernelState) (n : Nat)
    (hn : n < 299)
    (h : CycleInv st n false) :
    CycleInv (runSteps st (mkCycleEnvs n) cycleOracle).1 (n + 1) false := by
  have hPre := preWitness_of_inv st n false (by omega) h
  rcases hPre with ⟨hMidStatus, hMidPause, hMidEpoch, hMidNow, hMidHalt, hMidPins, hMidLeases,
    hMidNextLs, hMidAtts, hMidEffs, hMidSlots, hMidSpent, hMidStats, hMidClusters, hMidPol, hMidBdg, hMidOps⟩
  have hSplit1 : mkCycleEnvs n = [envL n, envO n, envS n, envW n] ++ [envG n false, envF n (some (tagStr n))] := rfl
  rw [hSplit1, runSteps_append]
  let mid := (runSteps st [envL n, envO n, envS n, envW n] cycleOracle).1
  change mid.taskStatus = _ at hMidStatus
  change mid.pauseReason = _ at hMidPause
  change mid.scopeEpochs = [] at hMidEpoch
  change mid.lastNowMs = 0 at hMidNow
  change mid.haltReason = none at hMidHalt
  change mid.pins = [] at hMidPins
  change mid.leases = _ at hMidLeases
  change mid.nextLeaseEpoch = n + 2 at hMidNextLs
  change mid.activeAttempts = _ at hMidAtts
  change mid.effects = [] at hMidEffs
  change mid.slots = st.slots at hMidSlots
  change mid.spentApprovals = st.spentApprovals at hMidSpent
  change mid.toolClusterStats = st.toolClusterStats at hMidStats
  change mid.clusters = st.clusters at hMidClusters
  change mid.policy = st.policy at hMidPol
  change mid.budgets = _ at hMidBdg
  change ∀ rec ∈ mid.recentOps, rec.opId.length < 6 * n + 5 at hMidOps
  change CycleInv (runSteps mid [envG n false, envF n (some (tagStr n))] cycleOracle).1 (n + 1) false
  simp only [hn, ↓reduceIte] at hMidStatus hMidPause
  have htNe : (tagStr n).isEmpty = false := tagStr_ne_empty n
  have hOp4Ne : (tagStr (6 * n + 4)).isEmpty = false := tagStr_ne_empty (6 * n + 4)
  have hOp5Ne : (tagStr (6 * n + 5)).isEmpty = false := tagStr_ne_empty (6 * n + 5)
  have hvG : validateEnvelopeShape (envG n false) = none := by
    simp only [validateEnvelopeShape, envG, mkAppr, nonEmpty, originValid, approvalValid, hOp4Ne, htNe,
      Bool.not_false, Bool.not_true, Bool.false_eq_true, Bool.and_true, Bool.true_and, ↓reduceIte]
    rfl
  have hvF : validateEnvelopeShape (envF n (some (tagStr n))) = none := by
    simp only [validateEnvelopeShape, envF, nonEmpty, originValid, hOp5Ne, htNe,
      Bool.not_false, Bool.not_true, Bool.false_eq_true, Bool.and_true, Bool.true_and, ↓reduceIte]
    rfl
  have hNotLt0 : ¬((0 : Int) < 0) := by omega
  have hNotSpent : mid.spentApprovals.contains (tagStr n) = false := by
    rw [hMidSpent]
    exact not_mem_spent_of_len _ _ (fun x hx => by rw [tagStr_length]; exact h.spentFresh x hx)
  -- Step 5: GrantApproval
  have hluG : lookupOp mid (envG n false) cycleOracle = none := by
    unfold lookupOp envG cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; have := hMidOps r hr; omega)
  let t := tagStr n
  let ls : Lease2D := { leaseId := t, scopeId := "s1", classId := "style", ownerId := "e1", attemptId := t, leaseEpoch := n + 1, expiresAtMs := 30000, units := { inferenceSlots := 1, witnessSlots := 1, mutationSlots := 1 } }
  let snap : InputSnapshot := { schemaVersion := 1, dataRef := "m", hash := "snap", capturedAtMs := 0, confidence := .exact }
  let op : StateOp := { opIndex := 0, objectId := t, classId := "style", field := "f", expectedBeforeRev := 0, beforeValue := "0", afterValue := "1", reversibility := .REVERSIBLE }
  let bind : Binding := { diffHash := "dh", scopeHash := "sh", inputSnapshotHash := "snap" }
  let attG : AttemptState :=
    {
      attemptId := t, taskId := "t1", toolId := "sdk", clusterId := t, executorId := "e1",
      scopeId := "s1", classId := "style", status := .VERIFIED, openedAtEpoch := 0, openedScopeHash := "sh",
      diffHash := some "dh", binding := some bind, ops := [op], snapshot := some snap,
      needsApproval := true, approvalReason := some "AUTONOMY_APPROVAL_REQUIRED",
      approval := some (mkAppr n false), pendingVerify := none,
      stages := [{ verifyId := t, stage := .L0, verdict := .PASS, cpuMs := 0, nearMissPassed := true, optimization := none }],
      optimizationEnabled := false, lastOptimization := none, isRiskReducing := false
    }
  let draft5 : KernelState :=
    {
      mid with
      taskStatus := .ACTIVE
      pauseReason := none
      activeAttempts := [attG]
    }
  have hStep5 : step mid (envG n false) cycleOracle =
      commitEntry mid draft5 (envG n false) "ph" true { code := .ALLOW, reason := "APPROVAL_GRANTED" } [] "s1" "style" (some "dh") "snap" cycleOracle := by
    unfold step
    rw [hvG]; dsimp only; rw [hluG]
    simp only [hMidNow, hNotLt0, ↓reduceIte, hMidStatus, hMidPause, hMidEpoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hMidPol, h.policyEq,
      pAuto, DEFAULT_POLICY, envG, mkAppr, hMidAtts, checkApprovalValidity, hNotSpent,
      Origin.isHuman, Origin.actorId, bne,
      isPauseApprovalOrAutonomyReason, isPauseApprovalReason,
      show (TaskStatus.PAUSED == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.PAUSED == TaskStatus.PAUSED) = true by rfl,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFIED) = true by rfl,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFYING) = false by rfl,
      replaceAttempt, List.find?, List.map_cons, List.map_nil, beq_self_eq_true, hn, ↓reduceIte]
    simp only [cycleOracle]
    simp [attG, mkAppr, bind, snap, op, t, draft5]
  let s5 := (step mid (envG n false) cycleOracle).state
  have hs5Now : s5.lastNowMs = 0 := by rw [show s5 = (step mid (envG n false) cycleOracle).state from rfl, hStep5, commitEntry_lastNowMs]; simp [draft5, envG, hMidNow, maxInt]
  have hs5Status : s5.taskStatus = .ACTIVE := by simp [s5, hStep5, commitEntry_taskStatus, draft5]
  have hs5Epoch : s5.scopeEpochs = [] := by simp [s5, hStep5, commitEntry_scopeEpochs, draft5, hMidEpoch]
  have hs5Pause : s5.pauseReason = none := by simp [s5, hStep5, commitEntry_pauseReason, draft5]
  have hs5Halt : s5.haltReason = none := by simp [s5, hStep5, commitEntry_haltReason, draft5, hMidHalt]
  have hs5Pins : s5.pins = [] := by simp [s5, hStep5, commitEntry_pins, draft5, hMidPins]
  have hs5Leases : s5.leases = [ls] := by simp [s5, hStep5, commitEntry_leases, draft5, hMidLeases, ls, t]
  have hs5NextLs : s5.nextLeaseEpoch = n + 2 := by simp [s5, hStep5, commitEntry_nextLeaseEpoch, draft5, hMidNextLs]
  have hs5Atts : s5.activeAttempts = [attG] := by simp [s5, hStep5, commitEntry_activeAttempts, draft5]
  have hs5Effs : s5.effects = [] := by simp [s5, hStep5, commitEntry_effects, draft5, hMidEffs]
  have hs5Slots : s5.slots = st.slots := by simp [s5, hStep5, commitEntry_slots, draft5, hMidSlots]
  have hs5Spent : s5.spentApprovals = st.spentApprovals := by simp [s5, hStep5, commitEntry_spentApprovals, draft5, hMidSpent]
  have hs5Stats : s5.toolClusterStats = st.toolClusterStats := by simp [s5, hStep5, commitEntry_toolClusterStats, draft5, hMidStats]
  have hs5Clusters : s5.clusters = st.clusters := by simp [s5, hStep5, commitEntry_clusters, draft5, hMidClusters]
  have hs5Pol : s5.policy = st.policy := by simp [s5, hStep5, commitEntry_policy, draft5, hMidPol]
  have hs5Bdg : s5.budgets = { st.budgets with attempts := n + 1 } := by simp [s5, hStep5, commitEntry_budgets, draft5, hMidBdg]
  have hOps5 : ∀ rec ∈ s5.recentOps, rec.opId.length < 6 * n + 6 := by
    intro rec hrec
    simp only [s5, hStep5, commitEntry_recentOps, Bool.false_eq_true, ↓reduceIte, appendRecentOp] at hrec
    have hm := mem_takeLastN RECENT_OPS_LIMIT _ rec hrec
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with hold | heq
    · have := hMidOps rec hold; omega
    · rw [heq]; change (tagStr (6 * n + 4)).length < 6 * n + 6; rw [tagStr_length]; omega
  -- Step 6: FinalizeBatch
  have hluF : lookupOp s5 (envF n (some t)) cycleOracle = none := by
    unfold lookupOp envF cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; exact hOps5 r hr)
  have hClusNone : s5.clusters.find? (fun c => c.toolId == "sdk" && c.clusterId == t) = none := by
    rw [hs5Clusters]
    exact findCluster_none_of_len _ _ (fun cl hcl => by rw [tagStr_length]; exact h.clustersFresh cl hcl)
  have hSlotNone : lookupSlot st.slots (mkSlotKey "s1" "style" t "f") = none := h.slotsFresh n (Nat.le_refl n)
  let newSlot : StateSlotValue := { objectId := t, classId := "style", field := "f", rev := 1, value := "1", owner := .Agent "e1" "t1" t, batchId := some t, parentObjectId := none }
  let draft6 : KernelState :=
    {
      s5 with
      slots := upsertSlot st.slots (mkSlotKey "s1" "style" t "f") newSlot
      spentApprovals := appendSpentApproval st.spentApprovals t
      leases := []
      activeAttempts := []
      recentArchivedAttempts := takeLastN RECENT_ARCHIVED_ATTEMPTS_LIMIT (s5.recentArchivedAttempts ++ [{ attG with status := .FINALIZED, approval := none }])
      batches := (pruneRetainedHistory (s5.batches ++ [{ batchId := t, attemptId := t, taskId := "t1", committedAtMs := 0, committedAtSeq := s5.serverSeq + 1, scopeId := "s1", reversibility := .REVERSIBLE, ops := [op], effectIds := [], undone := false }]) [] 0 DEFAULT_POLICY.undoWindowTtlMs).1
      effects := (pruneRetainedHistory (s5.batches ++ [{ batchId := t, attemptId := t, taskId := "t1", committedAtMs := 0, committedAtSeq := s5.serverSeq + 1, scopeId := "s1", reversibility := .REVERSIBLE, ops := [op], effectIds := [], undone := false }]) [] 0 DEFAULT_POLICY.undoWindowTtlMs).2
      clusters := takeLastN RECENT_CLUSTERS_LIMIT (st.clusters ++ [{ toolId := "sdk", clusterId := t, outcome := .CLEAN, firstSeq := s5.serverSeq + 1 }])
      toolClusterStats := upsertToolStats st.toolClusterStats "sdk" { cleanCount := n + 1, violationCount := 0 }
      budgets := { attempts := n + 1, cpuMs := 0, costMicroUnits := 0, failStreak := 0, conflictStreak := 0 }
    }
  have hStep6 : step s5 (envF n (some t)) cycleOracle =
      commitEntry s5 draft6 (envF n (some t)) "ph" true { code := .ALLOW, reason := "BATCH_FINALIZED" } [] "s1" "style" (some "dh") "snap" cycleOracle := by
    unfold step
    rw [hvF]; dsimp only; rw [hluF]
    simp only [draft6, hs5Now, maxInt, ↓reduceIte, hNotLt0,
      hs5Status, show (TaskStatus.ACTIVE == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false by rfl,
      Bool.false_and, Bool.false_eq_true, Bool.true_eq_false, envF, envG, Nat.not_lt_zero,
      hs5Atts, attG, bind, op, snap, List.find?, beq_self_eq_true, bne,
      hasOutOfLeaseClass, hs5Epoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hs5Pins,
      activePinsAt, evaluatePinsForOps, evalPinsOpsLoop, evalPinsForSingleOp,
      hs5Pol, h.policyEq, pAuto, DEFAULT_POLICY,
      hs5Stats, h.statsOk, computeToolAutonomy, lookupToolStats,
      checkApprovalValidity, hNotSpent, mkAppr,
      effectKeyProblem, hasDuplicateEffectKey, firstUsedEffectKey, checkOpsBaseConsistency, checkOpsBaseConsistencyAux, List.contains, List.elem, List.contains_nil, List.elem_nil,
      Option.isSome, Option.isNone, Option.getD,
      hs5Slots, hSlotNone,
      hs5Spent, hs5Leases, activeLeasesAt,
      archiveAttempt,
      recordClusterOutcome, hs5Clusters, hClusNone,
      hs5Effs, hs5Pause, hs5Bdg,
      show ((0 : Int) ≥ 0) by omega, show ¬((0 : Nat) > 0) by omega,
      show ¬((1000 : Int) < 0) by omega, show ¬((30000 : Int) < 0) by omega,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFIED) = true by rfl,
      show ("style" == "style") = true by rfl,
      show ("style" == "*") = false by rfl,
      show ("sh" == "sh") = true by rfl,
      show ("dh" == "dh") = true by rfl,
      show ("snap" == "snap") = true by rfl,
      show ("e1" == "e1") = true by rfl,
      show (0 == 0) = true by rfl,
      show (PinBlockKind.none == PinBlockKind.hard) = false by rfl,
      show (PinBlockKind.none == PinBlockKind.temp) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.IRREVERSIBLE) = false by rfl,
      Bool.true_and, Bool.and_false]
    simp only [cycleOracle]
    have hSpentC : (st.spentApprovals.contains t) = false := by rw [← hMidSpent]; exact hNotSpent
    have hNotMemSpent : t ∉ st.spentApprovals := by
      intro hm; have h1 := List.contains_iff_mem.mpr hm; rw [hSpentC] at h1; cases h1
    have hBaseOk : checkOpsBaseConsistencyAux s5 "s1" [] [op] = true := by
      simp only [checkOpsBaseConsistencyAux, hs5Slots, hSlotNone, op, List.contains_nil,
        Bool.false_eq_true, ↓reduceIte, bne, beq_self_eq_true, Bool.not_true]
    have hClusNone' : st.clusters.find? (fun c => c.toolId == "sdk" && c.clusterId == tagStr n) = none := by
      rw [← hs5Clusters]; exact hClusNone
    simp [hBaseOk, hasDuplicateEffectKey, firstUsedEffectKey, applyFinalizeOps, recordClusterOutcome, hClusNone', h.statsOk, h.cpuOk, h.costOk,
      hSlotNone, hSpentC, hNotMemSpent, newSlot, op, snap, bind, t, ls,
      evalPinsOpsLoop, evalPinsForSingleOp,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFIED) = true by rfl,
      show (PinBlockKind.none == PinBlockKind.hard) = false by rfl,
      show (PinBlockKind.none == PinBlockKind.temp) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.IRREVERSIBLE) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.COMPENSABLE) = false by rfl,
      Bool.false_eq_true, Bool.not_true, Bool.not_false]
  let s6 := (step s5 (envF n (some t)) cycleOracle).state
  have hRunLast : (runSteps mid [envG n false, envF n (some (tagStr n))] cycleOracle).1 = s6 := rfl
  rw [hRunLast]
  have hEffNil2 : (pruneRetainedHistory (s5.batches ++ [{ batchId := t, attemptId := t, taskId := "t1", committedAtMs := 0, committedAtSeq := s5.serverSeq + 1, scopeId := "s1", reversibility := .REVERSIBLE, ops := [op], effectIds := [], undone := false }]) [] 0 DEFAULT_POLICY.undoWindowTtlMs).2 = [] := by
    unfold pruneRetainedHistory; simp
  refine
    {
      statusOk := by simp [s6, hStep6, commitEntry_taskStatus, draft6, hs5Status]
      epochOk := by simp [s6, hStep6, commitEntry_scopeEpochs, draft6, hs5Epoch]
      lastNowOk := by rw [show s6 = (step s5 (envF n (some t)) cycleOracle).state from rfl, hStep6, commitEntry_lastNowMs]; simp [draft6, envF, hs5Now, maxInt]
      pauseOk := by simp [s6, hStep6, commitEntry_pauseReason, draft6, hs5Pause]
      haltOk := by simp [s6, hStep6, commitEntry_haltReason, draft6, hs5Halt]
      pinsOk := by simp [s6, hStep6, commitEntry_pins, draft6, hs5Pins]
      leasesOk := by simp [s6, hStep6, commitEntry_leases, draft6]
      nextLeaseOk := by simp [s6, hStep6, commitEntry_nextLeaseEpoch, draft6, hs5NextLs]
      attemptsListOk := by simp [s6, hStep6, commitEntry_activeAttempts, draft6]
      effectsOk := by simp [s6, hStep6, commitEntry_effects, draft6, hEffNil2]
      attemptsBudgetOk := by simp [s6, hStep6, commitEntry_budgets, draft6]
      cpuOk := by simp [s6, hStep6, commitEntry_budgets, draft6]
      costOk := by simp [s6, hStep6, commitEntry_budgets, draft6]
      statsOk := by
        simp only [s6, hStep6, commitEntry_toolClusterStats, draft6]
        exact lookupToolStats_upsertToolStats_eq _ "sdk" _
      slotsFresh := by
        intro m hm
        simp only [s6, hStep6, commitEntry_slots, draft6]
        have hne : mkSlotKey "s1" "style" (tagStr m) "f" ≠ mkSlotKey "s1" "style" t "f" := by
          intro heq
          simp [mkSlotKey] at heq
          have hlen := congrArg String.length heq
          rw [tagStr_length, tagStr_length] at hlen
          omega
        rw [lookupSlot_upsertSlot_ne _ _ _ _ hne]
        exact h.slotsFresh m (by omega)
      opsFresh := by
        intro rec hrec
        simp only [s6, hStep6, commitEntry_recentOps, Bool.false_eq_true, ↓reduceIte, appendRecentOp] at hrec
        have hm := mem_takeLastN RECENT_OPS_LIMIT _ rec hrec
        simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
        rcases hm with hold | heq
        · have := hOps5 rec hold; omega
        · rw [heq]; change (tagStr (6 * n + 5)).length < 6 * (n + 1) + 1; rw [tagStr_length]; omega
      spentFresh := by
        intro aid haid
        simp only [s6, hStep6, commitEntry_spentApprovals, draft6, appendSpentApproval] at haid
        have hm := mem_takeLastN RECENT_SPENT_APPROVALS_LIMIT _ aid haid
        simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
        rcases hm with hold | heq
        · have := h.spentFresh aid hold; omega
        · rw [heq]; change (tagStr n).length < (n + 1) + 1; rw [tagStr_length]; omega
      clustersFresh := by
        intro cl hcl
        simp only [s6, hStep6, commitEntry_clusters, draft6] at hcl
        have hm := mem_takeLastN RECENT_CLUSTERS_LIMIT _ cl hcl
        simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
        rcases hm with hold | heq
        · have := h.clustersFresh cl hold; omega
        · rw [heq]; change (tagStr n).length < (n + 1) + 1; rw [tagStr_length]; omega
      policyEq := by simp [s6, hStep6, commitEntry_policy, draft6, hs5Pol, h.policyEq]
    }

private theorem init_inv (signAppr : Bool) :
    CycleInv (createInitialState (pAuto signAppr) cycleOracle) 0 signAppr :=
  {
    statusOk := rfl, epochOk := rfl, lastNowOk := rfl, pauseOk := rfl, haltOk := rfl
    pinsOk := rfl, leasesOk := rfl, nextLeaseOk := rfl, attemptsListOk := rfl, effectsOk := rfl
    attemptsBudgetOk := rfl, cpuOk := rfl, costOk := rfl, statsOk := rfl
    slotsFresh := fun _ _ => rfl
    opsFresh := fun _ h => by cases h
    spentFresh := fun _ h => by cases h
    clustersFresh := fun _ h => by cases h
    policyEq := rfl
  }

private theorem genCycles_inv (n : Nat) (hn : n ≤ 299) :
    CycleInv (runSteps (createInitialState (pAuto false) cycleOracle) (genCycles n) cycleOracle).1 n false := by
  induction n with
  | zero => exact init_inv false
  | succ m ih =>
      unfold genCycles
      rw [runSteps_append]
      exact oneCycle_preserves _ m (by omega) (ih (by omega))

private theorem v01_part1_aux
    (s299 mid : KernelState)
    (hs299 : s299 = (runSteps (createInitialState (pAuto false) cycleOracle) (genCycles 299) cycleOracle).1)
    (hmid : mid = (runSteps s299 [envL 299, envO 299, envS 299, envW 299] cycleOracle).1) :
    mid.taskStatus = .ACTIVE ∧
    (step mid (envF 299 none) cycleOracle).decision.code = .ALLOW ∧
    (∃ t ∈ mid.activeAttempts, t.attemptId = tagStr 299 ∧ (computeToolAutonomy mid t.toolId).tier = .AUTO) := by
  have hInv : CycleInv s299 299 false := by rw [hs299]; exact genCycles_inv 299 (Nat.le_refl 299)
  have hPre := preWitness_of_inv s299 299 false (Nat.le_refl 299) hInv
  rw [← hmid] at hPre
  rcases hPre with ⟨hMidStatus, hMidPause, hMidEpoch, hMidNow, hMidHalt, hMidPins, hMidLeases,
    hMidNextLs, hMidAtts, hMidEffs, hMidSlots, hMidSpent, hMidStats, hMidClusters, hMidPol, hMidBdg, hMidOps⟩
  have h299 : ¬(299 < 299) := by omega
  simp only [h299, decide_false, Bool.false_eq_true, ↓reduceIte] at hMidStatus hMidPause hMidAtts
  have htNe : (tagStr 299).isEmpty = false := tagStr_ne_empty 299
  have hOpFNe : (tagStr (6 * 299 + 5)).isEmpty = false := tagStr_ne_empty (6 * 299 + 5)
  have hluF : lookupOp mid (envF 299 none) cycleOracle = none := by
    unfold lookupOp envF cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; have := hMidOps r hr; omega)
  have hAut : computeToolAutonomy mid "sdk" = { toolId := "sdk", cleanClusterCount := 299, violationCount := 0, tier := .AUTO, downgraded := false } := by
    unfold computeToolAutonomy
    rw [hMidStats, hInv.statsOk]
    rfl
  have hvF : validateEnvelopeShape (envF 299 none) = none := by
    simp only [validateEnvelopeShape, envF, nonEmpty, originValid, hOpFNe, htNe,
      Bool.not_false, Bool.not_true, Bool.false_eq_true, Bool.and_true, ↓reduceIte]
    rfl
  have hFinAllow : (step mid (envF 299 none) cycleOracle).decision.code = .ALLOW := by
    unfold step
    have hNotLt : ¬((0 : Int) < 0) := by omega
    have hClusNone : mid.clusters.find? (fun c => c.toolId == "sdk" && c.clusterId == tagStr 299) = none := by
      rw [hMidClusters]
      exact findCluster_none_of_len _ _ (fun cl hcl => by rw [tagStr_length]; exact hInv.clustersFresh cl hcl)
    have hSlotNone : lookupSlot mid.slots (mkSlotKey "s1" "style" (tagStr 299) "f") = none := by
      rw [hMidSlots]; exact hInv.slotsFresh 299 (Nat.le_refl 299)
    have hMidPol' : mid.policy = pAuto false := hMidPol.trans hInv.policyEq
    rw [hvF]; dsimp only; rw [hluF]
    simp only [envF, Nat.not_lt_zero, ↓reduceIte, hMidNow, maxInt, hNotLt,
      hMidStatus, hMidPause, hMidEpoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hMidPol',
      pAuto, DEFAULT_POLICY, hMidAtts, List.find?, beq_self_eq_true,
      hasOutOfLeaseClass, hMidPins, activePinsAt, evaluatePinsForOps, evalPinsOpsLoop, evalPinsForSingleOp,
      hAut, effectKeyProblem, hasDuplicateEffectKey, firstUsedEffectKey, checkOpsBaseConsistency, checkOpsBaseConsistencyAux, bne, hSlotNone,
      hMidLeases, activeLeasesAt, archiveAttempt, hMidSpent, recordClusterOutcome, hClusNone,
      hMidEffs, hMidBdg, List.contains, List.elem, cycleOracle,
      show (TaskStatus.ACTIVE == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false by rfl,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFIED) = true by rfl,
      show ("style" == "style") = true by rfl,
      show ("style" == "*") = false by rfl,
      show ("e1" == "e1") = true by rfl,
      show ("sh" == "sh") = true by rfl,
      show (0 == 0) = true by rfl,
      show (PinBlockKind.none == PinBlockKind.hard) = false by rfl,
      show (PinBlockKind.none == PinBlockKind.temp) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.IRREVERSIBLE) = false by rfl,
      show (AutonomyTier.AUTO == AutonomyTier.SHADOW) = false by rfl,
      show (AutonomyTier.AUTO == AutonomyTier.APPROVAL) = false by rfl,
      show ¬((30000 : Int) < 0) by omega,
      List.contains_nil, List.elem_nil,
      List.any_cons, List.any_nil, List.filter_cons, List.filter_nil, List.map_cons, List.map_nil,
      Option.isSome, Option.getD, Bool.not_true, Bool.not_false, Bool.and_true, Bool.false_and,
      Bool.or_false, Bool.false_or, Bool.false_eq_true]
    rw [commitEntry_decision]
  refine ⟨hMidStatus, hFinAllow, ?_⟩
  rw [hMidAtts]
  exact ⟨_, List.mem_cons_self, rfl, by rw [hAut]⟩

private theorem v01_part2_aux
    (mid : KernelState)
    (hMidEq : mid = (runSteps (createInitialState (pAuto true) cycleOracle) [envL 0, envO 0, envS 0, envW 0] cycleOracle).1) :
    let gRes := step mid (envG 0 true) cycleOracle
    let fin := step gRes.state (envF 0 (some (tagStr 0))) cycleOracle
    gRes.decision.code = .ALLOW ∧
    fin.decision.code = .ALLOW ∧
    (mkAppr 0 true).approvalId ∈ fin.state.spentApprovals := by
  have hInv0 : CycleInv (createInitialState (pAuto true) cycleOracle) 0 true := init_inv true
  have hPre := preWitness_of_inv (createInitialState (pAuto true) cycleOracle) 0 true (by omega) hInv0
  rw [← hMidEq] at hPre
  rcases hPre with ⟨hMidStatus, hMidPause, hMidEpoch, hMidNow, hMidHalt, hMidPins, hMidLeases,
    _, hMidAtts, hMidEffs, hMidSlots, hMidSpent, hMidStats, hMidClusters, hMidPol, hMidBdg, hMidOps⟩
  have h0Lt : (0 : Nat) < 299 := by omega
  simp only [h0Lt, decide_true, ↓reduceIte] at hMidStatus hMidPause hMidAtts
  have hluG : lookupOp mid (envG 0 true) cycleOracle = none := by
    unfold lookupOp envG cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by rw [tagStr_length]; have := hMidOps r hr; omega)
  have hNotSpent : mid.spentApprovals.contains (tagStr 0) = false := by
    rw [hMidSpent]; exact hInv0.spentFresh |> fun hs => not_mem_spent_of_len _ _ (fun x hx => by rw [tagStr_length]; exact hs x hx)
  have hvG : validateEnvelopeShape (envG 0 true) = none := by decide
  have hvF : validateEnvelopeShape (envF 0 (some (tagStr 0))) = none := by decide
  have hNotLt0 : ¬((0 : Int) < 0) := by omega
  let t0 := tagStr 0
  let snap0 : InputSnapshot := { schemaVersion := 1, dataRef := "m", hash := "snap", capturedAtMs := 0, confidence := .exact }
  let op0 : StateOp := { opIndex := 0, objectId := t0, classId := "style", field := "f", expectedBeforeRev := 0, beforeValue := "0", afterValue := "1", reversibility := .REVERSIBLE }
  let bind0 : Binding := { diffHash := "dh", scopeHash := "sh", inputSnapshotHash := "snap" }
  let ls0 : Lease2D := { leaseId := t0, scopeId := "s1", classId := "style", ownerId := "e1", attemptId := t0, leaseEpoch := 1, expiresAtMs := 30000, units := { inferenceSlots := 1, witnessSlots := 1, mutationSlots := 1 } }
  let attG0 : AttemptState :=
    {
      attemptId := t0, taskId := "t1", toolId := "sdk", clusterId := t0, executorId := "e1",
      scopeId := "s1", classId := "style", status := .VERIFIED, openedAtEpoch := 0, openedScopeHash := "sh",
      diffHash := some "dh", binding := some bind0, ops := [op0], snapshot := some snap0,
      needsApproval := true, approvalReason := some "AUTONOMY_APPROVAL_REQUIRED",
      approval := some (mkAppr 0 true), pendingVerify := none,
      stages := [{ verifyId := t0, stage := .L0, verdict := .PASS, cpuMs := 0, nearMissPassed := true, optimization := none }],
      optimizationEnabled := false, lastOptimization := none, isRiskReducing := false
    }
  let draftG : KernelState := { mid with taskStatus := .ACTIVE, pauseReason := none, activeAttempts := [attG0] }
  have hMidPol' : mid.policy = pAuto true := hMidPol.trans hInv0.policyEq
  have hStepG : step mid (envG 0 true) cycleOracle =
      commitEntry mid draftG (envG 0 true) "ph" true { code := .ALLOW, reason := "APPROVAL_GRANTED" } [] "s1" "style" (some "dh") "snap" cycleOracle := by
    unfold step
    rw [hvG]; dsimp only; rw [hluG]
    simp only [hMidNow, maxInt, hNotLt0, ↓reduceIte, hMidStatus, hMidPause, hMidEpoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hMidPol',
      pAuto, DEFAULT_POLICY, envG, mkAppr, hMidAtts, checkApprovalValidity, hNotSpent,
      Origin.isHuman, Origin.actorId, bne,
      isPauseApprovalOrAutonomyReason, isPauseApprovalReason,
      show (TaskStatus.PAUSED == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.PAUSED == TaskStatus.PAUSED) = true by rfl,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFIED) = true by rfl,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFYING) = false by rfl,
      replaceAttempt, List.find?, List.map_cons, List.map_nil, beq_self_eq_true,
      Option.isSome, Option.isNone, Bool.false_eq_true, Bool.true_or, Bool.or_false,
      show (0 : Nat) < 299 by omega]
    simp only [cycleOracle]
    simp [attG0, mkAppr, bind0, snap0, op0, t0, draftG]
  let gRes := step mid (envG 0 true) cycleOracle
  have hGAllow : gRes.decision.code = .ALLOW := by dsimp only [gRes]; rw [hStepG, commitEntry_decision]
  have hgNow : gRes.state.lastNowMs = 0 := by rw [show gRes.state = (step mid (envG 0 true) cycleOracle).state from rfl, hStepG, commitEntry_lastNowMs]; simp [draftG, envG, hMidNow, maxInt]
  have hgStatus : gRes.state.taskStatus = .ACTIVE := by simp [gRes, hStepG, commitEntry_taskStatus, draftG]
  have hgEpoch : gRes.state.scopeEpochs = [] := by simp [gRes, hStepG, commitEntry_scopeEpochs, draftG, hMidEpoch]
  have hgPol : gRes.state.policy = pAuto true := by simp [gRes, hStepG, commitEntry_policy, draftG, hMidPol']
  have hgAtts : gRes.state.activeAttempts = [attG0] := by simp [gRes, hStepG, commitEntry_activeAttempts, draftG]
  have hgPins : gRes.state.pins = [] := by simp [gRes, hStepG, commitEntry_pins, draftG, hMidPins]
  have hgStats : gRes.state.toolClusterStats = [] := by simp [gRes, hStepG, commitEntry_toolClusterStats, draftG, hMidStats, createInitialState]
  have hgSlots : gRes.state.slots = [] := by simp [gRes, hStepG, commitEntry_slots, draftG, hMidSlots, createInitialState]
  have hgSpent : gRes.state.spentApprovals = [] := by simp [gRes, hStepG, commitEntry_spentApprovals, draftG, hMidSpent, createInitialState]
  have hgLeases : gRes.state.leases = [ls0] := by simp [gRes, hStepG, commitEntry_leases, draftG, hMidLeases, ls0, t0]
  have hgClusters : gRes.state.clusters = [] := by simp [gRes, hStepG, commitEntry_clusters, draftG, hMidClusters, createInitialState]
  have hgEffs : gRes.state.effects = [] := by simp [gRes, hStepG, commitEntry_effects, draftG, hMidEffs]
  have hgBdg : gRes.state.budgets = { attempts := 1, failStreak := 0, conflictStreak := 0, cpuMs := 0, costMicroUnits := 0 } := by
    simp [gRes, hStepG, commitEntry_budgets, draftG, hMidBdg, createInitialState]
  have hOpsG : ∀ rec ∈ gRes.state.recentOps, rec.opId.length < 6 := by
    intro rec hrec
    simp only [gRes, hStepG, commitEntry_recentOps, Bool.false_eq_true, ↓reduceIte, appendRecentOp] at hrec
    have hm := mem_takeLastN RECENT_OPS_LIMIT _ rec hrec
    simp only [List.mem_append, List.mem_cons, List.not_mem_nil, or_false] at hm
    rcases hm with hold | heq
    · have := hMidOps rec hold; omega
    · rw [heq]; change (tagStr 4).length < 6; rw [tagStr_length]; omega
  have hluF : lookupOp gRes.state (envF 0 (some t0)) cycleOracle = none := by
    unfold lookupOp envF cycleOracle; dsimp only
    exact findOpInList_none_of_len _ _ (fun r hr => by change r.opId.length < (tagStr 5).length; rw [tagStr_length]; exact hOpsG r hr)
  let newSlot0 : StateSlotValue := { objectId := t0, classId := "style", field := "f", rev := 1, value := "1", owner := .Agent "e1" "t1" t0, batchId := some t0, parentObjectId := none }
  let draftF : KernelState :=
    {
      gRes.state with
      slots := upsertSlot [] (mkSlotKey "s1" "style" t0 "f") newSlot0
      spentApprovals := appendSpentApproval [] t0
      leases := []
      activeAttempts := []
      recentArchivedAttempts := takeLastN RECENT_ARCHIVED_ATTEMPTS_LIMIT (gRes.state.recentArchivedAttempts ++ [{ attG0 with status := .FINALIZED, approval := none }])
      batches := (pruneRetainedHistory (gRes.state.batches ++ [{ batchId := t0, attemptId := t0, taskId := "t1", committedAtMs := 0, committedAtSeq := gRes.state.serverSeq + 1, scopeId := "s1", reversibility := .REVERSIBLE, ops := [op0], effectIds := [], undone := false }]) [] 0 DEFAULT_POLICY.undoWindowTtlMs).1
      effects := (pruneRetainedHistory (gRes.state.batches ++ [{ batchId := t0, attemptId := t0, taskId := "t1", committedAtMs := 0, committedAtSeq := gRes.state.serverSeq + 1, scopeId := "s1", reversibility := .REVERSIBLE, ops := [op0], effectIds := [], undone := false }]) [] 0 DEFAULT_POLICY.undoWindowTtlMs).2
      clusters := takeLastN RECENT_CLUSTERS_LIMIT ([] ++ [{ toolId := "sdk", clusterId := t0, outcome := .CLEAN, firstSeq := gRes.state.serverSeq + 1 }])
      toolClusterStats := upsertToolStats [] "sdk" { cleanCount := 1, violationCount := 0 }
      budgets := { attempts := 1, cpuMs := 0, costMicroUnits := 0, failStreak := 0, conflictStreak := 0 }
    }
  have hStepF : step gRes.state (envF 0 (some t0)) cycleOracle =
      commitEntry gRes.state draftF (envF 0 (some t0)) "ph" true { code := .ALLOW, reason := "BATCH_FINALIZED" } [] "s1" "style" (some "dh") "snap" cycleOracle := by
    unfold step
    rw [hvF]; dsimp only; rw [hluF]
    simp only [draftF, hgNow, maxInt, ↓reduceIte, hNotLt0,
      hgStatus, show (TaskStatus.ACTIVE == TaskStatus.HALTED) = false by rfl,
      show (TaskStatus.ACTIVE == TaskStatus.PAUSED) = false by rfl,
      Bool.false_and, Bool.false_eq_true, Bool.true_eq_false, envF, envG, Nat.not_lt_zero,
      hgAtts, attG0, bind0, op0, snap0, List.find?, beq_self_eq_true, bne,
      hasOutOfLeaseClass, hgEpoch, scopeEpochOf, lookupScopeEpoch, Nat.add_zero, show ("s1" == "*") = false by decide, hgPins,
      activePinsAt, evaluatePinsForOps, evalPinsOpsLoop, evalPinsForSingleOp,
      hgPol, pAuto, DEFAULT_POLICY,
      hgStats, computeToolAutonomy, lookupToolStats,
      checkApprovalValidity, hgSpent, mkAppr,
      effectKeyProblem, hasDuplicateEffectKey, firstUsedEffectKey, checkOpsBaseConsistency, checkOpsBaseConsistencyAux, List.contains, List.elem, List.contains_nil, List.elem_nil,
      Option.isSome, Option.isNone, Option.getD,
      hgSlots, lookupSlot,
      hgLeases, activeLeasesAt,
      archiveAttempt,
      recordClusterOutcome, hgClusters,
      hgEffs, hgBdg,
      show ((0 : Int) ≥ 0) by omega, show ¬((0 : Nat) > 0) by omega,
      show ¬((1000 : Int) < 0) by omega, show ¬((30000 : Int) < 0) by omega,
      show ¬((0 : Nat) ≥ 299) by omega, show ¬((0 : Nat) ≥ 59) by omega,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFIED) = true by rfl,
      show ("style" == "style") = true by rfl,
      show ("style" == "*") = false by rfl,
      show ("sh" == "sh") = true by rfl,
      show ("dh" == "dh") = true by rfl,
      show ("snap" == "snap") = true by rfl,
      show ("e1" == "e1") = true by rfl,
      show ("s1" == "s1") = true by rfl,
      show ("pawel" == "pawel") = true by rfl,
      show (0 == 0) = true by rfl,
      show (PinBlockKind.none == PinBlockKind.hard) = false by rfl,
      show (PinBlockKind.none == PinBlockKind.temp) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.IRREVERSIBLE) = false by rfl,
      show (AutonomyTier.SHADOW == AutonomyTier.SHADOW) = true by rfl,
      Bool.true_or, Bool.or_true, Bool.and_false, Bool.not_true, Bool.not_false]
    simp only [cycleOracle]
    have hBaseOk0 : checkOpsBaseConsistencyAux gRes.state "s1" [] [op0] = true := by
      simp only [checkOpsBaseConsistencyAux, hgSlots, lookupSlot, op0, List.contains_nil,
        Bool.false_eq_true, ↓reduceIte, bne, beq_self_eq_true, Bool.not_true]
    simp [hBaseOk0, hasDuplicateEffectKey, firstUsedEffectKey, applyFinalizeOps, checkOpsBaseConsistency, hgSlots, lookupSlot,
      newSlot0, op0, snap0, bind0, t0, ls0, evalPinsOpsLoop, evalPinsForSingleOp,
      show (AttemptStatus.VERIFIED == AttemptStatus.VERIFIED) = true by rfl,
      show (PinBlockKind.none == PinBlockKind.hard) = false by rfl,
      show (PinBlockKind.none == PinBlockKind.temp) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.IRREVERSIBLE) = false by rfl,
      show (Reversibility.REVERSIBLE == Reversibility.COMPENSABLE) = false by rfl,
      Bool.false_eq_true, Bool.not_true, Bool.not_false]
  refine ⟨hGAllow, ?_, ?_⟩
  · rw [hStepF, commitEntry_decision]
  · rw [hStepF, commitEntry_spentApprovals]
    simp only [draftF, appendSpentApproval, mkAppr, t0]
    exact mem_takeLastN_append_last RECENT_SPENT_APPROVALS_LIMIT (by decide) [] (tagStr 0)

theorem V01 : V01_stmt := by
  constructor
  · let envs := genCycles 299 ++ [envL 299, envO 299, envS 299, envW 299]
    refine ⟨cycleOracle, pAuto false, envs, envF 299 none, tagStr 299, rfl, rfl, ?_⟩
    have hSplit : (runSteps (createInitialState (pAuto false) cycleOracle) envs cycleOracle).1 =
        (runSteps (runSteps (createInitialState (pAuto false) cycleOracle) (genCycles 299) cycleOracle).1
          [envL 299, envO 299, envS 299, envW 299] cycleOracle).1 := runSteps_append _ _ _ _
    rw [hSplit]
    exact v01_part1_aux _ _ rfl rfl
  · let envs2 := [envL 0, envO 0, envS 0, envW 0]
    refine ⟨cycleOracle, pAuto true, envs2, envG 0 true, envF 0 (some (tagStr 0)), mkAppr 0 true, tagStr 0,
      rfl, rfl, rfl, rfl, rfl, ?_⟩
    exact v01_part2_aux _ rfl

theorem V02 : V02_stmt := by
  let eff : EffectRecord :=
    {
      effectId := "eff-1", batchId := "b-1", attemptId := "b-1", scopeId := "s1", classId := "c1",
      effectKey := "k1", recipientId := "bank", supportsCas := true, actionPayload := "{}",
      inversePayload := none, binding := { diffHash := "d", scopeHash := "s", inputSnapshotHash := "i" },
      approvalId := none, approvalExpiresAtMs := none, status := .INTENT, reconcileCount := 0,
      orderIndex := 0, compensating := false, originalEffectId := none
    }
  let s0 : KernelState := { createInitialState DEFAULT_POLICY dummyOracle with effects := [eff] }
  let sysAuth : AuthContext := { origin := .System "outbox", roles := ["sys"], authMethod := "int" }
  let envRec : EventEnvelope :=
    { opId := "rec-1", nowMs := 1, auth := sysAuth, event := .EffectTransition "eff-1" .UNKNOWN true (some "boot") }
  let envApp : EventEnvelope :=
    { opId := "app-1", nowMs := 2, auth := sysAuth, event := .EffectTransition "eff-1" .APPLIED false none }
  refine ⟨dummyOracle, s0, envRec, envApp, "eff-1", ⟨eff, List.mem_cons_self, rfl, rfl⟩, rfl, rfl, ?_⟩
  have h1 : (step s0 envRec dummyOracle).decision.code = .ALLOW := rfl
  have h2 : (step s0 envRec dummyOracle).intents = [.Reconcile "eff-1" "bank" 1] := rfl
  have h3 : (step (step s0 envRec dummyOracle).state envApp dummyOracle).decision.code = .ALLOW := rfl
  have h4 : (step (step s0 envRec dummyOracle).state envApp dummyOracle).state.effects =
      [{ eff with status := .APPLIED, reconcileCount := 1 }] := rfl
  refine ⟨h1, ?_, ?_, h3, ?_⟩
  · rw [h2]; exact ⟨.Reconcile "eff-1" "bank" 1, List.mem_cons_self, rfl⟩
  · intro i hi; rw [h2] at hi; simp only [List.mem_cons, List.not_mem_nil, or_false] at hi; rw [hi]; rfl
  · rw [h4]; exact ⟨{ eff with status := .APPLIED, reconcileCount := 1 }, List.mem_cons_self, rfl, rfl⟩

theorem V03 : V03_stmt := by
  let humOrig : Origin := .Human "pawel"
  let agOrig : Origin := .Agent "e1" "t1" "b-1"
  let op1 : StateOp :=
    { opIndex := 0, objectId := "doc", classId := "c1", field := "f1", expectedBeforeRev := 0, beforeValue := "\"a\"", afterValue := "\"b\"", reversibility := .REVERSIBLE }
  let op2 : StateOp :=
    { opIndex := 1, objectId := "doc", classId := "c1", field := "f2", expectedBeforeRev := 0, beforeValue := "\"x\"", afterValue := "\"y\"", reversibility := .REVERSIBLE }
  let batch : CommittedBatchRecord :=
    { batchId := "b-1", attemptId := "b-1", taskId := "t1", committedAtMs := 10, committedAtSeq := 1, scopeId := "s1", reversibility := .REVERSIBLE, ops := [op1, op2], effectIds := [], undone := false }
  let sl1 : (SlotKey × StateSlotValue) :=
    (mkSlotKey "s1" "c1" "doc" "f1", { objectId := "doc", classId := "c1", field := "f1", rev := 1, value := "\"b\"", owner := agOrig, batchId := some "b-1" })
  let sl2 : (SlotKey × StateSlotValue) :=
    (mkSlotKey "s1" "c1" "doc" "f2", { objectId := "doc", classId := "c1", field := "f2", rev := 2, value := "\"z\"", owner := humOrig, batchId := none })
  let s0 : KernelState := { createInitialState DEFAULT_POLICY dummyOracle with slots := [sl1, sl2], batches := [batch] }
  let hAuth : AuthContext := { origin := humOrig, roles := ["op"], authMethod := "ses" }
  let envUndo : EventEnvelope := { opId := "u-1", nowMs := 20, auth := hAuth, event := .OriginUndo "b-1" "s1" "undo" .COMPENSATE_ONLY_IF_ALL_REVERTED }
  refine ⟨dummyOracle, s0, envUndo, "b-1", "s1", "f1", "f2", by decide, rfl, rfl, ?_⟩
  have hur : (step s0 envUndo dummyOracle).undoReport = some
      {
        batchId := "b-1"
        appliedFields := [{ objectId := "doc", field := "f1" }]
        skippedConflicts := [{ objectId := "doc", field := "f2", reason := .HUMAN_OVERWRITE, detail := "Overwritten by Human:pawel" }]
        compensationMode := .NONE
      } := rfl
  exact ⟨_, hur, ⟨{ objectId := "doc", field := "f1" }, List.mem_cons_self, rfl⟩,
    ⟨{ objectId := "doc", field := "f2", reason := .HUMAN_OVERWRITE, detail := "Overwritten by Human:pawel" }, List.mem_cons_self, rfl, rfl⟩⟩

theorem V04 : V04_stmt := by
  let s0 := createInitialState DEFAULT_POLICY dummyOracle
  let hAuth : AuthContext := { origin := .Human "pawel", roles := ["op"], authMethod := "ses" }
  let eHalt : EventEnvelope := { opId := "h-1", nowMs := 10, auth := hAuth, event := .HumanHalt "s1" "stop" }
  let eReset : EventEnvelope := { opId := "r-1", nowMs := 20, auth := hAuth, event := .HumanReset "s1" "go" }
  exact ⟨dummyOracle, s0, eHalt, eReset, rfl, rfl, rfl⟩

end CertalKernel
