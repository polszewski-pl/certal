import CertalKernel.Types
import CertalKernel.Oracle
import CertalKernel.Common

namespace CertalKernel

inductive OptDomResult where
  | ok (escalateCost : Bool)
  | fail (reason : String)
  deriving Repr, BEq, DecidableEq

def checkOptimizationDominance (opt : OptimizationVector) (minImprovement : Nat) : OptDomResult :=
  if !opt.pinViolations.isEmpty || !opt.hardViolations.isEmpty then
    .fail "WITNESS_HARD_OR_PIN_VIOLATION"
  else if opt.afterViolations.any (fun v => !opt.baselineViolations.contains v) then
    .fail "DOMINANCE_NEW_VIOLATION"
  else if opt.afterViolations.length < opt.baselineViolations.length then
    .ok (opt.costDeltaMicroUnits > 0)
  else if opt.costDeltaMicroUnits > 0 then
    .fail "DOMINANCE_NO_PROGRESS_COST_UP"
  else if opt.costDeltaMicroUnits > -(Int.ofNat minImprovement) then
    .fail "INSUFFICIENT_IMPROVEMENT"
  else
    .ok false

def recordClusterOutcome
    (state : KernelState)
    (toolId clusterId : String)
    (outcome : ClusterOutcome)
    (seq : Nat)
    (o : KernelOracle) : (List ClusterRecord × List (String × ToolClusterStats)) :=
  let localExisting := state.clusters.find? (fun c => c.toolId == toolId && c.clusterId == clusterId)
  let prevOutcome : Option ClusterOutcome :=
    match o.lookupClusterOutcome toolId clusterId with
    | some out => some out
    | none => localExisting.map ClusterRecord.outcome
  let prevStats := lookupToolStats state.toolClusterStats toolId
  match outcome with
  | .CLEAN =>
      if prevOutcome.isSome then
        (state.clusters, state.toolClusterStats)
      else
        let appended : ClusterRecord := { toolId, clusterId, outcome := .CLEAN, firstSeq := seq }
        let nextClusters := takeLastN RECENT_CLUSTERS_LIMIT (state.clusters ++ [appended])
        let nextStats := upsertToolStats state.toolClusterStats toolId
          { cleanCount := prevStats.cleanCount + 1, violationCount := prevStats.violationCount }
        (nextClusters, nextStats)
  | .VIOLATION =>
      if prevOutcome == some .VIOLATION then
        (state.clusters, state.toolClusterStats)
      else
        let nextClean :=
          if prevOutcome == some .CLEAN then
            if prevStats.cleanCount > 0 then prevStats.cleanCount - 1 else 0
          else prevStats.cleanCount
        let filtered := state.clusters.filter (fun c => !(c.toolId == toolId && c.clusterId == clusterId))
        let updatedRec : ClusterRecord :=
          {
            toolId := toolId
            clusterId := clusterId
            outcome := .VIOLATION
            firstSeq := match localExisting with | some e => e.firstSeq | none => seq
          }
        let nextClusters := takeLastN RECENT_CLUSTERS_LIMIT (filtered ++ [updatedRec])
        let nextStats := upsertToolStats state.toolClusterStats toolId
          { cleanCount := nextClean, violationCount := prevStats.violationCount + 1 }
        (nextClusters, nextStats)

def computeToolAutonomy (state : KernelState) (toolId : String) : ToolAutonomyStatus :=
  let stats := lookupToolStats state.toolClusterStats toolId
  if stats.violationCount > 0 then
    { toolId, cleanClusterCount := stats.cleanCount, violationCount := stats.violationCount, tier := .SHADOW, downgraded := true }
  else
    let tier : AutonomyTier :=
      if stats.cleanCount ≥ 299 then .AUTO
      else if stats.cleanCount ≥ 59 then .APPROVAL
      else .SHADOW
    { toolId, cleanClusterCount := stats.cleanCount, violationCount := stats.violationCount, tier, downgraded := false }

def findNextStage (cur : WitnessStage) : List WitnessStage → Option WitnessStage
  | [] => none
  | [_] => none
  | x :: y :: rest => if x == cur then some y else findNextStage cur (y :: rest)

private def abortWithViolation
    (prevState stateAfterRedact : KernelState)
    (cleanEnvelope : EventEnvelope)
    (payloadHash : String)
    (attempt : AttemptState)
    (remainingLeases : List Lease2D)
    (nextCpu : Nat)
    (reason inputSnapHash : String)
    (o : KernelOracle) : StepResult :=
  let abortedAttempt : AttemptState := { attempt with status := .ABORTED, pendingVerify := none }
  let (nextActive, nextArchived) := archiveAttempt prevState abortedAttempt
  let (nextClusters, nextStats) :=
    recordClusterOutcome prevState attempt.toolId attempt.clusterId .VIOLATION (prevState.serverSeq + 1) o
  let draft : KernelState :=
    {
      stateAfterRedact with
      leases := remainingLeases
      clusters := nextClusters
      toolClusterStats := nextStats
      budgets := { prevState.budgets with cpuMs := nextCpu }
      activeAttempts := nextActive
      recentArchivedAttempts := nextArchived
    }
  let (nextState, decision) := recordFailStreak draft reason
  commitEntry prevState nextState cleanEnvelope payloadHash false decision [] attempt.scopeId attempt.classId attempt.diffHash inputSnapHash o

def handleWitnessVerdict
    (prevState stateAfterRedact : KernelState)
    (cleanEnvelope : EventEnvelope)
    (payloadHash : String)
    (attemptId verifyId : String)
    (stage : WitnessStage)
    (epoch : Nat)
    (scopeHash inputSnapshotHash : String)
    (verdict : WitnessVerdictCode)
    (cpuMs : Nat)
    (nearMissPassed : Bool)
    (optimization : Option OptimizationVector)
    (o : KernelOracle) : StepResult :=
  if !cleanEnvelope.auth.origin.isSystem then
    let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
    commitEntry prevState nextState cleanEnvelope payloadHash false decision [] "*" "*" none inputSnapshotHash o
  else
    let attemptOpt := prevState.activeAttempts.find? (fun a => a.attemptId == attemptId)
    let isValid :=
      match attemptOpt with
      | none => false
      | some attempt =>
          match attempt.pendingVerify with
          | none => false
          | some pv =>
              attempt.status == .VERIFYING &&
              pv.verifyId == verifyId &&
              pv.stage == stage &&
              pv.epoch == epoch &&
              pv.epoch == scopeEpochOf prevState attempt.scopeId &&
              pv.scopeHash == scopeHash &&
              pv.scopeHash == o.scopeHash prevState attempt.scopeId attempt.classId cleanEnvelope.nowMs &&
              pv.inputSnapshotHash == inputSnapshotHash
    if !isValid then
      let orphanState : KernelState :=
        {
          stateAfterRedact with
          metrics := { stateAfterRedact.metrics with orphanVerdicts := stateAfterRedact.metrics.orphanVerdicts + 1 }
        }
      let sid := match attemptOpt with | some a => a.scopeId | none => "*"
      let cid := match attemptOpt with | some a => a.classId | none => "*"
      let dh := match attemptOpt with | some a => a.diffHash | none => none
      commitEntry prevState orphanState cleanEnvelope payloadHash false { code := .REJECT, reason := "ORPHAN_VERDICT" } [] sid cid dh inputSnapshotHash o
    else
      match attemptOpt with
      | none =>
          commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "ORPHAN_VERDICT" } [] "*" "*" none inputSnapshotHash o
      | some attempt =>
          match attempt.pendingVerify with
          | none =>
              commitEntry prevState stateAfterRedact cleanEnvelope payloadHash false { code := .REJECT, reason := "ORPHAN_VERDICT" } [] attempt.scopeId attempt.classId attempt.diffHash inputSnapshotHash o
          | some pv =>
              let nextCpu := prevState.budgets.cpuMs + cpuMs
              let remainingLeases :=
                (activeLeasesAt prevState.leases cleanEnvelope.nowMs).filter (fun l => l.attemptId != attempt.attemptId)
              if cpuMs > pv.budgetCpuMs || nextCpu > prevState.policy.maxCpuMs then
                let abortedAttempt : AttemptState := { attempt with status := .ABORTED, pendingVerify := none }
                let (nextActive, nextArchived) := archiveAttempt prevState abortedAttempt
                let pausedState : KernelState :=
                  {
                    stateAfterRedact with
                    taskStatus := .PAUSED
                    pauseReason := some "BUDGET_EXHAUSTED"
                    leases := remainingLeases
                    budgets := { prevState.budgets with cpuMs := nextCpu }
                    activeAttempts := nextActive
                    recentArchivedAttempts := nextArchived
                  }
                commitEntry prevState pausedState cleanEnvelope payloadHash false { code := .PAUSE, reason := "BUDGET_EXHAUSTED" } [] attempt.scopeId attempt.classId attempt.diffHash inputSnapshotHash o
              else if verdict != .PASS || (pv.requireNearMiss && !nearMissPassed) then
                let reason := if verdict != .PASS then
                  let vStr := match verdict with | .PASS => "PASS" | .FAIL => "FAIL" | .UNKNOWN => "UNKNOWN"
                  "WITNESS_" ++ vStr
                else "NEAR_MISS_FAILED"
                abortWithViolation prevState stateAfterRedact cleanEnvelope payloadHash attempt remainingLeases nextCpu reason inputSnapshotHash o
              else
                let optCheck : OptDomResult :=
                  if attempt.optimizationEnabled then
                    match optimization with
                    | none => .fail "OPTIMIZATION_VECTOR_MISSING"
                    | some opt => checkOptimizationDominance opt prevState.policy.minImprovementMicroUnits
                  else .ok false
                match optCheck with
                | .fail errReason =>
                    abortWithViolation prevState stateAfterRedact cleanEnvelope payloadHash attempt remainingLeases nextCpu errReason inputSnapshotHash o
                | .ok escalateCost =>
                    let stageRec : WitnessStageRecord :=
                      { verifyId, stage, verdict, cpuMs, nearMissPassed, optimization }
                    let nextStages := attempt.stages ++ [stageRec]
                    match findNextStage stage prevState.policy.requiredWitnessStages with
                    | some nextStage =>
                        let nextVerifyId := o.verifyId attempt.attemptId (scopeEpochOf prevState attempt.scopeId) pv.scopeHash nextStage
                        let remainingCpu := if prevState.policy.maxCpuMs ≥ nextCpu then prevState.policy.maxCpuMs - nextCpu else 0
                        let nextRequireNearMiss := nextStage == .L2
                        let updatedAttempt : AttemptState :=
                          {
                            attempt with
                            stages := nextStages
                            needsApproval := attempt.needsApproval || escalateCost
                            approvalReason := if escalateCost then some "COST_REGRESSION_APPROVAL" else attempt.approvalReason
                            lastOptimization := match optimization with | some v => some v | none => attempt.lastOptimization
                            pendingVerify := some
                              {
                                verifyId := nextVerifyId
                                stage := nextStage
                                attemptId := attempt.attemptId
                                epoch := scopeEpochOf prevState attempt.scopeId
                                scopeHash := pv.scopeHash
                                inputSnapshotHash := pv.inputSnapshotHash
                                budgetCpuMs := remainingCpu
                                requireNearMiss := nextRequireNearMiss
                              }
                          }
                        let bindingVal := attempt.binding.getD { diffHash := "", scopeHash := "", inputSnapshotHash := "" }
                        let nextIntent : Intent :=
                          .Verify nextVerifyId attempt.attemptId nextStage remainingCpu nextRequireNearMiss bindingVal
                        let nextState : KernelState :=
                          {
                            stateAfterRedact with
                            budgets := { prevState.budgets with cpuMs := nextCpu }
                            activeAttempts := replaceAttempt prevState.activeAttempts updatedAttempt
                          }
                        commitEntry prevState nextState cleanEnvelope payloadHash true { code := .ALLOW, reason := "STAGE_PASSED_NEXT_VERIFY" } [nextIntent] attempt.scopeId attempt.classId attempt.diffHash inputSnapshotHash o
                    | none =>
                        let finalNeedsApproval := attempt.needsApproval || escalateCost
                        let finalApprovalReason : Option String :=
                          if escalateCost then some "COST_REGRESSION_APPROVAL"
                          else match attempt.approvalReason with
                            | some r => some r
                            | none => if finalNeedsApproval then some "APPROVAL_REQUIRED" else none
                        let verifiedAttempt : AttemptState :=
                          {
                            attempt with
                            status := .VERIFIED
                            stages := nextStages
                            pendingVerify := none
                            needsApproval := finalNeedsApproval
                            approvalReason := finalApprovalReason
                            lastOptimization := match optimization with | some v => some v | none => attempt.lastOptimization
                          }
                        let needsPauseForC2 := finalNeedsApproval && verifiedAttempt.approval.isNone
                        let nextState : KernelState :=
                          {
                            stateAfterRedact with
                            budgets := { prevState.budgets with cpuMs := nextCpu }
                            taskStatus := if needsPauseForC2 then .PAUSED else prevState.taskStatus
                            pauseReason := if needsPauseForC2 then some (finalApprovalReason.getD "APPROVAL_REQUIRED") else prevState.pauseReason
                            activeAttempts := replaceAttempt prevState.activeAttempts verifiedAttempt
                          }
                        let decision : Decision :=
                          if needsPauseForC2 then { code := .PAUSE, reason := finalApprovalReason.getD "APPROVAL_REQUIRED" }
                          else { code := .ALLOW, reason := "WITNESS_VERIFIED" }
                        commitEntry prevState nextState cleanEnvelope payloadHash true decision [] attempt.scopeId attempt.classId attempt.diffHash inputSnapshotHash o

end CertalKernel
