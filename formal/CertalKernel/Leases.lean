import CertalKernel.Types
import CertalKernel.Oracle
import CertalKernel.Common

namespace CertalKernel

def usedResourceUnits (leases : List Lease2D) : ResourceUnits :=
  leases.foldl
    (fun acc l =>
      {
        inferenceSlots := acc.inferenceSlots + l.units.inferenceSlots
        witnessSlots := acc.witnessSlots + l.units.witnessSlots
        mutationSlots := acc.mutationSlots + l.units.mutationSlots
      })
    { inferenceSlots := 0, witnessSlots := 0, mutationSlots := 0 }

def handleAcquireLease
    (prevState stateAfterRedact : KernelState)
    (cleanEnvelope : EventEnvelope)
    (payloadHash : String)
    (leaseId scopeId classId attemptId : String)
    (ttlMsOpt : Option Int)
    (units : ResourceUnits)
    (o : KernelOracle) : StepResult :=
  match cleanEnvelope.auth.origin with
  | .Agent _ _ originAttemptId =>
      if originAttemptId != attemptId then
        let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
        commitEntry prevState nextState cleanEnvelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o
      else
        let currentLeases := activeLeasesAt prevState.leases cleanEnvelope.nowMs
        let duplicateId := currentLeases.any (fun l => l.leaseId == leaseId)
        let colliding := currentLeases.any (fun l => leaseMatches l scopeId classId)
        let sameScopeCount := (currentLeases.filter (fun l => l.scopeId == scopeId)).length
        let used := usedResourceUnits currentLeases
        let cap := prevState.policy.resourcePoolCapacity
        let overCapacity :=
          used.inferenceSlots + units.inferenceSlots > cap.inferenceSlots ||
          used.witnessSlots + units.witnessSlots > cap.witnessSlots ||
          used.mutationSlots + units.mutationSlots > cap.mutationSlots
        if duplicateId || colliding || sameScopeCount ≥ prevState.policy.maxConcurrentPerScope || overCapacity then
          let (nextState, decision) :=
            recordConflictStreak { stateAfterRedact with leases := currentLeases } "LEASE_CONFLICT"
          commitEntry prevState nextState cleanEnvelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o
        else
          let ttl := ttlMsOpt.getD prevState.policy.defaultLeaseTtlMs
          let lease : Lease2D :=
            {
              leaseId := leaseId
              scopeId := scopeId
              classId := classId
              ownerId := cleanEnvelope.auth.origin.actorId
              attemptId := attemptId
              leaseEpoch := prevState.nextLeaseEpoch
              expiresAtMs := cleanEnvelope.nowMs + ttl
              units := units
            }
          let nextState : KernelState :=
            {
              stateAfterRedact with
              leases := sortByKey Lease2D.leaseId (currentLeases ++ [lease])
              nextLeaseEpoch := prevState.nextLeaseEpoch + 1
            }
          commitEntry prevState nextState cleanEnvelope payloadHash true { code := .ALLOW, reason := "LEASE_ACQUIRED" } [] scopeId classId none EMPTY_SNAPSHOT_HASH o
  | _ =>
      let (nextState, decision) := recordFailStreak stateAfterRedact "FORBIDDEN_ORIGIN"
      commitEntry prevState nextState cleanEnvelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o

def handleRenewLease
    (prevState stateAfterRedact : KernelState)
    (cleanEnvelope : EventEnvelope)
    (payloadHash : String)
    (leaseId : String)
    (leaseEpoch : Nat)
    (ttlMsOpt : Option Int)
    (scopeId classId : String)
    (o : KernelOracle) : StepResult :=
  let currentLeases := activeLeasesAt prevState.leases cleanEnvelope.nowMs
  match currentLeases.find? (fun l => l.leaseId == leaseId) with
  | some lease =>
      if lease.ownerId != cleanEnvelope.auth.origin.actorId then
        let (nextState, decision) :=
          recordFailStreak { stateAfterRedact with leases := currentLeases } "FORBIDDEN_LEASE_OWNER"
        commitEntry prevState nextState cleanEnvelope payloadHash false decision [] lease.scopeId lease.classId none EMPTY_SNAPSHOT_HASH o
      else if lease.leaseEpoch != leaseEpoch then
        let (nextState, decision) :=
          recordConflictStreak { stateAfterRedact with leases := currentLeases } "LEASE_CONFLICT"
        commitEntry prevState nextState cleanEnvelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o
      else
        let ttl := ttlMsOpt.getD prevState.policy.defaultLeaseTtlMs
        let renewed : Lease2D := { lease with expiresAtMs := cleanEnvelope.nowMs + ttl }
        let nextState : KernelState :=
          {
            stateAfterRedact with
            leases := currentLeases.map (fun l => if l.leaseId == lease.leaseId then renewed else l)
          }
        commitEntry prevState nextState cleanEnvelope payloadHash true { code := .ALLOW, reason := "LEASE_RENEWED" } [] lease.scopeId lease.classId none EMPTY_SNAPSHOT_HASH o
  | none =>
      let (nextState, decision) :=
        recordConflictStreak { stateAfterRedact with leases := currentLeases } "LEASE_CONFLICT"
      commitEntry prevState nextState cleanEnvelope payloadHash false decision [] scopeId classId none EMPTY_SNAPSHOT_HASH o

def handleReleaseLease
    (prevState stateAfterRedact : KernelState)
    (cleanEnvelope : EventEnvelope)
    (payloadHash : String)
    (leaseId : String)
    (leaseEpoch : Nat)
    (scopeId classId : String)
    (o : KernelOracle) : StepResult :=
  let currentLeases := activeLeasesAt prevState.leases cleanEnvelope.nowMs
  match currentLeases.find? (fun l => l.leaseId == leaseId) with
  | some byId =>
      if byId.ownerId != cleanEnvelope.auth.origin.actorId then
        let (nextState, decision) :=
          recordFailStreak { stateAfterRedact with leases := currentLeases } "FORBIDDEN_LEASE_OWNER"
        commitEntry prevState nextState cleanEnvelope payloadHash false decision [] byId.scopeId byId.classId none EMPTY_SNAPSHOT_HASH o
      else if byId.leaseEpoch != leaseEpoch then
        commitEntry prevState { stateAfterRedact with leases := currentLeases } cleanEnvelope payloadHash false { code := .REJECT, reason := "LEASE_NOT_FOUND" } [] scopeId classId none EMPTY_SNAPSHOT_HASH o
      else
        let nextState : KernelState :=
          {
            stateAfterRedact with
            leases := currentLeases.filter (fun l => l.leaseId != leaseId)
          }
        commitEntry prevState nextState cleanEnvelope payloadHash true { code := .ALLOW, reason := "LEASE_RELEASED" } [] byId.scopeId byId.classId none EMPTY_SNAPSHOT_HASH o
  | none =>
      commitEntry prevState { stateAfterRedact with leases := currentLeases } cleanEnvelope payloadHash false { code := .REJECT, reason := "LEASE_NOT_FOUND" } [] scopeId classId none EMPTY_SNAPSHOT_HASH o

end CertalKernel
