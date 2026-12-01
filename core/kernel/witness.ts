import {
  RECENT_CLUSTERS_LIMIT,
  activeLeasesAt,
  archiveAttempt,
  commitEntry,
  computeScopeHash,
  recordFailStreak,
  replaceAttempt,
  scopeEpochOf,
} from './common.ts';
import { hashCanonical } from './jcs.ts';
import type {
  AttemptState,
  AutonomyTier,
  ClusterRecord,
  Decision,
  DeterministicHooks,
  EventEnvelope,
  Intent,
  KernelEvent,
  KernelState,
  OptimizationVector,
  StepResult,
  ToolAutonomyStatus,
  ToolClusterStats,
  WitnessStage,
} from './types.ts';

/**
 * Epoch that the witness echoes in `WitnessVerdict.epoch`: the scope epoch stored in the pending verification.
 * Returns null when the attempt is not waiting for a verdict.
 */
export function pendingVerifyEpoch(state: KernelState, attemptId: string): number | null {
  return state.activeAttempts.find((a) => a.attemptId === attemptId)?.pendingVerify?.epoch ?? null;
}

export function computeVerifyId(
  attemptId: string,
  epoch: number,
  scopeHash: string,
  stage: WitnessStage,
): string {
  return hashCanonical('verify', 1, { attemptId, epoch, scopeHash, stage });
}

export function checkOptimizationDominance(
  opt: OptimizationVector,
  minImprovement: number,
): { ok: true; escalateCost: boolean } | { ok: false; reason: string } {
  if (opt.pinViolations.length > 0 || opt.hardViolations.length > 0) {
    return { ok: false, reason: 'WITNESS_HARD_OR_PIN_VIOLATION' };
  }
  const baseSet = new Set(opt.baselineViolations);
  for (const v of opt.afterViolations) {
    if (!baseSet.has(v)) {
      return { ok: false, reason: 'DOMINANCE_NEW_VIOLATION' };
    }
  }
  if (opt.afterViolations.length < opt.baselineViolations.length) {
    return {
      ok: true,
      escalateCost: opt.costDeltaMicroUnits > 0,
    };
  }
  if (opt.costDeltaMicroUnits > 0) {
    return { ok: false, reason: 'DOMINANCE_NO_PROGRESS_COST_UP' };
  }
  if (opt.costDeltaMicroUnits > -minImprovement) {
    return { ok: false, reason: 'INSUFFICIENT_IMPROVEMENT' };
  }
  return { ok: true, escalateCost: false };
}

/**
 * Records a cluster outcome in the bounded window of recent clusters and in the per-tool counters.
 * When a cluster changes its outcome, the changed record always moves to the end of the returned array.
 */
export function recordClusterOutcome(
  state: KernelState,
  toolId: string,
  clusterId: string,
  outcome: 'CLEAN' | 'VIOLATION',
  seq: number,
  hooks?: DeterministicHooks,
): {
  readonly clusters: readonly ClusterRecord[];
  readonly toolClusterStats: Readonly<Record<string, ToolClusterStats>>;
} {
  const localExisting = state.clusters.find((c) => c.toolId === toolId && c.clusterId === clusterId);
  const prevOutcome =
    hooks?.lookupClusterOutcome?.(toolId, clusterId) ?? localExisting?.outcome ?? null;
  const prevStats = state.toolClusterStats[toolId] ?? { cleanCount: 0, violationCount: 0 };

  if (outcome === 'CLEAN') {
    if (prevOutcome !== null) {
      return { clusters: state.clusters, toolClusterStats: state.toolClusterStats };
    }
    const appended: ClusterRecord = { toolId, clusterId, outcome: 'CLEAN', firstSeq: seq };
    const nextList = [...state.clusters, appended];
    const nextClusters =
      nextList.length > RECENT_CLUSTERS_LIMIT
        ? nextList.slice(nextList.length - RECENT_CLUSTERS_LIMIT)
        : nextList;
    return {
      clusters: nextClusters,
      toolClusterStats: {
        ...state.toolClusterStats,
        [toolId]: {
          cleanCount: prevStats.cleanCount + 1,
          violationCount: prevStats.violationCount,
        },
      },
    };
  }

  if (prevOutcome === 'VIOLATION') {
    return { clusters: state.clusters, toolClusterStats: state.toolClusterStats };
  }

  const nextClean =
    prevOutcome === 'CLEAN' ? Math.max(0, prevStats.cleanCount - 1) : prevStats.cleanCount;
  const filtered = state.clusters.filter(
    (c) => !(c.toolId === toolId && c.clusterId === clusterId),
  );
  const updatedRec: ClusterRecord = {
    toolId,
    clusterId,
    outcome: 'VIOLATION',
    firstSeq: localExisting?.firstSeq ?? seq,
  };
  const nextList = [...filtered, updatedRec];
  const nextClusters =
    nextList.length > RECENT_CLUSTERS_LIMIT
      ? nextList.slice(nextList.length - RECENT_CLUSTERS_LIMIT)
      : nextList;

  return {
    clusters: nextClusters,
    toolClusterStats: {
      ...state.toolClusterStats,
      [toolId]: {
        cleanCount: nextClean,
        violationCount: prevStats.violationCount + 1,
      },
    },
  };
}

/**
 * Marks a cluster as poisoned on a KernelState. Helper for callers outside the kernel.
 */
export function markClusterViolation(
  state: KernelState,
  toolId: string,
  clusterId: string,
  hooks?: DeterministicHooks,
): KernelState {
  const patch = recordClusterOutcome(state, toolId, clusterId, 'VIOLATION', state.serverSeq, hooks);
  return patch.clusters === state.clusters ? state : { ...state, ...patch };
}

/**
 * Computes the autonomy tier of a tool: Shadow -> n=59 Approval -> n=299 Auto
 * z natychmiastowym auto-downgrade do SHADOW przy wykrytym naruszeniu.
 */
export function computeToolAutonomy(state: KernelState, toolId: string): ToolAutonomyStatus {
  const stats = state.toolClusterStats[toolId];
  const cleanClusterCount = stats?.cleanCount ?? 0;
  const violationCount = stats?.violationCount ?? 0;
  if (violationCount > 0) {
    return { toolId, cleanClusterCount, violationCount, tier: 'SHADOW', downgraded: true };
  }
  let tier: AutonomyTier = 'SHADOW';
  if (cleanClusterCount >= 299) {
    tier = 'AUTO';
  } else if (cleanClusterCount >= 59) {
    tier = 'APPROVAL';
  }
  return { toolId, cleanClusterCount, violationCount, tier, downgraded: false };
}

export function handleWitnessVerdict(
  prevState: KernelState,
  stateAfterRedact: KernelState,
  cleanEnvelope: EventEnvelope,
  payloadHash: string,
  ev: Extract<KernelEvent, { kind: 'WitnessVerdict' }>,
  hooks?: DeterministicHooks,
): StepResult {
  if (cleanEnvelope.auth.origin.kind !== 'System') {
    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      '*',
      '*',
      null,
      ev.inputSnapshotHash,
    );
  }

  const attempt = prevState.activeAttempts.find((a) => a.attemptId === ev.attemptId);
  const pv = attempt?.pendingVerify;
  if (
    !attempt ||
    attempt.status !== 'VERIFYING' ||
    !pv ||
    pv.verifyId !== ev.verifyId ||
    pv.stage !== ev.stage ||
    pv.epoch !== ev.epoch ||
    pv.epoch !== scopeEpochOf(prevState, attempt.scopeId) ||
    pv.scopeHash !== ev.scopeHash ||
    pv.scopeHash !== computeScopeHash(prevState, attempt.scopeId, attempt.classId, cleanEnvelope.nowMs) ||
    pv.inputSnapshotHash !== ev.inputSnapshotHash
  ) {
    const orphanState: KernelState = {
      ...stateAfterRedact,
      metrics: {
        ...stateAfterRedact.metrics,
        orphanVerdicts: stateAfterRedact.metrics.orphanVerdicts + 1,
      },
    };
    return commitEntry(
      prevState,
      orphanState,
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'REJECT', reason: 'ORPHAN_VERDICT' },
      [],
      attempt?.scopeId ?? '*',
      attempt?.classId ?? '*',
      attempt?.diffHash ?? null,
      ev.inputSnapshotHash,
    );
  }

  const nextCpu = prevState.budgets.cpuMs + ev.cpuMs;
  const remainingLeases = activeLeasesAt(prevState.leases, cleanEnvelope.nowMs).filter(
    (l) => l.attemptId !== attempt.attemptId,
  );

  if (ev.cpuMs > pv.budgetCpuMs || nextCpu > prevState.policy.maxCpuMs) {
    const abortedAttempt: AttemptState = { ...attempt, status: 'ABORTED', pendingVerify: null };
    const archived = archiveAttempt(prevState, abortedAttempt);
    const pausedState: KernelState = {
      ...stateAfterRedact,
      taskStatus: 'PAUSED',
      pauseReason: 'BUDGET_EXHAUSTED',
      leases: remainingLeases,
      budgets: { ...prevState.budgets, cpuMs: nextCpu },
      ...archived,
    };
    return commitEntry(
      prevState,
      pausedState,
      cleanEnvelope,
      payloadHash,
      false,
      { code: 'PAUSE', reason: 'BUDGET_EXHAUSTED' },
      [],
      attempt.scopeId,
      attempt.classId,
      attempt.diffHash,
      ev.inputSnapshotHash,
    );
  }

  if (ev.verdict !== 'PASS' || (pv.requireNearMiss && !ev.nearMissPassed)) {
    const reason = ev.verdict !== 'PASS' ? `WITNESS_${ev.verdict}` : 'NEAR_MISS_FAILED';
    const abortedAttempt: AttemptState = { ...attempt, status: 'ABORTED', pendingVerify: null };
    const archived = archiveAttempt(prevState, abortedAttempt);
    const clusterPatch = recordClusterOutcome(
      prevState,
      attempt.toolId,
      attempt.clusterId,
      'VIOLATION',
      prevState.serverSeq + 1,
      hooks,
    );
    const { nextState, decision } = recordFailStreak(
      {
        ...stateAfterRedact,
        leases: remainingLeases,
        ...clusterPatch,
        budgets: { ...prevState.budgets, cpuMs: nextCpu },
        ...archived,
      },
      reason,
    );
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      false,
      decision,
      [],
      attempt.scopeId,
      attempt.classId,
      attempt.diffHash,
      ev.inputSnapshotHash,
    );
  }

  let escalateCost = false;
  if (attempt.optimizationEnabled) {
    if (!ev.optimization) {
      const abortedAttempt: AttemptState = { ...attempt, status: 'ABORTED', pendingVerify: null };
      const archived = archiveAttempt(prevState, abortedAttempt);
      const clusterPatch = recordClusterOutcome(
        prevState,
        attempt.toolId,
        attempt.clusterId,
        'VIOLATION',
        prevState.serverSeq + 1,
        hooks,
      );
      const { nextState, decision } = recordFailStreak(
        {
          ...stateAfterRedact,
          leases: remainingLeases,
          ...clusterPatch,
          budgets: { ...prevState.budgets, cpuMs: nextCpu },
          ...archived,
        },
        'OPTIMIZATION_VECTOR_MISSING',
      );
      return commitEntry(
        prevState,
        nextState,
        cleanEnvelope,
        payloadHash,
        false,
        decision,
        [],
        attempt.scopeId,
        attempt.classId,
        attempt.diffHash,
        ev.inputSnapshotHash,
      );
    }
    const dom = checkOptimizationDominance(ev.optimization, prevState.policy.minImprovementMicroUnits);
    if (!dom.ok) {
      const abortedAttempt: AttemptState = { ...attempt, status: 'ABORTED', pendingVerify: null };
      const archived = archiveAttempt(prevState, abortedAttempt);
      const clusterPatch = recordClusterOutcome(
        prevState,
        attempt.toolId,
        attempt.clusterId,
        'VIOLATION',
        prevState.serverSeq + 1,
        hooks,
      );
      const { nextState, decision } = recordFailStreak(
        {
          ...stateAfterRedact,
          leases: remainingLeases,
          ...clusterPatch,
          budgets: { ...prevState.budgets, cpuMs: nextCpu },
          ...archived,
        },
        dom.reason,
      );
      return commitEntry(
        prevState,
        nextState,
        cleanEnvelope,
        payloadHash,
        false,
        decision,
        [],
        attempt.scopeId,
        attempt.classId,
        attempt.diffHash,
        ev.inputSnapshotHash,
      );
    }
    escalateCost = dom.escalateCost;
  }

  const stageRec = {
    verifyId: ev.verifyId,
    stage: ev.stage,
    verdict: ev.verdict,
    cpuMs: ev.cpuMs,
    nearMissPassed: ev.nearMissPassed,
    ...(ev.optimization !== undefined ? { optimization: ev.optimization } : {}),
  };
  const nextStages = [...attempt.stages, stageRec];
  const stageList = prevState.policy.requiredWitnessStages;
  const idx = stageList.indexOf(ev.stage);
  const hasNextStage = idx >= 0 && idx + 1 < stageList.length;

  if (hasNextStage) {
    const nextStage = stageList[idx + 1]!;
    const nextVerifyId = computeVerifyId(attempt.attemptId, scopeEpochOf(prevState, attempt.scopeId), pv.scopeHash, nextStage);
    const remainingCpu = Math.max(0, prevState.policy.maxCpuMs - nextCpu);
    const nextRequireNearMiss = nextStage === 'L2';
    const updatedAttempt: AttemptState = {
      ...attempt,
      stages: nextStages,
      needsApproval: attempt.needsApproval || escalateCost,
      approvalReason: escalateCost ? 'COST_REGRESSION_APPROVAL' : attempt.approvalReason,
      lastOptimization: ev.optimization ?? attempt.lastOptimization,
      pendingVerify: {
        verifyId: nextVerifyId,
        stage: nextStage,
        attemptId: attempt.attemptId,
        epoch: scopeEpochOf(prevState, attempt.scopeId),
        scopeHash: pv.scopeHash,
        inputSnapshotHash: pv.inputSnapshotHash,
        budgetCpuMs: remainingCpu,
        requireNearMiss: nextRequireNearMiss,
      },
    };
    const nextIntent: Intent = {
      kind: 'Verify',
      verifyId: nextVerifyId,
      attemptId: attempt.attemptId,
      stage: nextStage,
      budgetCpuMs: remainingCpu,
      requireNearMiss: nextRequireNearMiss,
      binding: attempt.binding!,
    };
    const nextState: KernelState = {
      ...stateAfterRedact,
      budgets: { ...prevState.budgets, cpuMs: nextCpu },
      activeAttempts: replaceAttempt(prevState.activeAttempts, updatedAttempt),
    };
    return commitEntry(
      prevState,
      nextState,
      cleanEnvelope,
      payloadHash,
      true,
      { code: 'ALLOW', reason: 'STAGE_PASSED_NEXT_VERIFY' },
      [nextIntent],
      attempt.scopeId,
      attempt.classId,
      attempt.diffHash,
      ev.inputSnapshotHash,
    );
  }

  const finalNeedsApproval = attempt.needsApproval || escalateCost;
  const finalApprovalReason = escalateCost
    ? 'COST_REGRESSION_APPROVAL'
    : attempt.approvalReason ?? (finalNeedsApproval ? 'APPROVAL_REQUIRED' : null);

  const verifiedAttempt: AttemptState = {
    ...attempt,
    status: 'VERIFIED',
    stages: nextStages,
    pendingVerify: null,
    needsApproval: finalNeedsApproval,
    approvalReason: finalApprovalReason,
    lastOptimization: ev.optimization ?? attempt.lastOptimization,
  };
  const needsPauseForC2 = finalNeedsApproval && verifiedAttempt.approval === null;
  const nextState: KernelState = {
    ...stateAfterRedact,
    budgets: { ...prevState.budgets, cpuMs: nextCpu },
    taskStatus: needsPauseForC2 ? 'PAUSED' : prevState.taskStatus,
    pauseReason: needsPauseForC2 ? (finalApprovalReason ?? 'APPROVAL_REQUIRED') : prevState.pauseReason,
    activeAttempts: replaceAttempt(prevState.activeAttempts, verifiedAttempt),
  };
  const decision: Decision = needsPauseForC2
    ? { code: 'PAUSE', reason: finalApprovalReason ?? 'APPROVAL_REQUIRED' }
    : { code: 'ALLOW', reason: 'WITNESS_VERIFIED' };
  return commitEntry(
    prevState,
    nextState,
    cleanEnvelope,
    payloadHash,
    true,
    decision,
    [],
    attempt.scopeId,
    attempt.classId,
    attempt.diffHash,
    ev.inputSnapshotHash,
  );
}
