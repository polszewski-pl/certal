import { execFile } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { promisify } from 'node:util';

const execFileAsync = promisify(execFile);

interface MutationSpec {
  readonly id: string;
  readonly file: string;
  readonly name: string;
  readonly before: string;
  readonly after: string;
}

const MUTATIONS: readonly MutationSpec[] = [
  {
    id: 'M01',
    file: 'kernel/step.ts',
    name: 'batch finalized without PASS',
    before: "if (!attempt || attempt.status !== 'VERIFIED' || !attempt.binding || !attempt.snapshot)",
    after: 'if (!attempt || !attempt.binding || !attempt.snapshot)',
  },
  {
    id: 'M02',
    file: 'kernel/step.ts',
    name: 'scopeHash check skipped in FinalizeBatch',
    before:
      "const currentScopeHash = computeScopeHash(state, attempt.scopeId, attempt.classId, envelope.nowMs);\n      if (attempt.binding.scopeHash !== currentScopeHash) {\n        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_SCOPE');\n        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);",
    after:
      "const currentScopeHash = computeScopeHash(state, attempt.scopeId, attempt.classId, envelope.nowMs);\n      if (false && attempt.binding.scopeHash !== currentScopeHash) {\n        const { nextState, decision } = recordConflictStreak(stateAfterRedact, 'STALE_SCOPE');\n        return commitEntry(state, nextState, envelope, payloadHash, false, decision, [], attempt.scopeId, attempt.classId, attempt.diffHash, attempt.snapshot.hash);",
  },
  {
    id: 'M03',
    file: 'kernel/witness.ts',
    name: 'inputSnapshotHash check skipped in WitnessVerdict',
    before: 'pv.inputSnapshotHash !== ev.inputSnapshotHash',
    after: 'false',
  },
  {
    id: 'M04',
    file: 'kernel/witness.ts',
    name: 'verdict with a wrong verifyId accepted',
    before: 'pv.verifyId !== ev.verifyId ||',
    after: 'false ||',
  },
  {
    id: 'M05',
    file: 'kernel/step.ts',
    name: 'IRREVERSIBLE batch needs no approval',
    before: "const hasIrreversible = ev.ops.some((o) => o.reversibility === 'IRREVERSIBLE');",
    after: 'const hasIrreversible = false;',
  },
  {
    id: 'M06',
    file: 'kernel/step.ts',
    name: 'spent approval used again',
    before:
      "if (hooks?.isApprovalSpent?.(approval.approvalId) || state.spentApprovals.includes(approval.approvalId)) {\n    return 'APPROVAL_ALREADY_SPENT';\n  }",
    after: 'if (false) return "APPROVAL_ALREADY_SPENT";',
  },
  {
    id: 'M07',
    file: 'kernel/step.ts',
    name: 'hard pin bypassed',
    before: "if (pin.kind === 'H') {\n        return { blockedBy: 'PIN_HARD_BLOCKED', softPenalty: 0, softEscalate: false };\n      }",
    after: "if (false && pin.kind === 'H') {\n        return { blockedBy: 'PIN_HARD_BLOCKED', softPenalty: 0, softEscalate: false };\n      }",
  },
  {
    id: 'M08',
    file: 'kernel/step.ts',
    name: 'clock regression accepted',
    before: 'if (envelope.nowMs < state.lastNowMs)',
    after: 'if (false && envelope.nowMs < state.lastNowMs)',
  },
  {
    id: 'M09',
    file: 'kernel/step.ts',
    name: 'actor change inside an attempt goes unnoticed',
    before: 'if (ev.executorId !== attempt.executorId)',
    after: 'if (false && ev.executorId !== attempt.executorId)',
  },
  {
    id: 'M10',
    file: 'kernel/step.ts',
    name: 'input with Grade = unknown accepted',
    before: "if (ev.snapshot.confidence === 'unknown' && !attempt.isRiskReducing)",
    after: "if (false && ev.snapshot.confidence === 'unknown' && !attempt.isRiskReducing)",
  },
  {
    id: 'M11',
    file: 'kernel/step.ts',
    name: 'opId conflict treated as an idempotent replay',
    before: 'if (existingOp.payloadHash === payloadHash)',
    after: 'if (true || existingOp.payloadHash === payloadHash)',
  },
  {
    id: 'M12',
    file: 'kernel/effects.ts',
    name: 'Deliver sent again instead of Reconcile after UNKNOWN',
    before:
      "const reconcileIntent: Intent = {\n      kind: 'Reconcile',\n      effectId: eff.effectId,\n      recipientId: eff.recipientId,\n      attemptNumber: nextCount,\n    };",
    after:
      "const reconcileIntent: Intent = {\n      kind: 'Deliver',\n      effectId: eff.effectId,\n      batchId: eff.batchId,\n      scopeId: eff.scopeId,\n      classId: eff.classId,\n      recipientId: eff.recipientId,\n      supportsCas: eff.supportsCas,\n      binding: eff.binding,\n      postCommitScopeHash: '',\n      approvalExpiresAtMs: eff.approvalExpiresAtMs,\n      payload: eff.actionPayload,\n    };",
  },
  {
    id: 'M13',
    file: 'kernel/witness.ts',
    name: 'cost regression in optimization does not escalate to approval',
    before: 'escalateCost: opt.costDeltaMicroUnits > 0,',
    after: 'escalateCost: false,',
  },
  {
    id: 'M14',
    file: 'kernel/undo.ts',
    name: 'OriginUndo overwrites a direct human edit',
    before: 'if (currentSlot.batchId !== batch.batchId)',
    after: 'if (false && currentSlot.batchId !== batch.batchId)',
  },
  {
    id: 'M15',
    file: 'kernel/undo.ts',
    name: 'OriginUndo ignores a human-owned dependent object',
    before: 'if (dep?.blocked)',
    after: 'if (false && dep?.blocked)',
  },
  {
    id: 'M16',
    file: 'kernel/step.ts',
    name: 'op.classId bypasses the 2D lease in SubmitBatch',
    before: "if (hasOutOfLeaseClass(attempt.classId, ev.ops)) {\n        const { nextState, decision } = recordFailStreak(\n          {\n            ...stateAfterRedact,\n            ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),\n          },\n          'OP_CLASS_OUT_OF_LEASE',\n        );",
    after: "if (false && hasOutOfLeaseClass(attempt.classId, ev.ops)) {\n        const { nextState, decision } = recordFailStreak(\n          {\n            ...stateAfterRedact,\n            ...recordClusterOutcome(state, attempt.toolId, attempt.clusterId, 'VIOLATION', state.serverSeq + 1, hooks),\n          },\n          'OP_CLASS_OUT_OF_LEASE',\n        );",
  },
  {
    id: 'M17',
    file: 'kernel/witness.ts',
    name: 'WitnessVerdict accepted from a non-System origin',
    before: "if (cleanEnvelope.auth.origin.kind !== 'System') {\n    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');",
    after: "if (false && cleanEnvelope.auth.origin.kind !== 'System') {\n    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');",
  },
  {
    id: 'M18',
    file: 'kernel/effects.ts',
    name: 'EffectTransition accepted from a non-System origin',
    before: "if (cleanEnvelope.auth.origin.kind !== 'System') {\n    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');",
    after: "if (false && cleanEnvelope.auth.origin.kind !== 'System') {\n    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');",
  },
  {
    id: 'M19',
    file: 'kernel/undo.ts',
    name: 'OriginUndo accepted from a non-Human origin',
    before: "if (cleanEnvelope.auth.origin.kind !== 'Human') {\n    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');",
    after: "if (false && cleanEnvelope.auth.origin.kind !== 'Human') {\n    const { nextState, decision } = recordFailStreak(stateAfterRedact, 'FORBIDDEN_ORIGIN');",
  },
  {
    id: 'M20',
    file: 'kernel/undo.ts',
    name: 'OriginUndo allowed while an external effect is active',
    before: 'if (hasActiveEffect) {',
    after: 'if (false && hasActiveEffect) {',
  },
  {
    id: 'M21',
    file: 'kernel/leases.ts',
    name: 'leaseEpoch fencing skipped in RenewLease',
    before: 'if (!lease || lease.leaseEpoch !== ev.leaseEpoch)',
    after: 'if (!lease)',
  },
  {
    id: 'M22',
    file: 'kernel/common.ts',
    name: 'conflictStreak halts instead of pausing',
    // biome-ignore lint/suspicious/noTemplateCurlyInString: source text of the mutant, not a template
    before: "const decision: Decision = shouldPause\n    ? { code: 'PAUSE', reason: `CONTENTION_LIMIT:${reason}` }",
    // biome-ignore lint/suspicious/noTemplateCurlyInString: source text of the mutant, not a template
    after: "const decision: Decision = shouldPause\n    ? { code: 'HALT', reason: `CONTENTION_LIMIT:${reason}` }",
  },
  {
    id: 'M23',
    file: 'runtime/outbox.ts',
    name: 'approval expiry not checked before send in OutboxWorker',
    before: "if (item.approvalExpiresAtMs !== null && nowMs > item.approvalExpiresAtMs) return 'APPROVAL_EXPIRED_BEFORE_SEND';",
    after: '',
  },
  {
    id: 'M24',
    file: 'runtime/outbox.ts',
    name: 'scopeHash freshness not checked before send in OutboxWorker',
    before: "return liveScopeHash === item.scopeHash ? null : 'SCOPE_STALE_BEFORE_SEND';",
    after: 'return null;',
  },
  {
    id: 'M25',
    file: 'runtime/outbox.ts',
    name: 'write-ahead transitionToInFlight skipped before I/O',
    before: 'const inFlight = this.store.transitionToInFlight(item.effectId, currentNow);',
    after: 'const inFlight = item;',
  },
  {
    id: 'M26',
    file: 'kernel/undo.ts',
    name: 'OriginUndo without CAS degrades HALTED to PAUSED',
    before: 'const nextTaskStatus = needsManual ? pauseUnlessHalted(prevState.taskStatus) : prevState.taskStatus;',
    after: "const nextTaskStatus = needsManual ? 'PAUSED' : prevState.taskStatus;",
  },
  {
    id: 'M27',
    file: 'runtime/outbox.ts',
    name: 'recoverInFlight ignores INTENT after a crash',
    before: "stateEff.status === 'INTENT' ||\n          stateEff.status === 'IN_FLIGHT' ||",
    after: "stateEff.status === 'IN_FLIGHT' ||",
  },
  {
    id: 'M28',
    file: 'kernel/leases.ts',
    name: 'lease.ownerId not checked in RenewLease',
    before: 'if (lease && lease.ownerId !== cleanEnvelope.auth.origin.actorId) {',
    after: 'if (false && lease && lease.ownerId !== cleanEnvelope.auth.origin.actorId) {',
  },
  {
    id: 'M29',
    file: 'kernel/step.ts',
    name: 'SHADOW tier bypassed in SubmitBatch',
    before: "autonomy !== null &&\n        autonomy.tier === 'SHADOW' &&\n        ev.ops.some((o) => o.externalEffect !== undefined)",
    after: 'false',
  },
  {
    id: 'M30',
    file: 'runtime/engine.ts',
    name: 'raw envelope with secrets written to SQLiteStore',
    before: 'this.store.commitStep(result.logEntry, cleanEnvelope, result.intents, cleanEnvelope.nowMs, {',
    after: 'this.store.commitStep(result.logEntry, rawEnvelope, result.intents, cleanEnvelope.nowMs, {',
  },
  {
    id: 'M31',
    file: 'kernel/step.ts',
    name: 'ExpireUndoWindow -> UNDO_EXPIRED unblocks OpenAttempt while HALTED',
    before: "taskStatus: state.taskStatus,\n        undoExpiredScopes: nextUndoExpiredScopes,",
    after: "taskStatus: state.taskStatus === 'HALTED' ? ('UNDO_EXPIRED' as never) : state.taskStatus,\n        undoExpiredScopes: nextUndoExpiredScopes,",
  },
  {
    id: 'M32',
    file: 'kernel/effects.ts',
    name: 'effect stays UNKNOWN after RECONCILE_EXHAUSTED (endless outbox loop)',
    before: "const nextStatus: EffectStatus = exhausted\n      ? 'RECONCILE_EXHAUSTED'\n      : eff.compensating\n        ? 'COMP_UNKNOWN'\n        : 'UNKNOWN';",
    after: "const nextStatus: EffectStatus = eff.compensating ? 'COMP_UNKNOWN' : 'UNKNOWN';",
  },
  {
    id: 'M33',
    file: 'runtime/outbox.ts',
    name: 'raw __certalBlobRef pointer sent to transport.deliver unresolved',
    before: "const hydrated = this.hydrateRecordForTransport(inFlight);\n          if (!hydrated.ok) {\n            outcome = { status: 'REFUSED', reason: hydrated.reason };\n          } else if (hydrated.record.effectKind === 'Compensate') {\n            outcome = await this.transport.compensate(hydrated.record);\n          } else {\n            outcome = await this.transport.deliver(hydrated.record);\n          }",
    after: "if (inFlight.effectKind === 'Compensate') {\n            outcome = await this.transport.compensate(inFlight);\n          } else {\n            outcome = await this.transport.deliver(inFlight);\n          }",
  },
  {
    id: 'M34',
    file: 'kernel/validation.ts',
    name: 'negative costEstimateMicroUnits or budgetCpuMs in SubmitBatch lowers the spent budget',
    before: '        isOptionalNonNegSafeInt(ev.budgetCpuMs) &&\n        isOptionalNonNegSafeInt(ev.costEstimateMicroUnits) &&\n',
    after: '',
  },
  {
    id: 'M35',
    file: 'kernel/validation.ts',
    name: 'negative extra* fields in HumanResume shrink the limits',
    before: '        isOptionalNonNegSafeInt(ev.extraAttempts) &&\n        isOptionalNonNegSafeInt(ev.extraCpuMs) &&\n        isOptionalNonNegSafeInt(ev.extraCostMicroUnits)\n',
    after: '        true\n',
  },
  {
    id: 'M36',
    file: 'runtime/engine.ts',
    name: 'starting policy is applied in memory but never written to the log',
    before: '    this.store.commitStep(result.logEntry, envelope, result.intents, nowMs);\n    this.state = result.state;\n  }',
    after: '    this.state = result.state;\n  }',
  },
  {
    id: 'M37',
    file: 'kernel/step.ts',
    name: 'HumanEdit does not raise the global epoch',
    before: 'const nextEpoch = state.epoch + 1;\n      const key = slotKey(ev.scopeId, ev.classId, ev.objectId, ev.field);',
    after: 'const nextEpoch = state.epoch;\n      const key = slotKey(ev.scopeId, ev.classId, ev.objectId, ev.field);',
  },
  {
    id: 'M38',
    file: 'runtime/engine.ts',
    name: 'server time is not raised to the state time after the human lane overtakes',
    before: '? Math.max(preparedEnvelope.nowMs, this.state.lastNowMs)',
    after: '? preparedEnvelope.nowMs',
  },
  {
    id: 'M39',
    file: 'kernel/step.ts',
    name: 'HumanEdit does not raise the epoch of its own scope',
    before: 'scopeEpochs: bumpScopeEpoch(state.scopeEpochs, ev.scopeId),',
    after: 'scopeEpochs: state.scopeEpochs,',
  },
  {
    id: 'M40',
    file: 'kernel/common.ts',
    name: 'scope epoch ignores global human events (key *)',
    before: "return (state.scopeEpochs[scopeId] ?? 0) + (state.scopeEpochs['*'] ?? 0);",
    after: 'return state.scopeEpochs[scopeId] ?? 0;',
  },
  {
    id: 'M41',
    file: 'kernel/undo.ts',
    name: 'OriginUndo compensates automatically despite a field conflict',
    before: "if (hasConflict && hasCompensableEffect && policy === 'COMPENSATE_ONLY_IF_ALL_REVERTED') {",
    after: 'if (false) {',
  },
  {
    id: 'M42',
    file: 'runtime/engine.ts',
    name: 'runtime port lets a forbidden origin through',
    before: "if (typeof kind !== 'string' || !allowed.has(kind)) {",
    after: "if (typeof kind !== 'string') {",
  },
  {
    id: 'M43',
    file: 'kernel/common.ts',
    name: 'default policy does not require an approval signature',
    before: '  enforceApprovalSignature: true,',
    after: '  enforceApprovalSignature: false,',
  },
  {
    id: 'M44',
    file: 'kernel/step.ts',
    name: 'an agent replaces a hard or timed pin with a soft pin of the same id',
    before: "if (!isHuman && (ev.pin.kind !== 'N' || ev.pin.ownerId !== origin.actorId || replacesForeignPin)) {",
    after: "if (!isHuman && ev.pin.kind !== 'N') {",
  },
  {
    id: 'M45',
    file: 'kernel/validation.ts',
    name: 'negative costPenaltyMicroUnits on a pin lowers the spent budget',
    before: '        isOptionalNonNegSafeInt(ev.pin.costPenaltyMicroUnits)\n',
    after: '        true\n',
  },
  {
    id: 'M46',
    file: 'kernel/validation.ts',
    name: 'operations in SubmitBatch are not validated',
    before: '        ev.ops.every(isValidStateOp) &&\n',
    after: '',
  },
  {
    id: 'M47',
    file: 'kernel/step.ts',
    name: 'an agent changes pins while the task is paused',
    before: "((ev.kind === 'SetPin' || ev.kind === 'RemovePin') && isHuman) ||",
    after: "ev.kind === 'SetPin' ||\n      ev.kind === 'RemovePin' ||",
  },
  {
    id: 'M48',
    file: 'kernel/step.ts',
    name: "a repeated request changes the state",
    before: "      return {\n        state,\n        decision: existingOp.decision,",
    after: "      return {\n        state: stateAfterRedact,\n        decision: existingOp.decision,",
  },
  {
    id: 'M49',
    file: 'kernel/common.ts',
    name: "the log entry binds the event only, not the envelope",
    before: "envelopeHash: hashCanonical('envelope', 1, envelope),",
    after: "envelopeHash: hashCanonical('envelope', 1, envelope.event),",
  },
  {
    id: 'M50',
    file: 'kernel/effects.ts',
    name: "a used effect key is accepted again",
    before: "    if (usedHash === null) continue;\n",
    after: "    if (usedHash === null || usedHash !== '') continue;\n",
  },
  {
    id: 'M51',
    file: 'kernel/effects.ts',
    name: "a used effect key with another payload reads as the same delivery",
    before: "? 'EFFECT_KEY_ALREADY_USED' : 'EFFECT_KEY_CONFLICT';",
    after: "? 'EFFECT_KEY_ALREADY_USED' : 'EFFECT_KEY_ALREADY_USED';",
  },
  {
    id: 'M52',
    file: 'kernel/step.ts',
    name: "the effect key is not checked again in FinalizeBatch",
    before: "const keyProblem = effectKeyProblem(state, attempt.ops, hooks);",
    after: "const keyProblem = effectKeyProblem(state, [], hooks);",
  },
  {
    id: 'M53',
    file: 'kernel/effects.ts',
    name: "the same effect key twice in one batch is accepted",
    before: "    if (seen.has(id)) return 'DUPLICATE_EFFECT_KEY';\n",
    after: "",
  },
  {
    id: 'M54',
    file: 'kernel/effects.ts',
    name: "the effect key index of the store is not asked",
    before: "      : (hooks?.lookupEffectKey?.(effect.recipientId, effect.effectKey)?.payloadHash ?? null);",
    after: "      : null;",
  },
  {
    id: 'M55',
    file: 'kernel/undo.ts',
    name: "undo passes over a delivered effect of a reversible batch",
    before: "  {\n    const batchEffects = prevState.effects",
    after: "  if (batch.reversibility === 'COMPENSABLE') {\n    const batchEffects = prevState.effects",
  },
  {
    id: 'M56',
    file: 'kernel/step.ts',
    name: "the pin of a human edit has no end unless the event names one",
    before: "        expiresAtMs: envelope.nowMs + (ev.autoPinTtlMs ?? state.policy.autoPinTtlMs),",
    after: "        ...(ev.autoPinTtlMs !== undefined ? { expiresAtMs: envelope.nowMs + ev.autoPinTtlMs } : {}),",
  },
  {
    id: 'M57',
    file: 'runtime/store.ts',
    name: "the store does not record effect keys",
    before: "      if (!this.effectKeys.has(id)) this.effectKeys.set(id, { ...used, serverSeq: entry.serverSeq });",
    after: "      void id;",
  },
  {
    id: 'M58',
    file: 'runtime/store.ts',
    name: "the file store does not record effect keys",
    before: "        this.stmtInsertEffectKey.run(used.recipientId, used.effectKey, used.effectId, used.payloadHash, entry.serverSeq);",
    after: "        void used;",
  },
  {
    id: 'M59',
    file: 'runtime/engine.ts',
    name: "the runtime does not ask the effect key index",
    before: "      lookupEffectKey: (recipientId: string, effectKey: string) => this.store.lookupEffectKey(recipientId, effectKey),\n",
    after: "",
  },
  {
    id: 'M60',
    file: 'runtime/store.ts',
    name: "a checkpoint is not compared with the replayed state",
    before: "    if (!selfConsistent || stored.stateHash !== computeStateHash(state)) {",
    after: "    if (!selfConsistent) {",
  },
  {
    id: 'M61',
    file: 'runtime/store.ts',
    name: 'the store asks its first question before it sets the busy timeout',
    before: "    this.db.exec('PRAGMA busy_timeout = 5000');\n",
    after: '',
  },
  {
    id: 'M62',
    file: 'mcp/server.ts',
    name: 'the proposed value of an agent does not reach the operation',
    before: '      afterValue: op.value,\n      reversibility: tool.reversibility,',
    after: '      afterValue: null,\n      reversibility: tool.reversibility,',
  },
  {
    id: 'M63',
    file: 'mcp/server.ts',
    name: 'an MCP error reply carries the internal detail',
    before: "internalError('an MCP request', err)",
    after: 'String((err as Error).message)',
  },
  {
    id: 'M64',
    file: 'mcp/server.ts',
    name: 'an HTTP 500 reply carries the internal detail',
    before: "internalError('an HTTP reply', err)",
    after: 'String((err as Error).message)',
  },
  {
    id: 'M65',
    file: 'mcp/host.ts',
    name: 'an operator error reply carries the internal detail',
    before: "internalError('an operator command', err)",
    after: 'String((err as Error).message)',
  },
  {
    id: 'M66',
    file: 'cli/node-notice.ts',
    name: 'the last vulnerable Node 26 release gets no notice',
    before: 'const FIXED = [26, 15, 1] as const;',
    after: 'const FIXED = [26, 15, 0] as const;',
  },
  {
    id: 'M67',
    file: 'mcp/server.ts',
    name: 'a compensation counts as an effect that the batch asked for',
    before: 'effects.filter((e) => !e.compensating).map((e) => e.effectId)',
    after: 'effects.map((e) => e.effectId)',
  },
  {
    id: 'M68',
    file: 'runtime/outbox.ts',
    name: 'the outbox keeps the order of the store',
    before: 'return [...items].sort((a, b) => of(a) - of(b));',
    after: 'return items;',
  },
  {
    id: 'M69',
    file: 'runtime/outbox.ts',
    name: 'an effect is sent after a failed one of its batch',
    before: "return { kind: 'STOP' };",
    after: "return { kind: 'SEND' };",
  },
  {
    id: 'M70',
    file: 'runtime/outbox.ts',
    name: 'an effect does not wait for an unknown one before it',
    before: "return earlier ? { kind: 'WAIT', effectId: earlier.effectId } : { kind: 'SEND' };",
    after: "return { kind: 'SEND' };",
  },
  {
    id: 'M71',
    file: 'runtime/outbox.ts',
    name: 'a waiting effect sleeps past the lookup that decides about it',
    before: 'if (due > currentNow) this.store.setNextRetryAt(item.effectId, due, currentNow);',
    after: 'this.store.setNextRetryAt(item.effectId, Math.max(due, currentNow + this.baseBackoffMs), currentNow);',
  },
  {
    id: 'M72',
    file: 'runtime/outbox.ts',
    name: 'a recorded failure stops only the effects after it',
    before: "ids.includes(effect.effectId) && effect.status !== 'APPLIED');",
    after: "ids.includes(effect.effectId) && ids.indexOf(effect.effectId) < ids.indexOf(item.effectId) && effect.status !== 'APPLIED');",
  },
  {
    id: 'M73',
    file: 'runtime/outbox.ts',
    name: 'an effect keeps the time from before its preflight',
    before: '          currentNow = this.sink.getNowMs();',
    after: '',
  },
  {
    id: 'M74',
    file: 'adapters/tool-sdk.ts',
    name: 'a human event in the queue makes the kernel refuse the step of an effect',
    before: 'dispatch: (env) => this.runtime.dispatch(env, true),',
    after: 'dispatch: (env) => this.runtime.dispatch(env),',
  },
  {
    id: 'M75',
    file: 'runtime/outbox.ts',
    name: 'a change during the preflight is not noticed',
    before: 'abortReason = check.ok ? this.staleReason(item, currentNow) :',
    after: 'abortReason = check.ok ? null :',
  },
  {
    id: 'M76',
    file: 'runtime/outbox.ts',
    name: 'a halted task goes on with deliveries',
    before: "return this.sink.getState().taskStatus === 'HALTED';",
    after: 'return false;',
  },
];

/**
 * Maps each mutant to the kernel laws it attacks.
 * C1 fresh proof, C2 consent on content, C3 pins, C4 budget and HALTED, C5 independent witness,
 * C6 stable actor and owner, C7 2D isolation and hashes, CN1 human priority, CN3 fail closed.
 * Other tags name a subsystem: EFFECTS, UNDO, REPLAY, CLOCK, TRUST, SCOPE, INGRESS, WITNESS, DET (determinism).
 */
const LAWS: Readonly<Record<string, readonly string[]>> = {
  M01: ['C1'],
  M02: ['C1', 'C7'],
  M03: ['C1'],
  M04: ['C1', 'C5'],
  M05: ['C2'],
  M06: ['C2'],
  M07: ['C3'],
  M08: ['DET'],
  M09: ['C6'],
  M10: ['CN3'],
  M11: ['DET'],
  M12: ['EFFECTS'],
  M13: ['C2'],
  M14: ['CN1', 'EFFECTS'],
  M15: ['EFFECTS'],
  M16: ['C7'],
  M17: ['C5'],
  M18: ['EFFECTS'],
  M19: ['CN1'],
  M20: ['EFFECTS'],
  M21: ['C7'],
  M22: ['C4'],
  M23: ['C2'],
  M24: ['C1'],
  M25: ['EFFECTS'],
  M26: ['C4'],
  M27: ['EFFECTS'],
  M28: ['C6'],
  M29: ['C2'],
  M30: ['INGRESS'],
  M31: ['C4'],
  M32: ['EFFECTS'],
  M33: ['INGRESS'],
  M34: ['C4'],
  M35: ['C4'],
  M36: ['REPLAY'],
  M37: ['CN1'],
  M38: ['CN1', 'CLOCK'],
  M39: ['CN1', 'SCOPE'],
  M40: ['CN1', 'SCOPE'],
  M41: ['EFFECTS', 'UNDO'],
  M42: ['C2', 'TRUST'],
  M43: ['C2', 'TRUST'],
  M44: ['C3'],
  M45: ['C4'],
  M46: ['C7', 'INGRESS'],
  M47: ['C3'],
  M48: ['REPLAY'],
  M49: ['REPLAY', 'TRUST'],
  M50: ['EFFECTS'],
  M51: ['EFFECTS'],
  M52: ['EFFECTS'],
  M53: ['EFFECTS'],
  M54: ['EFFECTS'],
  M55: ['EFFECTS', 'UNDO'],
  M56: ['C3', 'CN1'],
  M57: ['EFFECTS', 'REPLAY'],
  M58: ['EFFECTS', 'REPLAY'],
  M59: ['EFFECTS'],
  M60: ['REPLAY'],
  M61: ['REPLAY'],
  M62: ['WITNESS'],
  M63: ['INGRESS'],
  M64: ['INGRESS'],
  M65: ['INGRESS'],
  M66: ['INGRESS'],
  M67: ['EFFECTS', 'UNDO'],
  M68: ['EFFECTS'],
  M69: ['EFFECTS'],
  M70: ['EFFECTS'],
  M71: ['EFFECTS'],
  M72: ['EFFECTS'],
  M73: ['EFFECTS'],
  M74: ['EFFECTS'],
  M75: ['EFFECTS'],
  M76: ['EFFECTS'],
};

/** The law test that must fail for each mutant. Any other failing test does not count. */
const EXPECTED_LAW_TEST: Readonly<Record<string, string>> = {
  M01: 'none of the 6 interleavings of [WitnessVerdict, HumanEdit, FinalizeBatch] closes a stale state',
  M02: 'C1 and C7: a scope change after WitnessVerdict blocks FinalizeBatch',
  M03: 'C5 ORPHAN_VERDICT, C6_ACTOR_DRIFT, CN3 unknown and partial input, verifyId check',
  M04: 'C5 ORPHAN_VERDICT, C6_ACTOR_DRIFT, CN3 unknown and partial input, verifyId check',
  M05: 'C2: approvals signed with HMAC-SHA256 and Ed25519, single use, required for IRREVERSIBLE',
  M06: 'C2: approvals signed with HMAC-SHA256 and Ed25519, single use, required for IRREVERSIBLE',
  M07: 'C3: pins H/T/N, and leaseEpoch fencing in RenewLease',
  M08: 'CLOCK_REGRESSION rejects a clock that goes back and leaves business state unchanged',
  M09: 'C5 ORPHAN_VERDICT, C6_ACTOR_DRIFT, CN3 unknown and partial input, verifyId check',
  M10: 'C5 ORPHAN_VERDICT, C6_ACTOR_DRIFT, CN3 unknown and partial input, verifyId check',
  M11: 'opId deduplication: idempotent replay, and OP_ID_CONFLICT raises failStreak',
  M12: 'BFS explorer with semantic symmetry reduction: no deadlock in UNKNOWN and correct lease fencing',
  M13: 'optimization dominance: higher cost with fewer violations escalates to approval, a new violation fails',
  M14: 'OriginUndo with a field conflict follows the compensation policy: pause by default, abort, or force',
  M15: 'PolicyUpdated is logged; OriginUndo skips a field with a human dependency (SKIPPED_DEPENDENT_REF)',
  M16: 'op.classId cannot bypass a 2D lease; origin checks and PolicyUpdated',
  M17: 'op.classId cannot bypass a 2D lease; origin checks and PolicyUpdated',
  M18: 'op.classId cannot bypass a 2D lease; origin checks and PolicyUpdated',
  M19: 'op.classId cannot bypass a 2D lease; origin checks and PolicyUpdated',
  M20: 'autonomy ladder Shadow -> n=59 Approval -> n=299 Auto with auto-downgrade; OriginUndo is blocked while an effect is active',
  M21: 'C3: pins H/T/N, and leaseEpoch fencing in RenewLease',
  M22: 'C4: separate counters, conflictStreak -> PAUSE and failStreak -> HALT',
  M23: 'SDK end to end: Compensate -> UNKNOWN -> Reconcile keeps effectKind; expired approval, stale scopeHash, preflightCheck, budget halt and no CAS',
  M24: 'SDK end to end: Compensate -> UNKNOWN -> Reconcile keeps effectKind; expired approval, stale scopeHash, preflightCheck, budget halt and no CAS',
  M25: 'SDK end to end: timeout -> UNKNOWN -> lookup without a second Deliver; OriginUndo keeps human work',
  M26: 'HALTED never degrades to PAUSED; only the owner may act on a lease, an attempt or an approval',
  M27: 'SQLiteStore WAL: no secrets in envelope_json, buffered per-field offload, crash-window recovery and replay from a checkpoint',
  M28: 'HALTED never degrades to PAUSED; only the owner may act on a lease, an attempt or an approval',
  M29: 'step() enforces the autonomy ladder with the default enforceAutonomyLadder: true',
  M30: 'SQLiteStore WAL: no secrets in envelope_json, buffered per-field offload, crash-window recovery and replay from a checkpoint',
  M31: 'HALTED survives ExpireUndoWindow and UNDO_EXPIRED; ownerId checks in AcquireLease and SubmitBatch; bounded cluster retention',
  M32: 'SDK end to end: RECONCILE_EXHAUSTED stops the outbox; OutboxWorker resolves __certalBlobRef before sending',
  M33: 'SDK end to end: RECONCILE_EXHAUSTED stops the outbox; OutboxWorker resolves __certalBlobRef before sending',
  M34: 'C4: negative budget fields in SubmitBatch and HumanResume are rejected before serverSeq',
  M35: 'C4: negative budget fields in SubmitBatch and HumanResume are rejected before serverSeq',
  M36: 'the starting policy is the first log entry, and a replay without overrides rebuilds the same state',
  M37: 'per-scope epoch: a human edit in another scope does not invalidate an agent attempt',
  M38: 'an agent operation overtaken by the human priority lane does not get CLOCK_REGRESSION',
  M39: 'per-scope epoch: a human edit in another scope does not invalidate an agent attempt',
  M40: 'per-scope epoch: a human edit in another scope does not invalidate an agent attempt',
  M41: 'OriginUndo with a field conflict follows the compensation policy: pause by default, abort, or force',
  M42: 'trust boundary: the agent port rejects human events, and approval needs the operator signature',
  M43: 'trust boundary: the agent port rejects human events, and approval needs the operator signature',
  M44: 'C3: an agent cannot replace or remove a hard or timed pin, and manages only its own soft pins',
  M45: 'C4: negative pin penalty, expiry and TTL fields are rejected before serverSeq',
  M46: 'SubmitBatch rejects a malformed operation before serverSeq',
  M47: 'C3: an agent cannot replace or remove a hard or timed pin, and manages only its own soft pins',
  M48: "a repeated request leaves the state as it is, also when it carried secrets",
  M49: "a log entry binds the whole envelope: the roles, the auth method and every other field",
  M50: "an effect key is used once: a later batch with the same key is refused and nothing is sent again",
  M51: "an effect key is used once: a later batch with the same key is refused and nothing is sent again",
  M52: "an effect key is checked again at the end of a batch, in one batch, and against effects that the state no longer holds",
  M53: "an effect key is checked again at the end of a batch, in one batch, and against effects that the state no longer holds",
  M54: "an effect key is checked again at the end of a batch, in one batch, and against effects that the state no longer holds",
  M55: "undo of a reversible batch with a delivered effect compensates it or hands it to the operator",
  M56: "C3: the pin that a human edit sets always expires, after the time of the policy or of the event",
  M57: "the store keeps every effect key: a restart and an audit find it, and a retry is refused from the index",
  M58: "the store keeps every effect key: a restart and an audit find it, and a retry is refused from the index",
  M59: "the store keeps every effect key: a restart and an audit find it, and a retry is refused from the index",
  M60: "the live state is the state that the log gives, also after repeated requests with redacted secrets",
  M61: 'a store that opens while another process holds the database waits for it',
  M62: 'witness document: an operation of an agent reaches the witness with the value, the effect and the normal form of its object',
  M63: 'an unexpected failure in a tool call reaches the agent without its detail',
  M64: 'HTTP: a reply that cannot be written answers 500 without the detail',
  M65: 'operator endpoint: a failed command answers 500 without the detail',
  M66: 'the runtime notice names every Node 26 release without the JSON.parse fix, and no other',
  M67: 'a receipt counts a compensation as a reversal, not as an unknown effect of the batch',
  M68: 'memory store: effects leave in the order of the operations, the oldest batch first',
  M69: 'memory store: after a refusal nothing more of the batch is sent, and other batches go on',
  M70: 'memory store: an effect waits while the one before it is unknown, and a lookup that says APPLIED decides',
  M71: 'memory store: an outcome that stays unknown ends the rest of the batch',
  M72: 'memory store: a refusal that an earlier release recorded out of order stops the effects before it too',
  M73: 'memory store: an event during the preflight does not strand the effect or the rest of its batch',
  M74: 'a human event that overtakes the outbox in the queue does not strand an effect',
  M75: 'memory store: a human edit in its scope during the preflight keeps the effect back',
  M76: 'memory store: a halt during the preflight keeps the effect back',
};

const REQUIRED_LAWS: readonly string[] = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'CN1', 'CN3', 'EFFECTS'];

function copyDirRecursive(src: string, dest: string): void {
  fs.mkdirSync(dest, { recursive: true });
  for (const entry of fs.readdirSync(src, { withFileTypes: true })) {
    const srcPath = path.join(src, entry.name);
    const destPath = path.join(dest, entry.name);
    if (entry.isDirectory()) {
      copyDirRecursive(srcPath, destPath);
    } else if (entry.isFile()) {
      fs.copyFileSync(srcPath, destPath);
    }
  }
}

function cleanupDir(dir: string): void {
  try {
    fs.rmSync(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  } catch {
    // Windows may release the temporary directory late
  }
}

const TEST_FILES = [
  'kernel.laws.test.ts',
  'interleavings.bfs.test.ts',
  'sqlite.replay.test.ts',
  'e2e.sdk.test.ts',
  'mcp.errors.test.ts',
  'node-notice.test.ts',
  'mcp.receipt.test.ts',
  'delivery.order.test.ts',
];

/** Names of the tests with the given mark, read from the node:test report. */
function markedTests(output: string, mark: '✔' | '✖'): string[] {
  const names = new Set<string>();
  for (const line of output.split('\n')) {
    const m = /^\s*([✔✖]) (.+?) \(\d+(?:\.\d+)?ms\)\s*$/.exec(line);
    if (m && m[1] === mark && m[2]) names.add(m[2]);
  }
  return [...names];
}

async function runTestsIn(workRoot: string, files: readonly string[]): Promise<{ ok: boolean; output: string }> {
  const testFiles = files.map((file) => path.join(workRoot, 'core', 'tests', file));
  try {
    const { stdout } = await execFileAsync(process.execPath, ['--test', ...testFiles], {
      cwd: workRoot,
      encoding: 'utf8',
    });
    return { ok: true, output: stdout };
  } catch (err) {
    const e = err as { stdout?: string; stderr?: string };
    return { ok: false, output: `${e.stdout ?? ''}\n${e.stderr ?? ''}` };
  }
}

function createWorkspaceCopy(srcCore: string, tmpBase: string, tag: string): string {
  const workRoot = path.join(tmpBase, tag);
  const workCore = path.join(workRoot, 'core');
  copyDirRecursive(srcCore, workCore);
  fs.writeFileSync(path.join(workRoot, 'package.json'), JSON.stringify({ type: 'module' }), 'utf8');
  return workRoot;
}

async function main(): Promise<number> {
  const unmapped = MUTATIONS.filter((m) => (LAWS[m.id] ?? []).length === 0 || (!process.argv.includes('--discover') && !EXPECTED_LAW_TEST[m.id])).map((m) => m.id);
  if (unmapped.length > 0) {
    console.error(`ERROR: mutants without an assigned law or expected test: ${unmapped.join(', ')}`);
    return 1;
  }
  const repoRoot = process.cwd();
  const srcCore = path.join(repoRoot, 'core');
  const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-probe-'));

  try {
    const baseRoot = createWorkspaceCopy(srcCore, tmpBase, 'baseline');
    const baseline = await Promise.all(TEST_FILES.map(async (file) => ({ file, ...(await runTestsIn(baseRoot, [file])) })));
    cleanupDir(baseRoot);

    const red = baseline.filter((run) => !run.ok);
    if (red.length > 0) {
      console.error('ERROR: the baseline test suite failed in the working copy:');
      for (const run of red) console.error(run.output);
      return 1;
    }
    const passed = baseline.map((run) => ({ file: run.file, tests: markedTests(run.output, '✔') }));
    const filesWith = (test: string) => passed.filter((run) => run.tests.includes(test)).map((run) => run.file);
    console.log(`Baseline is green. Running ${MUTATIONS.length} mutants...`);

    const discover = process.argv.includes('--discover');
    const results = new Array<{ id: string; name: string; killed: boolean; failed: string[]; expected: string }>(MUTATIONS.length);
    let nextIdx = 0;
    const concurrency = 4;

    async function worker(): Promise<void> {
      while (true) {
        const idx = nextIdx;
        nextIdx += 1;
        if (idx >= MUTATIONS.length) return;

        const mut = MUTATIONS[idx]!;
        const workRoot = createWorkspaceCopy(srcCore, tmpBase, mut.id);
        try {
          const targetPath = path.join(workRoot, 'core', ...mut.file.split('/'));
          const original = fs.readFileSync(targetPath, 'utf8');
          const occurrences = original.split(mut.before).length - 1;
          if (occurrences !== 1) {
            throw new Error(
              `${mut.id} (${mut.file}): mutation pattern occurs ${occurrences} times (expected 1)`,
            );
          }
          fs.writeFileSync(targetPath, original.replace(mut.before, mut.after), 'utf8');
          const expected = EXPECTED_LAW_TEST[mut.id] ?? '';
          const failuresIn = async (files: readonly string[]) => markedTests((await runTestsIn(workRoot, files)).output, '✖');
          // The file with the expected test decides. The whole suite runs for a survivor and for --discover.
          const first = discover ? [] : filesWith(expected);
          let failed = first.length > 0 ? await failuresIn(first) : [];
          if (!failed.includes(expected)) failed = await failuresIn(TEST_FILES);
          // A mutant counts as killed only when the test of the law it attacks fails.
          results[idx] = { id: mut.id, name: mut.name, killed: failed.includes(expected), failed, expected };
        } finally {
          cleanupDir(workRoot);
        }
      }
    }

    await Promise.all(Array.from({ length: concurrency }, () => worker()));

    let killed = 0;
    const killedPerLaw = new Map<string, number>();
    for (const r of results) {
      const laws = LAWS[r.id] ?? [];
      if (discover) console.log(`${r.id} fails: ${JSON.stringify(r.failed)}`);
      if (r.killed) {
        killed += 1;
        for (const law of laws) killedPerLaw.set(law, (killedPerLaw.get(law) ?? 0) + 1);
        console.log(`${r.id} [${laws.join(', ')}] (${r.name}): killed`);
      } else {
        console.error(`${r.id} [${laws.join(', ')}] (${r.name}): SURVIVED, expected failing test: ${JSON.stringify(r.expected)}, failed: ${JSON.stringify(r.failed)}`);
      }
    }
    const coverage = [...killedPerLaw.entries()]
      .sort((a, b) => (a[0] < b[0] ? -1 : 1))
      .map(([law, count]) => `${law}=${count}`)
      .join(' ');
    console.log(`Killed mutants by law: ${coverage}`);
    const uncovered = REQUIRED_LAWS.filter((law) => (killedPerLaw.get(law) ?? 0) === 0);
    if (uncovered.length > 0) {
      console.error(`ERROR: laws without a killed mutant: ${uncovered.join(', ')}`);
    }
    console.log(`Mutation result: ${killed}/${MUTATIONS.length} killed.`);
    return killed === MUTATIONS.length && uncovered.length === 0 ? 0 : 1;
  } finally {
    cleanupDir(tmpBase);
  }
}

main()
  .then((code) => process.exit(code))
  .catch((err) => {
    console.error(err);
    process.exit(1);
  });
