import {
  HASH_ALG,
  SCHEMA_VERSION,
  computeStateHash,
  createInitialState,
  hashCanonical,
  slotKey,
  step,
} from '../kernel/index.ts';
import type {
  CheckpointSnapshot,
  DeterministicHooks,
  EventEnvelope,
  KernelEvent,
  KernelState,
  Origin,
  PolicyConfig,
  StepResult,
} from '../kernel/index.ts';
import { hydrateBlobValue, prepareDp1Envelope } from './dp1.ts';
import type { UnifiedStore } from './store.ts';

export interface CertalRuntimeOptions {
  readonly store: UnifiedStore;
  readonly policyOverrides?: Partial<PolicyConfig>;
  readonly hooks?: DeterministicHooks;
  readonly clock?: () => number;
  readonly maxInlinePayloadBytes?: number;
  readonly fieldOffloadThresholdBytes?: number;
  readonly haltRejectionAggThreshold?: number;
}

/**
 * Runtime port restricted to selected origin kinds.
 * A component that holds an `Agent` port cannot send a human or system event through it.
 */
/** opId of the log entry that records the starting policy. */
export const GENESIS_POLICY_OP_ID = 'genesis:policy';

export interface RuntimePort {
  readonly allowedOrigins: readonly Origin['kind'][];
  submit(opId: string, auth: EventEnvelope['auth'], event: KernelEvent): Promise<StepResult>;
  getState(): KernelState;
  getNowMs(): number;
}

interface QueuedTask {
  readonly envelope: EventEnvelope;
  /** true: the server assigns the time, so at processing it must not be earlier than the state time. */
  readonly serverTime: boolean;
  readonly resolve: (result: StepResult) => void;
  readonly reject: (err: unknown) => void;
}

export interface RuntimeMetrics {
  readonly humanDispatches: number;
  readonly agentDispatches: number;
  readonly aggregatedHaltDrops: number;
  readonly offloadedBlobs: number;
  /** Requests answered from the record of an earlier one. Counted since this process started. */
  readonly idempotentReplays: number;
}

/**
 * Certal runtime layer:
 * - a single write loop (one SQLite WAL writer),
 * - a human priority lane that does not starve the event loop,
 * - a monotonic clock clamp,
 * - secret redaction before the log, with buffered per-field offload to the BlobStore,
 * - durable op_index and spent_approvals indexes in the store,
 * - aggregation of repeated rejections while HALTED.
 */
export class CertalRuntime {
  private readonly store: UnifiedStore;
  private readonly hooks: DeterministicHooks;
  private readonly clock: () => number;
  private readonly maxInlinePayloadBytes: number;
  private readonly fieldOffloadThresholdBytes: number;
  private readonly haltRejectionAggThreshold: number;
  private state: KernelState;
  private lastPersistedNowMs: number;
  private readonly humanQueue: QueuedTask[] = [];
  private readonly agentQueue: QueuedTask[] = [];
  private draining = false;
  private suppressedHaltedCount = 0;
  private metrics: RuntimeMetrics = {
    humanDispatches: 0,
    agentDispatches: 0,
    aggregatedHaltDrops: 0,
    offloadedBlobs: 0,
    idempotentReplays: 0,
  };

  constructor(options: CertalRuntimeOptions) {
    this.store = options.store;
    this.hooks = {
      ...options.hooks,
      lookupOpId: (opId: string) => this.store.lookupOpId(opId),
      lookupEffectKey: (recipientId: string, effectKey: string) => this.store.lookupEffectKey(recipientId, effectKey),
      isApprovalSpent: (approvalId: string) => this.store.isApprovalSpent(approvalId),
      lookupClusterOutcome: (toolId: string, clusterId: string) =>
        this.store.lookupClusterOutcome(toolId, clusterId),
    };
    this.clock = options.clock ?? (() => Date.now());
    this.maxInlinePayloadBytes = options.maxInlinePayloadBytes ?? 60_000;
    this.fieldOffloadThresholdBytes = options.fieldOffloadThresholdBytes ?? 4_096;
    this.haltRejectionAggThreshold = options.haltRejectionAggThreshold ?? 10;

    const replayed = this.store.replay(options.hooks);
    this.state = replayed.state;
    this.lastPersistedNowMs = Math.max(
      this.store.getLastPersistedNowMs(),
      this.state.lastNowMs,
    );
    this.applyGenesisPolicy(options.policyOverrides);
  }

  /**
   * Makes the log self-contained. On an empty store, policy overrides become the first log entry:
   * a PolicyUpdated event from the system. On a store that already has a log, the overrides must
   * match that first entry, otherwise the start fails with GENESIS_POLICY_MISMATCH.
   */
  private applyGenesisPolicy(overrides: Partial<PolicyConfig> | undefined): void {
    if (overrides === undefined || Object.keys(overrides).length === 0) return;
    const policy: Partial<PolicyConfig> = {
      ...overrides,
      ...(overrides.resourcePoolCapacity !== undefined
        ? { resourcePoolCapacity: { ...this.state.policy.resourcePoolCapacity, ...overrides.resourcePoolCapacity } }
        : {}),
    };
    const event: KernelEvent = { kind: 'PolicyUpdated', policy };
    const payloadHash = hashCanonical('event_payload', 1, event);
    if (this.store.getLastServerSeq() > 0) {
      const genesis = this.store.lookupOpId(GENESIS_POLICY_OP_ID);
      if (!genesis || genesis.payloadHash !== payloadHash) {
        throw new Error('GENESIS_POLICY_MISMATCH: the policy overrides differ from the policy this log started with');
      }
      return;
    }
    const nowMs = this.getNowMs();
    const envelope: EventEnvelope = {
      opId: GENESIS_POLICY_OP_ID,
      nowMs,
      auth: { origin: { kind: 'System', actorId: 'certal-runtime' }, roles: ['system'], authMethod: 'internal' },
      event,
    };
    const result = step(this.state, envelope, this.hooks);
    if (result.logEntry === null || !result.logEntry.applied) {
      throw new Error(`GENESIS_POLICY_REJECTED: ${result.decision.reason}`);
    }
    this.store.commitStep(result.logEntry, envelope, result.intents, nowMs);
    this.state = result.state;
  }

  getState(): KernelState {
    return this.state;
  }

  getStore(): UnifiedStore {
    return this.store;
  }

  getStateHash(): string {
    return computeStateHash(this.state);
  }

  getMetrics(): RuntimeMetrics {
    return this.metrics;
  }

  /**
   * Reads a slot value and resolves a __certalBlobRef pointer from the BlobStore when present.
   */
  readHydratedSlot(scopeId: string, classId: string, objectId: string, field: string): unknown {
    const slot = this.state.slots[slotKey(scopeId, classId, objectId, field)];
    if (!slot) return undefined;
    return hydrateBlobValue(slot.value, this.store);
  }

  /**
   * Monotonic clock clamp: time never goes back relative to the persisted state.
   */
  getNowMs(): number {
    const raw = Math.trunc(this.clock());
    const effective = Math.max(raw, this.lastPersistedNowMs);
    this.lastPersistedNowMs = effective;
    return effective;
  }

  saveCheckpoint(): CheckpointSnapshot {
    const snapshot: CheckpointSnapshot = {
      schemaVersion: SCHEMA_VERSION,
      hashAlg: HASH_ALG,
      serverSeq: this.state.serverSeq,
      stateHash: computeStateHash(this.state),
      state: this.state,
      createdAtMs: this.getNowMs(),
    };
    this.store.saveCheckpoint(snapshot);
    return snapshot;
  }

  dispatch(envelope: EventEnvelope, serverTime = false): Promise<StepResult> {
    return new Promise((resolve, reject) => {
      const task: QueuedTask = { envelope, serverTime, resolve, reject };
      if (envelope.auth.origin.kind === 'Human') {
        this.humanQueue.push(task);
      } else {
        this.agentQueue.push(task);
      }
      this.scheduleDrain();
    });
  }

  /**
   * Creates a port restricted to the given origin kinds. The port rejects any other origin
   * before the queue and before the log, with reason PORT_ORIGIN_FORBIDDEN.
   */
  createPort(allowedOrigins: readonly Origin['kind'][]): RuntimePort {
    const allowed = new Set<string>(allowedOrigins);
    return Object.freeze({
      allowedOrigins: Object.freeze([...allowedOrigins]),
      submit: (opId: string, auth: EventEnvelope['auth'], event: KernelEvent): Promise<StepResult> => {
        const kind: unknown = auth?.origin?.kind;
        if (typeof kind !== 'string' || !allowed.has(kind)) {
          return Promise.resolve({
            state: this.state,
            decision: { code: 'REJECT' as const, reason: 'PORT_ORIGIN_FORBIDDEN' },
            intents: [],
            logEntry: null,
            idempotentReplay: false,
            schemaRejected: true,
          });
        }
        return this.submit(opId, auth, event);
      },
      getState: () => this.state,
      getNowMs: () => this.getNowMs(),
    });
  }

  submit(
    opId: string,
    auth: EventEnvelope['auth'],
    event: KernelEvent,
    explicitNowMs?: number,
  ): Promise<StepResult> {
    const nowMs = explicitNowMs ?? this.getNowMs();
    return this.dispatch({ opId, nowMs, auth, event }, explicitNowMs === undefined);
  }

  private scheduleDrain(yieldMacrotask = false): void {
    if (this.draining) return;
    this.draining = true;
    const run = () => {
      this.drainOneTick();
    };
    if (yieldMacrotask) {
      setImmediate(run);
    } else {
      queueMicrotask(run);
    }
  }

  private drainOneTick(): void {
    let processedAgent = false;
    try {
      while (this.humanQueue.length > 0) {
        const humanTask = this.humanQueue.shift()!;
        try {
          const res = this.processSingle(humanTask.envelope, humanTask.serverTime);
          humanTask.resolve(res);
        } catch (err) {
          humanTask.reject(err);
        }
      }
      if (this.agentQueue.length > 0) {
        const agentTask = this.agentQueue.shift()!;
        processedAgent = true;
        try {
          const res = this.processSingle(agentTask.envelope, agentTask.serverTime);
          agentTask.resolve(res);
        } catch (err) {
          agentTask.reject(err);
        }
      }
    } finally {
      this.draining = false;
      if (this.humanQueue.length > 0) {
        this.scheduleDrain(false);
      } else if (this.agentQueue.length > 0) {
        this.scheduleDrain(processedAgent);
      }
    }
  }

  private processSingle(rawEnvelope: EventEnvelope, serverTime: boolean): StepResult {
    const isHuman = rawEnvelope.auth.origin.kind === 'Human';
    if (isHuman) {
      this.metrics = { ...this.metrics, humanDispatches: this.metrics.humanDispatches + 1 };
    } else {
      this.metrics = { ...this.metrics, agentDispatches: this.metrics.agentDispatches + 1 };
    }

    if (
      !isHuman &&
      this.state.taskStatus === 'HALTED' &&
      rawEnvelope.event.kind !== 'EffectTransition' &&
      rawEnvelope.event.kind !== 'OriginUndo' &&
      rawEnvelope.event.kind !== 'ExpireUndoWindow'
    ) {
      this.suppressedHaltedCount += 1;
      if (this.suppressedHaltedCount > 1 && this.suppressedHaltedCount % this.haltRejectionAggThreshold !== 0) {
        this.metrics = {
          ...this.metrics,
          aggregatedHaltDrops: this.metrics.aggregatedHaltDrops + 1,
        };
        return {
          state: this.state,
          decision: { code: 'HALT', reason: this.state.haltReason ?? 'TASK_HALTED' },
          intents: [],
          logEntry: null,
          idempotentReplay: false,
          schemaRejected: false,
        };
      }
    } else if (this.state.taskStatus !== 'HALTED') {
      this.suppressedHaltedCount = 0;
    }

    // Ingress boundary: redact secrets and buffer large fields. Nothing reaches the BlobStore before step() accepts.
    const dp1 = prepareDp1Envelope(
      rawEnvelope,
      this.maxInlinePayloadBytes,
      this.state.policy.maxEventBytes,
      this.fieldOffloadThresholdBytes,
    );
    if (!dp1.ok) {
      return {
        state: this.state,
        decision: { code: 'REJECT', reason: dp1.reason },
        intents: [],
        logEntry: null,
        idempotentReplay: false,
        schemaRejected: true,
      };
    }

    const preparedEnvelope = dp1.envelope;
    // The human lane overtakes the agent lane, so an operation submitted earlier can reach the kernel
    // later. A server-assigned time is then raised to the state time. An explicit time stays as given,
    // and the kernel rejects it when it goes back (CLOCK_REGRESSION).
    const effectiveNowMs = serverTime
      ? Math.max(preparedEnvelope.nowMs, this.state.lastNowMs)
      : preparedEnvelope.nowMs;

    const cleanEnvelope: EventEnvelope = {
      ...preparedEnvelope,
      nowMs: effectiveNowMs,
    };

    const prevSpentLen = this.state.spentApprovals.length;
    const prevSpentLast = this.state.spentApprovals[prevSpentLen - 1] ?? null;
    const result = step(this.state, cleanEnvelope, this.hooks);

    const newSpentLast =
      result.state.spentApprovals[result.state.spentApprovals.length - 1] ?? null;
    const spentApprovalId =
      result.logEntry?.kind === 'FinalizeBatch' &&
      result.logEntry.applied &&
      newSpentLast !== null &&
      (result.state.spentApprovals.length !== prevSpentLen || newSpentLast !== prevSpentLast)
        ? newSpentLast
        : null;
    const clusterUpdate =
      result.state.clusters !== this.state.clusters
        ? (result.state.clusters[result.state.clusters.length - 1] ?? null)
        : null;
    const ev = cleanEnvelope.event;
    const effectStatusAfter =
      ev.kind === 'EffectTransition'
        ? (result.state.effects.find((e) => e.effectId === ev.effectId)?.status ?? null)
        : null;

    if (result.logEntry !== null) {
      if (result.logEntry.applied && dp1.pendingBlobs.length > 0) {
        this.metrics = {
          ...this.metrics,
          offloadedBlobs: this.metrics.offloadedBlobs + dp1.pendingBlobs.length,
        };
      }
      this.store.commitStep(result.logEntry, cleanEnvelope, result.intents, cleanEnvelope.nowMs, {
        pendingBlobs: dp1.pendingBlobs,
        spentApprovalId,
        clusterUpdate,
        effectStatusAfter,
      });
      if (cleanEnvelope.nowMs > this.lastPersistedNowMs) {
        this.lastPersistedNowMs = cleanEnvelope.nowMs;
      }
    }
    if (result.idempotentReplay) {
      this.metrics = { ...this.metrics, idempotentReplays: this.metrics.idempotentReplays + 1 };
    }
    this.state = result.state;
    return result;
  }

  close(): void {
    this.store.close();
  }
}

export { createInitialState };
