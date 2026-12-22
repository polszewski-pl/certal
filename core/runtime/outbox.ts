import { computeScopeHash, jcs } from '../kernel/index.ts';
import type { AuthContext, Decision, EffectStatus, EventEnvelope, KernelState } from '../kernel/index.ts';
import { hydrateBlobValueStrict, isBlobPointer } from './dp1.ts';
import type { BlobStore, OutboxRecord, OutboxStore } from './store.ts';

export type DeliveryAdapterOutcome =
  | { readonly status: 'APPLIED' }
  | { readonly status: 'REFUSED'; readonly reason?: string }
  | { readonly status: 'UNKNOWN'; readonly reason?: string };

export interface OutboxTransport {
  deliver(record: OutboxRecord): Promise<DeliveryAdapterOutcome>;
  reconcile(record: OutboxRecord): Promise<DeliveryAdapterOutcome>;
  compensate(record: OutboxRecord): Promise<DeliveryAdapterOutcome>;
}

export interface OutboxDispatchSink {
  getState(): KernelState;
  getNowMs(): number;
  dispatch(envelope: EventEnvelope): Promise<{ readonly decision: Decision }>;
}

export type OutboxPreflightResult = { readonly ok: true } | { readonly ok: false; readonly reason: string };

/** Runs right before a send. It may be asynchronous, so a slow check does not hold the write loop. */
export type OutboxPreflightCheck = (
  record: OutboxRecord,
  state: KernelState,
  nowMs: number,
) => OutboxPreflightResult | Promise<OutboxPreflightResult>;

export interface OutboxWorkerOptions {
  readonly baseBackoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly systemActorId?: string;
  readonly preflightCheck?: OutboxPreflightCheck;
  readonly blobStore?: BlobStore;
}

/** A delivery in one of these states may still be applied. */
const UNSETTLED: ReadonlySet<EffectStatus> = new Set(['INTENT', 'IN_FLIGHT', 'UNKNOWN']);

function isBlobStore(candidate: unknown): candidate is BlobStore {
  return (
    typeof candidate === 'object' &&
    candidate !== null &&
    typeof (candidate as Record<string, unknown>).getBlob === 'function'
  );
}

/**
 * Outbox worker. It provides:
 * - an atomic update of outbox_intents inside commitStep once the kernel accepts an EffectTransition,
 * - full recovery of IN_FLIGHT records after a restart, including a crash before IN_FLIGHT reached the log,
 * - delivery in the order of the operations of a batch, with a stop after the first effect that was not applied,
 * - checks of approval expiry, scopeHash freshness and preflightCheck before sending,
 * - resolution of offloaded __certalBlobRef fields from the BlobStore before deliver/compensate,
 * - a strict UNKNOWN -> Reconcile path that keeps the effectKind ('Deliver' | 'Compensate').
 */
export class OutboxWorker {
  private readonly store: OutboxStore;
  private readonly transport: OutboxTransport;
  private readonly sink: OutboxDispatchSink;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly systemAuth: AuthContext;
  private readonly preflightCheck?: OutboxPreflightCheck;
  private readonly blobStore?: BlobStore;

  constructor(
    store: OutboxStore,
    transport: OutboxTransport,
    sink: OutboxDispatchSink,
    options?: OutboxWorkerOptions,
  ) {
    this.store = store;
    this.transport = transport;
    this.sink = sink;
    this.baseBackoffMs = options?.baseBackoffMs ?? 50;
    this.maxBackoffMs = options?.maxBackoffMs ?? 5_000;
    this.systemAuth = {
      origin: { kind: 'System', actorId: options?.systemActorId ?? 'outbox-worker' },
      roles: ['outbox'],
      authMethod: 'internal',
    };
    if (options?.preflightCheck !== undefined) {
      this.preflightCheck = options.preflightCheck;
    }
    const resolvedBlobStore = options?.blobStore ?? (isBlobStore(store) ? store : undefined);
    if (resolvedBlobStore !== undefined) {
      this.blobStore = resolvedBlobStore;
    }
  }

  private hydrateRecordForTransport(
    record: OutboxRecord,
  ): { readonly ok: true; readonly record: OutboxRecord } | { readonly ok: false; readonly reason: string } {
    const parsed = JSON.parse(record.payloadJson) as unknown;
    if (!isBlobPointer(parsed)) {
      return { ok: true, record };
    }
    if (!this.blobStore) {
      return { ok: false, reason: 'BLOB_STORE_UNAVAILABLE' };
    }
    const hydrated = hydrateBlobValueStrict(parsed, this.blobStore);
    if (!hydrated.ok) {
      return { ok: false, reason: `BLOB_NOT_FOUND:${hydrated.missingBlobHash}` };
    }
    return {
      ok: true,
      record: {
        ...record,
        payloadJson: jcs(hydrated.value),
      },
    };
  }

  private deterministicOpId(phase: string, record: OutboxRecord): string {
    return `outbox:${phase}:${record.effectId}:${record.effectKind}:${record.attempts}`;
  }

  private computeBackoffMs(attempts: number): number {
    const exp = Math.min(attempts, 10);
    return Math.min(this.baseBackoffMs * 2 ** exp, this.maxBackoffMs);
  }

  /** The kernel state lists effects in the order of commits and operations. The stores do not know that order. */
  private inBatchOrder(items: readonly OutboxRecord[]): readonly OutboxRecord[] {
    const { effects } = this.sink.getState();
    const position = new Map(effects.map((effect, index) => [effect.effectId, index]));
    const of = (item: OutboxRecord): number => position.get(item.effectId) ?? effects.length;
    return [...items].sort((a, b) => of(a) - of(b));
  }

  /**
   * An effect is sent only when every effect before it in its batch was applied. A failure stops the whole
   * batch, because releases before 0.6.5 could record one for a later effect first.
   */
  private batchOrder(item: OutboxRecord): { readonly kind: 'SEND' | 'STOP' } | { readonly kind: 'WAIT'; readonly effectId: string } {
    const { batches, effects } = this.sink.getState();
    const ids = batches.find((batch) => batch.effectIds.includes(item.effectId))?.effectIds ?? [];
    const open = effects.filter((effect) => ids.includes(effect.effectId) && effect.status !== 'APPLIED');
    if (open.some((effect) => !UNSETTLED.has(effect.status))) return { kind: 'STOP' };
    const earlier = open.find((effect) => ids.indexOf(effect.effectId) < ids.indexOf(item.effectId));
    return earlier ? { kind: 'WAIT', effectId: earlier.effectId } : { kind: 'SEND' };
  }

  /** The reason why an effect must not be sent at this moment. */
  private staleReason(item: OutboxRecord, nowMs: number): string | null {
    if (item.approvalExpiresAtMs !== null && nowMs > item.approvalExpiresAtMs) return 'APPROVAL_EXPIRED_BEFORE_SEND';
    if (item.scopeHash === null) return null;
    const liveScopeHash = computeScopeHash(this.sink.getState(), item.scopeId, item.classId, nowMs);
    return liveScopeHash === item.scopeHash ? null : 'SCOPE_STALE_BEFORE_SEND';
  }

  private isHalted(): boolean {
    return this.sink.getState().taskStatus === 'HALTED';
  }

  /**
   * On startup after a crash, switches orphaned IN_FLIGHT records to UNKNOWN
   * and reconciles the kernel state, including a crash before IN_FLIGHT reached the log.
   */
  async recoverInFlight(): Promise<number> {
    const nowMs = this.sink.getNowMs();
    const recovered = this.store.recoverInFlight(nowMs);
    for (const rec of recovered) {
      const stateEff = this.sink.getState().effects.find((e) => e.effectId === rec.effectId);
      if (
        stateEff &&
        (stateEff.status === 'INTENT' ||
          stateEff.status === 'IN_FLIGHT' ||
          stateEff.status === 'COMP_INTENT' ||
          stateEff.status === 'COMP_IN_FLIGHT')
      ) {
        await this.sink.dispatch({
          opId: this.deterministicOpId('recover', rec),
          nowMs: this.sink.getNowMs(),
          auth: this.systemAuth,
          event: {
            kind: 'EffectTransition',
            effectId: rec.effectId,
            outcome: 'UNKNOWN',
            recoveredFromCrash: true,
            reason: 'RECOVERED_IN_FLIGHT_ON_BOOT',
          },
        });
      }
    }
    return recovered.length;
  }

  /**
   * Processes one round of ready outbox records. Returns the number of records handled.
   */
  async processOnce(): Promise<number> {
    const nowMs = this.sink.getNowMs();
    const items = this.inBatchOrder(this.store.listActionable(nowMs));
    let processed = 0;

    for (const item of items) {
      let currentNow = this.sink.getNowMs();

      // Checks before the first send: approval expiry, scopeHash freshness and the optional domain preflight
      if (item.status === 'INTENT' && item.effectKind === 'Deliver') {
        const order = this.batchOrder(item);
        if (order.kind === 'WAIT') {
          // Not an event. Both records wake together, because a halted task gets no later round.
          const earlier = this.store.getOutboxRecord(order.effectId);
          const due = earlier && earlier.status !== 'IN_FLIGHT' ? earlier.nextRetryAtMs : currentNow + this.baseBackoffMs;
          if (due > currentNow) this.store.setNextRetryAt(item.effectId, due, currentNow);
          continue;
        }
        let abortReason = order.kind === 'STOP' ? 'EARLIER_EFFECT_NOT_APPLIED' : this.staleReason(item, currentNow);
        // A halted task starts no delivery. The record stays until the operator resets the task.
        if (abortReason === null && this.isHalted()) continue;
        if (abortReason === null && this.preflightCheck !== undefined) {
          const input = this.hydrateRecordForTransport(item);
          const check = input.ok
            ? await this.preflightCheck(input.record, this.sink.getState(), currentNow)
            : input;
          // Other events may have run in the meantime, and the kernel refuses an event from the past.
          currentNow = this.sink.getNowMs();
          abortReason = check.ok ? this.staleReason(item, currentNow) : `PREFLIGHT_REJECTED:${check.reason}`;
          if (abortReason === null && this.isHalted()) continue;
        }
        if (abortReason !== null) {
          await this.sink.dispatch({
            // Releases before 0.6.5 used the phase `preflight_abort`. A refusal that they logged under it would be repeated for ever.
            opId: this.deterministicOpId('abort', item),
            nowMs: currentNow,
            auth: this.systemAuth,
            event: {
              kind: 'EffectTransition',
              effectId: item.effectId,
              outcome: 'EXPIRED_BEFORE_SEND',
              reason: abortReason,
            },
          });
          processed += 1;
          continue;
        }
      }

      // 1. Write ahead to disk BEFORE calling the external transport
      const wasUnknown = item.status === 'UNKNOWN';
      const inFlight = this.store.transitionToInFlight(item.effectId, currentNow);
      if (!inFlight) continue;

      if (!wasUnknown) {
        const transRes = await this.sink.dispatch({
          opId: this.deterministicOpId('inflight', inFlight),
          nowMs: currentNow,
          auth: this.systemAuth,
          event: {
            kind: 'EffectTransition',
            effectId: item.effectId,
            outcome: 'IN_FLIGHT',
          },
        });
        if (transRes.decision.code !== 'ALLOW') {
          processed += 1;
          continue;
        }
      }

      // 2. Call the external transport. Never Deliver again for UNKNOWN. Resolve __certalBlobRef first.
      let outcome: DeliveryAdapterOutcome;
      try {
        if (wasUnknown) {
          const input = this.hydrateRecordForTransport(inFlight);
          outcome = input.ok ? await this.transport.reconcile(input.record) : { status: 'UNKNOWN', reason: input.reason };
        } else {
          const hydrated = this.hydrateRecordForTransport(inFlight);
          if (!hydrated.ok) {
            outcome = { status: 'REFUSED', reason: hydrated.reason };
          } else if (hydrated.record.effectKind === 'Compensate') {
            outcome = await this.transport.compensate(hydrated.record);
          } else {
            outcome = await this.transport.deliver(hydrated.record);
          }
        }
      } catch (err) {
        outcome = {
          status: 'UNKNOWN',
          reason: err instanceof Error ? err.message : 'TRANSPORT_ERROR',
        };
      }

      // 3. Dispatch to the kernel first. commitStep updates the log and the outbox_intents status atomically.
      const afterNow = this.sink.getNowMs();
      if (outcome.status === 'APPLIED') {
        await this.sink.dispatch({
          opId: this.deterministicOpId('applied', inFlight),
          nowMs: afterNow,
          auth: this.systemAuth,
          event: {
            kind: 'EffectTransition',
            effectId: item.effectId,
            outcome: 'APPLIED',
          },
        });
      } else if (outcome.status === 'REFUSED') {
        await this.sink.dispatch({
          opId: this.deterministicOpId('refused', inFlight),
          nowMs: afterNow,
          auth: this.systemAuth,
          event: {
            kind: 'EffectTransition',
            effectId: item.effectId,
            outcome: 'REFUSED',
            ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}),
          },
        });
      } else {
        const unknownRes = await this.sink.dispatch({
          opId: this.deterministicOpId('unknown', inFlight),
          nowMs: afterNow,
          auth: this.systemAuth,
          event: {
            kind: 'EffectTransition',
            effectId: item.effectId,
            outcome: 'UNKNOWN',
            ...(outcome.reason !== undefined ? { reason: outcome.reason } : {}),
          },
        });
        if (unknownRes.decision.reason !== 'RECONCILE_EXHAUSTED' && unknownRes.decision.code !== 'HALT') {
          const retryAt = afterNow + this.computeBackoffMs(inFlight.attempts);
          this.store.setNextRetryAt(item.effectId, retryAt, afterNow);
        }
      }
      processed += 1;
    }

    return processed;
  }
}
