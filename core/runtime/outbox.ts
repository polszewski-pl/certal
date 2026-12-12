import { computeScopeHash, jcs } from '../kernel/index.ts';
import type { AuthContext, Decision, EventEnvelope, KernelState } from '../kernel/index.ts';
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
    const items = this.store.listActionable(nowMs);
    let processed = 0;

    for (const item of items) {
      const currentNow = this.sink.getNowMs();

      // Checks before the first send: approval expiry, scopeHash freshness and the optional domain preflight
      if (item.status === 'INTENT' && item.effectKind === 'Deliver') {
        let abortReason: string | null = null;
        if (item.approvalExpiresAtMs !== null && currentNow > item.approvalExpiresAtMs) {
          abortReason = 'APPROVAL_EXPIRED_BEFORE_SEND';
        } else if (item.scopeHash !== null) {
          const liveScopeHash = computeScopeHash(
            this.sink.getState(),
            item.scopeId,
            item.classId,
            currentNow,
          );
          if (liveScopeHash !== item.scopeHash) {
            abortReason = 'SCOPE_STALE_BEFORE_SEND';
          }
        }
        if (abortReason === null && this.preflightCheck !== undefined) {
          const input = this.hydrateRecordForTransport(item);
          const check = input.ok
            ? await this.preflightCheck(input.record, this.sink.getState(), currentNow)
            : input;
          if (!check.ok) {
            abortReason = `PREFLIGHT_REJECTED:${check.reason}`;
          }
        }
        if (abortReason !== null) {
          await this.sink.dispatch({
            opId: this.deterministicOpId('preflight_abort', item),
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
