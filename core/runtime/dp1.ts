import { hashCanonical, jcs } from '../kernel/jcs.ts';
import type { EventEnvelope, KernelEvent } from '../kernel/types.ts';
import type { BlobStore, PendingBlob } from './store.ts';

/**
 * Narrow pattern for secret keys at the ingress boundary. It keeps legitimate fields
 * such as designTokens, tokenBudget, maxTokens, fencingToken and tokenizer.
 */
const SECRET_KEY_PATTERN =
  /^(?:api[-_]?key|.*[-_]api[-_]?key|.*secret.*|client[-_]?secret|password|passwd|private[-_]?key|.*[-_]private[-_]?key|authorization|bearer|credential|credentials|access[-_]?token|auth[-_]?token|refresh[-_]?token|id[-_]?token|session[-_]?token|api[-_]?token)$/i;

const SECRET_VALUE_PATTERNS: readonly RegExp[] = [
  /Bearer\s+[A-Za-z0-9\-._~+/]+=*/gi,
  /sk-[A-Za-z0-9]{16,}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /AKIA[0-9A-Z]{16}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
];

export interface BlobPointer {
  readonly __certalBlobRef: true;
  readonly blobHash: string;
  readonly byteSize: number;
}

export function isBlobPointer(v: unknown): v is BlobPointer {
  return (
    typeof v === 'object' &&
    v !== null &&
    (v as Record<string, unknown>).__certalBlobRef === true &&
    typeof (v as Record<string, unknown>).blobHash === 'string' &&
    typeof (v as Record<string, unknown>).byteSize === 'number'
  );
}

function redactString(input: string): { value: string; count: number } {
  let current = input;
  let count = 0;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    const regex = new RegExp(pattern.source, pattern.flags);
    current = current.replace(regex, () => {
      count += 1;
      return '[REDACTED]';
    });
  }
  return { value: current, count };
}

function redactRecursive(value: unknown, keyHint?: string): { value: unknown; count: number } {
  if (keyHint && SECRET_KEY_PATTERN.test(keyHint)) {
    if (value === undefined) return { value: undefined, count: 0 };
    return { value: '[REDACTED]', count: 1 };
  }
  if (
    value === null ||
    typeof value === 'boolean' ||
    typeof value === 'number' ||
    typeof value === 'bigint'
  ) {
    return { value, count: 0 };
  }
  if (typeof value === 'string') {
    return redactString(value);
  }
  if (Array.isArray(value)) {
    let count = 0;
    const out: unknown[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const res = redactRecursive(value[i]);
      count += res.count;
      out.push(res.value);
    }
    return { value: out, count };
  }
  if (typeof value === 'object') {
    let count = 0;
    const record = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(record)) {
      const prop = record[key];
      if (prop === undefined) continue;
      const res = redactRecursive(prop, key);
      count += res.count;
      out[key] = res.value;
    }
    return { value: out, count };
  }
  return { value, count: 0 };
}

/**
 * Deterministic redaction of secrets and PII at the ingress boundary, before canonicalization and storage.
 */
export function redactSecrets<T>(payload: T): { sanitized: T; redactedCount: number } {
  const res = redactRecursive(payload);
  return {
    sanitized: res.value as T,
    redactedCount: res.count,
  };
}

/**
 * Enforces the hard event size limit in bytes before the event enters the log chain.
 */
export function assertEventSizeLimit(payload: unknown, maxBytes = 65_536): number {
  const serialized = jcs(payload);
  const byteLength = Buffer.byteLength(serialized, 'utf8');
  if (byteLength > maxBytes) {
    throw new Error(`EVENT_SIZE_LIMIT_EXCEEDED: ${byteLength} > ${maxBytes}`);
  }
  return byteLength;
}

export interface Dp1PreparedEnvelope {
  readonly ok: true;
  readonly envelope: EventEnvelope;
  readonly redactedCount: number;
  readonly pendingBlobs: readonly PendingBlob[];
}

export interface Dp1RejectedEnvelope {
  readonly ok: false;
  readonly reason: 'EVENT_SIZE_LIMIT_EXCEEDED' | 'FLOAT_NOT_ALLOWED' | 'SCHEMA_INVALID';
}

function maybeBufferField(
  val: unknown,
  thresholdBytes: number,
  pending: PendingBlob[],
): unknown {
  if (val === undefined || val === null) return val;
  const serialized = jcs(val);
  const byteSize = Buffer.byteLength(serialized, 'utf8');
  if (byteSize <= thresholdBytes) {
    return val;
  }
  const blobHash = hashCanonical('blob', 1, val);
  if (!pending.some((b) => b.blobHash === blobHash)) {
    pending.push({ blobHash, byteSize, payloadJson: serialized });
  }
  const ptr: BlobPointer = { __certalBlobRef: true, blobHash, byteSize };
  return ptr;
}

function offloadHeavyFields(
  event: KernelEvent,
  fieldOffloadThresholdBytes: number,
): { readonly event: KernelEvent; readonly pendingBlobs: readonly PendingBlob[] } {
  const pending: PendingBlob[] = [];
  if (event.kind === 'SubmitBatch') {
    const ops = event.ops.map((op) => {
      const beforeValue = maybeBufferField(op.beforeValue, fieldOffloadThresholdBytes, pending);
      const afterValue = maybeBufferField(op.afterValue, fieldOffloadThresholdBytes, pending);
      const externalEffect = op.externalEffect
        ? {
            ...op.externalEffect,
            actionPayload: maybeBufferField(
              op.externalEffect.actionPayload,
              fieldOffloadThresholdBytes,
              pending,
            ),
            ...(op.externalEffect.inversePayload !== undefined
              ? {
                  inversePayload: maybeBufferField(
                    op.externalEffect.inversePayload,
                    fieldOffloadThresholdBytes,
                    pending,
                  ),
                }
              : {}),
          }
        : undefined;
      return {
        ...op,
        beforeValue,
        afterValue,
        ...(externalEffect !== undefined ? { externalEffect } : {}),
      };
    });
    const firstBlob = pending[0];
    return {
      pendingBlobs: pending,
      event: {
        ...event,
        ops,
        ...(firstBlob !== undefined
          ? { blobRef: { blobHash: firstBlob.blobHash, byteSize: firstBlob.byteSize } }
          : {}),
      },
    };
  }
  if (event.kind === 'HumanEdit') {
    const value = maybeBufferField(event.value, fieldOffloadThresholdBytes, pending);
    return {
      pendingBlobs: pending,
      event: {
        ...event,
        value,
      },
    };
  }
  return { pendingBlobs: [], event };
}

/**
 * Restores the original value behind a __certalBlobRef pointer from the BlobStore.
 */
export function hydrateBlobValue(value: unknown, blobStore: BlobStore): unknown {
  if (isBlobPointer(value)) {
    const loaded = blobStore.getBlob(value.blobHash);
    return loaded !== null ? loaded : value;
  }
  return value;
}

/**
 * Strict variant: restores the value behind a __certalBlobRef pointer and reports a missing blob.
 */
export function hydrateBlobValueStrict(
  value: unknown,
  blobStore: BlobStore,
): { readonly ok: true; readonly value: unknown } | { readonly ok: false; readonly missingBlobHash: string } {
  if (isBlobPointer(value)) {
    const loaded = blobStore.getBlob(value.blobHash);
    if (loaded === null) {
      return { ok: false, missingBlobHash: value.blobHash };
    }
    return { ok: true, value: loaded };
  }
  return { ok: true, value };
}

/**
 * Ingress boundary: redacts secrets, buffers the offload of large single fields (nothing is written
 * before step() accepts the event) and checks the hard event size limit.
 */
export function prepareDp1Envelope(
  rawEnvelope: EventEnvelope,
  maxInlinePayloadBytes: number,
  maxEventBytes: number,
  fieldOffloadThresholdBytes = 4_096,
): Dp1PreparedEnvelope | Dp1RejectedEnvelope {
  let redactedEvent: KernelEvent;
  let redactedCount: number;
  let bytes: number;

  try {
    const red = redactSecrets(rawEnvelope.event);
    redactedEvent = red.sanitized;
    redactedCount = red.redactedCount;
    bytes = Buffer.byteLength(jcs(redactedEvent), 'utf8');
  } catch (err) {
    const msg = err instanceof Error ? err.message : '';
    if (msg.startsWith('FLOAT_NOT_ALLOWED_IN_HASH')) {
      return { ok: false, reason: 'FLOAT_NOT_ALLOWED' };
    }
    return { ok: false, reason: 'SCHEMA_INVALID' };
  }

  let finalEvent = redactedEvent;
  let pendingBlobs: readonly PendingBlob[] = [];

  if (bytes > maxInlinePayloadBytes) {
    const offloaded = offloadHeavyFields(redactedEvent, fieldOffloadThresholdBytes);
    finalEvent = offloaded.event;
    pendingBlobs = offloaded.pendingBlobs;
    try {
      bytes = Buffer.byteLength(jcs(finalEvent), 'utf8');
    } catch {
      return { ok: false, reason: 'SCHEMA_INVALID' };
    }
  }

  if (bytes > maxEventBytes) {
    return { ok: false, reason: 'EVENT_SIZE_LIMIT_EXCEEDED' };
  }

  const envelope: EventEnvelope = {
    ...rawEnvelope,
    event: finalEvent,
    ...(redactedCount > 0 ? { dp1Meta: { redactedCount } } : {}),
  };

  return {
    ok: true,
    envelope,
    redactedCount,
    pendingBlobs,
  };
}
