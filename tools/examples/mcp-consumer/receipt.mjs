import { isDeepStrictEqual } from 'node:util';

// Reads one reply of certal_finalize_batch or certal_status. The decision says that Certal accepted a batch.
// Only a complete receipt for the same batch, with every effect applied, says that the effects took place.

const text = (value) => typeof value === 'string' && value.length > 0;
const object = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);

export const unknown = (reason, next = 'ask_operator') => ({ outcome: 'UNKNOWN', delivered: false, next, reason, effects: [] });

/** The receipt of a tool result, or null when the reply holds none or its two copies differ. */
function receiptOf(message) {
  const { structuredContent, content } = message?.result ?? {};
  if (!object(structuredContent)) return null;
  try {
    return isDeepStrictEqual(JSON.parse(content[0].text), structuredContent) ? structuredContent : null;
  } catch {
    return null;
  }
}

function sameBatch(receipt, batch) {
  return receipt.attemptId === batch.attemptId && receipt.inputHash === batch.inputHash
    && (batch.batchId === undefined || receipt.batchId === batch.batchId);
}

function sameEvidence({ evidence, ...receipt }) {
  if (evidence === undefined) return true;
  return object(evidence) && evidence.version === 1 && evidence.operationId === receipt.batchId && evidence.inputHash === receipt.inputHash
    && evidence.outcome === receipt.deliveryStatus && evidence.scope?.attemptId === receipt.attemptId;
}

/** The outcome of a committed batch, or null when the fields of the receipt contradict each other. */
function committed(receipt, expected) {
  const { recoveryStatus, deliveryStatus, effects } = receipt;
  if (receipt.decision !== 'ALLOW' || !Array.isArray(effects) || !effects.every((effect) => text(effect?.effectId) && text(effect.status))) return null;
  if (deliveryStatus === 'NONE') {
    if (expected !== 0 || effects.length !== 0) return null;
    if (recoveryStatus === 'APPLIED') return 'NOT_REQUESTED';
    return recoveryStatus === 'REVERSED' ? 'REVERSED' : null;
  }
  if (recoveryStatus === 'APPLIED') {
    const complete = deliveryStatus === 'APPLIED' && expected > 0 && effects.length === expected
      && new Set(effects.map((effect) => effect.effectId)).size === expected && effects.every((effect) => effect.status === 'APPLIED');
    return complete ? 'APPLIED' : null;
  }
  return ['PENDING', 'UNKNOWN', 'REFUSED', 'REVERSED'].includes(recoveryStatus) ? recoveryStatus : null;
}

function nextStep(outcome, action) {
  if (action === 'done' && (outcome === 'APPLIED' || outcome === 'NOT_REQUESTED')) return 'done';
  if (action === 'certal_status' && (outcome === 'PENDING' || outcome === 'UNKNOWN')) return 'check_status';
  return 'ask_operator';
}

/**
 * `batch` is what the caller saved before the finalize: `attemptId`, `inputHash`, the number of `effects`
 * in its operations and, once a receipt has named it, `batchId`.
 */
export function readReceipt(message, batch) {
  // The request may have run before the error was written, so the outcome is still open.
  if (message?.error) return unknown('RPC_ERROR', 'check_status');
  const receipt = receiptOf(message);
  if (!receipt) return unknown('NO_RECEIPT');
  if (receipt.decision === 'PAUSE' && receipt.recoveryStatus === undefined) {
    const waiting = receipt.attemptId === batch.attemptId && receipt.nextLegalAction === 'wait_for_operator_approval';
    return waiting ? { ...unknown(receipt.reason, 'wait_for_approval'), outcome: 'PENDING' } : unknown(receipt.reason);
  }
  // A rejected lookup says nothing about the delivery: a missing receipt is not a failed effect.
  if (receipt.recoveryStatus === undefined) return unknown(text(receipt.reason) ? receipt.reason : 'NO_RECEIPT');
  if (!sameBatch(receipt, batch)) return unknown('OTHER_BATCH');
  if (receipt.canRedeliver !== false || !sameEvidence(receipt)) return unknown('INVALID_RECEIPT');

  let outcome;
  if (receipt.batchId === undefined) {
    // Nothing is committed yet. An aborted attempt answers as an error and can no longer deliver.
    const aborted = receipt.decision === 'REJECT' && receipt.recoveryStatus === 'REFUSED' && message.result.isError === true;
    const open = receipt.decision === 'ALLOW' && receipt.recoveryStatus === 'PENDING' && message.result.isError === false;
    outcome = receipt.deliveryStatus === undefined && (aborted || open) ? receipt.recoveryStatus : null;
  } else {
    outcome = text(receipt.batchId) && message.result.isError === false ? committed(receipt, batch.effects) : null;
  }
  if (!outcome) return unknown('INVALID_RECEIPT');
  return {
    outcome,
    delivered: outcome === 'APPLIED',
    next: nextStep(outcome, receipt.nextLegalAction),
    reason: receipt.reason,
    ...(receipt.batchId === undefined ? {} : { batchId: receipt.batchId }),
    effects: receipt.effects ?? [],
  };
}
