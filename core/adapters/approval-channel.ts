import { createKeyringSignatureVerifier, hashBinding } from '../kernel/index.ts';
import type { ApprovalToken, Binding } from '../kernel/index.ts';

/**
 * How a request for approval reaches a human. A channel only carries the request and, at most,
 * brings back a signed token. The kernel checks every token again before it accepts it.
 */

export interface ApprovalNotice {
  readonly attemptId: string;
  readonly scopeId: string;
  readonly toolId: string;
  readonly reason: string | null;
  readonly binding: Binding;
  readonly bindingHash: string;
  readonly diffSummary: readonly string[];
  /** The latest moment the requester is ready to wait for. A token may expire sooner. */
  readonly expiresAtMs: number;
}

export interface ApprovalChannel {
  readonly name: string;
  /** Announces a pending approval. May return a signed token when the channel answers at once. */
  notify(notice: ApprovalNotice): Promise<ApprovalToken | null>;
}

/**
 * Default channel. It sends nothing: the attempt stays in the pending list of `certal status`
 * until the operator runs `certal approve <attemptId>` with the local Ed25519 key.
 */
export class LocalCliApprovalChannel implements ApprovalChannel {
  readonly name = 'local-cli';

  async notify(_notice: ApprovalNotice): Promise<ApprovalToken | null> {
    return null;
  }
}

/** True when `token` is an Ed25519-signed approval of exactly this attempt content by a known operator key. */
export function isValidSignedApproval(token: unknown, notice: ApprovalNotice, publicKeys: Readonly<Record<string, string>>): token is ApprovalToken {
  if (typeof token !== 'object' || token === null) return false;
  const t = token as Partial<ApprovalToken>;
  if (typeof t.approvalId !== 'string' || typeof t.humanId !== 'string' || t.attemptId !== notice.attemptId) return false;
  if (typeof t.expiresAtMs !== 'number' || t.singleUse !== true || !t.binding || !t.signature) return false;
  if (t.signature.algorithm !== 'Ed25519') return false;
  const bindingHash = hashBinding(t.binding.diffHash, t.binding.scopeHash, t.binding.inputSnapshotHash);
  if (bindingHash !== notice.bindingHash) return false;
  return createKeyringSignatureVerifier({ ed25519PublicKeysPem: publicKeys }).verifyApprovalSignature({
    algorithm: 'Ed25519',
    keyId: t.signature.keyId,
    signature: t.signature.value,
    payload: { approvalId: t.approvalId, humanId: t.humanId, attemptId: t.attemptId, bindingHash, expiresAtMs: t.expiresAtMs, singleUse: true },
  });
}

/**
 * Sends the binding hash, a summary of the change and the expiry to a webhook. The receiver may
 * answer with `{ "approvalToken": ... }`. Only a token with a valid Ed25519 signature of a known
 * operator key over this exact binding is passed on. Anything else is dropped.
 */
export class WebhookApprovalChannel implements ApprovalChannel {
  readonly name = 'webhook';
  private readonly url: string;
  private readonly publicKeys: Readonly<Record<string, string>>;
  private readonly timeoutMs: number;

  constructor(url: string, publicKeys: Readonly<Record<string, string>>, timeoutMs = 10_000) {
    this.url = url;
    this.publicKeys = publicKeys;
    this.timeoutMs = timeoutMs;
  }

  async notify(notice: ApprovalNotice): Promise<ApprovalToken | null> {
    try {
      const response = await fetch(this.url, {
        method: 'POST',
        redirect: 'error',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify({
          attemptId: notice.attemptId,
          scopeId: notice.scopeId,
          toolId: notice.toolId,
          reason: notice.reason,
          binding: notice.binding,
          bindingHash: notice.bindingHash,
          diffSummary: notice.diffSummary,
          expiresAtMs: notice.expiresAtMs,
        }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!response.ok) return null;
      const answer = (await response.json()) as { approvalToken?: unknown };
      return isValidSignedApproval(answer.approvalToken, notice, this.publicKeys) ? answer.approvalToken : null;
    } catch {
      return null;
    }
  }
}
