import { createHmac, sign, timingSafeEqual, verify } from 'node:crypto';
import { hashCanonical, jcs } from './jcs.ts';

export type SignatureAlgorithm = 'HMAC-SHA256' | 'Ed25519';

export interface ApprovalSignaturePayload {
  readonly approvalId: string;
  readonly humanId: string;
  readonly attemptId: string;
  readonly bindingHash: string;
  readonly expiresAtMs: number;
  readonly singleUse: true;
}

export interface SignatureVerificationInput {
  readonly algorithm: SignatureAlgorithm;
  readonly keyId: string;
  readonly signature: string;
  readonly payload: ApprovalSignaturePayload;
}

export interface SignatureVerifier {
  verifyApprovalSignature(input: SignatureVerificationInput): boolean;
}

export interface KeyringConfig {
  readonly hmacSecrets?: Readonly<Record<string, string>>;
  readonly ed25519PublicKeysPem?: Readonly<Record<string, string>>;
}

function approvalSignaturePreimage(payload: ApprovalSignaturePayload): Buffer {
  return Buffer.from(`certal:v1:approval_sig:1\0${jcs(payload)}`, 'utf8');
}

/**
 * Builds a deterministic verifier for approval signatures (HMAC-SHA256 and Ed25519).
 */
export function createKeyringSignatureVerifier(keyring: KeyringConfig): SignatureVerifier {
  return {
    verifyApprovalSignature(input: SignatureVerificationInput): boolean {
      const message = approvalSignaturePreimage(input.payload);
      if (input.algorithm === 'HMAC-SHA256') {
        const secret = keyring.hmacSecrets?.[input.keyId];
        if (!secret) return false;
        const expected = createHmac('sha256', secret).update(message).digest('hex');
        const actualBuf = Buffer.from(input.signature, 'utf8');
        const expectedBuf = Buffer.from(expected, 'utf8');
        if (actualBuf.length !== expectedBuf.length) return false;
        return timingSafeEqual(actualBuf, expectedBuf);
      }
      if (input.algorithm === 'Ed25519') {
        const pem = keyring.ed25519PublicKeysPem?.[input.keyId];
        if (!pem) return false;
        try {
          const sigBuf = Buffer.from(input.signature, 'base64');
          return verify(null, message, pem, sigBuf);
        } catch {
          return false;
        }
      }
      return false;
    },
  };
}

/**
 * Signs an approval token with an HMAC-SHA256 key. For use outside the kernel and in tests.
 */
export function signApprovalHmac(secret: string, payload: ApprovalSignaturePayload): string {
  return createHmac('sha256', secret).update(approvalSignaturePreimage(payload)).digest('hex');
}

/**
 * Signs an approval token with an Ed25519 private key in PEM format. Returns base64.
 */
export function signApprovalEd25519(privateKeyPem: string, payload: ApprovalSignaturePayload): string {
  return sign(null, approvalSignaturePreimage(payload), privateKeyPem).toString('base64');
}

export function hashBinding(
  diffHash: string,
  scopeHash: string,
  inputSnapshotHash: string,
): string {
  return hashCanonical('binding', 1, { diffHash, scopeHash, inputSnapshotHash });
}
