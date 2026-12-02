import { createHash, createPublicKey, generateKeyPairSync, randomBytes, sign, verify } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { hashBinding, jcs, signApprovalEd25519 } from '../kernel/index.ts';
import type { ApprovalToken, Binding } from '../kernel/index.ts';

/**
 * The operator's Ed25519 key. It signs approval tokens and the commands that the CLI sends to a
 * running server. The private key lives in the operator's home directory, never in a repository.
 */

export interface OperatorKey {
  readonly keyId: string;
  readonly publicKeyPem: string;
  readonly privateKeyPem: string;
}

export interface SignedOperatorCommand {
  readonly body: { readonly command: string; readonly args: unknown; readonly issuedAtMs: number; readonly nonce: string };
  readonly keyId: string;
  readonly signature: string;
}

const COMMAND_DOMAIN = 'certal:v1:operator_cmd:1\0';
/** A signed command is accepted only this close to the server clock. */
export const COMMAND_MAX_AGE_MS = 60_000;

/** Directory of operator secrets. `CERTAL_HOME` overrides the default `~/.certal`. */
export function operatorHome(): string {
  return process.env.CERTAL_HOME ?? path.join(os.homedir(), '.certal');
}

export function operatorKeyPath(): string {
  return path.join(operatorHome(), 'operator.key');
}

/**
 * Directory of the per-agent bearer tokens of the HTTP transport for one project. It is in the
 * operator home, not in the project, so an agent that can read the project files does not find
 * the token of another agent there.
 */
export function agentTokenDir(projectDir: string): string {
  return path.join(operatorHome(), 'run', projectId(projectDir), 'agents');
}

/** A short id of a project directory, for the files that the operator home keeps about it. */
export function projectId(projectDir: string): string {
  return createHash('sha256').update(path.resolve(projectDir)).digest('hex').slice(0, 16);
}

/**
 * File that records which manifest the operator last accepted for a project. It is in the
 * operator home, so a process that can only write the project cannot change it.
 */
export function manifestPinPath(projectDir: string): string {
  return path.join(operatorHome(), 'manifests', `${projectId(projectDir)}.json`);
}

export function keyIdOf(publicKeyPem: string): string {
  const der = createPublicKey(publicKeyPem).export({ type: 'spki', format: 'der' });
  return `op-${createHash('sha256').update(der).digest('hex').slice(0, 16)}`;
}

function fromPrivatePem(privateKeyPem: string): OperatorKey {
  const publicKeyPem = createPublicKey(privateKeyPem).export({ type: 'spki', format: 'pem' }).toString();
  return { keyId: keyIdOf(publicKeyPem), publicKeyPem, privateKeyPem };
}

/** Reads the operator key. Returns null when there is none. */
export function loadOperatorKey(file = operatorKeyPath()): OperatorKey | null {
  if (!fs.existsSync(file)) return null;
  return fromPrivatePem(fs.readFileSync(file, 'utf8'));
}

/**
 * Creates the operator key when it does not exist yet. The file is written with mode 0600.
 * On Windows the mode has no effect, and the file is protected by the profile directory only.
 */
export function ensureOperatorKey(file = operatorKeyPath()): { readonly key: OperatorKey; readonly created: boolean } {
  const existing = loadOperatorKey(file);
  if (existing) return { key: existing, created: false };
  const { privateKey } = generateKeyPairSync('ed25519');
  const privateKeyPem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, privateKeyPem, { mode: 0o600, flag: 'wx' });
  return { key: fromPrivatePem(privateKeyPem), created: true };
}

/** Builds an approval token for the content of an attempt and signs it with the operator key. */
export function signApprovalToken(
  key: OperatorKey,
  input: { readonly approvalId: string; readonly humanId: string; readonly attemptId: string; readonly binding: Binding; readonly expiresAtMs: number },
): ApprovalToken {
  const value = signApprovalEd25519(key.privateKeyPem, {
    approvalId: input.approvalId,
    humanId: input.humanId,
    attemptId: input.attemptId,
    bindingHash: hashBinding(input.binding.diffHash, input.binding.scopeHash, input.binding.inputSnapshotHash),
    expiresAtMs: input.expiresAtMs,
    singleUse: true,
  });
  return { ...input, singleUse: true, signature: { algorithm: 'Ed25519', keyId: key.keyId, value } };
}

export function signOperatorCommand(key: OperatorKey, command: string, args: unknown, nowMs: number): SignedOperatorCommand {
  const body = { command, args, issuedAtMs: nowMs, nonce: randomBytes(12).toString('hex') };
  const signature = sign(null, Buffer.from(COMMAND_DOMAIN + jcs(body), 'utf8'), key.privateKeyPem).toString('base64');
  return { body, keyId: key.keyId, signature };
}

/** Checks the signature of a command against the operator keys of the manifest. It does not check age or replay. */
export function verifyOperatorCommand(signed: SignedOperatorCommand, publicKeys: Readonly<Record<string, string>>): boolean {
  const pem = publicKeys[signed.keyId];
  if (!pem) return false;
  try {
    return verify(null, Buffer.from(COMMAND_DOMAIN + jcs(signed.body), 'utf8'), pem, Buffer.from(signed.signature, 'base64'));
  } catch {
    return false;
  }
}
