import { createHash } from 'node:crypto';

export const HASH_ALG = 'sha256-jcs-v1' as const;
export type HashAlgorithm = typeof HASH_ALG;

/**
 * Compares two strings by UTF-16 code units, as RFC 8785 (JCS) requires.
 */
export function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

/**
 * Single-pass RFC 8785 (JCS) serialization. It does not clone objects
 * and sorts keys once. It rejects floating-point numbers.
 */
export function jcs(value: unknown): string {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (typeof value === 'number') {
    if (!Number.isFinite(value) || !Number.isInteger(value) || !Number.isSafeInteger(value)) {
      throw new Error(`FLOAT_NOT_ALLOWED_IN_HASH: number not allowed: ${String(value)}`);
    }
    return Object.is(value, -0) ? '0' : String(value);
  }
  if (typeof value === 'bigint') {
    return JSON.stringify(value.toString(10));
  }
  if (Array.isArray(value)) {
    const parts: string[] = [];
    for (let i = 0; i < value.length; i += 1) {
      const item = value[i];
      parts.push(item === undefined ? 'null' : jcs(item));
    }
    return `[${parts.join(',')}]`;
  }
  if (typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16);
    const parts: string[] = [];
    for (let i = 0; i < keys.length; i += 1) {
      const key = keys[i]!;
      const prop = record[key];
      if (prop !== undefined) {
        parts.push(`${JSON.stringify(key)}:${jcs(prop)}`);
      }
    }
    return `{${parts.join(',')}}`;
  }
  throw new Error(`UNSUPPORTED_JCS_TYPE: unsupported type ${typeof value}`);
}

/**
 * Computes a SHA-256 hash with domain separation and a schema version:
 * SHA-256("certal:v1:" + domain + ":" + schemaVersion + "\0" + JCS(payload))
 */
export function hashCanonical(domain: string, schemaVersion: number, payload: unknown): string {
  if (!Number.isInteger(schemaVersion) || schemaVersion < 1) {
    throw new Error(`INVALID_SCHEMA_VERSION: ${String(schemaVersion)}`);
  }
  const canonical = jcs(payload);
  const preimage = `certal:v1:${domain}:${schemaVersion}\0${canonical}`;
  return createHash('sha256').update(preimage, 'utf8').digest('hex');
}

/**
 * Deep-freezes an object so tests can prove that the kernel does not mutate its input.
 */
export function deepFreeze<T>(value: T): T {
  if (value === null || typeof value !== 'object') {
    return value;
  }
  if (!Object.isFrozen(value)) {
    Object.freeze(value);
  }
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length; i += 1) {
      deepFreeze(value[i]);
    }
  } else {
    const record = value as Record<string, unknown>;
    for (const key of Object.keys(record)) {
      deepFreeze(record[key]);
    }
  }
  return value;
}

/**
 * Sorts a copy of the array by a deterministic string key.
 */
export function sortDeterministically<T>(items: readonly T[], keyOf: (item: T) => string): readonly T[] {
  return [...items].sort((a, b) => compareUtf16(keyOf(a), keyOf(b)));
}
