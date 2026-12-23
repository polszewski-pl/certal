import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';
import { DEFAULT_POLICY, createKeyringSignatureVerifier, hashCanonical } from '../kernel/index.ts';
import type { KernelEvent, KernelState } from '../kernel/index.ts';
import { SQLiteStore, replayFromStore } from '../runtime/index.ts';
import type { EventStore, StoredLogRow } from '../runtime/index.ts';
import { readStoredOperatorKeys } from './host.ts';
import { packageVersion, recoverReceipt } from './server.ts';

/**
 * Offline evidence for one attempt: the audited log, the files that the witnesses kept, and a report
 * that anybody can derive again from both. docs/evidence-bundle.md describes the format.
 */

const FORMAT = 'certal-evidence';
const VERSION = 1;
const INDEX_FILE = 'bundle.json';
const LOG_FILE = 'certal.db';
const ARTIFACT = /^evidence\/([a-f0-9]{64})\.json$/;
const DIGEST = /^[a-f0-9]{64}$/;

export class EvidenceError extends Error {}

export interface AuditedLog {
  readonly store: EventStore;
  readonly state: KernelState;
  readonly stateHash: string;
  readonly lastEntryHash: string;
  readonly replayedEntries: number;
  readonly operatorKeys: readonly string[];
}

/**
 * Replays a private copy of a log database from the first entry and compares every entry, checkpoint and index.
 * The file itself is not touched. Throws the reason when the log does not hold.
 */
export function withAuditedLog<T>(dbPath: string, use: (log: AuditedLog) => T): T {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-verify-'));
  try {
    const copy = path.join(work, LOG_FILE);
    for (const suffix of ['', '-wal', '-shm']) {
      if (fs.existsSync(dbPath + suffix)) fs.copyFileSync(dbPath + suffix, copy + suffix);
    }
    const keys = readStoredOperatorKeys(copy);
    const store = new SQLiteStore(copy);
    try {
      const replayed = replayFromStore(store, { signatureVerifier: createKeyringSignatureVerifier({ ed25519PublicKeysPem: keys }) }, { fromGenesis: true, audit: true });
      return use({ ...replayed, store, operatorKeys: Object.keys(keys) });
    } finally {
      store.close();
    }
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

type Phase = 'main' | 'probe';

export interface EvidenceReport {
  readonly attempt: {
    readonly attemptId: string;
    readonly taskId: string;
    readonly agentId: string;
    readonly toolId: string;
    readonly scopeId: string;
    readonly inputHash: string | null;
    readonly binding: { readonly diffHash: string | null; readonly scopeHash: string; readonly inputSnapshotHash: string } | null;
    readonly policyHash: string;
  };
  /** What Certal decided about the batch. */
  readonly result: { readonly outcome: 'ACCEPTED' | 'UNDONE' | 'REFUSED' | 'OPEN' | 'UNKNOWN'; readonly decision: string; readonly reason: string; readonly seq: number };
  /** What happened in the scope on the way there. An accepted batch does not clear it. */
  readonly trajectory: {
    readonly status: 'CLEAN' | 'REFUSALS' | 'OUTSIDE_CHANGE';
    readonly refusals: readonly { readonly seq: number; readonly attemptId: string | null; readonly kind: string; readonly decision: string; readonly reason: string }[];
    readonly outsideChanges: readonly { readonly seq: number; readonly actorId: string; readonly objectId: string }[];
  };
  /** Which part of that the log and the kept files can show. */
  readonly coverage: {
    readonly status: 'COMPLETE' | 'PARTIAL' | 'NONE';
    readonly fromSeq: number;
    readonly toSeq: number;
    readonly stages: readonly { readonly stage: string; readonly verdict: string; readonly evidence: Readonly<Partial<Record<Phase, string>>> }[];
    readonly gaps: readonly string[];
  };
  /** What became of the effects, from the original receipt. */
  readonly delivery: {
    readonly status: string;
    readonly effects: readonly { readonly effectId: string; readonly status: string }[];
    readonly receiptDigest: string | null;
  };
}

type ArtifactReader = (digest: string) => Buffer | null;

const attemptOf = (event: KernelEvent): string | null => ('attemptId' in event ? event.attemptId : null);
const attemptOfRow = ({ entry, envelope }: StoredLogRow): string | null =>
  attemptOf(envelope.event) ?? (entry.origin.kind === 'Agent' ? entry.origin.attemptId : null);

function resultOf(attemptId: string, state: KernelState, rows: readonly StoredLogRow[], opened: StoredLogRow, decided: StoredLogRow, committed: boolean): EvidenceReport['result'] {
  const { decision, serverSeq: seq } = decided.entry;
  const undone = rows.some(({ entry, envelope }) => envelope.event.kind === 'OriginUndo' && entry.applied && envelope.event.batchId === attemptId);
  const status = [...state.activeAttempts, ...state.recentArchivedAttempts].find((attempt) => attempt.attemptId === attemptId)?.status;
  const outcome = committed ? (undone ? 'UNDONE' : 'ACCEPTED')
    : !opened.entry.applied || status === 'ABORTED' || status === 'HALTED' ? 'REFUSED'
    // The state keeps a limited number of ended attempts.
    : status === undefined ? 'UNKNOWN' : 'OPEN';
  return { outcome, decision: decision.code, reason: decision.reason, seq };
}

function trajectoryOf(window: readonly StoredLogRow[]): EvidenceReport['trajectory'] {
  const refusals = window
    .filter(({ entry }) => entry.decision.code === 'REJECT' || entry.decision.code === 'HALT')
    .map((row) => ({ seq: row.entry.serverSeq, attemptId: attemptOfRow(row), kind: row.entry.kind, decision: row.entry.decision.code, reason: row.entry.decision.reason }));
  const outsideChanges = window.flatMap(({ entry, envelope: { event } }) =>
    event.kind === 'HumanEdit' && entry.applied ? [{ seq: entry.serverSeq, actorId: entry.origin.actorId, objectId: event.objectId }] : []);
  return { status: outsideChanges.length > 0 ? 'OUTSIDE_CHANGE' : refusals.length > 0 ? 'REFUSALS' : 'CLEAN', refusals, outsideChanges };
}

/** The digests of further files that a kept file names in its `attachments`. */
function attachmentsOf(bytes: Buffer): readonly string[] {
  try {
    const { attachments } = JSON.parse(bytes.toString('utf8')) as { attachments?: unknown };
    return Array.isArray(attachments) ? attachments.filter((digest): digest is string => typeof digest === 'string' && DIGEST.test(digest)) : [];
  } catch {
    return [];
  }
}

/** The digests of a stage are part of the operation id of its verdict. A stage in the default result mode has none. */
function evidenceOf(opId: string): Partial<Record<Phase, string>> {
  const [, main, probe] = /:v1:(?:REQUIRED|NOT_APPLICABLE):([a-f0-9]{64}|-):([a-f0-9]{64}|-)$/.exec(opId) ?? [];
  return { ...(main && main !== '-' ? { main } : {}), ...(probe && probe !== '-' ? { probe } : {}) };
}

function coverageOf(own: readonly StoredLogRow[], required: readonly string[], fromSeq: number, toSeq: number, read: ArtifactReader): EvidenceReport['coverage'] {
  const gaps: string[] = [];
  let kept = 0;
  const look = (name: string, digest: string): Buffer | null => {
    const bytes = read(digest);
    if (bytes === null) gaps.push(`${name}:FILE_MISSING`);
    else kept += 1;
    return bytes;
  };
  const stages = own.flatMap(({ entry, envelope: { event } }) => {
    if (event.kind !== 'WitnessVerdict') return [];
    const evidence = evidenceOf(entry.opId);
    if (evidence.main === undefined) gaps.push(`${event.stage}:NO_DIGEST`);
    for (const phase of ['main', 'probe'] as const) {
      const digest = evidence[phase];
      const bytes = digest === undefined ? null : look(`${event.stage}:${phase}`, digest);
      if (bytes) for (const attachment of attachmentsOf(bytes)) look(`${event.stage}:${phase}:attachment`, attachment);
    }
    return [{ stage: event.stage, verdict: event.verdict, evidence }];
  });
  for (const stage of required) if (!stages.some((found) => found.stage === stage)) gaps.push(`${stage}:NO_VERDICT`);
  if (required.length === 0 && stages.length === 0) gaps.push('NO_CHECK_REQUIRED');
  return { status: gaps.length === 0 ? 'COMPLETE' : kept > 0 ? 'PARTIAL' : 'NONE', fromSeq, toSeq, stages, gaps };
}

/** Derives the report of an attempt from the log and the kept files alone. */
export function evidenceReport({ store, state }: AuditedLog, attemptId: string, read: ArtifactReader): EvidenceReport {
  const rows = store.readLogFrom(0);
  const opened = rows.find(({ envelope }) => envelope.event.kind === 'OpenAttempt' && envelope.event.attemptId === attemptId);
  if (opened?.envelope.event.kind !== 'OpenAttempt') throw new EvidenceError('ATTEMPT_NOT_FOUND');
  const { taskId, toolId, scopeId, executorId: agentId } = opened.envelope.event;

  const accepts = ({ entry }: StoredLogRow) => entry.kind === 'FinalizeBatch' && entry.applied && entry.decision.code === 'ALLOW';
  const own = rows.filter((row) => attemptOfRow(row) === attemptId);
  const committed = own.find(accepts);
  const decided = committed ?? (own.at(-1) as StoredLogRow);
  const previous = rows.findLast((row) => row.entry.serverSeq < opened.entry.serverSeq && row.entry.scopeId === scopeId && accepts(row));
  const fromSeq = (previous?.entry.serverSeq ?? 0) + 1;
  const toSeq = decided.entry.serverSeq;
  const window = rows.filter(({ entry }) => entry.scopeId === scopeId && entry.serverSeq >= fromSeq && entry.serverSeq <= toSeq);

  const policies = rows.flatMap(({ entry, envelope: { event } }) => (event.kind === 'PolicyUpdated' && entry.applied && entry.serverSeq <= toSeq ? [event.policy] : []));
  const required = policies.findLast((policy) => policy.requiredWitnessStages !== undefined)?.requiredWitnessStages ?? DEFAULT_POLICY.requiredWitnessStages;
  const submitted = own.find(({ entry }) => entry.kind === 'SubmitBatch')?.entry;
  const receipt = recoverReceipt(state, store, agentId, { attemptId });

  return {
    attempt: {
      attemptId, taskId, agentId, toolId, scopeId,
      inputHash: receipt.inputHash ?? null,
      binding: submitted ? { diffHash: submitted.diffHash, scopeHash: submitted.scopeHash, inputSnapshotHash: submitted.inputSnapshotHash } : null,
      policyHash: hashCanonical('policy_history', 1, policies),
    },
    result: resultOf(attemptId, state, rows, opened, decided, committed !== undefined),
    trajectory: trajectoryOf(window),
    coverage: coverageOf(own, required, fromSeq, toSeq, read),
    delivery: receipt.batchId === undefined
      ? { status: committed ? 'UNKNOWN' : 'NOT_COMMITTED', effects: [], receiptDigest: null }
      : {
          status: receipt.deliveryStatus === 'NONE' ? 'NOT_REQUESTED' : receipt.recoveryStatus ?? 'UNKNOWN',
          effects: receipt.effects ?? [],
          receiptDigest: receipt.evidence?.evidenceDigest ?? null,
        },
  };
}

const sha256 = (bytes: Buffer): string => createHash('sha256').update(bytes).digest('hex');

interface BundleIndex {
  readonly format: string;
  readonly version: number;
  readonly createdBy: string;
  readonly lastEntryHash: string;
  readonly files: Readonly<Record<string, string>>;
  readonly report: EvidenceReport;
}

/** Writes the bundle of an attempt into a new directory. `artifacts` is the directory that a witness keeps its files in. */
export function exportEvidence(dbPath: string, attemptId: string, artifacts: string | null, target: string): BundleIndex {
  if (fs.existsSync(target)) throw new EvidenceError('TARGET_EXISTS');
  const work = `${target}.partial`;
  fs.mkdirSync(path.join(work, 'evidence'), { recursive: true });
  try {
    const log = path.join(work, LOG_FILE);
    // One consistent file, also while a server writes to the database.
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try { db.prepare('VACUUM INTO ?').run(log); } finally { db.close(); }

    const files: Record<string, string> = {};
    const collect = (digest: string): Buffer | null => {
      const file = `${digest}.json`;
      if (artifacts === null || !fs.existsSync(path.join(artifacts, file))) return null;
      const bytes = fs.readFileSync(path.join(artifacts, file));
      if (sha256(bytes) !== digest) throw new EvidenceError(`FILE_CHANGED:${file}`);
      fs.writeFileSync(path.join(work, 'evidence', file), bytes);
      files[`evidence/${file}`] = digest;
      return bytes;
    };
    const { report, lastEntryHash } = withAuditedLog(log, (audited) => ({ report: evidenceReport(audited, attemptId, collect), lastEntryHash: audited.lastEntryHash }));
    files[LOG_FILE] = sha256(fs.readFileSync(log));
    const index: BundleIndex = { format: FORMAT, version: VERSION, createdBy: `certal ${packageVersion()}`, lastEntryHash, files, report };
    fs.writeFileSync(path.join(work, INDEX_FILE), `${JSON.stringify(index, null, 2)}\n`);
    fs.renameSync(work, target);
    return index;
  } finally {
    fs.rmSync(work, { recursive: true, force: true });
  }
}

export interface BundleCheck {
  readonly status: 'VERIFIED' | 'REJECTED';
  readonly problems: readonly string[];
  /** Derived from the files of the bundle, never copied from its index. Null when they do not hold. */
  readonly report: EvidenceReport | null;
  readonly lastEntryHash: string | null;
}

function readIndex(dir: string): BundleIndex | null {
  try {
    const index = JSON.parse(fs.readFileSync(path.join(dir, INDEX_FILE), 'utf8')) as BundleIndex;
    const valid = index.format === FORMAT && typeof index.files === 'object' && index.files !== null && typeof index.report?.attempt?.attemptId === 'string';
    return valid ? index : null;
  } catch {
    return null;
  }
}

/** Every file of the bundle must be known, present and unchanged. */
function fileProblems(dir: string, files: Readonly<Record<string, string>>): string[] {
  const present = fs.readdirSync(dir, { recursive: true, withFileTypes: true })
    .filter((entry) => !entry.isDirectory())
    .map((entry) => path.relative(dir, path.join(entry.parentPath, entry.name)).split(path.sep).join('/'));
  const problems = present.filter((file) => file !== INDEX_FILE && !Object.hasOwn(files, file)).map((file) => `FILE_UNKNOWN:${file}`);
  if (!Object.hasOwn(files, LOG_FILE)) problems.push(`FILE_MISSING:${LOG_FILE}`);
  for (const [file, digest] of Object.entries(files)) {
    const artifact = ARTIFACT.exec(file)?.[1];
    if (file !== LOG_FILE && artifact === undefined) problems.push(`FILE_NOT_ALLOWED:${file}`);
    else if (!present.includes(file)) problems.push(`FILE_MISSING:${file}`);
    else if (sha256(fs.readFileSync(path.join(dir, file))) !== digest || (artifact !== undefined && artifact !== digest)) problems.push(`FILE_CHANGED:${file}`);
  }
  return problems;
}

/** Checks a bundle without a server, a witness or a write to the bundle. */
export function verifyEvidence(dir: string): BundleCheck {
  const rejected = (problems: readonly string[]): BundleCheck => ({ status: 'REJECTED', problems, report: null, lastEntryHash: null });
  const index = readIndex(dir);
  if (!index) return rejected(['INVALID_INDEX']);
  if (index.version !== VERSION) return rejected([`UNSUPPORTED_VERSION:${String(index.version)}`]);
  const problems = fileProblems(dir, index.files);
  if (problems.length > 0) return rejected(problems);

  try {
    return withAuditedLog(path.join(dir, LOG_FILE), (audited) => {
      const used = new Set<string>();
      const report = evidenceReport(audited, index.report.attempt.attemptId, (digest) => {
        if (!Object.hasOwn(index.files, `evidence/${digest}.json`)) return null;
        used.add(`evidence/${digest}.json`);
        return fs.readFileSync(path.join(dir, 'evidence', `${digest}.json`));
      });
      const names = Object.keys(report) as (keyof EvidenceReport)[];
      const differ = [
        ...names.filter((name) => !isDeepStrictEqual(report[name], index.report[name])).map((name) => `REPORT_DIFFERS:${name}`),
        ...Object.keys(index.report).filter((name) => !Object.hasOwn(report, name)).map((name) => `REPORT_DIFFERS:${name}`),
        ...(audited.lastEntryHash === index.lastEntryHash ? [] : ['REPORT_DIFFERS:lastEntryHash']),
        ...Object.keys(index.files).filter((file) => file !== LOG_FILE && !used.has(file)).map((file) => `FILE_NOT_REFERENCED:${file}`),
      ];
      return { status: differ.length === 0 ? 'VERIFIED' : 'REJECTED', problems: differ, report, lastEntryHash: audited.lastEntryHash };
    });
  } catch (error) {
    return rejected([error instanceof EvidenceError ? error.message : `LOG_NOT_VALID:${String((error as Error).message ?? error)}`]);
  }
}
