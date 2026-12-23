import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { isDeepStrictEqual } from 'node:util';
import { DEFAULT_POLICY, createKeyringSignatureVerifier, hashCanonical } from '../kernel/index.ts';
import type { KernelState } from '../kernel/index.ts';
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

/** The log does not hold. The message says where. */
export class LogError extends Error {}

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
 * The file itself is not touched. Throws a LogError when the log does not hold.
 */
export function withAuditedLog<T>(dbPath: string, use: (log: AuditedLog) => T, visit?: (state: KernelState) => void): T {
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-verify-'));
  let result: T;
  try {
    const copy = path.join(work, LOG_FILE);
    for (const suffix of ['', '-wal', '-shm']) {
      if (fs.existsSync(dbPath + suffix)) fs.copyFileSync(dbPath + suffix, copy + suffix);
    }
    const keys = readStoredOperatorKeys(copy);
    let store: SQLiteStore | undefined;
    try {
      let replayed: ReturnType<typeof replayFromStore>;
      try {
        store = new SQLiteStore(copy);
        replayed = replayFromStore(store, { signatureVerifier: createKeyringSignatureVerifier({ ed25519PublicKeysPem: keys }) }, { fromGenesis: true, audit: true, ...(visit ? { visit } : {}) });
      } catch (error) {
        throw new LogError(String((error as Error).message ?? error));
      }
      result = use({ ...replayed, store, operatorKeys: Object.keys(keys) });
    } finally {
      store?.close();
    }
  } catch (error) {
    try {
      fs.rmSync(work, { recursive: true, force: true });
    } catch {
      // A database that could not be opened may stay locked on Windows. Its own error matters more.
    }
    throw error;
  }
  fs.rmSync(work, { recursive: true, force: true });
  return result;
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
  readonly result: { readonly outcome: 'ACCEPTED' | 'PARTLY_UNDONE' | 'UNDONE' | 'REFUSED' | 'OPEN'; readonly decision: string; readonly reason: string; readonly seq: number };
  /** What happened to the same objects on the way there. An accepted batch does not clear it. */
  readonly trajectory: {
    readonly status: 'CLEAN' | 'REFUSALS' | 'OUTSIDE_CHANGE';
    readonly fromSeq: number;
    readonly toSeq: number;
    readonly refusals: readonly { readonly seq: number; readonly attemptId: string; readonly kind: string; readonly decision: string; readonly reason: string }[];
    readonly outsideChanges: readonly { readonly seq: number; readonly actorId: string; readonly kind: string; readonly target: string }[];
  };
  /** Which checks of this attempt the log and the kept files can show. */
  readonly coverage: {
    readonly status: 'COMPLETE' | 'PARTIAL' | 'NONE';
    readonly stages: readonly { readonly stage: string; readonly verdict: string; readonly evidence: Readonly<Partial<Record<Phase, string>>> }[];
    readonly gaps: readonly string[];
  };
  /** What became of the effects, as in the original receipt. */
  readonly delivery: {
    readonly status: string;
    readonly effects: readonly { readonly effectId: string; readonly status: string }[];
  };
}

type ArtifactReader = (digest: string) => Buffer | null;

const seqOf = (row: StoredLogRow): number => row.entry.serverSeq;
const attemptOf = ({ entry, envelope: { event } }: StoredLogRow): string | null =>
  'attemptId' in event ? event.attemptId : entry.origin.kind === 'Agent' ? entry.origin.attemptId : null;
const accepts = ({ entry }: StoredLogRow): boolean => entry.kind === 'FinalizeBatch' && entry.applied && entry.decision.code === 'ALLOW';

/** The steps of an attempt that decide about its change. Leases only coordinate the agents. */
const STEPS: readonly string[] = ['OpenAttempt', 'SubmitBatch', 'WitnessVerdict', 'FinalizeBatch', 'CancelAttempt'];

const waits = ({ entry: { decision } }: StoredLogRow): boolean => decision.code === 'PAUSE' && /^[A-Z_]*APPROVAL(_REQUIRED)?$/.test(decision.reason);

/**
 * The steps that Certal stopped. A wait for an approval is not a refusal. While one attempt waits, the task is
 * paused, and the steps of all others stop with the same reason. So only an attempt that asked for the approval waits.
 */
function refusedIn(rows: readonly StoredLogRow[]): readonly StoredLogRow[] {
  const asked = new Set(rows.filter((row) => row.entry.applied && waits(row)).map(attemptOf));
  return rows.filter((row) => STEPS.includes(row.entry.kind) && row.entry.decision.code !== 'ALLOW' && !(waits(row) && asked.has(attemptOf(row))));
}

interface Attempt {
  readonly rows: readonly StoredLogRow[];
  readonly agentId: string;
  readonly objects: ReadonlySet<string>;
  readonly acceptedAt: number | null;
  /** The entry of an undo that restored a field of the batch, and if it restored all of them. */
  readonly undone: { readonly seq: number; readonly all: boolean } | null;
}

/** The attempts in a scope, with all their steps: the kernel logs some refusals without the scope. */
function attemptsIn(scopeId: string, rows: readonly StoredLogRow[]): ReadonlyMap<string, Attempt> {
  const byId = [...Map.groupBy(rows.filter((row) => attemptOf(row) !== null), (row) => attemptOf(row) as string)]
    .filter(([, own]) => own.some(({ entry }) => entry.scopeId === scopeId));
  const undos = new Map(rows.flatMap(({ entry, envelope: { event } }) =>
    event.kind === 'OriginUndo' && entry.undoReport !== undefined && entry.undoReport.appliedFields.length > 0
      ? [[event.batchId, { seq: entry.serverSeq, all: entry.undoReport.skippedConflicts.length === 0 }] as const] : []));
  return new Map(byId.map(([id, own]) => {
    const accepted = own.find(accepts);
    return [id, {
      rows: own,
      agentId: own[0]?.entry.origin.actorId ?? '',
      objects: new Set(own.flatMap(({ envelope: { event } }) => (event.kind === 'SubmitBatch' ? event.ops.map((op) => op.objectId) : []))),
      acceptedAt: accepted ? seqOf(accepted) : null,
      undone: undos.get(id) ?? null,
    }];
  }));
}

type LastAccepted = ReadonlyMap<string | undefined, number>;

/** For every object of the attempt, and for the whole scope under `undefined`, the last batch that was accepted before it. */
function lastAccepted(own: Attempt, others: readonly Attempt[]): LastAccepted {
  const from = seqOf(own.rows[0] as StoredLogRow);
  const settled = others.filter(({ acceptedAt, undone }) => acceptedAt !== null && acceptedAt < from && (undone === null || undone.seq > from));
  const last = (list: readonly Attempt[]) => list.reduce((seq, { acceptedAt }) => Math.max(seq, acceptedAt ?? 0), 0);
  return new Map([[undefined, last(settled)], ...[...own.objects].map((object) => [object, last(settled.filter(({ objects }) => objects.has(object)))] as const)]);
}

/**
 * What other attempts did to the same objects after their last accepted version.
 * An attempt that was stopped before it proposed anything counts for its agent, since the last accepted batch of the scope.
 */
function relatedRows(own: Attempt, others: readonly Attempt[], accepted: LastAccepted): readonly StoredLogRow[] {
  return others.flatMap(({ rows, agentId, objects }) => {
    const shared = objects.size > 0 ? [...own.objects].filter((object) => objects.has(object))
      : agentId === own.agentId && refusedIn(rows).length > 0 ? [undefined] : [];
    const since = shared.reduce((seq, object) => Math.min(seq, accepted.get(object) ?? 0), Number.POSITIVE_INFINITY);
    return rows.filter((row) => seqOf(row) > since);
  });
}

function trajectoryOf(own: Attempt, others: readonly Attempt[], scope: readonly StoredLogRow[], toSeq: number): EvidenceReport['trajectory'] {
  const accepted = lastAccepted(own, others);
  const rows = [...own.rows, ...relatedRows(own, others, accepted)].filter((row) => seqOf(row) <= toSeq).sort((a, b) => seqOf(a) - seqOf(b));
  const start = seqOf(rows[0] as StoredLogRow);
  const refusals = refusedIn(rows).map((row) => ({
    seq: seqOf(row), attemptId: attemptOf(row) as string, kind: row.entry.kind, decision: row.entry.decision.code, reason: row.entry.decision.reason,
  }));
  const outsideChanges = scope.flatMap(({ entry, envelope: { event } }): EvidenceReport['trajectory']['outsideChanges'] => {
    const { serverSeq: seq, origin: { actorId } } = entry;
    if (seq > toSeq) return [];
    const sinceAccepted = (object: string) => seq > (accepted.get(object) ?? seq);
    // A reported edit took place, also when the halted task did not take it over.
    if (event.kind === 'HumanEdit' && (seq >= start || sinceAccepted(event.objectId))) return [{ seq, actorId, kind: event.kind, target: event.objectId }];
    return event.kind === 'OriginUndo' && entry.applied && (seq >= start || entry.undoReport?.appliedFields.some(({ objectId }) => sinceAccepted(objectId))) ? [{ seq, actorId, kind: event.kind, target: event.batchId }] : [];
  });
  return {
    status: outsideChanges.length > 0 ? 'OUTSIDE_CHANGE' : refusals.length > 0 ? 'REFUSALS' : 'CLEAN',
    fromSeq: Math.min(start, outsideChanges[0]?.seq ?? start), toSeq, refusals, outsideChanges,
  };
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

function coverageOf(own: readonly StoredLogRow[], required: readonly string[], read: ArtifactReader): EvidenceReport['coverage'] {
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
    else if (event.verdict === 'UNKNOWN' && evidence.probe === undefined) gaps.push(`${event.stage}:probe:NO_DIGEST`);
    for (const phase of ['main', 'probe'] as const) {
      const digest = evidence[phase];
      const bytes = digest === undefined ? null : look(`${event.stage}:${phase}`, digest);
      if (bytes) for (const attachment of attachmentsOf(bytes)) look(`${event.stage}:${phase}:attachment`, attachment);
    }
    return [{ stage: event.stage, verdict: event.verdict, evidence }];
  });
  for (const stage of required) if (!stages.some((found) => found.stage === stage)) gaps.push(`${stage}:NO_VERDICT`);
  return { status: gaps.length === 0 ? 'COMPLETE' : kept > 0 ? 'PARTIAL' : 'NONE', stages, gaps };
}

/** The last states that still held the attempt and its batch. The kernel drops old ones, and later work must not change a report. */
interface LastStates { attempt: KernelState | null; batch: KernelState | null }

/** Derives the report of an attempt from the log and the kept files alone. */
function evidenceReport({ store }: AuditedLog, last: LastStates, attemptId: string, read: ArtifactReader): EvidenceReport {
  const log = store.readLogFrom(0);
  const opened = log.find(({ envelope }) => envelope.event.kind === 'OpenAttempt' && envelope.event.attemptId === attemptId);
  if (opened?.envelope.event.kind !== 'OpenAttempt') throw new EvidenceError('ATTEMPT_NOT_FOUND');
  const { taskId, toolId, scopeId, executorId: agentId } = opened.envelope.event;

  const own = attemptsIn(scopeId, log).get(attemptId) as Attempt;
  const committed = own.rows.find(accepts);
  const decided = committed ?? (own.rows.findLast(({ entry }) => STEPS.includes(entry.kind)) as StoredLogRow);
  const toSeq = seqOf(decided);
  // What another attempt did after the decision is not part of the way there.
  const others = [...attemptsIn(scopeId, log.filter((row) => seqOf(row) <= toSeq))].flatMap(([id, attempt]) => (id === attemptId ? [] : [attempt]));

  const batches = own.rows.filter(({ entry }) => entry.kind === 'SubmitBatch');
  const submitted = batches.findLast(({ entry }) => entry.applied) ?? batches.at(-1);
  const ops = submitted?.envelope.event.kind === 'SubmitBatch' ? submitted.envelope.event.ops : null;
  const policies = log.flatMap(({ entry, envelope: { event } }) => (event.kind === 'PolicyUpdated' && entry.applied && entry.serverSeq <= toSeq ? [event.policy] : []));
  const required = policies.findLast((policy) => policy.requiredWitnessStages !== undefined)?.requiredWitnessStages ?? DEFAULT_POLICY.requiredWitnessStages;

  const status = last.attempt && [...last.attempt.activeAttempts, ...last.attempt.recentArchivedAttempts].find((attempt) => attempt.attemptId === attemptId)?.status;
  const outcome = committed ? (own.undone ? (own.undone.all ? 'UNDONE' : 'PARTLY_UNDONE') : 'ACCEPTED')
    : status === 'ABORTED' || status === 'HALTED' || refusedIn(own.rows).includes(decided) ? 'REFUSED' : 'OPEN';
  const receipt = last.batch && recoverReceipt(last.batch, store, agentId, { attemptId });

  return {
    attempt: {
      attemptId, taskId, agentId, toolId, scopeId,
      inputHash: ops && hashCanonical('batch_ops', 1, ops),
      binding: submitted ? { diffHash: submitted.entry.diffHash, scopeHash: submitted.entry.scopeHash, inputSnapshotHash: submitted.entry.inputSnapshotHash } : null,
      policyHash: hashCanonical('policy_history', 1, policies),
    },
    result: { outcome, decision: decided.entry.decision.code, reason: decided.entry.decision.reason, seq: toSeq },
    trajectory: trajectoryOf(own, others, log.filter(({ entry }) => entry.scopeId === scopeId), toSeq),
    coverage: coverageOf(own.rows, required, read),
    delivery: receipt
      ? {
          status: receipt.deliveryStatus === 'NONE' ? 'NOT_REQUESTED' : receipt.recoveryStatus ?? 'UNKNOWN',
          effects: receipt.effects ?? [],
        }
      : { status: 'NOT_COMMITTED', effects: [] },
  };
}

function reportFrom<T>(dbPath: string, attemptId: string, read: ArtifactReader, use: (report: EvidenceReport, lastEntryHash: string) => T): T {
  const last: LastStates = { attempt: null, batch: null };
  const visit = (state: KernelState) => {
    const held = (list: readonly { readonly attemptId: string }[]) => list.some((item) => item.attemptId === attemptId);
    if (held(state.activeAttempts) || held(state.recentArchivedAttempts)) last.attempt = state;
    if (held(state.batches)) last.batch = state;
  };
  return withAuditedLog(dbPath, (audited) => use(evidenceReport(audited, last, attemptId, read), audited.lastEntryHash), visit);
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
  fs.mkdirSync(path.dirname(target), { recursive: true });
  const work = fs.mkdtempSync(`${target}-`);
  try {
    fs.mkdirSync(path.join(work, 'evidence'));
    const log = path.join(work, LOG_FILE);
    // One consistent file, also while a server writes to the database.
    const db = new DatabaseSync(dbPath, { readOnly: true });
    try {
      db.exec('PRAGMA busy_timeout = 5000');
      db.prepare('VACUUM INTO ?').run(log);
    } finally { db.close(); }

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
    const { report, lastEntryHash } = reportFrom(log, attemptId, collect, (derived, hash) => ({ report: derived, lastEntryHash: hash }));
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
    const used = new Set<string>();
    const read = (digest: string) => {
      if (!Object.hasOwn(index.files, `evidence/${digest}.json`)) return null;
      used.add(`evidence/${digest}.json`);
      return fs.readFileSync(path.join(dir, 'evidence', `${digest}.json`));
    };
    return reportFrom(path.join(dir, LOG_FILE), index.report.attempt.attemptId, read, (report, lastEntryHash) => {
      const names = Object.keys(report) as (keyof EvidenceReport)[];
      const differ = [
        ...names.filter((name) => !isDeepStrictEqual(report[name], index.report[name])).map((name) => `REPORT_DIFFERS:${name}`),
        ...Object.keys(index.report).filter((name) => !Object.hasOwn(report, name)).map((name) => `REPORT_DIFFERS:${name}`),
        ...(lastEntryHash === index.lastEntryHash ? [] : ['REPORT_DIFFERS:lastEntryHash']),
        ...Object.keys(index.files).filter((file) => file !== LOG_FILE && !used.has(file)).map((file) => `FILE_NOT_REFERENCED:${file}`),
      ];
      return { status: differ.length === 0 ? 'VERIFIED' : 'REJECTED', problems: differ, report, lastEntryHash };
    });
  } catch (error) {
    return rejected([error instanceof EvidenceError ? error.message : `LOG_NOT_VALID:${String((error as Error).message ?? error)}`]);
  }
}
