import { DatabaseSync } from 'node:sqlite';
import type { StatementSync } from 'node:sqlite';
import {
  HASH_ALG,
  SCHEMA_VERSION,
  computeEffectPayloadHash,
  computeStateHash,
  createInitialState,
  hashCanonical,
  jcs,
  step,
} from '../kernel/index.ts';
import type {
  CheckpointSnapshot,
  ClusterRecord,
  Decision,
  DeterministicHooks,
  EffectKeyRecord,
  EffectStatus,
  EventEnvelope,
  Intent,
  KernelState,
  LogEntry,
  OpIndexRecord,
  UndoReport,
} from '../kernel/index.ts';

export type OutboxRecordStatus =
  | 'INTENT'
  | 'IN_FLIGHT'
  | 'APPLIED'
  | 'UNKNOWN'
  | 'RECONCILE_EXHAUSTED'
  | 'REFUSED'
  | 'EXPIRED_BEFORE_SEND';

export interface OutboxRecord {
  readonly effectId: string;
  /** The key that the agent gave, or the key of a compensation. */
  readonly effectKey: string;
  readonly effectKind: 'Deliver' | 'Compensate';
  readonly batchId: string;
  readonly scopeId: string;
  readonly classId: string;
  readonly recipientId: string;
  readonly supportsCas: boolean;
  readonly payloadJson: string;
  readonly scopeHash: string | null;
  readonly approvalExpiresAtMs: number | null;
  readonly status: OutboxRecordStatus;
  readonly attempts: number;
  readonly nextRetryAtMs: number;
  readonly updatedAtMs: number;
}

export interface StoredEffectKey extends EffectKeyRecord {
  readonly recipientId: string;
  readonly effectKey: string;
}

/** The effect keys that a step takes: one for each delivery that it starts. */
export function effectKeysOf(intents: readonly Intent[]): StoredEffectKey[] {
  const out: StoredEffectKey[] = [];
  for (const intent of intents) {
    if (intent.kind !== 'Deliver') continue;
    out.push({ recipientId: intent.recipientId, effectKey: intent.effectKey, effectId: intent.effectId, payloadHash: computeEffectPayloadHash(intent.payload) });
  }
  return out;
}

export interface StoredLogRow {
  readonly entry: LogEntry;
  readonly envelope: EventEnvelope;
}

/** A large field value waiting to be written to the BlobStore once the kernel accepts its event. */
export interface PendingBlob {
  readonly blobHash: string;
  readonly byteSize: number;
  readonly payloadJson: string;
}

export interface CommitStepExtras {
  readonly pendingBlobs?: readonly PendingBlob[];
  readonly spentApprovalId?: string | null;
  readonly clusterUpdate?: ClusterRecord | null;
  readonly effectStatusAfter?: EffectStatus | null;
}

type CheckpointIndex = Required<Pick<DeterministicHooks, 'lookupOpId' | 'isApprovalSpent' | 'lookupEffectKey' | 'lookupClusterOutcome'>>;

function clusterAt(maxSeq: number, clean: number | null, violation: number | null): 'CLEAN' | 'VIOLATION' | null {
  if (violation !== null && violation <= maxSeq) return 'VIOLATION';
  return clean !== null && clean <= maxSeq ? 'CLEAN' : null;
}

export interface EventStore {
  /** Point lookups limited to the checkpoint prefix. Older stores may provide only the bulk readers below. */
  checkpointIndex?(maxSeq: number): CheckpointIndex;
  getLastPersistedNowMs(): number;
  getLastServerSeq(): number;
  lookupOpId(opId: string): OpIndexRecord | null;
  isApprovalSpent(approvalId: string): boolean;
  lookupClusterOutcome(toolId: string, clusterId: string): 'CLEAN' | 'VIOLATION' | null;
  /** The first use of an effect key of a recipient, or null. Kept for every effect, also one that the state dropped. */
  lookupEffectKey(recipientId: string, effectKey: string): EffectKeyRecord | null;
  readEffectKeysUpTo(maxSeq: number): readonly StoredEffectKey[];
  readOpIndexUpTo(maxSeq: number): readonly OpIndexRecord[];
  readSpentApprovalsUpTo(maxSeq: number): readonly string[];
  readClustersUpTo(
    maxSeq: number,
  ): readonly { readonly toolId: string; readonly clusterId: string; readonly outcome: 'CLEAN' | 'VIOLATION' }[];
  commitStep(
    entry: LogEntry,
    envelope: EventEnvelope,
    intents: readonly Intent[],
    nowMs: number,
    extras?: CommitStepExtras,
  ): void;
  readLogAt?(serverSeq: number): StoredLogRow | null;
  readLogFrom(fromSeqExclusive: number): readonly StoredLogRow[];
  saveCheckpoint(snapshot: CheckpointSnapshot): void;
  loadLatestCheckpoint(): CheckpointSnapshot | null;
  /** Every stored checkpoint, oldest first. */
  readCheckpoints(): readonly CheckpointSnapshot[];
  /** The first place where an index column of the log disagrees with the entry it belongs to, or null. */
  findLogColumnMismatch(): string | null;
  replay(
    hooks?: DeterministicHooks,
  ): {
    readonly state: KernelState;
    readonly stateHash: string;
    readonly lastEntryHash: string;
    readonly replayedEntries: number;
  };
  close(): void;
}

export interface OutboxStore {
  listActionable(nowMs: number): readonly OutboxRecord[];
  nextActionAt?(): number | null;
  getOutboxRecord(effectId: string): OutboxRecord | null;
  recoverInFlight(nowMs: number): readonly OutboxRecord[];
  transitionToInFlight(effectId: string, nowMs: number): OutboxRecord | null;
  setNextRetryAt(effectId: string, nextRetryAtMs: number, nowMs: number): void;
}

export interface BlobStore {
  putBlob(data: unknown): { readonly blobHash: string; readonly byteSize: number };
  getBlob(blobHash: string): unknown | null;
}

export interface UnifiedStore extends EventStore, OutboxStore, BlobStore {}

function intentsToOutboxRecords(intents: readonly Intent[], nowMs: number): OutboxRecord[] {
  const out: OutboxRecord[] = [];
  for (const intent of intents) {
    if (intent.kind === 'Deliver') {
      out.push({
        effectId: intent.effectId,
        effectKey: intent.effectKey,
        effectKind: 'Deliver',
        batchId: intent.batchId,
        scopeId: intent.scopeId,
        classId: intent.classId,
        recipientId: intent.recipientId,
        supportsCas: intent.supportsCas,
        payloadJson: jcs(intent.payload),
        scopeHash: intent.postCommitScopeHash,
        approvalExpiresAtMs: intent.approvalExpiresAtMs,
        status: 'INTENT',
        attempts: 0,
        nextRetryAtMs: nowMs,
        updatedAtMs: nowMs,
      });
    } else if (intent.kind === 'Compensate') {
      out.push({
        effectId: intent.compensationId,
        effectKey: intent.effectKey,
        effectKind: 'Compensate',
        batchId: intent.originalEffectId,
        scopeId: '*',
        classId: '*',
        recipientId: intent.recipientId,
        supportsCas: intent.supportsCas,
        payloadJson: jcs(intent.inversePayload),
        scopeHash: null,
        approvalExpiresAtMs: null,
        status: 'INTENT',
        attempts: 0,
        nextRetryAtMs: nowMs,
        updatedAtMs: nowMs,
      });
    }
  }
  return out;
}

function resolveOutboxStatusFromStep(
  entry: LogEntry,
  envelope: EventEnvelope,
  effectStatusAfter?: EffectStatus | null,
): { readonly effectId: string; readonly status: OutboxRecordStatus } | null {
  if (envelope.event.kind !== 'EffectTransition') return null;
  const effId = envelope.event.effectId;
  if (effectStatusAfter !== undefined && effectStatusAfter !== null) {
    switch (effectStatusAfter) {
      case 'RECONCILE_EXHAUSTED':
        return { effectId: effId, status: 'RECONCILE_EXHAUSTED' };
      case 'UNKNOWN':
      case 'COMP_UNKNOWN':
        return { effectId: effId, status: 'UNKNOWN' };
      case 'APPLIED':
      case 'COMPENSATED':
        return { effectId: effId, status: 'APPLIED' };
      case 'DELIVERY_FAILED':
      case 'COMP_FAILED':
      case 'MANUAL_COMPENSATION_REQUIRED':
        return { effectId: effId, status: 'REFUSED' };
      case 'ABORTED_EXPIRED':
        return { effectId: effId, status: 'EXPIRED_BEFORE_SEND' };
      default:
        return null;
    }
  }
  if (entry.decision.reason === 'RECONCILE_EXHAUSTED') {
    return { effectId: effId, status: 'RECONCILE_EXHAUSTED' };
  }
  if (entry.decision.reason === 'APPROVAL_EXPIRED_BEFORE_SEND') {
    return { effectId: effId, status: 'EXPIRED_BEFORE_SEND' };
  }
  if (!entry.applied) return null;
  switch (envelope.event.outcome) {
    case 'APPLIED':
      return { effectId: effId, status: 'APPLIED' };
    case 'REFUSED':
      return { effectId: effId, status: 'REFUSED' };
    case 'UNKNOWN':
      return { effectId: effId, status: 'UNKNOWN' };
    case 'EXPIRED_BEFORE_SEND':
      return { effectId: effId, status: 'EXPIRED_BEFORE_SEND' };
    default:
      return null;
  }
}

function toOpIndexRecord(entry: LogEntry): OpIndexRecord {
  return {
    opId: entry.opId,
    payloadHash: entry.payloadHash,
    decision: entry.decision,
    applied: entry.applied,
    serverSeq: entry.serverSeq,
    ...(entry.undoReport !== undefined ? { undoReport: entry.undoReport } : {}),
  };
}

/**
 * In-memory EventStore + OutboxStore + BlobStore for fast tests and interleaving search.
 */
export class InMemoryStore implements UnifiedStore {
  private lastNowMs = 0;
  private readonly logs: StoredLogRow[] = [];
  private readonly opIndex = new Map<string, OpIndexRecord>();
  private readonly spentApprovals = new Map<string, number>();
  private readonly clustersIndex = new Map<
    string,
    {
      readonly toolId: string;
      readonly clusterId: string;
      readonly firstCleanSeq: number | null;
      readonly firstViolationSeq: number | null;
    }
  >();
  private readonly outbox = new Map<string, OutboxRecord>();
  private readonly effectKeys = new Map<string, StoredEffectKey & { readonly serverSeq: number }>();
  private readonly checkpoints: CheckpointSnapshot[] = [];
  private readonly blobs = new Map<string, string>();

  getLastPersistedNowMs(): number {
    return this.lastNowMs;
  }

  getLastServerSeq(): number {
    const last = this.logs[this.logs.length - 1];
    return last ? last.entry.serverSeq : 0;
  }

  lookupOpId(opId: string): OpIndexRecord | null {
    return this.opIndex.get(opId) ?? null;
  }

  isApprovalSpent(approvalId: string): boolean {
    return this.spentApprovals.has(approvalId);
  }

  lookupClusterOutcome(toolId: string, clusterId: string): 'CLEAN' | 'VIOLATION' | null {
    const rec = this.clustersIndex.get(`${toolId}\0${clusterId}`);
    if (!rec) return null;
    return rec.firstViolationSeq !== null ? 'VIOLATION' : 'CLEAN';
  }

  lookupEffectKey(recipientId: string, effectKey: string): EffectKeyRecord | null {
    const rec = this.effectKeys.get(`${recipientId}\0${effectKey}`);
    return rec ? { effectId: rec.effectId, payloadHash: rec.payloadHash } : null;
  }

  checkpointIndex(maxSeq: number): CheckpointIndex {
    return {
      lookupOpId: (opId) => {
        const rec = this.opIndex.get(opId);
        return rec && rec.serverSeq <= maxSeq ? rec : null;
      },
      isApprovalSpent: (id) => {
        const seq = this.spentApprovals.get(id);
        return seq !== undefined && seq <= maxSeq;
      },
      lookupClusterOutcome: (toolId, clusterId) => {
        const rec = this.clustersIndex.get(`${toolId}\0${clusterId}`);
        return rec ? clusterAt(maxSeq, rec.firstCleanSeq, rec.firstViolationSeq) : null;
      },
      lookupEffectKey: (recipientId, effectKey) => {
        const rec = this.effectKeys.get(`${recipientId}\0${effectKey}`);
        return rec && rec.serverSeq <= maxSeq ? { effectId: rec.effectId, payloadHash: rec.payloadHash } : null;
      },
    };
  }

  readEffectKeysUpTo(maxSeq: number): readonly StoredEffectKey[] {
    return [...this.effectKeys.values()].filter((rec) => rec.serverSeq <= maxSeq);
  }

  readOpIndexUpTo(maxSeq: number): readonly OpIndexRecord[] {
    const out: OpIndexRecord[] = [];
    for (const rec of this.opIndex.values()) {
      if (rec.serverSeq <= maxSeq) out.push(rec);
    }
    return out;
  }

  readSpentApprovalsUpTo(maxSeq: number): readonly string[] {
    const out: string[] = [];
    for (const [id, seq] of this.spentApprovals.entries()) {
      if (seq <= maxSeq) out.push(id);
    }
    return out;
  }

  readClustersUpTo(
    maxSeq: number,
  ): readonly { readonly toolId: string; readonly clusterId: string; readonly outcome: 'CLEAN' | 'VIOLATION' }[] {
    const out: {
      readonly toolId: string;
      readonly clusterId: string;
      readonly outcome: 'CLEAN' | 'VIOLATION';
    }[] = [];
    for (const rec of this.clustersIndex.values()) {
      const hasViolation = rec.firstViolationSeq !== null && rec.firstViolationSeq <= maxSeq;
      const hasClean = rec.firstCleanSeq !== null && rec.firstCleanSeq <= maxSeq;
      if (hasViolation) {
        out.push({ toolId: rec.toolId, clusterId: rec.clusterId, outcome: 'VIOLATION' });
      } else if (hasClean) {
        out.push({ toolId: rec.toolId, clusterId: rec.clusterId, outcome: 'CLEAN' });
      }
    }
    return out;
  }

  commitStep(
    entry: LogEntry,
    envelope: EventEnvelope,
    intents: readonly Intent[],
    nowMs: number,
    extras?: CommitStepExtras,
  ): void {
    this.logs.push({ entry, envelope });
    if (!this.opIndex.has(entry.opId)) {
      this.opIndex.set(entry.opId, toOpIndexRecord(entry));
    }
    if (extras?.spentApprovalId) {
      this.spentApprovals.set(extras.spentApprovalId, entry.serverSeq);
    }
    if (extras?.clusterUpdate) {
      const cu = extras.clusterUpdate;
      const key = `${cu.toolId}\0${cu.clusterId}`;
      const existing = this.clustersIndex.get(key);
      if (cu.outcome === 'CLEAN') {
        if (!existing) {
          this.clustersIndex.set(key, {
            toolId: cu.toolId,
            clusterId: cu.clusterId,
            firstCleanSeq: entry.serverSeq,
            firstViolationSeq: null,
          });
        }
      } else {
        this.clustersIndex.set(key, {
          toolId: cu.toolId,
          clusterId: cu.clusterId,
          firstCleanSeq: existing?.firstCleanSeq ?? null,
          firstViolationSeq: existing?.firstViolationSeq ?? entry.serverSeq,
        });
      }
    }
    if (entry.applied && extras?.pendingBlobs) {
      for (const blob of extras.pendingBlobs) {
        if (!this.blobs.has(blob.blobHash)) {
          this.blobs.set(blob.blobHash, blob.payloadJson);
        }
      }
    }
    if (nowMs > this.lastNowMs) {
      this.lastNowMs = nowMs;
    }

    const outboxStatusUpdate = resolveOutboxStatusFromStep(
      entry,
      envelope,
      extras?.effectStatusAfter,
    );
    if (outboxStatusUpdate) {
      const existing = this.outbox.get(outboxStatusUpdate.effectId);
      if (existing) {
        this.outbox.set(outboxStatusUpdate.effectId, {
          ...existing,
          status: outboxStatusUpdate.status,
          updatedAtMs: nowMs,
        });
      }
    }

    for (const rec of intentsToOutboxRecords(intents, nowMs)) {
      if (!this.outbox.has(rec.effectId)) {
        this.outbox.set(rec.effectId, rec);
      }
    }
    for (const used of effectKeysOf(intents)) {
      const id = `${used.recipientId}\0${used.effectKey}`;
      if (!this.effectKeys.has(id)) this.effectKeys.set(id, { ...used, serverSeq: entry.serverSeq });
    }
  }

  readLogAt(serverSeq: number): StoredLogRow | null {
    return this.logs.find(({ entry }) => entry.serverSeq === serverSeq) ?? null;
  }

  readLogFrom(fromSeqExclusive: number): readonly StoredLogRow[] {
    return this.logs.filter((row) => row.entry.serverSeq > fromSeqExclusive);
  }

  saveCheckpoint(snapshot: CheckpointSnapshot): void {
    this.checkpoints.push(snapshot);
  }

  loadLatestCheckpoint(): CheckpointSnapshot | null {
    return this.checkpoints[this.checkpoints.length - 1] ?? null;
  }

  readCheckpoints(): readonly CheckpointSnapshot[] {
    return [...this.checkpoints];
  }

  findLogColumnMismatch(): string | null {
    return null;
  }

  nextActionAt(): number | null {
    let first: number | null = null;
    for (const rec of this.outbox.values()) {
      if ((rec.status === 'INTENT' || rec.status === 'UNKNOWN') && (first === null || rec.nextRetryAtMs < first)) first = rec.nextRetryAtMs;
    }
    return first;
  }

  listActionable(nowMs: number): readonly OutboxRecord[] {
    const out: OutboxRecord[] = [];
    for (const rec of this.outbox.values()) {
      if ((rec.status === 'INTENT' || rec.status === 'UNKNOWN') && rec.nextRetryAtMs <= nowMs) {
        out.push(rec);
      }
    }
    return out.sort((a, b) => a.effectId.localeCompare(b.effectId));
  }

  getOutboxRecord(effectId: string): OutboxRecord | null {
    return this.outbox.get(effectId) ?? null;
  }

  recoverInFlight(nowMs: number): readonly OutboxRecord[] {
    const recovered: OutboxRecord[] = [];
    for (const [id, rec] of this.outbox.entries()) {
      if (rec.status === 'IN_FLIGHT') {
        const updated: OutboxRecord = {
          ...rec,
          status: 'UNKNOWN',
          nextRetryAtMs: nowMs,
          updatedAtMs: nowMs,
        };
        this.outbox.set(id, updated);
        recovered.push(updated);
      }
    }
    return recovered.sort((a, b) => a.effectId.localeCompare(b.effectId));
  }

  transitionToInFlight(effectId: string, nowMs: number): OutboxRecord | null {
    const rec = this.outbox.get(effectId);
    if (!rec || (rec.status !== 'INTENT' && rec.status !== 'UNKNOWN')) {
      return null;
    }
    const updated: OutboxRecord = {
      ...rec,
      status: 'IN_FLIGHT',
      attempts: rec.attempts + 1,
      updatedAtMs: nowMs,
    };
    this.outbox.set(effectId, updated);
    if (nowMs > this.lastNowMs) {
      this.lastNowMs = nowMs;
    }
    return updated;
  }

  setNextRetryAt(effectId: string, nextRetryAtMs: number, nowMs: number): void {
    const rec = this.outbox.get(effectId);
    if (!rec) return;
    this.outbox.set(effectId, { ...rec, nextRetryAtMs, updatedAtMs: nowMs });
  }

  putBlob(data: unknown): { readonly blobHash: string; readonly byteSize: number } {
    const serialized = jcs(data);
    const blobHash = hashCanonical('blob', 1, data);
    const byteSize = Buffer.byteLength(serialized, 'utf8');
    this.blobs.set(blobHash, serialized);
    return { blobHash, byteSize };
  }

  getBlob(blobHash: string): unknown | null {
    const raw = this.blobs.get(blobHash);
    return raw !== undefined ? JSON.parse(raw) : null;
  }

  replay(
    hooks?: DeterministicHooks,
  ): {
    readonly state: KernelState;
    readonly stateHash: string;
    readonly lastEntryHash: string;
    readonly replayedEntries: number;
  } {
    return replayFromStore(this, hooks);
  }

  close(): void {
    // Nothing to release
  }
}

/**
 * EventStore + OutboxStore + BlobStore on the built-in `node:sqlite` in WAL mode.
 * Statements are prepared once in the constructor. One writer, PRAGMA busy_timeout = 5000.
 */
export class SQLiteStore implements UnifiedStore {
  private readonly db: DatabaseSync;
  private closed = false;
  private cachedLastNowMs: number;

  private readonly stmtGetLastSeq: StatementSync;
  private readonly stmtLookupOpId: StatementSync;
  private readonly stmtIsApprovalSpent: StatementSync;
  private readonly stmtLookupCluster: StatementSync;
  private readonly stmtReadOpIndexUpTo: StatementSync;
  private readonly stmtReadSpentUpTo: StatementSync;
  private readonly stmtReadClustersUpTo: StatementSync;
  private readonly stmtInsertLog: StatementSync;
  private readonly stmtInsertOpIndex: StatementSync;
  private readonly stmtInsertSpentApproval: StatementSync;
  private readonly stmtUpsertClusterClean: StatementSync;
  private readonly stmtUpsertClusterViolation: StatementSync;
  private readonly stmtInsertBlob: StatementSync;
  private readonly stmtGetBlob: StatementSync;
  private readonly stmtUpdateMetaNow: StatementSync;
  private readonly stmtInsertOutboxIgnore: StatementSync;
  private readonly stmtUpdateOutboxStatus: StatementSync;
  private readonly stmtUpdateOutboxRetry: StatementSync;
  private readonly stmtReadLogFrom: StatementSync;
  private readonly stmtSaveCheckpoint: StatementSync;
  private readonly stmtLoadLatestCheckpoint: StatementSync;
  private readonly stmtListActionable: StatementSync;
  private readonly stmtGetOutbox: StatementSync;
  private readonly stmtSelectInFlight: StatementSync;
  private readonly stmtRecoverInFlight: StatementSync;
  private readonly stmtMarkInFlight: StatementSync;
  private readonly stmtInsertEffectKey: StatementSync;
  private readonly stmtLookupEffectKey: StatementSync;
  private readonly stmtReadEffectKeysUpTo: StatementSync;

  constructor(dbPath: string) {
    this.db = new DatabaseSync(dbPath);
    // The busy timeout comes before every other statement: each of them needs a lock, and a second
    // process that opens the file while the writer is busy must wait instead of failing with "database is locked".
    this.db.exec('PRAGMA busy_timeout = 5000');
    // An empty database of schema 1 has an outbox table without the key column. It holds nothing, so it is made again.
    const outboxColumns = this.db.prepare("SELECT name FROM pragma_table_info('outbox_intents')").all() as { name: string }[];
    if (outboxColumns.length > 0 && !outboxColumns.some((column) => column.name === 'effect_key')) {
      const empty = this.db.prepare('SELECT 1 AS found FROM log_entries LIMIT 1').get() === undefined;
      if (empty) this.db.exec('DROP TABLE outbox_intents');
    }
    // The busy timeout comes first: the statements below need a lock, and a second process that opens
    // the file while the writer is busy must wait instead of failing with "database is locked".
    this.db.exec(`
      PRAGMA busy_timeout = 5000;
      PRAGMA journal_mode = WAL;
      PRAGMA synchronous = FULL;
      PRAGMA foreign_keys = ON;

      CREATE TABLE IF NOT EXISTS meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS log_entries (
        server_seq INTEGER PRIMARY KEY,
        op_id TEXT NOT NULL,
        entry_hash TEXT NOT NULL,
        prev_entry_hash TEXT NOT NULL,
        entry_json TEXT NOT NULL,
        envelope_json TEXT NOT NULL
      );

      CREATE TABLE IF NOT EXISTS op_index (
        op_id TEXT PRIMARY KEY,
        payload_hash TEXT NOT NULL,
        decision_json TEXT NOT NULL,
        applied INTEGER NOT NULL,
        server_seq INTEGER NOT NULL,
        undo_report_json TEXT
      );
      CREATE INDEX IF NOT EXISTS idx_op_index_seq ON op_index (server_seq);

      CREATE TABLE IF NOT EXISTS spent_approvals (
        approval_id TEXT PRIMARY KEY,
        server_seq INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_spent_approvals_seq ON spent_approvals (server_seq);

      CREATE TABLE IF NOT EXISTS clusters_index (
        tool_id TEXT NOT NULL,
        cluster_id TEXT NOT NULL,
        first_clean_seq INTEGER,
        first_violation_seq INTEGER,
        PRIMARY KEY (tool_id, cluster_id)
      );

      CREATE TABLE IF NOT EXISTS outbox_intents (
        effect_id TEXT PRIMARY KEY,
        effect_key TEXT NOT NULL,
        effect_kind TEXT NOT NULL,
        batch_id TEXT NOT NULL,
        scope_id TEXT NOT NULL,
        class_id TEXT NOT NULL,
        recipient_id TEXT NOT NULL,
        supports_cas INTEGER NOT NULL,
        payload_json TEXT NOT NULL,
        scope_hash TEXT,
        approval_expires_at_ms INTEGER,
        status TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        next_retry_at_ms INTEGER NOT NULL,
        updated_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS effect_keys (
        recipient_id TEXT NOT NULL,
        effect_key TEXT NOT NULL,
        effect_id TEXT NOT NULL,
        payload_hash TEXT NOT NULL,
        server_seq INTEGER NOT NULL,
        PRIMARY KEY (recipient_id, effect_key)
      );

      CREATE TABLE IF NOT EXISTS checkpoints (
        server_seq INTEGER PRIMARY KEY,
        state_hash TEXT NOT NULL,
        snapshot_json TEXT NOT NULL,
        created_at_ms INTEGER NOT NULL
      );

      CREATE TABLE IF NOT EXISTS blobs (
        blob_hash TEXT PRIMARY KEY,
        byte_size INTEGER NOT NULL,
        payload_json TEXT NOT NULL
      );

      INSERT OR IGNORE INTO meta (key, value) VALUES ('last_persisted_now_ms', '0');
    `);

    // A database is read by the schema that wrote it. Entries of an earlier schema hash differently and
    // were decided by other rules, so a replay under this version would not give the state that was live.
    const marker = this.db.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as { value: string } | undefined;
    const hasEntries = this.db.prepare('SELECT 1 AS found FROM log_entries LIMIT 1').get() !== undefined;
    if (marker === undefined && !hasEntries) {
      this.db.prepare("INSERT INTO meta (key, value) VALUES ('schema_version', ?)").run(String(SCHEMA_VERSION));
    } else if (marker?.value !== String(SCHEMA_VERSION)) {
      const found = marker === undefined ? 'schema 1 (certal 0.1.x)' : `schema ${marker.value}`;
      this.db.close();
      throw new Error(
        `STORE_SCHEMA_UNSUPPORTED: ${dbPath} was written with ${found}, and this version reads schema ${SCHEMA_VERSION} only. ` +
          'Audit a schema 1 database with `npx certal@0.1.5 verify --offline <dbPath>`, move the state directory away and start again. See "Upgrade" in CHANGELOG.md.',
      );
    }

    const rowNow = this.db
      .prepare("SELECT value FROM meta WHERE key = 'last_persisted_now_ms'")
      .get() as { value: string } | undefined;
    this.cachedLastNowMs = rowNow ? Number(rowNow.value) : 0;

    this.stmtGetLastSeq = this.db.prepare('SELECT COALESCE(MAX(server_seq), 0) AS seq FROM log_entries');
    this.stmtLookupOpId = this.db.prepare(
      'SELECT op_id, payload_hash, decision_json, applied, server_seq, undo_report_json FROM op_index WHERE op_id = ?',
    );
    this.stmtIsApprovalSpent = this.db.prepare(
      'SELECT 1 AS found FROM spent_approvals WHERE approval_id = ?',
    );
    this.stmtLookupCluster = this.db.prepare(
      'SELECT first_clean_seq, first_violation_seq FROM clusters_index WHERE tool_id = ? AND cluster_id = ?',
    );
    this.stmtReadOpIndexUpTo = this.db.prepare(
      'SELECT op_id, payload_hash, decision_json, applied, server_seq, undo_report_json FROM op_index WHERE server_seq <= ?',
    );
    this.stmtReadSpentUpTo = this.db.prepare(
      'SELECT approval_id FROM spent_approvals WHERE server_seq <= ?',
    );
    this.stmtReadClustersUpTo = this.db.prepare(
      `SELECT tool_id, cluster_id, first_clean_seq, first_violation_seq
       FROM clusters_index
       WHERE (first_clean_seq IS NOT NULL AND first_clean_seq <= ?)
          OR (first_violation_seq IS NOT NULL AND first_violation_seq <= ?)`,
    );
    this.stmtInsertLog = this.db.prepare(
      `INSERT INTO log_entries (server_seq, op_id, entry_hash, prev_entry_hash, entry_json, envelope_json)
       VALUES (?, ?, ?, ?, ?, ?)`,
    );
    this.stmtInsertOpIndex = this.db.prepare(
      `INSERT OR IGNORE INTO op_index (op_id, payload_hash, decision_json, applied, server_seq, undo_report_json)
       VALUES (?, ?, ?, ?, ?, ?)`,
    );
    this.stmtInsertSpentApproval = this.db.prepare(
      'INSERT OR IGNORE INTO spent_approvals (approval_id, server_seq) VALUES (?, ?)',
    );
    this.stmtUpsertClusterClean = this.db.prepare(
      `INSERT INTO clusters_index (tool_id, cluster_id, first_clean_seq, first_violation_seq)
       VALUES (?, ?, ?, NULL)
       ON CONFLICT(tool_id, cluster_id) DO NOTHING`,
    );
    this.stmtUpsertClusterViolation = this.db.prepare(
      `INSERT INTO clusters_index (tool_id, cluster_id, first_clean_seq, first_violation_seq)
       VALUES (?, ?, NULL, ?)
       ON CONFLICT(tool_id, cluster_id) DO UPDATE SET
         first_violation_seq = COALESCE(clusters_index.first_violation_seq, excluded.first_violation_seq)`,
    );
    this.stmtInsertBlob = this.db.prepare(
      'INSERT OR IGNORE INTO blobs (blob_hash, byte_size, payload_json) VALUES (?, ?, ?)',
    );
    this.stmtGetBlob = this.db.prepare('SELECT payload_json FROM blobs WHERE blob_hash = ?');
    this.stmtUpdateMetaNow = this.db.prepare(
      "UPDATE meta SET value = ? WHERE key = 'last_persisted_now_ms'",
    );
    this.stmtInsertOutboxIgnore = this.db.prepare(
      `INSERT OR IGNORE INTO outbox_intents (
         effect_id, effect_key, effect_kind, batch_id, scope_id, class_id, recipient_id, supports_cas, payload_json,
         scope_hash, approval_expires_at_ms, status, attempts, next_retry_at_ms, updated_at_ms
       ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    );
    this.stmtInsertEffectKey = this.db.prepare(
      'INSERT OR IGNORE INTO effect_keys (recipient_id, effect_key, effect_id, payload_hash, server_seq) VALUES (?, ?, ?, ?, ?)',
    );
    this.stmtLookupEffectKey = this.db.prepare(
      'SELECT effect_id, payload_hash FROM effect_keys WHERE recipient_id = ? AND effect_key = ?',
    );
    this.stmtReadEffectKeysUpTo = this.db.prepare(
      'SELECT recipient_id, effect_key, effect_id, payload_hash FROM effect_keys WHERE server_seq <= ?',
    );
    this.stmtUpdateOutboxStatus = this.db.prepare(
      'UPDATE outbox_intents SET status = ?, updated_at_ms = ? WHERE effect_id = ?',
    );
    this.stmtUpdateOutboxRetry = this.db.prepare(
      'UPDATE outbox_intents SET next_retry_at_ms = ?, updated_at_ms = ? WHERE effect_id = ?',
    );
    this.stmtReadLogFrom = this.db.prepare(
      'SELECT entry_json, envelope_json FROM log_entries WHERE server_seq > ? ORDER BY server_seq ASC',
    );
    this.stmtSaveCheckpoint = this.db.prepare(
      `INSERT OR REPLACE INTO checkpoints (server_seq, state_hash, snapshot_json, created_at_ms)
       VALUES (?, ?, ?, ?)`,
    );
    this.stmtLoadLatestCheckpoint = this.db.prepare(
      'SELECT snapshot_json FROM checkpoints ORDER BY server_seq DESC LIMIT 1',
    );
    this.stmtListActionable = this.db.prepare(
      `SELECT * FROM outbox_intents
       WHERE (status = 'INTENT' OR status = 'UNKNOWN') AND next_retry_at_ms <= ?
       ORDER BY effect_id ASC`,
    );
    this.stmtGetOutbox = this.db.prepare('SELECT * FROM outbox_intents WHERE effect_id = ?');
    this.stmtSelectInFlight = this.db.prepare(
      "SELECT * FROM outbox_intents WHERE status = 'IN_FLIGHT' ORDER BY effect_id ASC",
    );
    this.stmtRecoverInFlight = this.db.prepare(
      `UPDATE outbox_intents
       SET status = 'UNKNOWN', next_retry_at_ms = ?, updated_at_ms = ?
       WHERE status = 'IN_FLIGHT'`,
    );
    this.stmtMarkInFlight = this.db.prepare(
      `UPDATE outbox_intents
       SET status = 'IN_FLIGHT', attempts = ?, updated_at_ms = ?
       WHERE effect_id = ?`,
    );
  }

  getLastPersistedNowMs(): number {
    return this.cachedLastNowMs;
  }

  getLastServerSeq(): number {
    const row = this.stmtGetLastSeq.get() as { seq: number };
    return row.seq;
  }

  private mapOpIndexRow(row: {
    op_id: string;
    payload_hash: string;
    decision_json: string;
    applied: number;
    server_seq: number;
    undo_report_json: string | null;
  }): OpIndexRecord {
    const undoReport =
      row.undo_report_json !== null ? (JSON.parse(row.undo_report_json) as UndoReport) : undefined;
    return {
      opId: row.op_id,
      payloadHash: row.payload_hash,
      decision: JSON.parse(row.decision_json) as Decision,
      applied: row.applied === 1,
      serverSeq: row.server_seq,
      ...(undoReport !== undefined ? { undoReport } : {}),
    };
  }

  lookupOpId(opId: string): OpIndexRecord | null {
    const row = this.stmtLookupOpId.get(opId) as
      | {
          op_id: string;
          payload_hash: string;
          decision_json: string;
          applied: number;
          server_seq: number;
          undo_report_json: string | null;
        }
      | undefined;
    return row ? this.mapOpIndexRow(row) : null;
  }

  isApprovalSpent(approvalId: string): boolean {
    const row = this.stmtIsApprovalSpent.get(approvalId) as { found: number } | undefined;
    return row !== undefined;
  }

  lookupClusterOutcome(toolId: string, clusterId: string): 'CLEAN' | 'VIOLATION' | null {
    const row = this.stmtLookupCluster.get(toolId, clusterId) as
      | { first_clean_seq: number | null; first_violation_seq: number | null }
      | undefined;
    if (!row) return null;
    return row.first_violation_seq !== null ? 'VIOLATION' : 'CLEAN';
  }

  lookupEffectKey(recipientId: string, effectKey: string): EffectKeyRecord | null {
    const row = this.stmtLookupEffectKey.get(recipientId, effectKey) as { effect_id: string; payload_hash: string } | undefined;
    return row ? { effectId: row.effect_id, payloadHash: row.payload_hash } : null;
  }

  checkpointIndex(maxSeq: number): CheckpointIndex {
    const op = this.db.prepare(
      'SELECT op_id, payload_hash, decision_json, applied, server_seq, undo_report_json FROM op_index WHERE op_id = ? AND server_seq <= ?',
    );
    const spent = this.db.prepare('SELECT 1 FROM spent_approvals WHERE approval_id = ? AND server_seq <= ?');
    const key = this.db.prepare('SELECT effect_id, payload_hash FROM effect_keys WHERE recipient_id = ? AND effect_key = ? AND server_seq <= ?');
    return {
      lookupOpId: (opId) => {
        const row = op.get(opId, maxSeq) as Parameters<typeof this.mapOpIndexRow>[0] | undefined;
        return row ? this.mapOpIndexRow(row) : null;
      },
      isApprovalSpent: (id) => spent.get(id, maxSeq) !== undefined,
      lookupClusterOutcome: (toolId, clusterId) => {
        const row = this.stmtLookupCluster.get(toolId, clusterId) as
          | { first_clean_seq: number | null; first_violation_seq: number | null }
          | undefined;
        return row ? clusterAt(maxSeq, row.first_clean_seq, row.first_violation_seq) : null;
      },
      lookupEffectKey: (recipientId, effectKey) => {
        const row = key.get(recipientId, effectKey, maxSeq) as { effect_id: string; payload_hash: string } | undefined;
        return row ? { effectId: row.effect_id, payloadHash: row.payload_hash } : null;
      },
    };
  }

  readEffectKeysUpTo(maxSeq: number): readonly StoredEffectKey[] {
    const rows = this.stmtReadEffectKeysUpTo.all(maxSeq) as Array<{ recipient_id: string; effect_key: string; effect_id: string; payload_hash: string }>;
    return rows.map((row) => ({ recipientId: row.recipient_id, effectKey: row.effect_key, effectId: row.effect_id, payloadHash: row.payload_hash }));
  }

  readOpIndexUpTo(maxSeq: number): readonly OpIndexRecord[] {
    const rows = this.stmtReadOpIndexUpTo.all(maxSeq) as Array<{
      op_id: string;
      payload_hash: string;
      decision_json: string;
      applied: number;
      server_seq: number;
      undo_report_json: string | null;
    }>;
    return rows.map((r) => this.mapOpIndexRow(r));
  }

  readSpentApprovalsUpTo(maxSeq: number): readonly string[] {
    const rows = this.stmtReadSpentUpTo.all(maxSeq) as Array<{ approval_id: string }>;
    return rows.map((r) => r.approval_id);
  }

  readClustersUpTo(
    maxSeq: number,
  ): readonly { readonly toolId: string; readonly clusterId: string; readonly outcome: 'CLEAN' | 'VIOLATION' }[] {
    const rows = this.stmtReadClustersUpTo.all(maxSeq, maxSeq) as Array<{
      tool_id: string;
      cluster_id: string;
      first_clean_seq: number | null;
      first_violation_seq: number | null;
    }>;
    return rows.map((r) => ({
      toolId: r.tool_id,
      clusterId: r.cluster_id,
      outcome: r.first_violation_seq !== null && r.first_violation_seq <= maxSeq ? 'VIOLATION' : 'CLEAN',
    }));
  }

  commitStep(
    entry: LogEntry,
    envelope: EventEnvelope,
    intents: readonly Intent[],
    nowMs: number,
    extras?: CommitStepExtras,
  ): void {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      this.stmtInsertLog.run(
        entry.serverSeq,
        entry.opId,
        entry.entryHash,
        entry.prevEntryHash,
        jcs(entry),
        jcs(envelope),
      );

      this.stmtInsertOpIndex.run(
        entry.opId,
        entry.payloadHash,
        jcs(entry.decision),
        entry.applied ? 1 : 0,
        entry.serverSeq,
        entry.undoReport !== undefined ? jcs(entry.undoReport) : null,
      );

      if (extras?.spentApprovalId) {
        this.stmtInsertSpentApproval.run(extras.spentApprovalId, entry.serverSeq);
      }

      if (extras?.clusterUpdate) {
        const cu = extras.clusterUpdate;
        if (cu.outcome === 'CLEAN') {
          this.stmtUpsertClusterClean.run(cu.toolId, cu.clusterId, entry.serverSeq);
        } else {
          this.stmtUpsertClusterViolation.run(cu.toolId, cu.clusterId, entry.serverSeq);
        }
      }

      if (entry.applied && extras?.pendingBlobs) {
        for (const blob of extras.pendingBlobs) {
          this.stmtInsertBlob.run(blob.blobHash, blob.byteSize, blob.payloadJson);
        }
      }

      if (nowMs > this.cachedLastNowMs) {
        this.stmtUpdateMetaNow.run(String(nowMs));
        this.cachedLastNowMs = nowMs;
      }

      const outboxStatusUpdate = resolveOutboxStatusFromStep(
        entry,
        envelope,
        extras?.effectStatusAfter,
      );
      if (outboxStatusUpdate) {
        this.stmtUpdateOutboxStatus.run(
          outboxStatusUpdate.status,
          nowMs,
          outboxStatusUpdate.effectId,
        );
      }

      for (const rec of intentsToOutboxRecords(intents, nowMs)) {
        this.stmtInsertOutboxIgnore.run(
          rec.effectId,
          rec.effectKey,
          rec.effectKind,
          rec.batchId,
          rec.scopeId,
          rec.classId,
          rec.recipientId,
          rec.supportsCas ? 1 : 0,
          rec.payloadJson,
          rec.scopeHash,
          rec.approvalExpiresAtMs,
          rec.status,
          rec.attempts,
          rec.nextRetryAtMs,
          rec.updatedAtMs,
        );
      }

      for (const used of effectKeysOf(intents)) {
        this.stmtInsertEffectKey.run(used.recipientId, used.effectKey, used.effectId, used.payloadHash, entry.serverSeq);
      }

      this.db.exec('COMMIT');
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  readLogAt(serverSeq: number): StoredLogRow | null {
    const row = this.db.prepare('SELECT entry_json, envelope_json FROM log_entries WHERE server_seq = ?').get(serverSeq) as
      { entry_json: string; envelope_json: string } | undefined;
    return row ? { entry: JSON.parse(row.entry_json) as LogEntry, envelope: JSON.parse(row.envelope_json) as EventEnvelope } : null;
  }

  readLogFrom(fromSeqExclusive: number): readonly StoredLogRow[] {
    const rows = this.stmtReadLogFrom.all(fromSeqExclusive) as Array<{
      entry_json: string;
      envelope_json: string;
    }>;
    return rows.map((r) => ({
      entry: JSON.parse(r.entry_json) as LogEntry,
      envelope: JSON.parse(r.envelope_json) as EventEnvelope,
    }));
  }

  saveCheckpoint(snapshot: CheckpointSnapshot): void {
    this.stmtSaveCheckpoint.run(
      snapshot.serverSeq,
      snapshot.stateHash,
      jcs(snapshot),
      snapshot.createdAtMs,
    );
  }

  loadLatestCheckpoint(): CheckpointSnapshot | null {
    const row = this.stmtLoadLatestCheckpoint.get() as { snapshot_json: string } | undefined;
    return row ? (JSON.parse(row.snapshot_json) as CheckpointSnapshot) : null;
  }

  readCheckpoints(): readonly CheckpointSnapshot[] {
    const rows = this.db.prepare('SELECT snapshot_json FROM checkpoints ORDER BY server_seq').all() as { snapshot_json: string }[];
    return rows.map((row) => JSON.parse(row.snapshot_json) as CheckpointSnapshot);
  }

  findLogColumnMismatch(): string | null {
    const rows = this.db.prepare('SELECT server_seq, op_id, entry_hash, prev_entry_hash, entry_json FROM log_entries ORDER BY server_seq').all() as {
      server_seq: number;
      op_id: string;
      entry_hash: string;
      prev_entry_hash: string;
      entry_json: string;
    }[];
    for (const row of rows) {
      const entry = JSON.parse(row.entry_json) as LogEntry;
      if (entry.serverSeq !== Number(row.server_seq)) return `server_seq at seq=${row.server_seq}`;
      if (entry.opId !== row.op_id) return `op_id at seq=${row.server_seq}`;
      if (entry.entryHash !== row.entry_hash) return `entry_hash at seq=${row.server_seq}`;
      if (entry.prevEntryHash !== row.prev_entry_hash) return `prev_entry_hash at seq=${row.server_seq}`;
    }
    return null;
  }

  private mapOutboxRow(row: Record<string, unknown>): OutboxRecord {
    return {
      effectId: String(row.effect_id),
      effectKey: String(row.effect_key),
      effectKind: row.effect_kind as OutboxRecord['effectKind'],
      batchId: String(row.batch_id),
      scopeId: String(row.scope_id),
      classId: String(row.class_id),
      recipientId: String(row.recipient_id),
      supportsCas: Number(row.supports_cas) === 1,
      payloadJson: String(row.payload_json),
      scopeHash: row.scope_hash === null ? null : String(row.scope_hash),
      approvalExpiresAtMs:
        row.approval_expires_at_ms === null ? null : Number(row.approval_expires_at_ms),
      status: row.status as OutboxRecordStatus,
      attempts: Number(row.attempts),
      nextRetryAtMs: Number(row.next_retry_at_ms),
      updatedAtMs: Number(row.updated_at_ms),
    };
  }

  nextActionAt(): number | null {
    const row = this.db.prepare("SELECT MIN(next_retry_at_ms) AS due FROM outbox_intents WHERE status IN ('INTENT','UNKNOWN')").get();
    return row?.due == null ? null : Number(row.due);
  }

  listActionable(nowMs: number): readonly OutboxRecord[] {
    const rows = this.stmtListActionable.all(nowMs) as Array<Record<string, unknown>>;
    return rows.map((r) => this.mapOutboxRow(r));
  }

  getOutboxRecord(effectId: string): OutboxRecord | null {
    const row = this.stmtGetOutbox.get(effectId) as Record<string, unknown> | undefined;
    return row ? this.mapOutboxRow(row) : null;
  }

  recoverInFlight(nowMs: number): readonly OutboxRecord[] {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const rows = this.stmtSelectInFlight.all() as Array<Record<string, unknown>>;
      if (rows.length === 0) {
        this.db.exec('COMMIT');
        return [];
      }
      this.stmtRecoverInFlight.run(nowMs, nowMs);
      this.db.exec('COMMIT');
      return rows.map((r) => ({
        ...this.mapOutboxRow(r),
        status: 'UNKNOWN',
        nextRetryAtMs: nowMs,
        updatedAtMs: nowMs,
      }));
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  transitionToInFlight(effectId: string, nowMs: number): OutboxRecord | null {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const row = this.stmtGetOutbox.get(effectId) as Record<string, unknown> | undefined;
      if (!row) {
        this.db.exec('COMMIT');
        return null;
      }
      const mapped = this.mapOutboxRow(row);
      if (mapped.status !== 'INTENT' && mapped.status !== 'UNKNOWN') {
        this.db.exec('COMMIT');
        return null;
      }
      const nextAttempts = mapped.attempts + 1;
      this.stmtMarkInFlight.run(nextAttempts, nowMs, effectId);
      if (nowMs > this.cachedLastNowMs) {
        this.stmtUpdateMetaNow.run(String(nowMs));
        this.cachedLastNowMs = nowMs;
      }
      this.db.exec('COMMIT');
      return {
        ...mapped,
        status: 'IN_FLIGHT',
        attempts: nextAttempts,
        updatedAtMs: nowMs,
      };
    } catch (err) {
      this.db.exec('ROLLBACK');
      throw err;
    }
  }

  setNextRetryAt(effectId: string, nextRetryAtMs: number, nowMs: number): void {
    this.stmtUpdateOutboxRetry.run(nextRetryAtMs, nowMs, effectId);
  }

  putBlob(data: unknown): { readonly blobHash: string; readonly byteSize: number } {
    const serialized = jcs(data);
    const blobHash = hashCanonical('blob', 1, data);
    const byteSize = Buffer.byteLength(serialized, 'utf8');
    this.stmtInsertBlob.run(blobHash, byteSize, serialized);
    return { blobHash, byteSize };
  }

  getBlob(blobHash: string): unknown | null {
    const row = this.stmtGetBlob.get(blobHash) as { payload_json: string } | undefined;
    return row ? JSON.parse(row.payload_json) : null;
  }

  replay(
    hooks?: DeterministicHooks,
  ): {
    readonly state: KernelState;
    readonly stateHash: string;
    readonly lastEntryHash: string;
    readonly replayedEntries: number;
  } {
    return replayFromStore(this, hooks);
  }

  close(): void {
    if (!this.closed) {
      this.closed = true;
      try {
        this.db.exec('PRAGMA wal_checkpoint(TRUNCATE)');
      } catch {
        // Best effort while closing
      }
      this.db.close();
    }
  }
}

/**
 * Rebuilds the kernel state from the store alone. The log starts from the default policy, and any
 * other starting policy is the first log entry (see CertalRuntime), so a replay needs no configuration.
 */
export function replayFromStore(
  store: EventStore,
  hooks?: DeterministicHooks,
  options?: {
    /** Ignore checkpoints and replay every entry from the first one. */
    readonly fromGenesis?: boolean;
    /**
     * With `fromGenesis`: also compare every stored checkpoint with the replayed state at its
     * position, and the operation and approval indexes with the log.
     */
    readonly audit?: boolean;
    /** Sees the state after each replayed entry. The state itself keeps only a limited history. */
    readonly visit?: (state: KernelState) => void;
  },
): {
  readonly state: KernelState;
  readonly stateHash: string;
  readonly lastEntryHash: string;
  readonly replayedEntries: number;
} {
  const checkpoint = options?.fromGenesis ? null : store.loadLatestCheckpoint();
  let state = checkpoint ? checkpoint.state : createInitialState();

  const seenOps = new Map<string, OpIndexRecord>();
  const spentSet = new Set<string>();
  const clusterMap = new Map<string, 'CLEAN' | 'VIOLATION'>();
  const effectKeys = new Map<string, EffectKeyRecord>();

  if (checkpoint) {
    if (checkpoint.hashAlg !== HASH_ALG) {
      throw new Error(`UNSUPPORTED_HASH_ALG: ${String(checkpoint.hashAlg)}`);
    }
    if (checkpoint.schemaVersion !== SCHEMA_VERSION) {
      throw new Error(`UNSUPPORTED_SCHEMA_VERSION: the checkpoint at seq=${checkpoint.serverSeq} has schema ${String(checkpoint.schemaVersion)}`);
    }
    const actualCpHash = computeStateHash(checkpoint.state);
    if (actualCpHash !== checkpoint.stateHash) {
      throw new Error('CHECKPOINT_HASH_MISMATCH');
    }
  }

  const rows = store.readLogFrom(state.serverSeq);
  const prefix = checkpoint && rows.length > 0 ? store.checkpointIndex?.(checkpoint.serverSeq) : undefined;
  if (checkpoint && rows.length > 0 && !prefix) {
    // Compatibility path for external stores without sequence-bounded point lookups.
    for (const rec of store.readOpIndexUpTo(checkpoint.serverSeq)) {
      seenOps.set(rec.opId, rec);
    }
    for (const appId of store.readSpentApprovalsUpTo(checkpoint.serverSeq)) {
      spentSet.add(appId);
    }
    for (const cl of store.readClustersUpTo(checkpoint.serverSeq)) {
      clusterMap.set(`${cl.toolId}\0${cl.clusterId}`, cl.outcome);
    }
    for (const used of store.readEffectKeysUpTo(checkpoint.serverSeq)) {
      effectKeys.set(`${used.recipientId}\0${used.effectKey}`, { effectId: used.effectId, payloadHash: used.payloadHash });
    }
  }

  // Operations and effect keys keep their first record, even on a later conflict. A cluster,
  // in contrast, may change from CLEAN to VIOLATION in the replayed tail.
  const replayHooks: DeterministicHooks = {
    ...hooks,
    lookupOpId: (opId: string) => prefix?.lookupOpId(opId) ?? seenOps.get(opId) ?? null,
    isApprovalSpent: (approvalId: string) => spentSet.has(approvalId) || (prefix?.isApprovalSpent(approvalId) ?? false),
    lookupEffectKey: (recipientId: string, effectKey: string) =>
      prefix?.lookupEffectKey(recipientId, effectKey) ?? effectKeys.get(`${recipientId}\0${effectKey}`) ?? null,
    lookupClusterOutcome: (toolId: string, clusterId: string) =>
      clusterMap.get(`${toolId}\0${clusterId}`) ?? prefix?.lookupClusterOutcome(toolId, clusterId) ?? null,
  };

  const audit = options?.fromGenesis === true && options.audit === true;
  const checkpointAt = new Map<number, CheckpointSnapshot>();
  if (audit) for (const stored of store.readCheckpoints()) checkpointAt.set(stored.serverSeq, stored);
  const checkCheckpoint = (): void => {
    const stored = checkpointAt.get(state.serverSeq);
    if (!stored) return;
    checkpointAt.delete(state.serverSeq);
    // The state is a function of the log, so the stored snapshot must be the replayed state, field for field.
    if (stored.schemaVersion !== SCHEMA_VERSION) {
      throw new Error(`UNSUPPORTED_SCHEMA_VERSION: the checkpoint at seq=${stored.serverSeq} has schema ${String(stored.schemaVersion)}`);
    }
    const selfConsistent = computeStateHash(stored.state) === stored.stateHash;
    if (!selfConsistent || stored.stateHash !== computeStateHash(state)) {
      throw new Error(`CHECKPOINT_STATE_MISMATCH at seq=${stored.serverSeq}: the stored snapshot is not the state that the log gives`);
    }
  };
  const loggedOps = new Set<string>();
  checkCheckpoint();

  for (const row of rows) {
    if (row.entry.hashAlg !== HASH_ALG) {
      throw new Error(`UNSUPPORTED_HASH_ALG at seq=${row.entry.serverSeq}`);
    }
    if (row.entry.schemaVersion !== SCHEMA_VERSION) {
      throw new Error(`UNSUPPORTED_SCHEMA_VERSION at seq=${row.entry.serverSeq}: the entry has schema ${String(row.entry.schemaVersion)}`);
    }
    if (row.entry.prevEntryHash !== state.lastEntryHash) {
      throw new Error(
        `LOG_CHAIN_BROKEN at seq=${row.entry.serverSeq}: expected ${state.lastEntryHash}, got ${row.entry.prevEntryHash}`,
      );
    }
    const res = step(state, row.envelope, replayHooks);
    if (!res.logEntry) {
      throw new Error(`REPLAY_MISSING_LOG_ENTRY at seq=${row.entry.serverSeq}`);
    }
    if (res.logEntry.entryHash !== row.entry.entryHash) {
      throw new Error(
        `REPLAY_ENTRY_HASH_MISMATCH at seq=${row.entry.serverSeq}: expected ${row.entry.entryHash}, got ${res.logEntry.entryHash}`,
      );
    }
    // The entry hash does not cover every field, so the whole stored entry is compared.
    if (jcs(res.logEntry) !== jcs(row.entry)) {
      throw new Error(`REPLAY_ENTRY_MISMATCH at seq=${row.entry.serverSeq}: the stored entry differs from the replayed one`);
    }
    loggedOps.add(row.entry.opId);
    if (!seenOps.has(row.entry.opId)) {
      seenOps.set(row.entry.opId, toOpIndexRecord(row.entry));
    }
    if (row.entry.kind === 'FinalizeBatch' && row.entry.applied && res.state.spentApprovals.length > 0) {
      for (const appId of res.state.spentApprovals) {
        spentSet.add(appId);
      }
    }
    if (res.state.clusters !== state.clusters) {
      const lastCluster = res.state.clusters[res.state.clusters.length - 1];
      if (lastCluster) {
        clusterMap.set(`${lastCluster.toolId}\0${lastCluster.clusterId}`, lastCluster.outcome);
      }
    }
    for (const used of effectKeysOf(res.intents)) {
      const id = `${used.recipientId}\0${used.effectKey}`;
      if (!effectKeys.has(id)) effectKeys.set(id, { effectId: used.effectId, payloadHash: used.payloadHash });
    }
    state = res.state;
    checkCheckpoint();
    options?.visit?.(state);
  }

  if (audit) {
    const column = store.findLogColumnMismatch();
    if (column !== null) throw new Error(`LOG_COLUMN_MISMATCH: the column ${column} differs from the stored entry`);
    const orphan = [...checkpointAt.keys()][0];
    if (orphan !== undefined) throw new Error(`CHECKPOINT_STATE_MISMATCH at seq=${orphan}: no log entry has this position`);
    const sameSet = (left: ReadonlySet<string>, right: readonly string[]): boolean => left.size === new Set(right).size && right.every((item) => left.has(item));
    if (!sameSet(loggedOps, store.readOpIndexUpTo(Number.MAX_SAFE_INTEGER).map((record) => record.opId))) {
      throw new Error('INDEX_MISMATCH: the operation index does not hold the same operations as the log');
    }
    if (!sameSet(spentSet, store.readSpentApprovalsUpTo(Number.MAX_SAFE_INTEGER))) {
      throw new Error('INDEX_MISMATCH: the approval index does not hold the same approvals as the log');
    }
    const keyLine = (id: string, rec: EffectKeyRecord): string => `${id}\0${rec.effectId}\0${rec.payloadHash}`;
    const loggedKeys = new Set([...effectKeys].map(([id, rec]) => keyLine(id, rec)));
    if (!sameSet(loggedKeys, store.readEffectKeysUpTo(Number.MAX_SAFE_INTEGER).map((rec) => keyLine(`${rec.recipientId}\0${rec.effectKey}`, rec)))) {
      throw new Error('INDEX_MISMATCH: the effect key index does not hold the same keys as the log');
    }
  }

  return {
    state,
    stateHash: computeStateHash(state),
    lastEntryHash: state.lastEntryHash,
    replayedEntries: rows.length,
  };
}
