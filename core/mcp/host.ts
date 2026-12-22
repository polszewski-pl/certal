import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import {
  computeToolAutonomy,
  createKeyringSignatureVerifier,
  hashBinding,
  hashCanonical,
  scopeEpochOf,
  slotKey,
} from '../kernel/index.ts';
import type { ApprovalToken, AuthContext, CompensationPolicy, DeterministicHooks, KernelState, StepResult } from '../kernel/index.ts';
import { CertalRuntime, OutboxWorker, SQLiteStore } from '../runtime/index.ts';
import type { RuntimePort } from '../runtime/index.ts';
import { LocalCliApprovalChannel, WebhookApprovalChannel } from '../adapters/approval-channel.ts';
import type { ApprovalChannel, ApprovalNotice } from '../adapters/approval-channel.ts';
import { CommandTransport, CommandWitness, createCommandPreflight } from '../adapters/commands.ts';
import { FILE_FIELD, HumanFileWatcher } from '../adapters/file-watcher.ts';
import { changedSections, loadManifest, manifestFingerprint, pinnedScopeIds, policyDifference, policyRelaxations } from '../adapters/manifest.ts';
import type { ManifestFingerprint } from '../adapters/manifest.ts';
import { manifestPinPath } from '../adapters/operator-auth.ts';
import type { ResolvedManifest } from '../adapters/manifest.ts';
import { COMMAND_MAX_AGE_MS, verifyOperatorCommand } from '../adapters/operator-auth.ts';
import type { SignedOperatorCommand } from '../adapters/operator-auth.ts';

/**
 * One Certal host per state directory: the manifest, the SQLite log, the runtime with its single
 * writer, the outbox worker and the operator endpoint. Agents reach it through the MCP server.
 * The operator reaches it through the CLI, which signs every command with the Ed25519 key.
 */

export const DB_FILE = 'certal.db';
export const RUNTIME_FILE = 'runtime.json';
const DEFAULT_HUMAN_ID = 'operator';
/** A checkpoint is saved after this many new log entries, so a cold start replays a short tail only. */
const CHECKPOINT_EVERY = 100;

export interface RuntimeInfo {
  readonly pid: number;
  readonly operatorPort: number;
  readonly startedAtMs: number;
  /** The Node version of a server. Other processes and releases before 0.6.4 do not write it. */
  readonly node?: string;
}

/** Bind a project's outer manifest to one log. Nested manifests keep their own command directories. */
export function projectManifest(cwd: string, bind = false): ResolvedManifest {
  const manifest = loadManifest(cwd);
  const root = fs.realpathSync(path.dirname(manifest.sources[0] as string));
  const file = `${manifestPinPath(root)}.state`;
  if (bind) {
    checkManifestPin(manifest);
    fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
    try {
      fs.writeFileSync(file, JSON.stringify(manifest.stateDir), { flag: 'wx', mode: 0o600 });
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
    }
  }
  let raw: string;
  try {
    raw = fs.readFileSync(file, 'utf8');
  } catch (error) {
    if (!bind && (error as NodeJS.ErrnoException).code === 'ENOENT') return manifest;
    throw error;
  }
  const stateDir: unknown = JSON.parse(raw);
  if (typeof stateDir !== 'string' || !path.isAbsolute(stateDir)) throw new Error('Invalid project state location');
  return { ...manifest, stateDir };
}

export interface PendingApproval {
  readonly attemptId: string;
  readonly scopeId: string;
  readonly toolId: string;
  readonly executorId: string;
  readonly reason: string | null;
  readonly binding: { readonly diffHash: string; readonly scopeHash: string; readonly inputSnapshotHash: string };
  readonly bindingHash: string;
  readonly diffSummary: readonly string[];
}

export interface HostStatus {
  readonly taskStatus: KernelState['taskStatus'];
  readonly pauseReason: string | null;
  readonly haltReason: string | null;
  readonly serverSeq: number;
  readonly lastEntryHash: string;
  readonly scopeEpochs: Readonly<Record<string, number>>;
  readonly leases: readonly { readonly leaseId: string; readonly scopeId: string; readonly classId: string; readonly ownerId: string; readonly attemptId: string; readonly leaseEpoch: number; readonly expiresInMs: number }[];
  readonly autonomy: readonly { readonly toolId: string; readonly tier: string; readonly toApproval: string; readonly toAuto: string; readonly violations: number }[];
  readonly pendingApprovals: readonly PendingApproval[];
  /** Pins in force now. `declared` marks a pin of the manifest. `expiresInMs` is null for a pin without an end. */
  readonly pins: readonly { readonly pinId: string; readonly kind: string; readonly scopeId: string; readonly classId: string; readonly ruleId: string; readonly declared: boolean; readonly expiresInMs: number | null }[];
}

/** For a failure nobody expected: the detail goes to stderr of the server, the caller gets a reference to that entry. */
export function internalError(where: string, err: unknown): string {
  const ref = randomBytes(4).toString('hex');
  process.stderr.write(`certal: internal error (ref ${ref}) in ${where}: ${String((err as Error)?.stack ?? err)}\n`);
  return `internal error (ref ${ref})`;
}

export interface OperatorReply {
  readonly ok: boolean;
  readonly decision?: string;
  readonly reason?: string;
  readonly data?: unknown;
}

export class HostBusyError extends Error {
  readonly info: RuntimeInfo;
  constructor(info: RuntimeInfo) {
    super(`another Certal process (pid ${info.pid}) owns this state directory`);
    this.name = 'HostBusyError';
    this.info = info;
  }
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM';
  }
}

/** The process that owns the state directory right now, or null. A stale file is removed. */
export function readRuntimeInfo(stateDir: string): RuntimeInfo | null {
  const file = path.join(stateDir, RUNTIME_FILE);
  try {
    const info = JSON.parse(fs.readFileSync(file, 'utf8')) as RuntimeInfo;
    if (typeof info.pid === 'number' && isAlive(info.pid)) return info;
    fs.rmSync(file, { force: true });
  } catch {
    // No file, or an unreadable one: nobody owns the directory.
  }
  return null;
}

/**
 * Takes ownership of the state directory. The file is created exclusively, so of two processes
 * that start at the same moment only one gets through.
 */
function claimDirectory(stateDir: string): void {
  const owner = readRuntimeInfo(stateDir);
  if (owner) throw new HostBusyError(owner);
  const info: RuntimeInfo = { pid: process.pid, operatorPort: 0, startedAtMs: Date.now() };
  try {
    fs.writeFileSync(path.join(stateDir, RUNTIME_FILE), JSON.stringify(info), { mode: 0o600, flag: 'wx' });
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== 'EEXIST') throw err;
    throw new HostBusyError(readRuntimeInfo(stateDir) ?? info);
  }
}

function hooksFor(publicKeys: Readonly<Record<string, string>>): DeterministicHooks {
  return { signatureVerifier: createKeyringSignatureVerifier({ ed25519PublicKeysPem: publicKeys }) };
}

/** Operator public keys that the database carries, so an audit needs no other file. */
export function readStoredOperatorKeys(dbPath: string): Record<string, string> {
  const db = new DatabaseSync(dbPath);
  try {
    // Another process may hold the file for a moment. Wait for it, as the store does.
    db.exec('PRAGMA busy_timeout = 5000');
    const exists = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'operator_keys'").get();
    if (!exists) return {};
    const keys: Record<string, string> = {};
    for (const row of db.prepare('SELECT key_id, public_key_pem FROM operator_keys ORDER BY key_id').all()) {
      keys[String(row.key_id)] = String(row.public_key_pem);
    }
    return keys;
  } finally {
    db.close();
  }
}

/**
 * Records the operator keys on the first start. Later starts must not bring a key that the
 * database does not know: a manifest edit cannot add an approver to a running log.
 */
function pinOperatorKeys(dbPath: string, publicKeys: Readonly<Record<string, string>>): void {
  const known = fs.existsSync(dbPath) ? readStoredOperatorKeys(dbPath) : {};
  const db = new DatabaseSync(dbPath);
  try {
    // Another process may hold the file for a moment. Wait for it, as the store does.
    db.exec('PRAGMA busy_timeout = 5000');
    db.exec('CREATE TABLE IF NOT EXISTS operator_keys (key_id TEXT PRIMARY KEY, public_key_pem TEXT NOT NULL)');
    const pinned = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'log_entries'").get() !== undefined || Object.keys(known).length > 0;
    const added = Object.entries(publicKeys).filter(([keyId, pem]) => known[keyId] !== pem).map(([keyId]) => keyId);
    if (pinned && added.length > 0) {
      throw new Error(`The manifest names an operator key that this log did not start with: ${added.join(', ')}. A manifest edit cannot add an approver. Use a new state directory to change the operator keys.`);
    }
    const insert = db.prepare('INSERT OR IGNORE INTO operator_keys (key_id, public_key_pem) VALUES (?, ?)');
    for (const [keyId, pem] of Object.entries(publicKeys)) insert.run(keyId, pem);
  } finally {
    db.close();
  }
}

/** The fingerprint of the manifest that the operator last accepted for this project, or null. */
export function readManifestPin(baseDir: string): ManifestFingerprint | null {
  try {
    const stored = JSON.parse(fs.readFileSync(manifestPinPath(baseDir), 'utf8')) as ManifestFingerprint;
    return typeof stored.hash === 'string' && typeof stored.sections === 'object' && stored.sections !== null ? stored : null;
  } catch {
    return null;
  }
}

export function writeManifestPin(baseDir: string, fingerprint: ManifestFingerprint): void {
  const file = manifestPinPath(baseDir);
  fs.mkdirSync(path.dirname(file), { recursive: true, mode: 0o700 });
  fs.writeFileSync(file, `${JSON.stringify(fingerprint, null, 2)}\n`, { mode: 0o600 });
}

/**
 * The first start of a project records its manifest. A later start with another manifest is
 * refused: a manifest names the commands that run, so an edit could bring a new deliver command,
 * a weaker witness or another approval address. The operator reads the change and accepts it.
 */
function checkManifestPin(manifest: ResolvedManifest): void {
  const current = manifestFingerprint(manifest);
  const accepted = readManifestPin(manifest.baseDir);
  if (accepted === null) {
    writeManifestPin(manifest.baseDir, current);
    return;
  }
  if (accepted.hash === current.hash) return;
  throw new Error(
    `The manifest changed since this project was last started or accepted. Changed: ${changedSections(accepted, current).join(', ')}. ` +
      'Read the change. If it is yours, run `certal accept-manifest` as the operator and start again.',
  );
}

export function describeOps(ops: readonly { readonly objectId: string; readonly field: string; readonly reversibility: string; readonly externalEffect?: unknown }[]): string[] {
  return ops.slice(0, 20).map((op) => `${op.objectId}.${op.field} ${op.reversibility}${op.externalEffect ? ' +effect' : ''}`);
}

export function pendingApprovalsOf(state: KernelState): PendingApproval[] {
  const ladder = state.policy.enforceAutonomyLadder;
  return state.activeAttempts
    .filter((a) => a.status === 'VERIFIED' && a.binding !== null && a.approval === null)
    .filter((a) => {
      const tier = computeToolAutonomy(state, a.toolId).tier;
      return a.needsApproval || a.ops.some((o) => o.reversibility === 'IRREVERSIBLE') || (ladder && tier !== 'AUTO');
    })
    .map((a) => {
      const binding = a.binding as PendingApproval['binding'];
      return {
        attemptId: a.attemptId,
        scopeId: a.scopeId,
        toolId: a.toolId,
        executorId: a.executorId,
        reason: a.approvalReason,
        binding,
        bindingHash: hashBinding(binding.diffHash, binding.scopeHash, binding.inputSnapshotHash),
        diffSummary: describeOps(a.ops),
      };
    });
}

export function buildStatus(state: KernelState, nowMs: number, toolIds: readonly string[], declaredPinIds: readonly string[] = []): HostStatus {
  const tools = [...new Set([...toolIds, ...Object.keys(state.toolClusterStats)])].sort();
  return {
    taskStatus: state.taskStatus,
    pauseReason: state.pauseReason,
    haltReason: state.haltReason,
    serverSeq: state.serverSeq,
    lastEntryHash: state.lastEntryHash,
    scopeEpochs: { ...state.scopeEpochs },
    leases: state.leases
      .filter((l) => l.expiresAtMs > nowMs)
      .map((l) => ({ leaseId: l.leaseId, scopeId: l.scopeId, classId: l.classId, ownerId: l.ownerId, attemptId: l.attemptId, leaseEpoch: l.leaseEpoch, expiresInMs: l.expiresAtMs - nowMs })),
    autonomy: tools.map((toolId) => {
      const a = computeToolAutonomy(state, toolId);
      return { toolId, tier: a.tier, toApproval: `${Math.min(a.cleanClusterCount, 59)}/59`, toAuto: `${Math.min(a.cleanClusterCount, 299)}/299`, violations: a.violationCount };
    }),
    pendingApprovals: pendingApprovalsOf(state),
    pins: state.pins
      .filter((p) => p.expiresAtMs === undefined || nowMs < p.expiresAtMs)
      .map((p) => ({ pinId: p.pinId, kind: p.kind, scopeId: p.scopeId, classId: p.classId, ruleId: p.ruleId, declared: declaredPinIds.includes(p.pinId), expiresInMs: p.expiresAtMs === undefined ? null : p.expiresAtMs - nowMs })),
  };
}

/** Read a snapshot without starting workers or taking ownership of the state directory. */
export function withProjectState<T>(cwd: string, read: (state: KernelState, store: SQLiteStore, manifest: ResolvedManifest) => T): T {
  const manifest = projectManifest(cwd);
  const dbPath = path.join(manifest.stateDir, DB_FILE);
  const store = new SQLiteStore(fs.existsSync(dbPath) ? dbPath : ':memory:');
  try {
    return read(store.replay(hooksFor(manifest.operator?.publicKeys ?? {})).state, store, manifest);
  } finally {
    store.close();
  }
}

export function readStatus(cwd: string): { readonly status: HostStatus; readonly manifest: ResolvedManifest; readonly live: boolean; readonly server: RuntimeInfo | null } {
  return withProjectState(cwd, (state, _store, manifest) => {
    const server = readRuntimeInfo(manifest.stateDir);
    return {
      status: buildStatus(state, Date.now(), Object.keys(manifest.tools), manifest.pins.map((p) => p.id)),
      manifest,
      live: server !== null,
      server,
    };
  });
}

export interface HostOptions {
  readonly cwd: string;
  /** Epoch milliseconds for the runtime. Its persisted monotonic clamp still applies. */
  readonly clock?: () => number;
  readonly watch?: boolean;
  /** Start the signed operator endpoint and take ownership of the state directory. Default: true. */
  readonly serveOperator?: boolean;
}

export class CertalHost {
  readonly manifest: ResolvedManifest;
  readonly runtime: CertalRuntime;
  readonly witness: CommandWitness;
  readonly agentPort: RuntimePort;
  readonly systemPort: RuntimePort;
  private readonly humanPort: RuntimePort;
  private readonly outbox: OutboxWorker;
  private readonly channel: ApprovalChannel;
  private readonly notified = new Set<string>();
  private readonly seenNonces = new Map<string, number>();
  private watcher: HumanFileWatcher | null = null;
  private operatorServer: http.Server | null = null;
  private ownsDirectory = false;
  private closed = false;
  private checkpointSeq = 0;
  private wake: NodeJS.Timeout | undefined;
  private draining: Promise<void> = Promise.resolve();
  private humanOpCounter = 0;
  private shutdownRequested = false;
  /** Declared pins that the kernel refused while the task was halted. They are set after a reset. */
  private deferredPins: string[] = [];
  /** Called after the operator asks the host to stop. */
  onShutdown: (() => void) | null = null;

  private constructor(manifest: ResolvedManifest, runtime: CertalRuntime) {
    this.manifest = manifest;
    this.runtime = runtime;
    this.witness = new CommandWitness(manifest.witness, manifest.baseDir);
    this.agentPort = runtime.createPort(['Agent']);
    this.systemPort = runtime.createPort(['System']);
    this.humanPort = runtime.createPort(['Human']);
    this.outbox = new OutboxWorker(
      runtime.getStore(),
      new CommandTransport(manifest.tools, manifest.baseDir),
      { getState: () => runtime.getState(), getNowMs: () => runtime.getNowMs(), dispatch: (env) => runtime.dispatch(env, true) },
      { blobStore: runtime.getStore(), preflightCheck: createCommandPreflight(manifest.tools, manifest.baseDir) },
    );
    const keys = manifest.operator?.publicKeys ?? {};
    this.channel = manifest.approvals.channel === 'webhook' && manifest.approvals.url
      ? new WebhookApprovalChannel(manifest.approvals.url, keys)
      : new LocalCliApprovalChannel();
  }

  static async open(options: HostOptions): Promise<CertalHost> {
    const manifest = projectManifest(options.cwd, true);
    fs.mkdirSync(manifest.stateDir, { recursive: true });
    claimDirectory(manifest.stateDir);
    const release = (): void => fs.rmSync(path.join(manifest.stateDir, RUNTIME_FILE), { force: true });

    const dbPath = path.join(manifest.stateDir, DB_FILE);
    const keys = manifest.operator?.publicKeys ?? {};
    let runtime: CertalRuntime;
    try {
      pinOperatorKeys(dbPath, keys);
      const store = new SQLiteStore(dbPath);
      try {
        const fresh = store.getLastServerSeq() === 0;
        runtime = new CertalRuntime({ store, hooks: hooksFor(keys), ...(options.clock ? {clock: options.clock} : {}), ...(fresh ? { policyOverrides: manifest.policy } : {}) });
      } catch (err) {
        store.close();
        throw err;
      }
    } catch (err) {
      release();
      throw err;
    }
    const host = new CertalHost(manifest, runtime);
    host.ownsDirectory = true;
    try {
      await host.applyPolicyDrift();
      await host.applyPins();
      await host.outbox.recoverInFlight();
      await host.drainOutbox();
      if (options.serveOperator !== false) await host.startOperatorEndpoint();
      if (options.watch ?? manifest.watch) host.startWatcher();
    } catch (err) {
      host.close();
      throw err;
    }
    return host;
  }

  get humanId(): string {
    return this.manifest.operator?.humanId ?? DEFAULT_HUMAN_ID;
  }

  private humanAuth(humanId = this.humanId): AuthContext {
    return { origin: { kind: 'Human', actorId: humanId }, roles: ['operator'], authMethod: 'session' };
  }

  /** A manifest that became stricter since the log started is applied. A looser one is refused. */
  private async applyPolicyDrift(): Promise<void> {
    const current = this.runtime.getState().policy;
    const diff = policyDifference(current, this.manifest.policy);
    if (Object.keys(diff).length === 0) return;
    const relaxed = policyRelaxations(current, diff);
    if (relaxed.length > 0) {
      throw new Error(`The manifest relaxes the policy that this log records:\n- ${relaxed.join('\n- ')}\nA manifest edit cannot do that. Use a new state directory to start with a looser policy.`);
    }
    // The manifest is the operator's declaration. The kernel takes a policy update in PAUSED and HALTED only from a human.
    const res = await this.humanPort.submit(
      `manifest:policy:${hashCanonical('manifest_policy', 1, diff)}:${this.runtime.getState().serverSeq}`,
      { ...this.humanAuth(), authMethod: 'manifest' },
      { kind: 'PolicyUpdated', policy: diff },
    );
    if (!res.logEntry?.applied) throw new Error(`The stricter manifest policy was not applied: ${res.decision.reason}`);
  }

  /**
   * Sets every declared pin that the state does not hold yet. Pins are never removed from here.
   * A halted task takes no pin, so such pins are kept aside and set right after the reset.
   * Any other refusal stops the start: the host does not run without a declared pin.
   */
  private async applyPins(): Promise<void> {
    this.deferredPins = [];
    for (const pin of this.manifest.pins) {
      const wanted = {
        pinId: pin.id,
        kind: pin.kind,
        scopeId: pin.scopeId,
        classId: pin.classId,
        ruleId: pin.rule,
        ownerId: this.humanId,
        ...(pin.costPenaltyMicroUnits !== undefined ? { costPenaltyMicroUnits: pin.costPenaltyMicroUnits } : {}),
      };
      const held = this.runtime.getState().pins.find((p) => p.pinId === pin.id);
      if (held && hashCanonical('pin', 1, held) === hashCanonical('pin', 1, wanted)) continue;
      const res = await this.humanPort.submit(`manifest:pin:${hashCanonical('pin', 1, wanted)}:${this.runtime.getState().serverSeq}`, { ...this.humanAuth(), authMethod: 'manifest' }, { kind: 'SetPin', pin: wanted });
      const set = this.runtime.getState().pins.some((p) => p.pinId === pin.id && hashCanonical('pin', 1, p) === hashCanonical('pin', 1, wanted));
      if (set) continue;
      if (this.runtime.getState().taskStatus === 'HALTED') this.deferredPins.push(pin.id);
      else throw new Error(`The declared pin "${pin.id}" was not set: ${res.decision.reason}`);
    }
    if (this.deferredPins.length > 0) {
      process.stderr.write(`certal: the task is halted, so these declared pins wait for the reset: ${this.deferredPins.join(', ')}\n`);
    }
  }

  drainOutbox(): Promise<void> {
    // A caller queued behind a slow receiver still drains its own newly committed work.
    const run = this.draining.then(async () => {
      if (this.closed) return;
      clearTimeout(this.wake);
      try {
        for (let guard = 0; guard < 10 && !this.closed; guard += 1) {
          if ((await this.outbox.processOnce()) === 0) break;
        }
        if (!this.closed) this.checkpoint(false);
      } finally {
        if (!this.closed) this.scheduleOutbox();
      }
    });
    this.draining = run.catch(() => {});
    return run;
  }

  private scheduleOutbox(): void {
    const due = this.runtime.getStore().nextActionAt?.();
    if (due == null || this.runtime.getState().taskStatus === 'HALTED') return;
    this.wake = setTimeout(() => {
      this.drainOutbox().catch(() => {
        if (!this.closed) process.emitWarning('Certal outbox stopped. Check the receiver and restart the host.');
      });
    }, Math.min(2_147_483_647, Math.max(10, due - this.runtime.getNowMs())));
    this.wake.unref();
  }

  private checkpoint(force: boolean): void {
    const seq = this.runtime.getState().serverSeq;
    if (seq === this.checkpointSeq || (!force && seq - this.checkpointSeq < CHECKPOINT_EVERY)) return;
    this.runtime.saveCheckpoint();
    this.checkpointSeq = seq;
  }

  status(): HostStatus {
    return buildStatus(this.runtime.getState(), this.runtime.getNowMs(), Object.keys(this.manifest.tools), this.manifest.pins.map((p) => p.id));
  }

  /** Announces a pending approval once per attempt. A token that the channel returns is granted at once. */
  async announceApproval(attemptId: string): Promise<void> {
    if (this.notified.has(attemptId)) return;
    const pending = pendingApprovalsOf(this.runtime.getState()).find((p) => p.attemptId === attemptId);
    if (!pending) return;
    this.notified.add(attemptId);
    const notice: ApprovalNotice = {
      attemptId,
      scopeId: pending.scopeId,
      toolId: pending.toolId,
      reason: pending.reason,
      binding: pending.binding,
      bindingHash: pending.bindingHash,
      diffSummary: pending.diffSummary,
      expiresAtMs: this.runtime.getNowMs() + 15 * 60_000,
    };
    const token = await this.channel.notify(notice);
    if (token) await this.grant(token);
  }

  grant(token: ApprovalToken): Promise<StepResult> {
    return this.humanPort.submit(`grant:${token.approvalId}`, this.humanAuth(token.humanId), { kind: 'GrantApproval', approval: token });
  }

  private humanOp(prefix: string): string {
    // The counter keeps two events of the same millisecond apart. The process id keeps two runs apart.
    this.humanOpCounter += 1;
    return `${prefix}:${this.runtime.getState().serverSeq}:${this.runtime.getNowMs()}:${process.pid}-${this.humanOpCounter}`;
  }

  /** Runs one operator command. The caller has already established that a human issued it. */
  async operatorCommand(command: string, args: Record<string, unknown>): Promise<OperatorReply> {
    const text = (key: string): string => (typeof args[key] === 'string' ? (args[key] as string) : '');
    const reply = (res: StepResult, data?: unknown): OperatorReply => ({
      // A human halt is applied and answers HALT, so success is read from the log entry.
      ok: res.logEntry ? res.logEntry.applied : res.decision.code === 'ALLOW',
      decision: res.decision.code,
      reason: res.decision.reason,
      ...(data !== undefined ? { data } : {}),
    });
    switch (command) {
      case 'status':
        return { ok: true, data: this.status() };
      case 'grant': {
        const token = args.token as ApprovalToken | undefined;
        if (!token || typeof token.approvalId !== 'string' || typeof token.humanId !== 'string') return { ok: false, reason: 'BAD_TOKEN' };
        return reply(await this.grant(token));
      }
      case 'undo': {
        const batch = this.runtime.getState().batches.find((b) => b.batchId === text('batchId'));
        if (!batch) return { ok: false, decision: 'REJECT', reason: 'BATCH_NOT_FOUND' };
        const res = await this.humanPort.submit(this.humanOp('undo'), this.humanAuth(), {
          kind: 'OriginUndo',
          batchId: batch.batchId,
          scopeId: batch.scopeId,
          reason: text('reason') || 'operator undo',
          ...(typeof args.compensationPolicy === 'string' ? { compensationPolicy: args.compensationPolicy as CompensationPolicy } : {}),
        });
        await this.drainOutbox();
        return reply(res, res.undoReport ?? null);
      }
      case 'halt': {
        const res = await this.humanPort.submit(this.humanOp('halt'), this.humanAuth(), { kind: 'HumanHalt', scopeId: text('scopeId'), reason: text('reason') });
        if (res.logEntry?.applied) {
          this.witness.cancelAll();
          clearTimeout(this.wake);
        }
        return reply(res);
      }
      case 'reset': {
        const res = await this.humanPort.submit(this.humanOp('reset'), this.humanAuth(), { kind: 'HumanReset', scopeId: text('scopeId'), reason: text('reason') });
        // Pins that a halted task refused are set before any agent gets a turn.
        if (res.logEntry?.applied && this.deferredPins.length > 0) await this.applyPins();
        if (res.logEntry?.applied) await this.drainOutbox();
        return reply(res);
      }
      case 'unpin': {
        // The way to end the pin of a manual edit before its time. A declared pin belongs to the manifest:
        // the next start would set it again, so it is changed there.
        const pinId = text('pinId');
        if (this.manifest.pins.some((p) => p.id === pinId)) return { ok: false, decision: 'REJECT', reason: 'PIN_DECLARED_IN_MANIFEST' };
        const pin = this.runtime.getState().pins.find((p) => p.pinId === pinId);
        if (!pin) return { ok: false, decision: 'REJECT', reason: 'PIN_NOT_FOUND' };
        return reply(await this.humanPort.submit(this.humanOp('unpin'), this.humanAuth(), { kind: 'RemovePin', pinId, scopeId: pin.scopeId, reason: text('reason') || 'operator release' }));
      }
      case 'resume':
        return reply(await this.humanPort.submit(this.humanOp('resume'), this.humanAuth(), { kind: 'HumanResume', scopeId: text('scopeId') }));
      case 'shutdown':
        // The endpoint stops the host only after this answer has left, so the caller always gets it.
        this.shutdownRequested = true;
        return { ok: true };
      default:
        return { ok: false, reason: 'UNKNOWN_COMMAND' };
    }
  }

  private startWatcher(): void {
    const classOf = new Map(this.manifest.scopes.map((s) => [s.id, s.classId]));
    this.watcher = new HumanFileWatcher({
      baseDir: this.manifest.baseDir,
      scopes: this.manifest.scopes,
      pinned: pinnedScopeIds(this.manifest),
      ignore: ['.git', 'node_modules', path.relative(this.manifest.baseDir, this.manifest.stateDir).split(path.sep).join('/') || '.certal'],
      sink: {
        currentHash: (scope, relativePath) =>
          this.runtime.getState().slots[slotKey(scope.id, classOf.get(scope.id) ?? scope.classId, relativePath, FILE_FIELD)]?.value,
        humanEdit: async (scope, relativePath, hash: string | null) => {
          await this.humanPort.submit(this.humanOp(`watch:${relativePath}`), this.humanAuth(), {
            kind: 'HumanEdit',
            scopeId: scope.id,
            classId: scope.classId,
            objectId: relativePath,
            field: FILE_FIELD,
            value: hash,
          });
        },
      },
    });
    this.watcher.start();
  }

  /** Resolves when the file watcher has handled every change seen so far. */
  async watcherSettled(): Promise<void> {
    await this.watcher?.settled();
  }

  private acceptSigned(signed: SignedOperatorCommand): string | null {
    const keys = this.manifest.operator?.publicKeys ?? {};
    if (!signed || typeof signed !== 'object' || !signed.body || typeof signed.body.command !== 'string') return 'BAD_REQUEST';
    if (!verifyOperatorCommand(signed, keys)) return 'BAD_SIGNATURE';
    const now = Date.now();
    if (Math.abs(now - signed.body.issuedAtMs) > COMMAND_MAX_AGE_MS) return 'STALE_COMMAND';
    for (const [nonce, at] of this.seenNonces) if (now - at > 2 * COMMAND_MAX_AGE_MS) this.seenNonces.delete(nonce);
    if (this.seenNonces.has(signed.body.nonce)) return 'REPLAYED_COMMAND';
    this.seenNonces.set(signed.body.nonce, now);
    return null;
  }

  private startOperatorEndpoint(): Promise<void> {
    const server = http.createServer((req, res) => {
      const send = (status: number, body: unknown): void => {
        res.writeHead(status, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify(body), () => {
          if (this.shutdownRequested) setImmediate(() => this.onShutdown?.());
        });
      };
      if (req.method !== 'POST' || req.url !== '/operator') return send(404, { ok: false, reason: 'NOT_FOUND' });
      const chunks: Buffer[] = [];
      let size = 0;
      req.on('data', (chunk: Buffer) => {
        size += chunk.length;
        if (size > 1_000_000) req.destroy();
        else chunks.push(chunk);
      });
      req.on('end', () => {
        let signed: SignedOperatorCommand;
        try {
          signed = JSON.parse(Buffer.concat(chunks).toString('utf8')) as SignedOperatorCommand;
        } catch {
          return send(400, { ok: false, reason: 'BAD_JSON' });
        }
        const refusal = this.acceptSigned(signed);
        if (refusal) return send(403, { ok: false, reason: refusal });
        this.operatorCommand(signed.body.command, (signed.body.args ?? {}) as Record<string, unknown>)
          .then((out) => send(200, out))
          .catch((err: unknown) => send(500, { ok: false, reason: internalError('an operator command', err) }));
      });
    });
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(0, '127.0.0.1', () => {
        const address = server.address();
        const port = typeof address === 'object' && address ? address.port : 0;
        const info: RuntimeInfo = { pid: process.pid, operatorPort: port, startedAtMs: Date.now(), node: process.version };
        fs.writeFileSync(path.join(this.manifest.stateDir, RUNTIME_FILE), JSON.stringify(info), { mode: 0o600 });
        this.operatorServer = server;
        resolve();
      });
    });
  }

  scopeEpoch(scopeId: string): number {
    return scopeEpochOf(this.runtime.getState(), scopeId);
  }

  close(): void {
    if (this.closed) return;
    this.closed = true;
    clearTimeout(this.wake);
    this.witness.cancelAll();
    this.watcher?.stop();
    this.operatorServer?.close();
    this.operatorServer?.closeAllConnections();
    if (this.ownsDirectory) fs.rmSync(path.join(this.manifest.stateDir, RUNTIME_FILE), { force: true });
    try {
      this.checkpoint(true);
    } finally {
      this.runtime.close();
    }
  }
}
