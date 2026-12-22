import { randomBytes, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { computeScopeHash, computeToolAutonomy, hashCanonical, pendingVerifyEpoch, scopeEpochOf, slotKey } from '../kernel/index.ts';
import type { AttemptState, CommittedBatchRecord, KernelState, AuthContext, Decision, StateOp, StepResult } from '../kernel/index.ts';
import type { EventStore } from '../runtime/index.ts';
import { claimantsOfPath, linkProblem, normalizeObjectPath } from '../adapters/file-watcher.ts';
import { pinnedScopeIds } from '../adapters/manifest.ts';
import type { ManifestTool, ResolvedManifest } from '../adapters/manifest.ts';
import { computeClusterId } from '../adapters/tool-sdk.ts';
import { internalError } from './host.ts';
import type { CertalHost } from './host.ts';

/**
 * MCP gate for agents. The tool surface is narrow on purpose: an agent can take and release a
 * lease, propose a batch, finalize it and read the status. Approvals, undo, halt, reset and pin
 * changes are not tools. They belong to the operator and go through the signed CLI channel.
 */

/** MCP protocol versions that this server speaks, newest first. */
export const SUPPORTED_PROTOCOL_VERSIONS: readonly string[] = ['2025-06-18', '2025-03-26', '2024-11-05'];
export const PROTOCOL_VERSION = SUPPORTED_PROTOCOL_VERSIONS[0] as string;
/** Largest message that a transport accepts. */
export const MAX_MESSAGE_BYTES = 4 * 1024 * 1024;
/** A request above the limit is read and dropped up to this size, so its sender can get the answer 413. Above it the connection is cut. */
const MAX_DISCARDED_BYTES = 8 * MAX_MESSAGE_BYTES;
/** Longest wait for the end of a request that is being dropped. */
const DISCARD_TIMEOUT_MS = 10_000;
export const AGENT_ID_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;

/** Short answer for an agent: what the kernel decided and what the agent may do next. */
type DeliveryStatus = 'NONE' | 'PENDING' | 'APPLIED' | 'FAILED' | 'REVERSED' | 'NOT_FOUND';
interface Receipt {
  readonly inputHash: string;
  readonly canCheckStatus: boolean;
  readonly canRedeliver: false;
  readonly recoveryStatus: typeof recoveryStates[number];
  readonly batchId: string;
  readonly taskStatus: string;
  readonly deliveryStatus: DeliveryStatus;
  readonly evidence?: {
    readonly version: 1;
    readonly tool: 'certal';
    readonly toolVersion: string;
    readonly operationId: string;
    readonly inputHash: string;
    readonly decision: 'ALLOW';
    readonly outcome: DeliveryStatus;
    readonly scope: { readonly scopeId: string; readonly attemptId: string; readonly committedAtSeq: number };
    readonly evidenceDigest: string;
  };
  readonly effects: readonly { readonly effectId: string; readonly status: string }[];
}

export interface AgentReply extends Partial<Receipt> {
  readonly decision: Decision['code'];
  readonly reason: string;
  readonly scopeId: string;
  readonly scopeEpoch: number;
  readonly nextLegalAction: string;
  readonly retryable: boolean;
  readonly attemptId?: string;
  /** One sentence that explains a refusal, where the reason code alone does not. */
  readonly detail?: string;
}

const APPROVAL_REASONS = /APPROVAL/;

function nextAction(code: Decision['code'], reason: string, onAllow: string): { nextLegalAction: string; retryable: boolean } {
  if (code === 'ALLOW') return { nextLegalAction: onAllow, retryable: false };
  if (code === 'HALT') return { nextLegalAction: 'stop', retryable: false };
  if (code === 'PAUSE') {
    return APPROVAL_REASONS.test(reason)
      ? { nextLegalAction: 'wait_for_operator_approval', retryable: true }
      : { nextLegalAction: 'stop_and_ask_operator', retryable: false };
  }
  if (/PIN_TEMP/.test(reason)) return { nextLegalAction: 'wait_for_pin_expiry', retryable: true };
  // The effect of this key exists already and is not sent again. Another payload or a second use in one batch is a wrong request.
  if (/EFFECT_KEY_ALREADY_USED/.test(reason)) return { nextLegalAction: 'stop', retryable: false };
  if (/EFFECT_KEY/.test(reason)) return { nextLegalAction: 'fix_request', retryable: false };
  if (/STALE|LEASE|CONFLICT|EPOCH|NOT_HELD|CAPACITY|BUSY/.test(reason)) return { nextLegalAction: 'certal_lease_acquire', retryable: true };
  if (/PIN|FORBIDDEN|SCHEMA|UNKNOWN_TOOL|NOT_YOUR|SCOPE_UNDECLARED|CLASS_MISMATCH|OUT_OF_SCOPE|SCOPE_AMBIGUOUS|HARD_LINKED/.test(reason)) return { nextLegalAction: 'stop', retryable: false };
  return { nextLegalAction: 'fix_request', retryable: false };
}

interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
  readonly outputSchema: Record<string, unknown>;
}

const text = { type: 'string', minLength: 1 };
const identifier = { ...text, maxLength: 4096 };
// JSON Schema counts code points. Stop early without allocating a copy of the input.
function tooLong(value: string, limit = identifier.maxLength): boolean {
  if (value.length <= limit) return false;
  let count = 0;
  for (const _point of value) if (++count > limit) return true;
  return false;
}
const hashPattern = '^[0-9a-f]{64}$';
const recoveryStates = ['PENDING', 'UNKNOWN', 'APPLIED', 'REFUSED', 'REVERSED'] as const;
const actionSchema = {
  type: 'object',
  properties: {
    decision: { enum: ['ALLOW', 'REJECT', 'PAUSE', 'HALT'] }, reason: { type: 'string' },
    scopeId: text, scopeEpoch: { type: 'integer' }, nextLegalAction: text, retryable: { type: 'boolean' },
    attemptId: { type: 'string' }, batchId: text, inputHash: { type: 'string', pattern: hashPattern },
    recoveryStatus: { enum: recoveryStates }, canCheckStatus: { type: 'boolean' }, canRedeliver: { const: false },
    deliveryStatus: { enum: ['NONE', 'PENDING', 'APPLIED', 'FAILED', 'REVERSED', 'NOT_FOUND'] },
    taskStatus: { enum: ['ACTIVE', 'PAUSED', 'HALTED'] },
    effects: { type: 'array', items: { type: 'object', properties: { effectId: text, status: text }, required: ['effectId', 'status'] } },
    evidence: { type: 'object', required: ['version', 'tool', 'toolVersion', 'operationId', 'inputHash', 'decision', 'outcome', 'scope', 'evidenceDigest'] },
  },
  required: ['decision', 'reason', 'scopeId', 'scopeEpoch', 'nextLegalAction', 'retryable'],
};
const statusSchema = {
  type: 'object',
  oneOf: [actionSchema, {
    type: 'object', required: ['taskStatus', 'serverSeq', 'leases', 'pendingApprovals'],
    properties: { taskStatus: text, serverSeq: { type: 'integer' }, leases: { type: 'array' }, pendingApprovals: { type: 'array' } },
  }],
};

export const TOOLS: readonly ToolDefinition[] = [
  {
    name: 'certal_lease_acquire',
    outputSchema: actionSchema,
    description: 'Take a lease on a scope before any change. Returns the attemptId for the next calls.',
    inputSchema: { type: 'object', properties: { scopeId: identifier, classId: identifier, ttlMs: { type: 'integer', minimum: 1 } }, required: ['scopeId'], additionalProperties: false },
  },
  {
    name: 'certal_lease_release',
    outputSchema: actionSchema,
    description: 'Give back the lease of an attempt that will not be finalized.',
    inputSchema: { type: 'object', properties: { attemptId: identifier }, required: ['attemptId'], additionalProperties: false },
  },
  {
    name: 'certal_propose_batch',
    outputSchema: actionSchema,
    description: 'Open the attempt, submit the changes and run the declared witness stages. Call it before the changes are made. The key of an effect names one delivery for good: a key that was used before is refused and nothing is sent again.',
    inputSchema: {
      type: 'object',
      properties: {
        attemptId: identifier,
        toolId: identifier,
        taskId: identifier,
        inputs: {},
        ops: {
          type: 'array',
          minItems: 1,
          items: {
            type: 'object',
            properties: {
              objectId: text,
              field: text,
              value: {},
              effect: { type: 'object', properties: { key: text, payload: {}, inversePayload: {} }, required: ['key', 'payload'], additionalProperties: false },
            },
            required: ['objectId', 'field', 'value'],
            additionalProperties: false,
          },
        },
      },
      required: ['attemptId', 'toolId', 'ops'],
      additionalProperties: false,
    },
  },
  {
    name: 'certal_finalize_batch',
    outputSchema: actionSchema,
    description: 'Close a verified batch and send its effects. Answers PAUSE with the attemptId when the operator must approve first.',
    inputSchema: { type: 'object', properties: { attemptId: identifier, inputHash: { type: 'string', pattern: hashPattern } }, required: ['attemptId'], additionalProperties: false },
  },
  {
    name: 'certal_status',
    outputSchema: statusSchema,
    description: 'Read your leases and approvals, or recover an outcome by attemptId or batchId. Supply inputHash from the proposal to check the operations. Never resend an unknown delivery.',
    inputSchema: {
      type: 'object', properties: { batchId: identifier, attemptId: identifier, inputHash: { type: 'string', pattern: hashPattern } },
      oneOf: [{ maxProperties: 0 }, { required: ['attemptId'] }, { required: ['batchId'] }], additionalProperties: false,
    },
  },
];

type Args = Record<string, unknown>;
const str = (args: Args, key: string): string => (typeof args[key] === 'string' ? (args[key] as string) : '');

/** The answer of `checkAgentOps`: the object ids in their normal form, or the reason of the refusal. */
export type AgentOpsCheck =
  | { readonly ok: true; readonly objectIds: string[] }
  | { readonly ok: false; readonly reason: string; readonly detail?: string };

/**
 * Checks the `ops` of `certal_propose_batch` against the manifest, before anything reaches the kernel:
 * the shape of every operation, and that every object belongs to the scope of the lease.
 * `certal witness-input` runs the same check, so a dry run refuses what the gate refuses.
 */
export function checkAgentOps(manifest: Pick<ResolvedManifest, 'baseDir' | 'scopes' | 'pins'>, scopeId: string, rawOps: unknown): AgentOpsCheck {
  const list = Array.isArray(rawOps) ? (rawOps as Args[]) : [];
  if (list.length === 0 || list.some((op) => typeof op !== 'object' || op === null || !str(op, 'objectId') || !str(op, 'field') || !('value' in op))) {
    return { ok: false, reason: 'SCHEMA_OPS_INVALID' };
  }
  // Every object must belong to the leased scope. Without this check a lease on one scope
  // could write an object that a pin protects in another scope.
  const leased = manifest.scopes.find((s) => s.id === scopeId);
  const pinned = pinnedScopeIds(manifest);
  const objectIds: string[] = [];
  for (const raw of list) {
    const objectId = normalizeObjectPath(str(raw, 'objectId'));
    const claimants = objectId === null ? [] : claimantsOfPath(manifest.scopes, objectId, pinned);
    // Two scopes claim the object and neither lies inside the other: a pin on one of them must hold, so nobody may write it.
    if (claimants.length > 1) return { ok: false, reason: 'OBJECT_SCOPE_AMBIGUOUS' };
    const owner = claimants[0] ?? null;
    const outside = objectId === null || (owner !== null && owner.id !== scopeId) || (owner === null && leased !== undefined && leased.paths.length > 0);
    if (outside) return { ok: false, reason: 'OBJECT_OUT_OF_SCOPE' };
    // A scope without paths holds plain ids. An id that reads as a path could name a file that no scope lists.
    if (leased !== undefined && leased.paths.length === 0 && (objectId as string).includes('/')) return { ok: false, reason: 'OBJECT_OUT_OF_SCOPE' };
    // Symbolic and hard links matter only where objects are files: in a scope that lists paths.
    const linked = leased !== undefined && leased.paths.length > 0 ? linkProblem(manifest.baseDir, manifest.scopes, scopeId, objectId as string, pinned) : null;
    if (linked) return { ok: false, reason: linked.reason, detail: linked.detail };
    objectIds.push(objectId as string);
  }
  return { ok: true, objectIds };
}

/**
 * Turns the checked `ops` of an agent into the operations of the kernel. The value of an agent becomes
 * `afterValue`, its effect becomes `externalEffect` with the tool as the recipient, and the slot gives
 * the value and the revision that the operation expects to replace. A slot without a value is a new one.
 */
export function toStateOps(
  rawOps: readonly Args[],
  objectIds: readonly string[],
  classId: string,
  toolId: string,
  tool: Pick<ManifestTool, 'reversibility' | 'supportsCas'>,
  slotOf: (objectId: string, field: string) => { readonly rev: number; readonly value: unknown } | undefined,
): StateOp[] {
  return rawOps.map((op, opIndex) => {
    const objectId = objectIds[opIndex] as string;
    const field = str(op, 'field');
    const slot = slotOf(objectId, field);
    const effect = op.effect as Args | undefined;
    return {
      opIndex,
      objectId,
      classId,
      field,
      expectedBeforeRev: slot?.rev ?? 0,
      beforeValue: slot?.value ?? null,
      afterValue: op.value,
      reversibility: tool.reversibility,
      ...(effect
        ? {
            externalEffect: {
              effectKey: str(effect, 'key'),
              recipientId: toolId,
              supportsCas: tool.supportsCas,
              actionPayload: effect.payload,
              ...('inversePayload' in effect ? { inversePayload: effect.inversePayload } : {}),
            },
          }
        : {}),
    };
  });
}

function lookupError(reason: string): AgentReply {
  return { decision: 'REJECT', reason, scopeId: '*', scopeEpoch: 0, nextLegalAction: 'stop', retryable: false, canCheckStatus: false, canRedeliver: false };
}

function validQuery(args: Args): boolean {
  const keys = Object.keys(args);
  return keys.every((key) => ['attemptId', 'batchId', 'inputHash'].includes(key))
    && keys.includes('attemptId') !== keys.includes('batchId')
    && Boolean(str(args, keys.includes('attemptId') ? 'attemptId' : 'batchId'))
    && (!keys.includes('inputHash') || new RegExp(hashPattern).test(str(args, 'inputHash')));
}

// The archive of attempts is bounded. The committed log retains the authenticated executor.
function ownerDecision(store: EventStore, batch: CommittedBatchRecord, agentId: string): Decision | null {
  const seq = batch.committedAtSeq;
  const row = store.readLogAt ? store.readLogAt(seq) : store.readLogFrom(seq - 1)[0];
  if (!row) return null;
  const { entry, envelope } = row;
  const { entryHash, ...body } = entry;
  const owner = (origin: AuthContext['origin']) => origin.kind === 'Agent' && origin.actorId === agentId
    && origin.attemptId === batch.attemptId && origin.taskId === batch.taskId;
  if (entry.serverSeq !== seq || entry.kind !== 'FinalizeBatch' || !entry.applied || entry.decision.code !== 'ALLOW'
    || entry.scopeId !== batch.scopeId || envelope.event.kind !== 'FinalizeBatch' || envelope.event.attemptId !== batch.attemptId
    || !owner(entry.origin) || !owner(envelope.auth.origin) || entry.opId !== envelope.opId
    || entry.envelopeHash !== hashCanonical('envelope', 1, envelope)
    || entryHash !== hashCanonical('log_entry', entry.schemaVersion, body)) return null;
  return entry.decision;
}

function outcomes(batch: CommittedBatchRecord, effects: KernelState['effects']): Pick<Receipt, 'deliveryStatus' | 'recoveryStatus'> {
  if (!batch.effectIds.length) return { deliveryStatus: 'NONE', recoveryStatus: batch.undone ? 'REVERSED' : 'APPLIED' };
  // A compensation is an effect of its own. It does not count towards the effects that the batch asked for.
  const ids = new Set(effects.filter((e) => !e.compensating).map((e) => e.effectId));
  const incomplete = ids.size !== batch.effectIds.length || batch.effectIds.some((id) => !ids.has(id));
  const has = (...states: string[]) => effects.some((e) => states.includes(e.status));
  const failed = has('DELIVERY_FAILED', 'ABORTED_EXPIRED', 'RECONCILE_EXHAUSTED', 'COMP_FAILED', 'MANUAL_COMPENSATION_REQUIRED');
  const pending = incomplete || effects.some((e) => e.status !== 'APPLIED' && e.status !== 'COMPENSATED');
  const deliveryStatus = failed ? 'FAILED' : pending ? 'PENDING' : has('COMPENSATED') ? 'REVERSED' : 'APPLIED';
  const uncertain = incomplete || has('UNKNOWN', 'COMP_UNKNOWN', 'RECONCILE_EXHAUSTED', 'COMP_FAILED', 'MANUAL_COMPENSATION_REQUIRED');
  const recoveryStatus = uncertain ? 'UNKNOWN' : deliveryStatus === 'FAILED' ? 'REFUSED' : deliveryStatus;
  return { deliveryStatus, recoveryStatus };
}

/** A read never submits an event, starts a worker or schedules another delivery. */
export function recoverReceipt(state: KernelState, store: EventStore, agentId: string, args: Args): AgentReply {
  if (tooLong(str(args, 'attemptId')) || tooLong(str(args, 'batchId'))) return lookupError('IDENTIFIER_TOO_LONG');
  if (!validQuery(args)) return lookupError('INVALID_RECEIPT_QUERY');
  const absent = () => lookupError('ATTEMPT_NOT_FOUND');
  const { taskStatus } = state;
  const batch = state.batches.find((b) => args.attemptId ? b.attemptId === args.attemptId : b.batchId === args.batchId);
  if (!batch) {
    const owned = (a: AttemptState) => a.attemptId === args.attemptId && a.executorId === agentId;
    const attempt = state.activeAttempts.find(owned) ?? state.recentArchivedAttempts.find(owned);
    if (!attempt || attempt.status === 'FINALIZED') return absent();
    const inputHash = hashCanonical('batch_ops', 1, attempt.ops);
    if (args.inputHash && args.inputHash !== inputHash) return lookupError('INPUT_HASH_CONFLICT');
    const refused = attempt.status === 'ABORTED' || attempt.status === 'HALTED';
    return {
      decision: refused ? 'REJECT' : 'ALLOW', reason: attempt.status, taskStatus, attemptId: attempt.attemptId,
      scopeId: attempt.scopeId, scopeEpoch: scopeEpochOf(state, attempt.scopeId), inputHash,
      recoveryStatus: refused ? 'REFUSED' : 'PENDING', canCheckStatus: true, canRedeliver: false, retryable: false,
      nextLegalAction: refused || taskStatus !== 'ACTIVE' ? 'stop_and_ask_operator' : 'certal_status',
    };
  }
  const decision = ownerDecision(store, batch, agentId);
  if (!decision) return absent();
  const { batchId, scopeId, attemptId, committedAtSeq } = batch;
  const inputHash = hashCanonical('batch_ops', 1, batch.ops);
  if (args.inputHash && args.inputHash !== inputHash) return lookupError('INPUT_HASH_CONFLICT');
  const recorded = state.effects.filter((e) => e.batchId === batchId);
  const effects = recorded.map(({ effectId, status }) => ({ effectId, status }));
  const { deliveryStatus, recoveryStatus } = outcomes(batch, recorded);
  const scope = { scopeId, attemptId, committedAtSeq };
  const receipt = { batchId, taskStatus, deliveryStatus, effects };
  const nextLegalAction = taskStatus === 'HALTED' ? 'stop'
    : taskStatus !== 'ACTIVE' || deliveryStatus === 'FAILED' ? 'stop_and_ask_operator'
    : recoveryStatus === 'PENDING' || recoveryStatus === 'UNKNOWN' ? 'certal_status'
    : recoveryStatus === 'APPLIED' ? 'done' : 'stop_and_ask_operator';
  return {
    ...receipt, decision: decision.code, reason: decision.reason, scopeId, scopeEpoch: scopeEpochOf(state, scopeId),
    attemptId, inputHash, recoveryStatus, nextLegalAction, retryable: false, canCheckStatus: true, canRedeliver: false,
    evidence: {
      version: 1, tool: 'certal', toolVersion: packageVersion(), operationId: batchId,
      inputHash, decision: 'ALLOW', outcome: deliveryStatus, scope,
      evidenceDigest: hashCanonical('delivery_receipt', 1, { ...receipt, scope, inputHash }),
    },
  };
}

export class McpGateway {
  private readonly host: CertalHost;
  private counter = 0;

  constructor(host: CertalHost) {
    this.host = host;
  }

  private get state() {
    return this.host.runtime.getState();
  }

  private auth(agentId: string, attemptId: string, taskId: string): AuthContext {
    return { origin: { kind: 'Agent', actorId: agentId, taskId, attemptId }, roles: ['executor'], authMethod: 'mcp' };
  }

  private reply(code: Decision['code'], reason: string, scopeId: string, onAllow: string, extra: { attemptId?: string; batchId?: string; detail?: string } = {}): AgentReply {
    return { decision: code, reason, scopeId, scopeEpoch: scopeEpochOf(this.state, scopeId), ...nextAction(code, reason, onAllow), ...extra };
  }

  private fromStep(res: StepResult, scopeId: string, onAllow: string, extra: { attemptId?: string; batchId?: string } = {}): AgentReply {
    return this.reply(res.decision.code, res.decision.reason, scopeId, onAllow, extra);
  }

  /** Symbolic and hard links matter only where objects are files: in a scope that lists paths. */
  private linkProblemOf(scopeId: string, objectId: string): ReturnType<typeof linkProblem> {
    const scope = this.host.manifest.scopes.find((s) => s.id === scopeId);
    if (!scope || scope.paths.length === 0) return null;
    return linkProblem(this.host.manifest.baseDir, this.host.manifest.scopes, scopeId, objectId, pinnedScopeIds(this.host.manifest));
  }

  private classOf(scopeId: string, requested: string): string {
    return requested || this.host.manifest.scopes.find((s) => s.id === scopeId)?.classId || 'default';
  }

  async leaseAcquire(agentId: string, args: Args): Promise<AgentReply> {
    const scopeId = str(args, 'scopeId');
    // Reserve room for two safe integers, three separators and six hex digits.
    // Check before even releasing an obsolete lease. Never truncate an identity.
    const suffixLength = 2 * String(Number.MAX_SAFE_INTEGER).length + 3 + 6;
    if (tooLong(scopeId) || tooLong(str(args, 'classId')) || tooLong(agentId, identifier.maxLength - suffixLength)) {
      return lookupError('IDENTIFIER_TOO_LONG');
    }
    if (!scopeId) return this.reply('REJECT', 'SCHEMA_SCOPE_REQUIRED', '*', '');
    // A manifest that declares scopes is a closed list: an invented scope would have no pins.
    const declared = this.host.manifest.scopes;
    const scope = declared.find((s) => s.id === scopeId);
    if (declared.length > 0 && !scope) return this.reply('REJECT', 'SCOPE_UNDECLARED', scopeId, '');
    if (scope && str(args, 'classId') && str(args, 'classId') !== scope.classId) return this.reply('REJECT', 'CLASS_MISMATCH', scopeId, '');
    const classId = this.classOf(scopeId, str(args, 'classId'));
    // A terminally rejected effect cannot reuse its attempt. Reclaim only this caller's
    // obsolete lease when it asks for the same scope again, including after a restart.
    for (const prior of this.state.leases) {
      if (prior.ownerId !== agentId || prior.scopeId !== scopeId || prior.classId !== classId) continue;
      const previous = this.host.runtime.getStore().lookupOpId(`${prior.attemptId}:submit`)?.decision;
      if (previous?.code === 'REJECT' && ['EFFECT_KEY_ALREADY_USED', 'EFFECT_KEY_CONFLICT'].includes(previous.reason)) {
        await this.leaseRelease(agentId, { attemptId: prior.attemptId });
      }
    }
    this.counter += 1;
    const attemptId = `${agentId}-${this.state.serverSeq}-${this.counter}-${randomBytes(3).toString('hex')}`;
    const res = await this.host.agentPort.submit(`${attemptId}:lease`, this.auth(agentId, attemptId, attemptId), {
      kind: 'AcquireLease',
      leaseId: `lease:${attemptId}`,
      scopeId,
      classId,
      attemptId,
      units: { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 },
      ...(typeof args.ttlMs === 'number' ? { ttlMs: args.ttlMs } : {}),
    });
    return this.fromStep(res, scopeId, 'certal_propose_batch', res.decision.code === 'ALLOW' ? { attemptId } : {});
  }

  async leaseRelease(agentId: string, args: Args): Promise<AgentReply> {
    const attemptId = str(args, 'attemptId');
    if (tooLong(attemptId)) return lookupError('IDENTIFIER_TOO_LONG');
    const lease = this.state.leases.find((l) => l.attemptId === attemptId && l.ownerId === agentId);
    if (!lease) return this.reply('REJECT', 'LEASE_NOT_HELD', '*', '', { attemptId });
    const res = await this.host.agentPort.submit(`${attemptId}:release:${this.state.serverSeq}`, this.auth(agentId, attemptId, attemptId), {
      kind: 'ReleaseLease',
      leaseId: lease.leaseId,
      leaseEpoch: lease.leaseEpoch,
    });
    return this.fromStep(res, lease.scopeId, 'done', { attemptId });
  }

  async proposeBatch(agentId: string, args: Args): Promise<AgentReply> {
    const attemptId = str(args, 'attemptId');
    const toolId = str(args, 'toolId');
    const taskId = str(args, 'taskId') || attemptId;
    if (tooLong(attemptId) || tooLong(toolId) || tooLong(taskId)) return lookupError('IDENTIFIER_TOO_LONG');
    const lease = this.state.leases.find((l) => l.attemptId === attemptId && l.ownerId === agentId);
    if (!lease) return this.reply('REJECT', 'LEASE_NOT_HELD', '*', '', { attemptId });
    const { scopeId, classId } = lease;
    const tool = this.host.manifest.tools[toolId];
    if (!tool) return this.reply('REJECT', 'UNKNOWN_TOOL', scopeId, '', { attemptId });
    const checked = checkAgentOps(this.host.manifest, scopeId, args.ops);
    if (!checked.ok) return this.reply('REJECT', checked.reason, scopeId, '', { attemptId, ...(checked.detail !== undefined ? { detail: checked.detail } : {}) });
    const rawOps = args.ops as Args[];
    const { objectIds } = checked;

    const auth = this.auth(agentId, attemptId, taskId);
    const scopeHash = computeScopeHash(this.state, scopeId, classId);
    const opened = await this.host.agentPort.submit(`${attemptId}:open`, auth, {
      kind: 'OpenAttempt',
      attemptId,
      taskId,
      toolId,
      clusterId: computeClusterId(scopeId, objectIds[0] as string),
      executorId: agentId,
      scopeId,
      classId,
      expectedScopeHash: scopeHash,
    });
    if (opened.decision.code !== 'ALLOW') return this.fromStep(opened, scopeId, '', { attemptId });

    const slots = this.state.slots;
    const ops = toStateOps(rawOps, objectIds, classId, toolId, tool, (objectId, field) => slots[slotKey(scopeId, classId, objectId, field)]);
    // The kernel takes the near-miss flag of a submit for the first stage only.
    const firstStage = this.state.policy.requiredWitnessStages[0] ?? 'L0';
    const submitted = await this.host.agentPort.submit(`${attemptId}:submit`, auth, {
      kind: 'SubmitBatch',
      attemptId,
      executorId: agentId,
      leaseId: lease.leaseId,
      leaseEpoch: lease.leaseEpoch,
      expectedScopeHash: scopeHash,
      ops,
      snapshot: {
        schemaVersion: 1,
        dataRef: `mcp://${scopeId}/${attemptId}`,
        hash: hashCanonical('input_snapshot', 1, { scopeId, inputs: args.inputs ?? null }),
        capturedAtMs: this.host.runtime.getNowMs(),
        confidence: 'exact',
      },
      ...(this.host.witness.requiresNearMiss(firstStage) ? { requireNearMiss: true } : {}),
    });
    if (submitted.decision.code !== 'ALLOW') return this.fromStep(submitted, scopeId, '', { attemptId });

    let last = submitted;
    for (let guard = 0; guard < 8; guard += 1) {
      const verify = last.intents.find((i) => i.kind === 'Verify');
      if (!verify || verify.kind !== 'Verify') break;
      const fileScope = this.host.manifest.scopes.find((scope) => scope.id === scopeId && scope.paths.length > 0);
      const pathEvidence = fileScope ? { attemptId, verifyId: verify.verifyId, binding: verify.binding, paths: objectIds } : undefined;
      const run = await this.host.witness.runStage({
        verifyId: verify.verifyId, attemptId, stage: verify.stage, binding: verify.binding, scopeId, classId,
        toolId, ops, budgetCpuMs: verify.budgetCpuMs, requireNearMiss: verify.requireNearMiss,
      }, undefined, pathEvidence);
      // The verdict's operation ID is already recorded and replayed. Keep legacy IDs unchanged.
      const evidence = run.applicability
        ? `:v1:${run.applicability}:${run.evidenceDigest ?? '-'}:${run.probeEvidenceDigest ?? '-'}` : '';
      last = await this.host.systemPort.submit(
        `${attemptId}:witness:${verify.stage}${evidence}`,
        { origin: { kind: 'System', actorId: 'certal-witness' }, roles: ['witness'], authMethod: 'internal' },
        {
          kind: 'WitnessVerdict',
          attemptId,
          verifyId: verify.verifyId,
          stage: verify.stage,
          epoch: pendingVerifyEpoch(this.state, attemptId) ?? this.state.epoch,
          scopeHash: verify.binding.scopeHash,
          inputSnapshotHash: verify.binding.inputSnapshotHash,
          verdict: run.verdict,
          cpuMs: run.cpuMs,
          nearMissPassed: run.nearMissPassed,
        },
      );
      if (last.decision.code !== 'ALLOW' && last.decision.code !== 'PAUSE') return this.fromStep(last, scopeId, '', { attemptId });
    }
    const attempt = this.state.activeAttempts.find((a) => a.attemptId === attemptId);
    if (!attempt) return this.fromStep(last, scopeId, 'stop_and_ask_operator', { attemptId });
    const inputHash = hashCanonical('batch_ops', 1, attempt.ops);
    if (this.needsApproval(attempt)) {
      await this.host.announceApproval(attemptId);
      const granted = this.state.activeAttempts.find((a) => a.attemptId === attemptId)?.approval;
      if (!granted) return { ...this.reply('PAUSE', attempt.approvalReason ?? 'APPROVAL_REQUIRED', scopeId, '', { attemptId }), inputHash };
    }
    return { ...this.fromStep(last, scopeId, 'certal_finalize_batch', { attemptId }), inputHash };
  }

  private needsApproval(attempt: AttemptState): boolean {
    if (attempt.approval) return false;
    const ladder = this.state.policy.enforceAutonomyLadder && computeToolAutonomy(this.state, attempt.toolId).tier !== 'AUTO';
    return attempt.needsApproval || ladder || attempt.ops.some((o) => o.reversibility === 'IRREVERSIBLE');
  }

  async finalizeBatch(agentId: string, args: Args): Promise<AgentReply> {
    if (tooLong(str(args, 'attemptId'))) return lookupError('IDENTIFIER_TOO_LONG');
    if (!validQuery(args) || !args.attemptId) return lookupError('INVALID_RECEIPT_QUERY');
    const attemptId = str(args, 'attemptId');
    const attempt = this.state.activeAttempts.find((a) => a.attemptId === attemptId);
    if (!attempt) return recoverReceipt(this.state, this.host.runtime.getStore(), agentId, args);
    if (attempt.executorId !== agentId) return this.reply('REJECT', 'NOT_YOUR_ATTEMPT', attempt.scopeId, '', { attemptId });
    if (args.inputHash && args.inputHash !== hashCanonical('batch_ops', 1, attempt.ops)) return lookupError('INPUT_HASH_CONFLICT');
    // The files are checked again: a link may have appeared since the proposal.
    for (const stateOp of attempt.ops) {
      const linked = this.linkProblemOf(attempt.scopeId, stateOp.objectId);
      if (linked) return this.reply('REJECT', linked.reason, attempt.scopeId, '', { attemptId, detail: linked.detail });
    }
    if (attempt.status === 'VERIFIED' && this.needsApproval(attempt)) {
      // Asked here, before the kernel sees the finalize, so a missing approval does not pause the task for other agents.
      await this.host.announceApproval(attemptId);
      if (!this.state.activeAttempts.find((a) => a.attemptId === attemptId)?.approval) {
        return this.reply('PAUSE', attempt.approvalReason ?? 'APPROVAL_REQUIRED', attempt.scopeId, '', { attemptId });
      }
    }
    const approval = this.state.activeAttempts.find((a) => a.attemptId === attemptId)?.approval;
    const res = await this.host.agentPort.submit(`${attemptId}:finalize:${this.state.serverSeq}`, this.auth(agentId, attemptId, attempt.taskId), {
      kind: 'FinalizeBatch',
      attemptId,
      ...(approval ? { approvalId: approval.approvalId } : {}),
    });
    if (res.decision.code !== 'ALLOW') return this.fromStep(res, attempt.scopeId, '', { attemptId });
    await this.host.drainOutbox();
    // Keep the first reply compact. A subsequent lookup includes the full evidence.
    const { evidence: _evidence, ...summary } = recoverReceipt(this.state, this.host.runtime.getStore(), agentId, args);
    return summary;
  }

  async call(agentId: string, name: string, args: Args): Promise<unknown> {
    switch (name) {
      case 'certal_lease_acquire': return this.leaseAcquire(agentId, args);
      case 'certal_lease_release': return this.leaseRelease(agentId, args);
      case 'certal_propose_batch': return this.proposeBatch(agentId, args);
      case 'certal_finalize_batch': return this.finalizeBatch(agentId, args);
      case 'certal_status': {
        if (Object.keys(args).length || Array.isArray(args)) return recoverReceipt(this.state, this.host.runtime.getStore(), agentId, args);
        const status = this.host.status();
        return {
          ...status,
          leases: status.leases.filter((l) => l.ownerId === agentId),
          pendingApprovals: status.pendingApprovals.filter((a) => a.executorId === agentId),
        };
      }
      default: throw new RpcError(-32602, `unknown tool: ${name}`);
    }
  }
}

class RpcError extends Error {
  readonly code: number;
  constructor(code: number, message: string) {
    super(message);
    this.code = code;
  }
}

interface RpcRequest {
  readonly jsonrpc?: string;
  readonly id?: string | number | null;
  readonly method?: string;
  readonly params?: Record<string, unknown>;
}

export function packageVersion(): string {
  try {
    const file = path.join(import.meta.dirname, '..', '..', 'package.json');
    return String((JSON.parse(fs.readFileSync(file, 'utf8')) as { version?: string }).version ?? '0.0.0');
  } catch {
    return '0.0.0';
  }
}

/** Handles one JSON-RPC message. Returns null for a notification. */
export async function handleRpc(gateway: McpGateway, agentId: string, message: unknown): Promise<unknown | null> {
  const req = (typeof message === 'object' && message !== null ? message : {}) as RpcRequest;
  const isNotification = req.id === undefined;
  const fail = (code: number, text: string): unknown => ({ jsonrpc: '2.0', id: req.id ?? null, error: { code, message: text } });
  if (req.jsonrpc !== '2.0' || typeof req.method !== 'string') return fail(-32600, 'invalid request');
  // A call without an id gets no answer, so the caller could not learn an attempt id. It is not run.
  if (req.method === 'tools/call' && (req.id === undefined || req.id === null)) return null;
  try {
    let result: unknown;
    switch (req.method) {
      case 'initialize':
        result = {
          // The client's version when this server speaks it, otherwise the newest one this server speaks.
          protocolVersion: SUPPORTED_PROTOCOL_VERSIONS.includes(req.params?.protocolVersion as string) ? (req.params?.protocolVersion as string) : PROTOCOL_VERSION,
          capabilities: { tools: {} },
          serverInfo: { name: 'certal', version: packageVersion() },
        };
        break;
      case 'ping':
        result = {};
        break;
      case 'tools/list':
        result = { tools: TOOLS };
        break;
      case 'tools/call': {
        const name = typeof req.params?.name === 'string' ? req.params.name : '';
        const args = (typeof req.params?.arguments === 'object' && req.params.arguments !== null ? req.params.arguments : {}) as Args;
        const out = await gateway.call(agentId, name, args);
        // A refusal is an error result, so a client that only looks at the flag does not go on. PAUSE is not: the agent waits.
        const decision = (out as { decision?: string }).decision;
        result = { content: [{ type: 'text', text: JSON.stringify(out) }], structuredContent: out, isError: decision === 'REJECT' || decision === 'HALT' };
        break;
      }
      default:
        if (isNotification) return null;
        return fail(-32601, `method not found: ${req.method}`);
    }
    return isNotification ? null : { jsonrpc: '2.0', id: req.id, result };
  } catch (err) {
    if (isNotification) return null;
    return err instanceof RpcError ? fail(err.code, err.message) : fail(-32603, internalError('an MCP request', err));
  }
}

// Decode complete frames only. Keep BOM handling with JSON.parse and reject
// invalid byte sequences instead of silently substituting a different string.
function decodeFrame(bytes: Uint8Array): string {
  return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
}

/**
 * Serves MCP over stdin and stdout, one JSON message per line. One process is one agent.
 * The size limit is applied to the raw input before a line is complete, so a line without an end
 * cannot fill the memory. The rest of an oversized line is dropped.
 */
export function serveStdio(gateway: McpGateway, agentId: string, input: NodeJS.ReadableStream, output: NodeJS.WritableStream): Promise<void> {
  return new Promise((resolve) => {
    let chain: Promise<void> = Promise.resolve();
    let parts: Buffer[] = [];
    let size = 0;
    let discarding = false;
    const send = (message: unknown): void => void output.write(`${JSON.stringify(message)}\n`);
    const handleLine = (bytes: Buffer): void => {
      if (bytes.length === 0) return;
      chain = chain.then(async () => {
        let message: unknown;
        try {
          const line = decodeFrame(bytes);
          if (line.trim() === '') return;
          message = JSON.parse(line);
        } catch {
          send({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
          return;
        }
        const answer = await handleRpc(gateway, agentId, message);
        if (answer !== null) send(answer);
      });
    };
    const flush = (): void => {
      const line = Buffer.concat(parts, size);
      parts = [];
      size = 0;
      handleLine(line);
    };
    input.on('data', (chunk: Buffer | string) => {
      let rest = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, 'utf8');
      while (rest.length > 0) {
        const newline = rest.indexOf(0x0a);
        const piece = newline >= 0 ? rest.subarray(0, newline) : rest;
        if (!discarding) {
          if (size + piece.length > MAX_MESSAGE_BYTES) {
            discarding = true;
            parts = [];
            size = 0;
            chain = chain.then(() => send({ jsonrpc: '2.0', id: null, error: { code: -32600, message: 'message exceeds the 4 MiB limit' } }));
          } else {
            parts.push(piece);
            size += piece.length;
          }
        }
        if (newline < 0) break;
        if (discarding) discarding = false;
        else flush();
        rest = rest.subarray(newline + 1);
      }
    });
    input.on('end', () => {
      if (!discarding && size > 0) flush();
      void chain.then(resolve);
    });
  });
}

export interface HttpMcpServer {
  readonly server: http.Server;
  readonly port: number;
  /** One bearer token per agent id. */
  readonly tokens: Readonly<Record<string, string>>;
}

/**
 * Serves MCP over HTTP on a local address. Every agent has a bearer token of its own, created at
 * start, and the token alone decides who the caller is. A request whose `x-certal-agent` header
 * names another agent is refused, so one agent cannot act as another.
 */
export function serveHttp(gateway: McpGateway, listenHost: string, listenPort: number, agents: readonly string[] = ['agent-1']): Promise<HttpMcpServer> {
  const tokens: Record<string, string> = {};
  const expected: { readonly agentId: string; readonly header: Buffer }[] = [];
  for (const agentId of agents) {
    const token = randomBytes(32).toString('hex');
    tokens[agentId] = token;
    expected.push({ agentId, header: Buffer.from(`Bearer ${token}`, 'utf8') });
  }
  const agentOf = (authorization: string): string | null => {
    const given = Buffer.from(authorization, 'utf8');
    let found: string | null = null;
    // Every token is compared, so the time does not tell which agent a near miss belongs to.
    for (const entry of expected) {
      if (given.length === entry.header.length && timingSafeEqual(given, entry.header)) found = entry.agentId;
    }
    return found;
  };
  const server = http.createServer((req, res) => {
    const send = (status: number, body: unknown): void => {
      // The text comes first: after the headers a failure could no longer be answered.
      const text = body === null ? '' : JSON.stringify(body);
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(text);
    };
    const agentId = agentOf(String(req.headers.authorization ?? ''));
    if (agentId === null) return send(401, { error: 'unauthorized' });
    if (req.method !== 'POST' || req.url !== '/mcp') return send(404, { error: 'not found' });
    const claimed = req.headers['x-certal-agent'];
    if (claimed !== undefined && claimed !== agentId) return send(403, { error: 'AGENT_IDENTITY_MISMATCH' });
    if (!/^application\/json\s*(;|$)/i.test(String(req.headers['content-type'] ?? ''))) {
      return send(415, { jsonrpc: '2.0', id: null, error: { code: -32600, message: 'the content type must be application/json' } });
    }
    const chunks: Buffer[] = [];
    let size = 0;
    let tooLarge = false;
    let giveUp: NodeJS.Timeout | null = null;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (tooLarge) {
        // A body far above the limit is not read to its end.
        if (size > MAX_DISCARDED_BYTES) req.destroy();
        return;
      }
      if (size <= MAX_MESSAGE_BYTES) { chunks.push(chunk); return; }
      // Nothing more is kept. The rest of the body is read and dropped, and the answer goes out when the
      // client has finished sending. An answer that is sent while the client still writes is lost on
      // some systems: the client sees a reset connection instead of the status.
      tooLarge = true;
      chunks.length = 0;
      giveUp = setTimeout(() => req.destroy(), DISCARD_TIMEOUT_MS);
      giveUp.unref();
    });
    req.on('end', () => {
      if (tooLarge) {
        if (giveUp) clearTimeout(giveUp);
        res.writeHead(413, { 'content-type': 'application/json', connection: 'close' });
        res.end(JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32600, message: `request too large: the limit is ${MAX_MESSAGE_BYTES} bytes` } }));
        return;
      }
      let message: unknown;
      try {
        message = JSON.parse(decodeFrame(Buffer.concat(chunks)));
      } catch {
        return send(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      }
      handleRpc(gateway, agentId, message)
        .then((answer) => (answer === null ? send(202, null) : send(200, answer)))
        .catch((err: unknown) => send(500, { error: internalError('an HTTP reply', err) }));
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(listenPort, listenHost, () => {
      const address = server.address();
      resolve({ server, port: typeof address === 'object' && address ? address.port : listenPort, tokens });
    });
  });
}
