import { randomBytes, timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import readline from 'node:readline';
import { computeScopeHash, computeToolAutonomy, hashCanonical, pendingVerifyEpoch, scopeEpochOf, slotKey } from '../kernel/index.ts';
import type { AttemptState, AuthContext, Decision, StateOp, StepResult } from '../kernel/index.ts';
import { computeClusterId } from '../adapters/tool-sdk.ts';
import type { CertalHost } from './host.ts';

/**
 * MCP gate for agents. The tool surface is narrow on purpose: an agent can take and release a
 * lease, propose a batch, finalize it and read the status. Approvals, undo, halt, reset and pin
 * changes are not tools. They belong to the operator and go through the signed CLI channel.
 */

export const PROTOCOL_VERSION = '2025-06-18';
export const AGENT_ID_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/;

/** Short answer for an agent: what the kernel decided and what the agent may do next. */
export interface AgentReply {
  readonly decision: Decision['code'];
  readonly reason: string;
  readonly scopeId: string;
  readonly scopeEpoch: number;
  readonly nextLegalAction: string;
  readonly retryable: boolean;
  readonly attemptId?: string;
  readonly batchId?: string;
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
  if (/STALE|LEASE|CONFLICT|EPOCH|NOT_HELD|CAPACITY|BUSY/.test(reason)) return { nextLegalAction: 'certal_lease_acquire', retryable: true };
  if (/PIN|FORBIDDEN|SCHEMA|UNKNOWN_TOOL|NOT_YOUR/.test(reason)) return { nextLegalAction: 'stop', retryable: false };
  return { nextLegalAction: 'fix_request', retryable: false };
}

interface ToolDefinition {
  readonly name: string;
  readonly description: string;
  readonly inputSchema: Record<string, unknown>;
}

const text = { type: 'string', minLength: 1 };

export const TOOLS: readonly ToolDefinition[] = [
  {
    name: 'certal_lease_acquire',
    description: 'Take a lease on a scope before any change. Returns the attemptId for the next calls.',
    inputSchema: { type: 'object', properties: { scopeId: text, classId: text, ttlMs: { type: 'integer', minimum: 1 } }, required: ['scopeId'], additionalProperties: false },
  },
  {
    name: 'certal_lease_release',
    description: 'Give back the lease of an attempt that will not be finalized.',
    inputSchema: { type: 'object', properties: { attemptId: text }, required: ['attemptId'], additionalProperties: false },
  },
  {
    name: 'certal_propose_batch',
    description: 'Open the attempt, submit the changes and run the declared witness stages. Call it before the changes are made.',
    inputSchema: {
      type: 'object',
      properties: {
        attemptId: text,
        toolId: text,
        taskId: text,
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
    description: 'Close a verified batch and send its effects. Answers PAUSE with the attemptId when the operator must approve first.',
    inputSchema: { type: 'object', properties: { attemptId: text }, required: ['attemptId'], additionalProperties: false },
  },
  {
    name: 'certal_status',
    description: 'Task status, scope epochs, active leases, autonomy tiers and attempts that wait for approval.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
  },
];

type Args = Record<string, unknown>;
const str = (args: Args, key: string): string => (typeof args[key] === 'string' ? (args[key] as string) : '');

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

  private reply(code: Decision['code'], reason: string, scopeId: string, onAllow: string, extra: { attemptId?: string; batchId?: string } = {}): AgentReply {
    return { decision: code, reason, scopeId, scopeEpoch: scopeEpochOf(this.state, scopeId), ...nextAction(code, reason, onAllow), ...extra };
  }

  private fromStep(res: StepResult, scopeId: string, onAllow: string, extra: { attemptId?: string; batchId?: string } = {}): AgentReply {
    return this.reply(res.decision.code, res.decision.reason, scopeId, onAllow, extra);
  }

  private classOf(scopeId: string, requested: string): string {
    return requested || this.host.manifest.scopes.find((s) => s.id === scopeId)?.classId || 'default';
  }

  async leaseAcquire(agentId: string, args: Args): Promise<AgentReply> {
    const scopeId = str(args, 'scopeId');
    if (!scopeId) return this.reply('REJECT', 'SCHEMA_SCOPE_REQUIRED', '*', '');
    const classId = this.classOf(scopeId, str(args, 'classId'));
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
    const lease = this.state.leases.find((l) => l.attemptId === attemptId && l.ownerId === agentId);
    if (!lease) return this.reply('REJECT', 'LEASE_NOT_HELD', '*', '', { attemptId });
    const { scopeId, classId } = lease;
    const tool = this.host.manifest.tools[toolId];
    if (!tool) return this.reply('REJECT', 'UNKNOWN_TOOL', scopeId, '', { attemptId });
    const rawOps = Array.isArray(args.ops) ? (args.ops as Args[]) : [];
    if (rawOps.length === 0 || rawOps.some((op) => !str(op, 'objectId') || !str(op, 'field') || !('value' in op))) {
      return this.reply('REJECT', 'SCHEMA_OPS_INVALID', scopeId, '', { attemptId });
    }

    const auth = this.auth(agentId, attemptId, taskId);
    const scopeHash = computeScopeHash(this.state, scopeId, classId);
    const opened = await this.host.agentPort.submit(`${attemptId}:open`, auth, {
      kind: 'OpenAttempt',
      attemptId,
      taskId,
      toolId,
      clusterId: computeClusterId(scopeId, str(rawOps[0] as Args, 'objectId')),
      executorId: agentId,
      scopeId,
      classId,
      expectedScopeHash: scopeHash,
    });
    if (opened.decision.code !== 'ALLOW') return this.fromStep(opened, scopeId, '', { attemptId });

    const ops: StateOp[] = rawOps.map((op, opIndex) => {
      const objectId = str(op, 'objectId');
      const field = str(op, 'field');
      const slot = this.state.slots[slotKey(scopeId, classId, objectId, field)];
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
      const run = await this.host.witness.runStage({ verifyId: verify.verifyId, attemptId, stage: verify.stage, binding: verify.binding, scopeId, classId, toolId, ops, budgetCpuMs: verify.budgetCpuMs, requireNearMiss: verify.requireNearMiss });
      last = await this.host.systemPort.submit(
        `${attemptId}:witness:${verify.stage}`,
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
    if (attempt && this.needsApproval(attempt)) {
      await this.host.announceApproval(attemptId);
      const granted = this.state.activeAttempts.find((a) => a.attemptId === attemptId)?.approval;
      if (!granted) return this.reply('PAUSE', attempt.approvalReason ?? 'APPROVAL_REQUIRED', scopeId, '', { attemptId });
    }
    return this.fromStep(last, scopeId, 'certal_finalize_batch', { attemptId });
  }

  private needsApproval(attempt: AttemptState): boolean {
    if (attempt.approval) return false;
    const ladder = this.state.policy.enforceAutonomyLadder && computeToolAutonomy(this.state, attempt.toolId).tier !== 'AUTO';
    return attempt.needsApproval || ladder || attempt.ops.some((o) => o.reversibility === 'IRREVERSIBLE');
  }

  async finalizeBatch(agentId: string, args: Args): Promise<AgentReply> {
    const attemptId = str(args, 'attemptId');
    const attempt = this.state.activeAttempts.find((a) => a.attemptId === attemptId);
    if (!attempt) return this.reply('REJECT', 'ATTEMPT_NOT_FOUND', '*', '', { attemptId });
    if (attempt.executorId !== agentId) return this.reply('REJECT', 'NOT_YOUR_ATTEMPT', attempt.scopeId, '', { attemptId });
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
    const batch = this.state.batches.find((b) => b.attemptId === attemptId);
    return this.fromStep(res, attempt.scopeId, 'done', { attemptId, ...(batch ? { batchId: batch.batchId } : {}) });
  }

  async call(agentId: string, name: string, args: Args): Promise<unknown> {
    switch (name) {
      case 'certal_lease_acquire': return this.leaseAcquire(agentId, args);
      case 'certal_lease_release': return this.leaseRelease(agentId, args);
      case 'certal_propose_batch': return this.proposeBatch(agentId, args);
      case 'certal_finalize_batch': return this.finalizeBatch(agentId, args);
      case 'certal_status': return this.host.status();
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
  try {
    let result: unknown;
    switch (req.method) {
      case 'initialize':
        result = {
          protocolVersion: typeof req.params?.protocolVersion === 'string' ? req.params.protocolVersion : PROTOCOL_VERSION,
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
        result = { content: [{ type: 'text', text: JSON.stringify(out) }], isError: false };
        break;
      }
      default:
        if (isNotification) return null;
        return fail(-32601, `method not found: ${req.method}`);
    }
    return isNotification ? null : { jsonrpc: '2.0', id: req.id, result };
  } catch (err) {
    if (isNotification) return null;
    return err instanceof RpcError ? fail(err.code, err.message) : fail(-32603, String((err as Error).message ?? err));
  }
}

/** Serves MCP over stdin and stdout, one JSON message per line. One process is one agent. */
export function serveStdio(gateway: McpGateway, agentId: string, input: NodeJS.ReadableStream, output: NodeJS.WritableStream): Promise<void> {
  return new Promise((resolve) => {
    const lines = readline.createInterface({ input, crlfDelay: Infinity });
    let chain: Promise<void> = Promise.resolve();
    lines.on('line', (line) => {
      if (line.trim() === '') return;
      chain = chain.then(async () => {
        let message: unknown;
        try {
          message = JSON.parse(line);
        } catch {
          output.write(`${JSON.stringify({ jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } })}\n`);
          return;
        }
        const answer = await handleRpc(gateway, agentId, message);
        if (answer !== null) output.write(`${JSON.stringify(answer)}\n`);
      });
    });
    lines.on('close', () => void chain.then(resolve));
  });
}

export interface HttpMcpServer {
  readonly server: http.Server;
  readonly port: number;
  readonly token: string;
}

/**
 * Serves MCP over HTTP on a local address. Every request needs the bearer token created at start.
 * The agent names itself in the `x-certal-agent` header, so several agents can share one server.
 */
export function serveHttp(gateway: McpGateway, listenHost: string, listenPort: number): Promise<HttpMcpServer> {
  const token = randomBytes(32).toString('hex');
  const expected = Buffer.from(`Bearer ${token}`, 'utf8');
  const server = http.createServer((req, res) => {
    const send = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(body === null ? '' : JSON.stringify(body));
    };
    const given = Buffer.from(String(req.headers.authorization ?? ''), 'utf8');
    if (given.length !== expected.length || !timingSafeEqual(given, expected)) return send(401, { error: 'unauthorized' });
    if (req.method !== 'POST' || req.url !== '/mcp') return send(404, { error: 'not found' });
    const agentId = String(req.headers['x-certal-agent'] ?? 'agent');
    if (!AGENT_ID_PATTERN.test(agentId)) return send(400, { error: 'bad x-certal-agent header' });
    const chunks: Buffer[] = [];
    let size = 0;
    req.on('data', (chunk: Buffer) => {
      size += chunk.length;
      if (size > 4_000_000) req.destroy();
      else chunks.push(chunk);
    });
    req.on('end', () => {
      let message: unknown;
      try {
        message = JSON.parse(Buffer.concat(chunks).toString('utf8'));
      } catch {
        return send(400, { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } });
      }
      handleRpc(gateway, agentId, message)
        .then((answer) => (answer === null ? send(202, null) : send(200, answer)))
        .catch((err: unknown) => send(500, { error: String((err as Error).message ?? err) }));
    });
  });
  return new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(listenPort, listenHost, () => {
      const address = server.address();
      resolve({ server, port: typeof address === 'object' && address ? address.port : listenPort, token });
    });
  });
}
