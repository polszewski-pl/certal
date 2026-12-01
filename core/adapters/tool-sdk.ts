import { computeScopeHash, hashBinding, hashCanonical, pendingVerifyEpoch } from '../kernel/index.ts';
import type {
  ApprovalToken,
  AuthContext,
  Binding,
  Grade,
  Intent,
  KernelState,
  ResourceUnits,
  StateOp,
  StepResult,
  UndoReport,
} from '../kernel/index.ts';
import { OutboxWorker, CertalRuntime } from '../runtime/index.ts';
import type { OutboxWorkerOptions, RuntimePort } from '../runtime/index.ts';
import type { InMemoryReferenceAdapter } from './in-memory.ts';

/**
 * Trust boundary. The agent is untrusted, so the SDK has three parts,
 * and each one gets its own runtime port that accepts only its origin kind:
 *
 * - `AgentToolSdk`     port `Agent`:  lease, attempt, batch, finalize. It cannot issue a human event.
 * - `WitnessService`   port `System`: witness verdicts.
 * - `OperatorConsole`  port `Human`:  edits, approvals, undo. Only this part holds the approval signing key.
 *
 * The agent asks for approval through `ApprovalRequester`. The operator side decides and signs.
 */

export interface ToolCallRequest {
  readonly opId: string;
  readonly attemptId: string;
  readonly taskId: string;
  readonly toolId: string;
  /** Identyfikator domenowy wyznaczany w Strefie B (np. orderId / prId). */
  readonly domainObjectId: string;
  readonly executorId: string;
  readonly scopeId: string;
  readonly classId: string;
  readonly ops: readonly StateOp[];
  readonly rawInputs: unknown;
  readonly confidence: Grade;
}

export interface ToolCallOutcome {
  readonly finalized: boolean;
  readonly decisionCode: StepResult['decision']['code'];
  readonly reason: string;
  readonly attemptId: string;
  readonly state: KernelState;
}

/** Approval request from the agent. It carries the content the human consents to. */
export interface ApprovalRequest {
  readonly attemptId: string;
  readonly binding: Binding;
  readonly reason: string | null;
}

/** Answer from the operator side: the id of the granted approval, or null when there is none. */
export interface ApprovalRequester {
  requestApproval(request: ApprovalRequest): Promise<string | null>;
}

export interface WitnessRunner {
  submitVerdict(opId: string, attemptId: string, verify: Extract<Intent, { kind: 'Verify' }>): Promise<StepResult>;
}

/** Operator's decision to approve one attempt. */
export interface OperatorApproval {
  readonly approvalId: string;
  readonly humanId: string;
  readonly ttlMs: number;
}

/** Signs an approval with the operator's key. Without a signer the approval is unsigned. */
export type ApprovalSigner = (payload: {
  readonly approvalId: string;
  readonly humanId: string;
  readonly attemptId: string;
  readonly bindingHash: string;
  readonly expiresAtMs: number;
  readonly singleUse: true;
}) => NonNullable<ApprovalToken['signature']>;

function failed(res: StepResult, attemptId: string): ToolCallOutcome {
  return {
    finalized: false,
    decisionCode: res.decision.code,
    reason: res.decision.reason,
    attemptId,
    state: res.state,
  };
}

/** Derives a deterministic clusterId from the domain object. Runs on the trusted side only. */
export function computeClusterId(scopeId: string, domainObjectId: string): string {
  return hashCanonical('cluster', 1, { scopeId, domainObjectId });
}

/** Witness: runs a verification stage and sends the verdict through the `System` port. */
export class WitnessService implements WitnessRunner {
  private readonly port: RuntimePort;
  private readonly adapter: InMemoryReferenceAdapter;

  constructor(port: RuntimePort, adapter: InMemoryReferenceAdapter) {
    this.port = port;
    this.adapter = adapter;
  }

  async submitVerdict(
    opId: string,
    attemptId: string,
    verify: Extract<Intent, { kind: 'Verify' }>,
  ): Promise<StepResult> {
    const stageExec = await this.adapter.runStage(verify);
    const state = this.port.getState();
    return this.port.submit(
      `${opId}:witness:${verify.stage}`,
      { origin: { kind: 'System', actorId: 'witness-oracle' }, roles: ['witness'], authMethod: 'internal' },
      {
        kind: 'WitnessVerdict',
        attemptId,
        verifyId: verify.verifyId,
        stage: verify.stage,
        epoch: pendingVerifyEpoch(state, attemptId) ?? state.epoch,
        scopeHash: verify.binding.scopeHash,
        inputSnapshotHash: verify.binding.inputSnapshotHash,
        verdict: stageExec.verdict,
        cpuMs: stageExec.cpuMs,
        nearMissPassed: stageExec.nearMissPassed,
        ...(stageExec.optimization !== undefined ? { optimization: stageExec.optimization } : {}),
      },
    );
  }
}

/** Operator console: the only place that issues human events. */
export class OperatorConsole {
  private readonly port: RuntimePort;
  private readonly signer: ApprovalSigner | null;
  private seq = 0;

  constructor(port: RuntimePort, signer?: ApprovalSigner) {
    this.port = port;
    this.signer = signer ?? null;
  }

  private auth(humanId: string, role: string): AuthContext {
    return { origin: { kind: 'Human', actorId: humanId }, roles: [role], authMethod: 'session' };
  }

  private nextId(prefix: string): string {
    this.seq += 1;
    return `${prefix}:${this.seq}`;
  }

  humanEdit(
    humanId: string,
    scopeId: string,
    classId: string,
    objectId: string,
    field: string,
    value: unknown,
    parentObjectId?: string,
    autoPinTtlMs?: number,
  ): Promise<StepResult> {
    return this.port.submit(this.nextId('human'), this.auth(humanId, 'operator'), {
      kind: 'HumanEdit',
      scopeId,
      classId,
      objectId,
      field,
      value,
      ...(parentObjectId !== undefined ? { parentObjectId } : {}),
      ...(autoPinTtlMs !== undefined ? { autoPinTtlMs } : {}),
    });
  }

  /** Grants approval for the content of the attempt's current batch. Signs it when the console has a key. */
  grantApproval(opId: string, attemptId: string, decision: OperatorApproval): Promise<StepResult> {
    const attempt = this.port.getState().activeAttempts.find((a) => a.attemptId === attemptId);
    const binding: Binding = attempt?.binding ?? { diffHash: '-', scopeHash: '-', inputSnapshotHash: '-' };
    const expiresAtMs = this.port.getNowMs() + decision.ttlMs;
    const base = {
      approvalId: decision.approvalId,
      humanId: decision.humanId,
      attemptId,
      binding,
      expiresAtMs,
      singleUse: true as const,
    };
    const token: ApprovalToken = this.signer
      ? {
          ...base,
          signature: this.signer({
            approvalId: decision.approvalId,
            humanId: decision.humanId,
            attemptId,
            bindingHash: hashBinding(binding.diffHash, binding.scopeHash, binding.inputSnapshotHash),
            expiresAtMs,
            singleUse: true,
          }),
        }
      : base;
    return this.port.submit(opId, this.auth(decision.humanId, 'approver'), { kind: 'GrantApproval', approval: token });
  }

  cancelAttempt(humanId: string, attemptId: string, reason: string): Promise<StepResult> {
    return this.port.submit(this.nextId('cancel'), this.auth(humanId, 'operator'), {
      kind: 'CancelAttempt',
      attemptId,
      reason,
    });
  }

  resume(humanId: string, scopeId: string): Promise<StepResult> {
    return this.port.submit(this.nextId('resume'), this.auth(humanId, 'operator'), { kind: 'HumanResume', scopeId });
  }

  originUndo(humanId: string, batchId: string, scopeId: string, reason: string): Promise<StepResult> {
    return this.port.submit(this.nextId('undo'), this.auth(humanId, 'operator'), {
      kind: 'OriginUndo',
      batchId,
      scopeId,
      reason,
    });
  }
}

/**
 * Agent side of the SDK. It holds an `Agent` port, the witness and the approval request channel.
 * It has no access to the human port or to the signing key.
 */
export class AgentToolSdk {
  private readonly port: RuntimePort;
  private readonly adapter: InMemoryReferenceAdapter;
  private readonly witness: WitnessRunner;
  private readonly approvals: ApprovalRequester | null;
  private readonly drainOutbox: () => Promise<void>;

  constructor(options: {
    readonly agentPort: RuntimePort;
    readonly adapter: InMemoryReferenceAdapter;
    readonly witness: WitnessRunner;
    readonly approvals?: ApprovalRequester;
    readonly drainOutbox?: () => Promise<void>;
  }) {
    this.port = options.agentPort;
    this.adapter = options.adapter;
    this.witness = options.witness;
    this.approvals = options.approvals ?? null;
    this.drainOutbox = options.drainOutbox ?? (async () => {});
  }

  async executeToolCall(req: ToolCallRequest): Promise<ToolCallOutcome> {
    const agentAuth: AuthContext = {
      origin: { kind: 'Agent', actorId: req.executorId, taskId: req.taskId, attemptId: req.attemptId },
      roles: ['executor'],
      authMethod: 'sdk',
    };
    const clusterId = computeClusterId(req.scopeId, req.domainObjectId);
    const currentScopeHash = computeScopeHash(this.port.getState(), req.scopeId, req.classId);

    const leaseId = `lease:${req.attemptId}`;
    const units: ResourceUnits = { inferenceSlots: 1, witnessSlots: 1, mutationSlots: 1 };
    const leaseRes = await this.port.submit(`${req.opId}:lease`, agentAuth, {
      kind: 'AcquireLease',
      leaseId,
      scopeId: req.scopeId,
      classId: req.classId,
      attemptId: req.attemptId,
      units,
    });
    if (leaseRes.decision.code !== 'ALLOW') return failed(leaseRes, req.attemptId);
    const leaseEpoch = leaseRes.state.leases.find((l) => l.leaseId === leaseId)?.leaseEpoch ?? 1;

    const openRes = await this.port.submit(`${req.opId}:open`, agentAuth, {
      kind: 'OpenAttempt',
      attemptId: req.attemptId,
      taskId: req.taskId,
      toolId: req.toolId,
      clusterId,
      executorId: req.executorId,
      scopeId: req.scopeId,
      classId: req.classId,
      expectedScopeHash: currentScopeHash,
    });
    if (openRes.decision.code !== 'ALLOW') return failed(openRes, req.attemptId);

    const nowMs = this.port.getNowMs();
    const snapshot = this.adapter.freezeInputs(req.scopeId, req.rawInputs, req.confidence, nowMs);
    const submitRes = await this.port.submit(`${req.opId}:submit`, agentAuth, {
      kind: 'SubmitBatch',
      attemptId: req.attemptId,
      executorId: req.executorId,
      leaseId,
      leaseEpoch,
      expectedScopeHash: currentScopeHash,
      ops: req.ops,
      snapshot,
    });
    if (submitRes.decision.code !== 'ALLOW') return failed(submitRes, req.attemptId);

    // Witness stages L0..L3. The witness sends each verdict through its own port.
    let pendingIntents = submitRes.intents;
    while (pendingIntents.length > 0) {
      const verifyIntent = pendingIntents.find((i) => i.kind === 'Verify');
      if (!verifyIntent || verifyIntent.kind !== 'Verify') break;
      const witnessRes = await this.witness.submitVerdict(req.opId, req.attemptId, verifyIntent);
      if (witnessRes.decision.code !== 'ALLOW' && witnessRes.decision.code !== 'PAUSE') {
        return failed(witnessRes, req.attemptId);
      }
      pendingIntents = witnessRes.intents;
    }

    const attempt = this.port.getState().activeAttempts.find((a) => a.attemptId === req.attemptId);
    let approvalId: string | null = null;
    if (attempt?.needsApproval && attempt.binding && this.approvals) {
      approvalId = await this.approvals.requestApproval({
        attemptId: req.attemptId,
        binding: attempt.binding,
        reason: attempt.approvalReason,
      });
    }

    const finRes = await this.port.submit(`${req.opId}:finalize`, agentAuth, {
      kind: 'FinalizeBatch',
      attemptId: req.attemptId,
      ...(approvalId !== null ? { approvalId } : {}),
    });
    if (finRes.decision.code !== 'ALLOW') return failed(finRes, req.attemptId);

    await this.drainOutbox();
    return {
      finalized: true,
      decisionCode: finRes.decision.code,
      reason: finRes.decision.reason,
      attemptId: req.attemptId,
      state: this.port.getState(),
    };
  }
}

export interface EmbeddedToolSdkOptions {
  readonly outbox?: OutboxWorkerOptions;
  /** Operator key for signing approvals. Required when the policy has `enforceApprovalSignature = true`. */
  readonly approvalSigner?: ApprovalSigner;
}

/**
 * Embedded tool-call SDK: the reference setup in a single process.
 * It wires the three parts with separate ports. Agent code should receive only the `agent` field.
 * The host passes the operator's approval as the second argument of `executeToolCall`. The agent request has no such field.
 */
export class EmbeddedToolSdk {
  public readonly runtime: CertalRuntime;
  public readonly adapter: InMemoryReferenceAdapter;
  public readonly outbox: OutboxWorker;
  public readonly agent: AgentToolSdk;
  public readonly operator: OperatorConsole;
  public readonly witness: WitnessService;
  private pendingApproval: { readonly opId: string; readonly decision: OperatorApproval } | null = null;
  private lastApprovalResult: StepResult | null = null;

  constructor(runtime: CertalRuntime, adapter: InMemoryReferenceAdapter, options?: EmbeddedToolSdkOptions | OutboxWorkerOptions) {
    const opts: EmbeddedToolSdkOptions =
      options !== undefined && ('outbox' in options || 'approvalSigner' in options)
        ? (options as EmbeddedToolSdkOptions)
        : { ...(options !== undefined ? { outbox: options as OutboxWorkerOptions } : {}) };
    this.runtime = runtime;
    this.adapter = adapter;
    this.outbox = new OutboxWorker(
      runtime.getStore(),
      adapter,
      {
        getState: () => this.runtime.getState(),
        getNowMs: () => this.runtime.getNowMs(),
        dispatch: (env) => this.runtime.dispatch(env),
      },
      { baseBackoffMs: 0, maxBackoffMs: 0, blobStore: runtime.getStore(), ...opts.outbox },
    );
    this.operator = new OperatorConsole(runtime.createPort(['Human']), opts.approvalSigner);
    this.witness = new WitnessService(runtime.createPort(['System']), adapter);
    this.agent = new AgentToolSdk({
      agentPort: runtime.createPort(['Agent']),
      adapter,
      witness: this.witness,
      approvals: {
        requestApproval: async (request) => {
          const pending = this.pendingApproval;
          if (!pending) return null;
          this.lastApprovalResult = await this.operator.grantApproval(`${pending.opId}:grant`, request.attemptId, pending.decision);
          return this.lastApprovalResult.decision.code === 'ALLOW' ? pending.decision.approvalId : null;
        },
      },
      drainOutbox: () => this.drainOutbox(),
    });
  }

  private takeApprovalResult(): StepResult | null {
    const result = this.lastApprovalResult;
    this.lastApprovalResult = null;
    return result;
  }

  private async drainOutbox(): Promise<void> {
    for (let guard = 0; guard < 10; guard += 1) {
      const count = await this.outbox.processOnce();
      if (count === 0) break;
    }
  }

  computeClusterId(scopeId: string, domainObjectId: string): string {
    return computeClusterId(scopeId, domainObjectId);
  }

  humanEdit(
    humanId: string,
    scopeId: string,
    classId: string,
    objectId: string,
    field: string,
    value: unknown,
    parentObjectId?: string,
    autoPinTtlMs?: number,
  ): Promise<StepResult> {
    return this.operator.humanEdit(humanId, scopeId, classId, objectId, field, value, parentObjectId, autoPinTtlMs);
  }

  /**
   * Runs a tool call through the agent side. `operatorApproval` is the operator's decision prepared
   * by the host. When the attempt needs approval, the operator console issues and signs it.
   */
  async executeToolCall(req: ToolCallRequest, operatorApproval?: OperatorApproval): Promise<ToolCallOutcome> {
    this.pendingApproval = operatorApproval ? { opId: req.opId, decision: operatorApproval } : null;
    this.lastApprovalResult = null;
    try {
      const outcome = await this.agent.executeToolCall(req);
      const grant = this.takeApprovalResult();
      if (!outcome.finalized && grant !== null && grant.decision.code !== 'ALLOW') {
        return failed(grant, req.attemptId);
      }
      return outcome;
    } finally {
      this.pendingApproval = null;
    }
  }

  async originUndo(
    humanId: string,
    batchId: string,
    scopeId: string,
    reason: string,
  ): Promise<{ readonly result: StepResult; readonly report?: UndoReport }> {
    const res = await this.operator.originUndo(humanId, batchId, scopeId, reason);
    await this.drainOutbox();
    return {
      result: res,
      ...(res.undoReport !== undefined ? { report: res.undoReport } : {}),
    };
  }
}
