import { spawn } from 'node:child_process';
import type { ChildProcess } from 'node:child_process';
import type { Binding, KernelState, StateOp, WitnessStage } from '../kernel/index.ts';
import type { DeliveryAdapterOutcome, OutboxPreflightCheck, OutboxRecord, OutboxTransport } from '../runtime/index.ts';
import type { WitnessStageExecution } from './contracts.ts';
import type { Command, ManifestTool, ManifestWitnessStage } from './manifest.ts';

/**
 * Runs the commands that a manifest declares: witness stages and the deliver, reconcile,
 * compensate and preflight steps of a tool. A command is a list of strings and runs without
 * a shell. It reads one JSON document on stdin and answers with its exit code.
 */

export interface CommandResult {
  readonly exitCode: number | null;
  readonly timedOut: boolean;
  readonly wallMs: number;
  readonly stdout: string;
  readonly stderr: string;
}

const OUTPUT_LIMIT = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 60_000;

/** Kills a process with everything it started. A plain kill would leave grandchildren running. */
function killTree(child: ChildProcess): void {
  if (child.pid === undefined) return;
  if (process.platform === 'win32') {
    spawn('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore', windowsHide: true }).on('error', () => child.kill());
    return;
  }
  try {
    // The child leads its own process group (see `detached` below), so the negative pid addresses the group.
    process.kill(-child.pid, 'SIGKILL');
  } catch {
    child.kill('SIGKILL');
  }
}

/** Kills what a command that has ended left in its process group. Only POSIX has such a group. */
function killLeftovers(child: ChildProcess): void {
  if (child.pid === undefined || process.platform === 'win32') return;
  try {
    process.kill(-child.pid, 'SIGKILL');
  } catch {
    // The group is empty: nothing was left.
  }
}

/**
 * Runs one command with a hard wall-clock limit. When the limit passes, the whole process tree is
 * killed and the call returns as soon as the process is gone, also when a grandchild still holds
 * the output pipes.
 *
 * A command that ends in time takes its background processes with it on POSIX, where the command
 * leads a process group. On Windows such a process cannot be found after its parent is gone: it
 * keeps running, but it does not hold the caller, because the output pipes are closed here.
 */
export function runCommand(command: Command, input: unknown, cwd: string, timeoutMs: number): Promise<CommandResult> {
  return new Promise((resolve) => {
    const started = performance.now();
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    let settled = false;
    let drain: NodeJS.Timeout | null = null;
    const finish = (exitCode: number | null): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (drain) clearTimeout(drain);
      resolve({ exitCode: timedOut ? null : exitCode, timedOut, wallMs: Math.round(performance.now() - started), stdout, stderr });
    };
    const child = spawn(command[0] as string, command.slice(1), {
      cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      detached: process.platform !== 'win32',
    });
    const timer = setTimeout(() => {
      timedOut = true;
      killTree(child);
      child.stdout.destroy();
      child.stderr.destroy();
      // Normally `exit` follows at once. This is the last resort for a process that cannot be killed.
      drain = setTimeout(() => finish(null), 1000);
    }, Math.max(1, timeoutMs));
    child.stdout.on('data', (chunk: Buffer) => { if (stdout.length < OUTPUT_LIMIT) stdout += chunk.toString('utf8'); });
    child.stderr.on('data', (chunk: Buffer) => { if (stderr.length < OUTPUT_LIMIT) stderr += chunk.toString('utf8'); });
    child.on('error', (err) => { stderr += String(err); finish(null); });
    child.on('exit', (code) => {
      if (timedOut) { finish(null); return; }
      killLeftovers(child);
      // `close` brings the rest of the output. A process that keeps the pipes open must not hold the answer,
      // and the open pipes must not keep the event loop of the caller alive.
      if (!drain) {
        drain = setTimeout(() => {
          child.stdout.destroy();
          child.stderr.destroy();
          finish(code);
        }, 200);
      }
    });
    child.on('close', (code) => finish(code));
    child.stdin.on('error', () => {});
    child.stdin.end(JSON.stringify(input));
  });
}

export interface WitnessContext {
  readonly verifyId: string;
  readonly attemptId: string;
  readonly stage: WitnessStage;
  readonly binding: Binding;
  readonly scopeId: string;
  readonly classId: string;
  readonly toolId: string;
  readonly ops: readonly StateOp[];
  /** Budget that the kernel grants to this stage. */
  readonly budgetCpuMs: number;
  /** True when the kernel itself requires a near-miss proof for this stage. */
  readonly requireNearMiss: boolean;
}

/**
 * The stdin document of a witness or near-miss command. An operation keeps the names of the kernel
 * (`afterValue`, `externalEffect`) and also has the names that an agent uses in `certal_propose_batch`
 * (`value`, `effect`). A command written from the tool schema and a command written from the kernel
 * types then read the same proposal. Without the second set of names a check that reads `value` would
 * see nothing: it would fail every batch, or pass every batch.
 */
export function witnessInput(ctx: WitnessContext, budgetCpuMs: number): unknown {
  return {
    ...ctx,
    budgetCpuMs,
    ops: ctx.ops.map((op) => ({
      ...op,
      value: op.afterValue,
      ...(op.externalEffect
        ? {
            effect: {
              key: op.externalEffect.effectKey,
              payload: op.externalEffect.actionPayload,
              ...(op.externalEffect.inversePayload !== undefined ? { inversePayload: op.externalEffect.inversePayload } : {}),
            },
          }
        : {}),
    })),
  };
}

/**
 * Runs a declared witness stage in a child process. The budget of a stage is the smaller of the
 * manifest budget and the budget that the kernel grants, enforced as a wall-clock limit, which is
 * never looser than the CPU time. Exit code 0 is PASS, 1 is FAIL. A timeout, a crash or any other
 * exit code is UNKNOWN, which the kernel does not accept as proof.
 *
 * A near-miss proof is needed when the manifest or the kernel asks for it. Without a passing
 * probe the stage reports FAIL, also where only the manifest asked.
 */
export class CommandWitness {
  private readonly stages: Partial<Readonly<Record<WitnessStage, ManifestWitnessStage>>>;
  private readonly cwd: string;

  constructor(stages: Partial<Readonly<Record<WitnessStage, ManifestWitnessStage>>>, cwd: string) {
    this.stages = stages;
    this.cwd = cwd;
  }

  /** True when the manifest asks for a near-miss proof at this stage. */
  requiresNearMiss(stage: WitnessStage): boolean {
    return this.stages[stage]?.requireNearMiss === true;
  }

  async runStage(ctx: WitnessContext): Promise<WitnessStageExecution> {
    const cfg = this.stages[ctx.stage];
    if (cfg === undefined) return { verifyId: ctx.verifyId, stage: ctx.stage, verdict: 'UNKNOWN', cpuMs: 0, nearMissPassed: false };
    const needsNearMiss = cfg.requireNearMiss || ctx.requireNearMiss;
    if (cfg.command === undefined) {
      // `accept` has no check, so it cannot show a near miss.
      return { verifyId: ctx.verifyId, stage: ctx.stage, verdict: needsNearMiss ? 'FAIL' : 'PASS', cpuMs: 0, nearMissPassed: false };
    }
    const budget = Math.min(cfg.budgetCpuMs, ctx.budgetCpuMs);
    if (budget <= 0) return { verifyId: ctx.verifyId, stage: ctx.stage, verdict: 'UNKNOWN', cpuMs: 0, nearMissPassed: false };
    const main = await runCommand(cfg.command, witnessInput(ctx, budget), this.cwd, budget);
    let verdict: WitnessStageExecution['verdict'] = main.timedOut ? 'UNKNOWN' : main.exitCode === 0 ? 'PASS' : main.exitCode === 1 ? 'FAIL' : 'UNKNOWN';
    let spent = Math.min(main.wallMs, budget);
    let nearMissPassed = false;
    if (verdict === 'PASS' && needsNearMiss) {
      if (cfg.nearMissProbeCommand !== undefined && spent < budget) {
        const probe = await runCommand(cfg.nearMissProbeCommand, witnessInput(ctx, budget - spent), this.cwd, budget - spent);
        nearMissPassed = !probe.timedOut && probe.exitCode === 0;
        spent = Math.min(budget, spent + probe.wallMs);
      }
      if (!nearMissPassed) verdict = 'FAIL';
    }
    return { verifyId: ctx.verifyId, stage: ctx.stage, verdict, cpuMs: spent, nearMissPassed };
  }
}

/**
 * The reason that a command gives for a refusal. What a command prints may hold a secret or the
 * data of a customer, and a reason is written to the log, so the text is not kept. A command can
 * name its reason with one word in capitals at the start of stderr, such as `INSUFFICIENT_FUNDS`.
 */
function reasonCode(stderr: string): string | null {
  return /^\s*([A-Z][A-Z0-9_]{2,63})(?=[\s:]|$)/.exec(stderr)?.[1] ?? null;
}

function outcomeOf(result: CommandResult): DeliveryAdapterOutcome {
  if (result.timedOut || result.exitCode === null) return { status: 'UNKNOWN', reason: result.timedOut ? 'COMMAND_TIMEOUT' : 'COMMAND_NOT_STARTED' };
  if (result.exitCode === 0) return { status: 'APPLIED' };
  if (result.exitCode === 2) return { status: 'REFUSED', reason: reasonCode(result.stderr) ?? 'REFUSED_BY_COMMAND' };
  return { status: 'UNKNOWN', reason: `EXIT_${result.exitCode}` };
}

function recordInput(record: OutboxRecord): unknown {
  let payload: unknown = null;
  try { payload = JSON.parse(record.payloadJson); } catch { payload = record.payloadJson; }
  // `effectKey` is the key that the agent gave. It names one delivery, so a command can pass it to the
  // recipient as an idempotency key. A compensation has the key of its effect with the suffix `/undo` or `/comp`.
  return { effectId: record.effectId, effectKey: record.effectKey, effectKind: record.effectKind, batchId: record.batchId, scopeId: record.scopeId, classId: record.classId, toolId: record.recipientId, payload };
}

/**
 * Outbox transport backed by the commands of the declared tools. The recipient of an effect is
 * the tool id. Exit code 0 means applied, 2 means refused, anything else means unknown, and an
 * unknown outcome can only be reconciled. A tool without a command for a step answers unknown.
 */
export class CommandTransport implements OutboxTransport {
  private readonly tools: Readonly<Record<string, ManifestTool>>;
  private readonly cwd: string;
  private readonly timeoutMs: number;

  constructor(tools: Readonly<Record<string, ManifestTool>>, cwd: string, timeoutMs = DEFAULT_TIMEOUT_MS) {
    this.tools = tools;
    this.cwd = cwd;
    this.timeoutMs = timeoutMs;
  }

  private async run(record: OutboxRecord, pick: (tool: ManifestTool) => Command | undefined, step: string): Promise<DeliveryAdapterOutcome> {
    const tool = this.tools[record.recipientId];
    const command = tool ? pick(tool) : undefined;
    if (command === undefined) return { status: 'UNKNOWN', reason: `NO_${step}_COMMAND` };
    return outcomeOf(await runCommand(command, recordInput(record), this.cwd, this.timeoutMs));
  }

  deliver(record: OutboxRecord): Promise<DeliveryAdapterOutcome> {
    return this.run(record, (t) => t.deliverCommand, 'DELIVER');
  }

  reconcile(record: OutboxRecord): Promise<DeliveryAdapterOutcome> {
    return this.run(record, (t) => t.reconcileCommand, 'RECONCILE');
  }

  compensate(record: OutboxRecord): Promise<DeliveryAdapterOutcome> {
    return this.run(record, (t) => t.compensateCommand, 'COMPENSATE');
  }
}

/**
 * Preflight check of the outbox: runs the tool's `preflightCommand` right before a send.
 * Exit code 0 lets the send go. The command runs asynchronously, so a human event is never held behind it.
 */
export function createCommandPreflight(tools: Readonly<Record<string, ManifestTool>>, cwd: string, timeoutMs = 10_000): OutboxPreflightCheck {
  return async (record: OutboxRecord, _state: KernelState, nowMs: number) => {
    const command = tools[record.recipientId]?.preflightCommand;
    if (command === undefined) return { ok: true };
    const result = await runCommand(command, { ...(recordInput(record) as object), nowMs }, cwd, timeoutMs);
    if (!result.timedOut && result.exitCode === 0) return { ok: true };
    return { ok: false, reason: result.timedOut ? 'PREFLIGHT_TIMEOUT' : (reasonCode(result.stderr) ?? `PREFLIGHT_EXIT_${String(result.exitCode)}`) };
  };
}
