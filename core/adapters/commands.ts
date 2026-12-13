import { spawn } from 'node:child_process';
import { lstat } from 'node:fs/promises';
import { Socket } from 'node:net';
import type { ChildProcess, ChildProcessWithoutNullStreams } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import path from 'node:path';
import type { Binding, KernelState, StateOp, WitnessStage } from '../kernel/index.ts';
import type { DeliveryAdapterOutcome, OutboxPreflightCheck, OutboxRecord, OutboxTransport } from '../runtime/index.ts';
import type { WitnessStageExecution } from './contracts.ts';
import { witnessApplies } from './manifest.ts';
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
  readonly stdoutTruncated?: boolean;
  readonly stderr: string;
  /** Opt-in diagnostics only. A missing duration means that phase did not report completion. */
  readonly windowsTimings?: WindowsTimings;
}

export interface WindowsTimings {
  readonly launcherMs?: number;
  readonly reused?: boolean;
  readonly lookupMs?: number;
  readonly compileMs?: number;
  readonly launchMs?: number;
  readonly commandMs?: number;
  readonly accountingRechecks?: number;
}

const OUTPUT_LIMIT = 64 * 1024;
const DEFAULT_TIMEOUT_MS = 60_000;

// The fixed launcher joins its own Job Object before starting a witness. Only the launcher
// owns the handle. On exit or cancellation Windows closes it and terminates the job, including
// children whose immediate parent has already exited. No command text is evaluated by PowerShell.
const JOB_LAUNCHER = `
$ErrorActionPreference = 'Stop'
try {
  $marker = [Console]::ReadLine()
  $clock = $null
  if ($marker.StartsWith('T')) {
    [Console]::Error.Write($marker + ':ready;')
    $clock = [Diagnostics.Stopwatch]::StartNew()
  }
  Microsoft.PowerShell.Utility\\Add-Type -TypeDefinition @'
using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
public static class WitnessJob {
  [StructLayout(LayoutKind.Sequential)]
  struct Basic {
    public long ProcessTime, JobTime;
    public uint Flags;
    public UIntPtr MinSet, MaxSet;
    public uint ActiveLimit;
    public UIntPtr Affinity;
    public uint Priority, Schedule;
  }
  [StructLayout(LayoutKind.Sequential)]
  struct Extended {
    public Basic Limits;
    public ulong ReadOps, WriteOps, OtherOps, ReadBytes, WriteBytes, OtherBytes;
    public UIntPtr ProcessLimit, JobLimit, PeakProcess, PeakJob;
  }
  [DllImport("kernel32.dll")] static extern IntPtr CreateJobObjectW(IntPtr attrs, IntPtr name);
  [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr job, int kind, ref Extended data, uint length);
  [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
  [StructLayout(LayoutKind.Sequential)]
  struct Accounting {
    public long UserTime, KernelTime, PeriodUserTime, PeriodKernelTime;
    public uint PageFaults, TotalProcesses, ActiveProcesses, TerminatedProcesses;
  }
  [DllImport("kernel32.dll")] static extern bool QueryInformationJobObject(IntPtr job, int kind, out Accounting data, uint length, IntPtr returned);
  public static int Run(Stopwatch clock, string marker) {
    IntPtr job = CreateJobObjectW(IntPtr.Zero, IntPtr.Zero);
    Extended settings = new Extended();
    settings.Limits.Flags = 0x2000; // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
    if (job == IntPtr.Zero ||
        !SetInformationJobObject(job, 9, ref settings, (uint)Marshal.SizeOf(settings)) ||
        !AssignProcessToJobObject(job, Process.GetCurrentProcess().Handle)) return 250;
    string home = Directory.GetCurrentDirectory();
    while (marker != null) {
      int code = Execute(Console.In, clock, marker);
      Directory.SetCurrentDirectory(home);
      // A detached descendant may still hold a pipe. In that case exiting closes
      // the only Job handle and the caller waits for the actual process exit.
      // WaitForExit can precede the job's process count update. Recheck only
      // accounting, never the command, and stay inside the original deadline.
      var drain = Stopwatch.StartNew();
      int rechecks = 0;
      while (true) {
        Accounting stats;
        if (!QueryInformationJobObject(job, 1, out stats, (uint)Marshal.SizeOf(typeof(Accounting)), IntPtr.Zero)) return code;
        if (stats.ActiveProcesses == 1) break;
        if (drain.ElapsedMilliseconds >= 25) return code;
        System.Threading.Thread.Sleep(1);
        rechecks++;
      }
      if (clock != null) Console.Error.Write(marker + ":rechecks:" + rechecks + ";");
      Console.Out.Write(marker + ":end;");
      Console.Error.Write(marker + ":exit:" + code + ";");
      marker = Console.ReadLine();
      clock = marker != null && marker.StartsWith("T") ? Stopwatch.StartNew() : null;
    }
    return 0;
  }
  static int Execute(TextReader input, Stopwatch clock, string marker) {
    Directory.SetCurrentDirectory(Encoding.UTF8.GetString(Convert.FromBase64String(input.ReadLine())));
    string exe = Encoding.UTF8.GetString(Convert.FromBase64String(input.ReadLine()));
    string args = Encoding.UTF8.GetString(Convert.FromBase64String(input.ReadLine()));
    byte[] data = Convert.FromBase64String(input.ReadLine());
    var start = new ProcessStartInfo(exe, args);
    start.UseShellExecute = false;
    start.RedirectStandardInput = true;
    start.CreateNoWindow = true;
    using (var child = Process.Start(start)) {
      if (clock != null) Console.Error.Write(marker + ":launched:" + clock.ElapsedMilliseconds + ";");
      try {
        using (var stdin = child.StandardInput.BaseStream) { stdin.Write(data, 0, data.Length); }
      } catch (IOException) { /* A checker may finish without reading its input. */ }
      child.WaitForExit();
      if (clock != null) Console.Error.Write(marker + ":exited:" + clock.ElapsedMilliseconds + ";");
      return child.ExitCode;
    }
  }
}
'@
  if ($clock) { [Console]::Error.Write($marker + ':compiled:' + $clock.ElapsedMilliseconds + ';') }
  exit [WitnessJob]::Run($clock, $marker)
} catch { exit 250 }
`;

// Only the fixed launcher emits timing records, never witness data or arguments. The
// per-call marker lets a command write arbitrary text without colliding with other calls.
function extractTimings(text: string, marker: string, readyMs: number, reused: boolean): { stderr: string; windowsTimings: WindowsTimings } {
  const compiled = text.match(new RegExp(`${marker}:compiled:(\\d+);`));
  const launched = text.match(new RegExp(`${marker}:launched:(\\d+);`));
  const exited = text.match(new RegExp(`${marker}:exited:(\\d+);`));
  const rechecks = text.match(new RegExp(`${marker}:rechecks:(\\d+);`));
  return {
    stderr: text.replace(new RegExp(`${marker}:(?:ready|(?:compiled|launched|exited|rechecks):\\d+);`, 'g'), '').slice(0, OUTPUT_LIMIT),
    windowsTimings: {
      reused,
      ...(rechecks ? { accountingRechecks: Number(rechecks[1]) } : {}),
      ...(reused ? { launcherMs: 0, compileMs: 0 } : text.includes(`${marker}:ready;`) ? { launcherMs: readyMs } : {}),
      ...(compiled ? { compileMs: Number(compiled[1]) } : {}),
      ...(launched ? { launchMs: Number(launched[1]) - Number(compiled?.[1] ?? 0) } : {}),
      ...(launched && exited ? { commandMs: Number(exited[1]) - Number(launched[1]) } : {}),
    },
  };
}

/** Win32 quoting for ProcessStartInfo.Arguments, including quotes and trailing backslashes. */
function quoteArgument(value: string): string {
  const escaped = value.replace(/(\\*)"/g, '$1$1\\"').replace(/\\+$/, '$&$&');
  return `"${escaped}"`;
}

// Keep at most one clean, idle launcher. An active command always has exclusive
// ownership. A change to the inherited environment also requires a fresh process.
type Worker = ChildProcessWithoutNullStreams;
type Idle = { child: Worker; env: string; timer: NodeJS.Timeout };
let idle: Idle | undefined;

function references(child: Worker, active: boolean): void {
  if (active) child.ref();
  else child.unref();
  for (const stream of [child.stdin, child.stdout, child.stderr]) {
    if (stream instanceof Socket) {
      if (active) stream.ref();
      else stream.unref();
    }
  }
}

function takeWorker(env: string): Worker | undefined {
  const entry = idle;
  if (!entry) return;
  idle = undefined;
  clearTimeout(entry.timer);
  const { child } = entry;
  if (entry.env !== env || child.exitCode !== null || child.killed || !child.stdin.writable) {
    child.stdin.end();
    return;
  }
  references(child, true);
  return child;
}

function park(child: Worker, env: string): void {
  if (idle) { child.stdin.end(); return; }
  const timer = setTimeout(() => {
    if (idle?.child === child) idle = undefined;
    child.stdin.end();
  }, 10_000).unref();
  idle = { child, env, timer };
  references(child, false);
}

// A cold Windows launch can cost more than a short deadline. Only report absence
// for simple bare names when every CreateProcessW search directory is conclusive.
// Never select an executable here. Leave ambiguous paths and errors to Windows.
async function absent(name: string, cwd: string, launcher: string, budget: number): Promise<boolean> {
  const root = process.env.SystemRoot;
  if (!root || !/^[\w-]+(?:\.exe)?$/i.test(name)) return false;
  const dirs = new Set([path.dirname(launcher), path.resolve(cwd), path.join(root, 'System32'),
    path.join(root, 'System'), root, ...(process.env.PATH ?? '').split(';').filter(Boolean)]);
  if (dirs.size > 128 || [...dirs].some((dir) => !/^[a-z]:[\\/]/i.test(dir) || /[%"]/.test(dir))) return false;
  const file = name.includes('.') ? name : `${name}.exe`;
  const checks = [...dirs].map(async (dir) => {
    try { await lstat(path.join(dir, file)); return false; }
    catch (error) { return (error as NodeJS.ErrnoException).code === 'ENOENT'; }
  });
  let timer: NodeJS.Timeout | undefined;
  try {
    return await Promise.race([
      Promise.all(checks).then((results) => results.every(Boolean)),
      new Promise<false>((resolve) => { timer = setTimeout(() => resolve(false), Math.min(50, budget)); }),
    ]);
  } finally { clearTimeout(timer); }
}

/** End the entire process group on POSIX. Closing the Job handle does this on Windows. */
function killGroup(child: ChildProcess): void {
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
 * POSIX commands lead process groups. Windows commands exclusively occupy a Job Object until the tree is gone.
 */
export async function runCommand(command: Command, input: unknown, cwd: string, timeoutMs: number, signal?: AbortSignal, options?: { timings?: boolean }): Promise<CommandResult> {
  if (signal?.aborted) return { exitCode: null, timedOut: false, wallMs: 0, stdout: '', stderr: '' };
  const started = performance.now();
  const job = process.platform === 'win32';
  const launcher = path.join(process.env.SystemRoot ?? 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  if (job && !idle) {
    const missing = await absent(command[0] as string, cwd, launcher, timeoutMs);
    const elapsed = performance.now() - started;
    if (missing || signal?.aborted || elapsed >= timeoutMs) {
      return { exitCode: null, timedOut: !signal?.aborted && elapsed >= timeoutMs, wallMs: Math.round(elapsed), stdout: '', stderr: '',
        ...(options?.timings ? { windowsTimings: { lookupMs: Math.round(elapsed) } } : {}) };
    }
  }
  return new Promise((resolve) => {
    const program = job ? launcher : (command[0] as string);
    const marker = job ? (options?.timings ? 'T' : 'R') + randomUUID() : '';
    const trace = options?.timings ? marker : '';
    const args = job ? ['-NoLogo', '-NoProfile', '-NonInteractive', '-Command', JOB_LAUNCHER] : command.slice(1);
    const packet = JSON.stringify(input);
    const body = job ? [
      marker,
      Buffer.from(path.resolve(cwd)).toString('base64'),
      Buffer.from(command[0] as string).toString('base64'),
      Buffer.from(command.slice(1).map(quoteArgument).join(' ')).toString('base64'),
      Buffer.from(packet).toString('base64'), '',
    ].join('\n') : packet;
    const launching = performance.now();
    const env = job ? createHash('sha256').update(JSON.stringify(process.env)).digest('hex') : '';
    const worker = job ? takeWorker(env) : undefined;
    let stdout = '';
    let stdoutBytes = 0;
    let stderr = '';
    let readyMs = 0;
    let timedOut = false;
    let settled = false;
    let drain: NodeJS.Timeout | null = null;
    const finish = (exitCode: number | null): void => {
      if (settled) return;
      settled = true;
      signal?.removeEventListener('abort', cancel);
      clearTimeout(timer);
      if (drain) clearTimeout(drain);
      child.stdout.off('data', onOutput);
      child.stderr.off('data', onErrorOutput);
      child.off('error', onError);
      child.off('exit', onExit);
      child.off('close', onClose);
      const failed = timedOut || signal?.aborted || (job && exitCode === 250);
      resolve({ exitCode: failed ? null : exitCode, timedOut, wallMs: Math.round(performance.now() - started), stdout,
        ...(trace ? extractTimings(stderr, trace, readyMs, !!worker) : { stderr: stderr.slice(0, OUTPUT_LIMIT) }),
        ...(stdoutBytes > OUTPUT_LIMIT ? { stdoutTruncated: true } : {}) });
    };
    const child = worker ?? spawn(program, args, {
      // Add-Type's short-lived compiler must not keep the project directory open on cancellation.
      cwd: job ? path.dirname(launcher) : cwd,
      stdio: ['pipe', 'pipe', 'pipe'],
      windowsHide: true,
      detached: process.platform !== 'win32',
    });
    if (!worker) child.stdin.on('error', () => {});
    const cancel = (): void => {
      if (settled || child.exitCode !== null || child.signalCode !== null) return;
      clearTimeout(timer);
      if (job) child.kill();
      else killGroup(child);
      child.stdout.destroy();
      child.stderr.destroy();
      // Normally `exit` follows at once. This is the last resort for a process that cannot be killed.
      drain = setTimeout(() => finish(null), 1000);
    };
    const timer = setTimeout(() => {
      timedOut = true;
      cancel();
    }, Math.max(1, job ? timeoutMs - (performance.now() - started) : timeoutMs));
    signal?.addEventListener('abort', cancel, { once: true });
    // Each pipe has its own end marker. Retain the tail separately so a noisy
    // command cannot hide framing beyond the output limit or merge two results.
    const end = `${marker}:end;`;
    let outTail = '';
    let errTail = '';
    let outputDone = false;
    let code: number | undefined;
    const complete = (): void => {
      if (settled || !outputDone || code === undefined || timedOut || signal?.aborted) return;
      stdoutBytes -= end.length;
      stdout = stdoutBytes > OUTPUT_LIMIT ? '' : stdout.slice(0, -end.length);
      stderr = stderr.replace(new RegExp(`${marker}:exit:-?\\d+;$`), '');
      finish(code);
      park(child, env);
    };
    const onOutput = (chunk: string): void => {
      stdoutBytes += Buffer.byteLength(chunk);
      if (stdoutBytes <= OUTPUT_LIMIT + (job ? end.length : 0)) stdout += chunk;
      if (!job) return;
      outTail = (outTail + chunk).slice(-end.length);
      outputDone = outTail === end;
      complete();
    };
    const exitPattern = new RegExp(`${marker}:exit:(-?\\d+);$`);
    const onErrorOutput = (chunk: string): void => {
      if (trace && !stderr) readyMs = Math.round(performance.now() - launching);
      const limit = OUTPUT_LIMIT + (job ? 320 : 0);
      if (stderr.length < limit) stderr += chunk.slice(0, limit - stderr.length);
      if (!job) return;
      errTail = (errTail + chunk).slice(-80);
      const result = exitPattern.exec(errTail);
      if (result) code = Number(result[1]);
      complete();
    };
    const onError = (err: Error): void => { stderr += String(err); finish(null); };
    const onClose = (value: number | null): void => finish(value);
    const onExit = (code: number | null): void => {
      killGroup(child);
      if (timedOut || signal?.aborted) { finish(null); return; }
      // `close` brings the rest of the output. A process that keeps the pipes open must not hold the answer,
      // and the open pipes must not keep the event loop of the caller alive.
      if (!drain) {
        drain = setTimeout(() => {
          child.stdout.destroy();
          child.stderr.destroy();
          finish(code);
        }, 200);
      }
    };
    child.stdout.setEncoding('utf8');
    child.stderr.setEncoding('utf8');
    child.stdout.on('data', onOutput);
    child.stderr.on('data', onErrorOutput);
    child.on('error', onError);
    child.on('exit', onExit);
    child.on('close', onClose);
    if (job) child.stdin.write(body);
    else child.stdin.end(body);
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

/** Supplied by the host, never read from the caller's free-form inputs. */
export interface WitnessPathEvidence {
  readonly verifyId: string;
  readonly attemptId: string;
  readonly binding: Binding;
  readonly paths: readonly string[];
}

type Applicability = NonNullable<WitnessStageExecution['applicability']>;
type Phase = 'main' | 'probe';
type CheckResult = { verdict: WitnessStageExecution['verdict']; digest?: string };

function applicabilityOf(ctx: WitnessContext, cfg: ManifestWitnessStage, evidence?: WitnessPathEvidence): Applicability {
  if (!evidence || !cfg.whenPathsMatch || ctx.verifyId !== evidence.verifyId || ctx.attemptId !== evidence.attemptId ||
      ctx.binding.diffHash !== evidence.binding.diffHash || ctx.binding.inputSnapshotHash !== evidence.binding.inputSnapshotHash ||
      ctx.binding.scopeHash !== evidence.binding.scopeHash) return 'REQUIRED';
  return witnessApplies(cfg.whenPathsMatch, evidence.paths, ctx.ops.map((op) => op.objectId)) ? 'REQUIRED' : 'NOT_APPLICABLE';
}

function numericMap(value: unknown): boolean {
  return value === undefined || (value !== null && typeof value === 'object' && !Array.isArray(value) &&
    Object.entries(value).every(([name, v]) => name.length > 0 && typeof v === 'number' && Number.isFinite(v)));
}

function checkResult(result: CommandResult, ctx: WitnessContext, phase: Phase, applicability: Applicability, json: boolean): CheckResult {
  const unknown = { verdict: 'UNKNOWN' } as const;
  if (result.timedOut || result.exitCode === null) return unknown;
  if (!json) return { verdict: result.exitCode === 0 ? 'PASS' : result.exitCode === 1 ? 'FAIL' : 'UNKNOWN' };
  if (result.exitCode !== 0 || result.stdoutTruncated) return unknown;
  let answer: unknown;
  try { answer = JSON.parse(result.stdout); } catch { return unknown; }
  if (typeof answer !== 'object' || answer === null || Array.isArray(answer)) return unknown;
  const r = answer as Record<string, unknown>;
  if (r.version !== 1 || r.attemptId !== ctx.attemptId || r.verifyId !== ctx.verifyId ||
      r.phase !== phase || r.stage !== ctx.stage || r.applicability !== applicability ||
      r.scopeHash !== ctx.binding.scopeHash || r.sha !== ctx.binding.inputSnapshotHash ||
      r.diffHash !== ctx.binding.diffHash || typeof r.evidenceDigest !== 'string' || !/^[a-f0-9]{64}$/.test(r.evidenceDigest) ||
      !numericMap(r.metrics) || !numericMap(r.thresholds) ||
      (r.verdict !== 'PASS' && r.verdict !== 'FAIL' && r.verdict !== 'UNKNOWN')) return unknown;
  return { verdict: r.verdict, digest: r.evidenceDigest };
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
 * A required near-miss probe must pass. An explicit rejection gives FAIL. Cancellation,
 * exhausted time and a command that fails to start give UNKNOWN.
 */
export class CommandWitness {
  private readonly active = new Set<AbortController>();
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

  cancelAll(): void {
    for (const controller of this.active) controller.abort();
  }

  async runStage(ctx: WitnessContext, signal?: AbortSignal, paths?: WitnessPathEvidence): Promise<WitnessStageExecution> {
    const controller = new AbortController();
    this.active.add(controller);
    try {
      return await this.execute(ctx, signal ? AbortSignal.any([controller.signal, signal]) : controller.signal, paths);
    } finally {
      this.active.delete(controller);
    }
  }

  private async execute(ctx: WitnessContext, signal: AbortSignal, paths?: WitnessPathEvidence): Promise<WitnessStageExecution> {
    const cfg = this.stages[ctx.stage];
    const unknown = { verifyId: ctx.verifyId, stage: ctx.stage, verdict: 'UNKNOWN', cpuMs: 0, nearMissPassed: false } as const;
    if (!cfg || signal.aborted) return unknown;
    const json = cfg.resultMode === 'json-v1';
    if ((!json && cfg.whenPathsMatch !== undefined) || (json && !cfg.command)) return unknown;
    const needsNearMiss = cfg.requireNearMiss || ctx.requireNearMiss;
    if (cfg.command === undefined) {
      // `accept` has no check, so it cannot show a near miss.
      return { verifyId: ctx.verifyId, stage: ctx.stage, verdict: needsNearMiss ? 'FAIL' : 'PASS', cpuMs: 0, nearMissPassed: false };
    }
    const budget = Math.min(cfg.budgetCpuMs, ctx.budgetCpuMs);
    if (budget <= 0) return unknown;
    const applicability = applicabilityOf(ctx, cfg, paths);
    const input = (phase: Phase, remaining: number) => {
      const base = witnessInput(ctx, remaining);
      return json ? { ...(base as object), resultVersion: 1, phase, applicability } : base;
    };
    const main = await runCommand(cfg.command, input('main', budget), this.cwd, budget, signal);
    const checked = checkResult(main, ctx, 'main', applicability, json);
    let verdict = checked.verdict;
    let spent = Math.min(main.wallMs, budget);
    let probeEvidenceDigest: string | undefined;
    let nearMissPassed = false;
    if (verdict === 'PASS' && needsNearMiss) {
      if (cfg.nearMissProbeCommand !== undefined && spent < budget) {
        const probe = await runCommand(cfg.nearMissProbeCommand, input('probe', budget - spent), this.cwd, budget - spent, signal);
        const validated = checkResult(probe, ctx, 'probe', applicability, json);
        probeEvidenceDigest = validated.digest;
        verdict = validated.verdict;
        nearMissPassed = verdict === 'PASS';
        spent = Math.min(budget, spent + probe.wallMs);
      } else {
        verdict = cfg.nearMissProbeCommand === undefined ? 'FAIL' : 'UNKNOWN';
      }
    }
    return {
      verifyId: ctx.verifyId, stage: ctx.stage, verdict, cpuMs: spent, nearMissPassed,
      ...(json ? { applicability } : {}),
      ...(checked.digest ? { evidenceDigest: checked.digest } : {}),
      ...(probeEvidenceDigest ? { probeEvidenceDigest } : {}),
    };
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
