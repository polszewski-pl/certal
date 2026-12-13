import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { CommandTransport, CommandWitness } from '../adapters/commands.ts';

const ctx = {
  verifyId: 'v', attemptId: 'a', scopeId: 's', classId: 'c', toolId: 't', ops: [],
  binding: { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' },
  stage: 'L0' as const, budgetCpuMs: 12000, requireNearMiss: false,
};
const command = (program: string) => [process.execPath, '-e', program] as const;
const pass = command('process.exit(0)');

test('witness: a cancelled check cannot start or pass', async () => {
  const witness = new CommandWitness({ L0: { command: pass, budgetCpuMs: 5000, requireNearMiss: false } }, os.tmpdir());
  const result = await witness.runStage(ctx, AbortSignal.abort());
  assert.equal(result.verdict, 'UNKNOWN');
  assert.equal(result.cpuMs, 0);
});

test('witness: startup failure is unknown for the main command and the probe', async () => {
  const missing = ['certal-witness-missing-program'] as const;
  const witness = new CommandWitness({
    L0: { command: missing, budgetCpuMs: 8000, requireNearMiss: false },
    L1: { command: pass, nearMissProbeCommand: missing, budgetCpuMs: 8000, requireNearMiss: true },
  }, os.tmpdir());
  assert.equal((await witness.runStage(ctx)).verdict, 'UNKNOWN');
  assert.equal((await witness.runStage({ ...ctx, stage: 'L1' })).verdict, 'UNKNOWN');
});

test('witness: a probe timeout is UNKNOWN while a completed rejection is FAIL', async () => {
  const witness = new CommandWitness({
    L0: { command: pass, nearMissProbeCommand: command('setTimeout(() => {}, 12000)'), budgetCpuMs: 4500, requireNearMiss: true },
    L1: { command: pass, nearMissProbeCommand: command('process.exit(1)'), budgetCpuMs: 8000, requireNearMiss: true },
  }, os.tmpdir());
  assert.equal((await witness.runStage(ctx)).verdict, 'UNKNOWN');
  assert.equal((await witness.runStage({ ...ctx, stage: 'L1' })).verdict, 'FAIL');
});

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0);
    if (process.platform === 'linux') {
      // A zombie is already dead. Its reaping is the responsibility of PID 1.
      return !/\) Z /.test(fs.readFileSync(`/proc/${pid}/stat`, 'utf8'));
    }
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'EPERM';
  }
}

test('witness: command arguments and UTF-8 input survive the process boundary', async () => {
  const params = ['first value', 'a "quoted" value', 'backslash\\', 'zażółć', ''];
  const src = `const assert=require('node:assert/strict'); assert.deepEqual(process.argv.slice(1),${JSON.stringify(params)}); assert.equal(JSON.parse(require('node:fs').readFileSync(0,'utf8')).toolId,'żółw')`;
  const witness = new CommandWitness({
    L0: { command: [...command(src), ...params], budgetCpuMs: 8000, requireNearMiss: false },
  }, os.tmpdir());
  assert.equal((await witness.runStage({ ...ctx, toolId: 'żółw' })).verdict, 'PASS');
});

test('delivery timeout remains UNKNOWN for reconciliation', async () => {
  const transport = new CommandTransport({
    demo: { reversibility: 'COMPENSABLE', supportsCas: true, deliverCommand: command('setTimeout(()=>{},2500)') },
  }, os.tmpdir(), 300);
  const result = await transport.deliver({
    effectId: 'd', effectKey: 'example', effectKind: 'Deliver', batchId: 'batch', scopeId: 's',
    classId: 'c', recipientId: 'demo', supportsCas: true, payloadJson: '{}', scopeHash: null,
    approvalExpiresAtMs: null, status: 'IN_FLIGHT', attempts: 1, nextRetryAtMs: 0, updatedAtMs: 0,
  });
  assert.deepEqual(result, { status: 'UNKNOWN', reason: 'COMMAND_TIMEOUT' });
});

for (const mode of ['cancel', 'cancel-probe', 'deadline', 'complete'] as const) {
  test(`witness: owned child and grandchild stop on ${mode}`, async () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-witness-'));
    const pids = path.join(dir, 'ready');
    const leaf = "require('node:fs').writeFileSync('ready', JSON.stringify([process.ppid,process.pid])); setTimeout(()=>{},18000)";
    const child = `const g=require('node:child_process').spawn(process.execPath,['-e',${JSON.stringify(leaf)}],{stdio:'ignore'}); g.unref(); setTimeout(()=>{},18000)`;
    const main = `const c=require('node:child_process').spawn(process.execPath,['-e',${JSON.stringify(child)}],{stdio:'ignore'}); c.unref(); ` +
      (mode === 'complete' ? "setInterval(()=>{if(require('node:fs').existsSync('ready'))process.exit(0)},20)" : 'setTimeout(()=>{},18000)');
    const witness = new CommandWitness({
      L0: mode === 'cancel-probe'
        ? { command: pass, nearMissProbeCommand: command(main), budgetCpuMs: 12000, requireNearMiss: true }
        : { command: command(main), budgetCpuMs: mode === 'deadline' ? 4500 : 12000, requireNearMiss: false },
    }, dir);
    const started = performance.now();
    const pending = witness.runStage(ctx);
    try {
      for (let i = 0; i < 300 && !fs.existsSync(pids); i++) await delay(20);
      assert.ok(fs.existsSync(pids), 'grandchild never reported ready');
      if (mode.startsWith('cancel')) witness.cancelAll();
      const outcome = await pending;
      assert.equal(outcome.verdict, mode === 'complete' ? 'PASS' : 'UNKNOWN');
      if (mode.startsWith('cancel')) assert.ok(performance.now() - started < 9000);
      const ids = JSON.parse(fs.readFileSync(pids, 'utf8')) as number[];
      for (let i = 0; i < 100 && ids.some(alive); i++) await delay(20);
      assert.deepEqual(ids.filter(alive), []);
    } finally {
      await pending;
      // Windows can release a directory handle just after the process has exited.
      await fs.promises.rm(dir, { recursive: true, force: true, maxRetries: process.platform === 'win32' ? 10 : 0, retryDelay: 50 });
    }
  });
}
