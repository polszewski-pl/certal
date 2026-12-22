import assert from 'node:assert/strict';
import type { ChildProcess } from 'node:child_process';
import { channel } from 'node:diagnostics_channel';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { CommandWitness, runCommand } from '../adapters/commands.ts';
import { selectPython } from '../adapters/windows-python.ts';

// The one-time signature check of the interpreter is not a part of the command that waits for it.
// These tests hold the verifier longer than the whole deadline of the command.
if (process.platform === 'win32') {
  const LIMIT = 1500;
  const STALL = 2000;
  const saved = process.env.CERTAL_WINDOWS_PYTHON;
  const dir = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'certal-trust-'));
  // An interpreter below the working directory is refused, so the copy stays outside this one.
  const work = path.join(dir, 'work');
  fs.mkdirSync(work);
  const restore = () => {
    if (saved === undefined) delete process.env.CERTAL_WINDOWS_PYTHON;
    else process.env.CERTAL_WINDOWS_PYTHON = saved;
  };
  after(() => {
    restore();
    return fs.promises.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  });

  /** Another signed interpreter takes the place of the verified one, so the next command needs a fresh check. */
  const forget = async () => {
    const original = await selectPython(os.tmpdir(), 30_000);
    assert.ok('launcher' in original);
    const copy = path.join(dir, 'python.exe');
    if (!fs.existsSync(copy)) {
      fs.copyFileSync(original.launcher, copy);
      fs.copyFileSync(path.join(path.dirname(original.launcher), 'python314.dll'), path.join(dir, 'python314.dll'));
    }
    process.env.CERTAL_WINDOWS_PYTHON = copy;
    try { assert.ok('launcher' in await selectPython(work, 30_000)); } finally { restore(); }
  };

  /** Runs `body` while every start of the verifier stalls. Returns the number of stalled starts. */
  const withSlowCheck = async (body: () => Promise<void>): Promise<number> => {
    const events = channel('child_process');
    let stalled = 0;
    // The event comes before the start, when the process has no file name yet.
    const stall = (event: unknown) => process.nextTick(() => {
      const { spawnfile } = (event as { process: ChildProcess }).process;
      if (path.basename(spawnfile).toLowerCase() !== 'powershell.exe') return;
      stalled += 1;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, STALL);
    });
    events.subscribe(stall);
    try { await body(); } finally { events.unsubscribe(stall); }
    return stalled;
  };

  const node = process.execPath;

  test('a slow signature check leaves the first command its whole deadline', async () => {
    await forget();
    const stalled = await withSlowCheck(async () => {
      const first = await runCommand([node, '-e', "process.stdout.write('done')"], {}, os.tmpdir(), LIMIT, undefined, { timings: true });
      assert.deepEqual([first.timedOut, first.exitCode, first.stdout], [false, 0, 'done']);
      assert.equal(first.windowsTimings?.trustStage, 'verified');
      assert.ok(first.wallMs >= STALL, `the whole time is reported: ${first.wallMs} ms`);
    });
    assert.equal(stalled, 1);
  });

  test('the deadline of a command still ends it after a slow signature check', async () => {
    await forget();
    const stalled = await withSlowCheck(async () => {
      const hung = await runCommand([node, '-e', 'setTimeout(() => {}, 300000)'], {}, os.tmpdir(), LIMIT, undefined, { timings: true });
      assert.deepEqual([hung.timedOut, hung.exitCode], [true, null]);
      const ran = hung.wallMs - (hung.windowsTimings?.trustMs ?? 0);
      assert.ok(ran >= LIMIT - 50 && ran < LIMIT + 1500, `the command ran for ${ran} ms`);
    });
    assert.equal(stalled, 1);
  });

  test('a slow signature check is not charged to the budget of a witness stage', async () => {
    await forget();
    const command = [node, '-e', 'process.exit(0)'] as const;
    const witness = new CommandWitness({ L0: { command, budgetCpuMs: LIMIT, requireNearMiss: true, nearMissProbeCommand: command } }, os.tmpdir());
    const stalled = await withSlowCheck(async () => {
      const run = await witness.runStage({
        verifyId: 'v', attemptId: 'a', stage: 'L0', binding: { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' },
        scopeId: 'items', classId: 'item', toolId: 'edit', ops: [], budgetCpuMs: LIMIT, requireNearMiss: true,
      });
      assert.deepEqual([run.verdict, run.nearMissPassed], ['PASS', true]);
      assert.ok(run.cpuMs > 0 && run.cpuMs < LIMIT, `charged ${run.cpuMs} ms`);
    });
    assert.equal(stalled, 1);
  });

  test('a cancelled signature check starts no command', async () => {
    await forget();
    const marker = path.join(dir, 'started');
    const controller = new AbortController();
    const pending = runCommand([node, '-e', `require('node:fs').writeFileSync(${JSON.stringify(marker)}, '')`], {}, os.tmpdir(), LIMIT, controller.signal);
    controller.abort();
    const result = await pending;
    assert.deepEqual([result.timedOut, result.exitCode], [false, null]);
    assert.equal(fs.existsSync(marker), false);
  });
}
