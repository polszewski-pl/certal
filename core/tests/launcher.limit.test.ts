import assert from 'node:assert/strict';
import childProcess from 'node:child_process';
import type { ExecFileOptions } from 'node:child_process';
import { channel } from 'node:diagnostics_channel';
import { syncBuiltinESMExports } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import { mock, test } from 'node:test';
import { promisify } from 'node:util';

// The signature check has a limit of 30 seconds. A verifier that never answers takes the place of
// PowerShell, and a clock that jumps takes the place of the wait.
if (process.platform === 'win32') {
  test('a signature check that hangs ends at its own limit and starts no command', async () => {
    const limits: (number | undefined)[] = [];
    const verifiers: string[] = [];
    const signals: unknown[] = [];
    let jump = 0;
    const now = performance.now.bind(performance);
    mock.method(performance, 'now', () => now() + jump);
    const real = childProcess.execFile;
    const run = promisify(real);
    const hang = (file: string, _args: readonly string[], options: ExecFileOptions) => {
      verifiers.push(path.basename(file).toLowerCase());
      limits.push(options.timeout);
      signals.push(options.signal);
      const pending = run(process.execPath, ['-e', 'setInterval(() => {}, 1000)'], { ...options, env: process.env, timeout: 300 });
      pending.child.once('exit', () => { jump = 30_000; });
      return pending;
    };
    const fake = Object.assign((...args: Parameters<typeof real>) => real(...args), { [promisify.custom]: hang });
    childProcess.execFile = fake as unknown as typeof real;
    syncBuiltinESMExports();
    let starts = 0;
    const record = () => { starts += 1; };
    const events = channel('child_process');
    try {
      const { runCommand } = await import('../adapters/commands.ts');
      events.subscribe(record);
      const result = await runCommand([process.execPath, '-e', "process.stdout.write('ran')"], {}, os.tmpdir(), 1500);
      assert.deepEqual([result.timedOut, result.exitCode, result.stdout, result.stderr], [true, null, '', 'Windows Python trust check failed']);
      assert.ok((result.checkMs ?? 0) >= 30_000, `the check is reported: ${result.checkMs} ms`);
      assert.deepEqual(verifiers, ['powershell.exe']);
      const limit = limits[0] ?? 0;
      assert.ok(limit > 10_000 && limit <= 30_000, `the verifier got ${limit} ms, not the deadline of the command`);
      assert.deepEqual(signals, [undefined], 'nothing else can end the check early');
      assert.equal(starts, 1, 'only the verifier started');
    } finally {
      events.unsubscribe(record);
      childProcess.execFile = real;
      syncBuiltinESMExports();
      mock.restoreAll();
    }
  });
}
