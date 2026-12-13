import assert from 'node:assert/strict';
import type { ChildProcess } from 'node:child_process';
import { channel } from 'node:diagnostics_channel';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { runCommand } from '../adapters/commands.ts';

test('cold launch starts the packaged Windows Job helper directly, without a compiler or shell', async (t) => {
  const starts: ChildProcess[] = [];
  const events = channel('child_process');
  const record = (event: unknown) => starts.push((event as { process: ChildProcess }).process);
  events.subscribe(record);
  try {
    const value = 'żółć "quoted" path with spaces\\';
    const command = [process.execPath, '-e', `
      const input = JSON.parse(require('node:fs').readFileSync(0, 'utf8'));
      process.stdout.write(JSON.stringify([input.value, process.argv[1]]));
      process.stderr.write('diagnostic');
      process.exitCode = 3;
    `, value];
    const result = await runCommand(command, { value }, os.tmpdir(), 5000, undefined, { timings: true });
    t.diagnostic(`cold command: ${result.wallMs} ms, stages=${JSON.stringify(result.windowsTimings)}`);
    assert.deepEqual([result.timedOut, result.exitCode, result.stderr], [false, 3, 'diagnostic']);
    assert.deepEqual(JSON.parse(result.stdout), [value, value]);
    if (process.platform === 'win32') {
      assert.equal(result.windowsTimings?.reused, false);
      assert.equal(result.windowsTimings?.compileMs, 0, 'cold launch must not compile code');
      const exe = path.resolve(import.meta.dirname, '../adapters/windows/WitnessJob.exe');
      assert.deepEqual(starts.map((p) => p.spawnfile), [exe]);
      assert.deepEqual(starts[0]?.spawnargs, [exe]);
    } else {
      assert.equal(result.windowsTimings, undefined);
      assert.deepEqual(starts.map((p) => p.spawnfile), [process.execPath]);
    }
  } finally { events.unsubscribe(record); }
});
