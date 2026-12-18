import assert from 'node:assert/strict';
import { channel } from 'node:diagnostics_channel';
import os from 'node:os';
import { test } from 'node:test';
import { runCommand } from '../adapters/commands.ts';

test('launcher selection rejects ambiguous Windows paths before spawn and leaves POSIX alone', async () => {
  const starts: unknown[] = [];
  const events = channel('child_process');
  const record = (event: unknown) => starts.push(event);
  const previous = process.env.CERTAL_WINDOWS_PYTHON;
  events.subscribe(record);
  try {
    const invalid = ['', 'python.exe', 'C:python.exe', '\\python.exe', '\\\\server\\share\\python.exe', process.execPath];
    for (const value of invalid) {
      process.env.CERTAL_WINDOWS_PYTHON = value;
      const result = await runCommand([process.execPath, '-e', "process.stdout.write('ran')"], {}, os.tmpdir(), 5000);
      assert.equal(result.timedOut, false);
      if (process.platform === 'win32') {
        assert.equal(result.exitCode, null);
        assert.equal(result.stdout, '');
        assert.equal(result.stderr, 'Invalid CERTAL_WINDOWS_PYTHON');
        assert.equal(starts.length, 0);
      } else {
        assert.equal(result.exitCode, 0);
        assert.equal(result.stdout, 'ran');
      }
    }
  } finally {
    events.unsubscribe(record);
    if (previous === undefined) delete process.env.CERTAL_WINDOWS_PYTHON;
    else process.env.CERTAL_WINDOWS_PYTHON = previous;
  }
});
