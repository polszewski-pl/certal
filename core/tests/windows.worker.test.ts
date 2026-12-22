import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { runCommand } from '../adapters/commands.ts';
import { selectPython } from '../adapters/windows-python.ts';

const root = path.resolve(import.meta.dirname, '../..');
const source = path.join(root, 'core/adapters/windows');
const cli = path.join(root, 'bin/certal.mjs');

test('packaging checks worker integrity and rejects binary leftovers', (t) => {
  const temp = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-pack-'));
  t.after(() => fs.promises.rm(temp, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));
  const dir = path.join(temp, 'dist/adapters/windows');
  fs.mkdirSync(dir, { recursive: true });
  const worker = path.join(dir, 'WitnessJob.py');
  const copy = () => fs.copyFileSync(path.join(source, 'WitnessJob.py'), worker);
  const check = () => spawnSync(process.execPath, [path.join(root, 'tools/windows-helper.mjs'), 'check-package', temp],
    { encoding: 'utf8', timeout: 5000 });
  assert.equal(check().status, 1, 'missing worker');
  copy();
  assert.equal(check().status, 0);
  fs.appendFileSync(worker, '\n# changed\n');
  assert.equal(check().status, 1);
  copy();
  fs.writeFileSync(path.join(temp, 'dist', 'unexpected.exe'), 'inert fixture');
  assert.equal(check().status, 1);
  assert.deepEqual(fs.readdirSync(source).sort(), ['WitnessJob.py']);
});

test('doctor verifies a real command without a project manifest', () => {
  const result = spawnSync(process.execPath, [cli, 'doctor'], { cwd: os.tmpdir(), encoding: 'utf8', timeout: 15000 });
  assert.equal(result.status, 0, result.stderr);
  assert.match(result.stdout, process.platform === 'win32' ? /Windows Job Object: OK/ : /POSIX process group: OK/);
});

if (process.platform === 'win32') {
  test('doctor distinguishes a per-user Python installation from a successful job check', async () => {
    const selected = await selectPython(os.tmpdir(), 5000);
    assert.ok('launcher' in selected);
    const result = spawnSync(process.execPath, [cli, 'doctor'], {
      cwd: os.tmpdir(), encoding: 'utf8', timeout: 15000,
      env: { ...process.env, CERTAL_WINDOWS_PYTHON: selected.launcher, LOCALAPPDATA: path.dirname(selected.launcher) },
    });
    assert.equal(result.status, 0, result.stderr);
    assert.equal(result.stdout.trim(), 'Windows Job Object: OK');
    assert.match(result.stderr, /WARNING.*per-user/i);
    assert.match(result.stderr, /standard library/i);
    assert.match(result.stderr, /%ProgramFiles%\\Python314\\python\.exe/);
    assert.match(result.stderr, /CERTAL_WINDOWS_PYTHON/);
    assert.equal(result.stderr.toLowerCase().includes(selected.launcher.toLowerCase()), false);
  });

  test('untrusted or missing Python cannot start a witness, even if a trusted worker is idle', async (t) => {
    // A temp path alias would be rejected before the signature checks under test.
    const dir = fs.mkdtempSync(path.join(fs.realpathSync.native(os.tmpdir()), 'certal-python-'));
    const saved = process.env.CERTAL_WINDOWS_PYTHON;
    t.after(() => {
      if (saved === undefined) delete process.env.CERTAL_WINDOWS_PYTHON;
      else process.env.CERTAL_WINDOWS_PYTHON = saved;
      return fs.promises.rm(dir, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
    });
    const run = () => runCommand([process.execPath, '-e', "process.stdout.write('ok')"], {}, os.tmpdir(), 5000);
    assert.equal((await run()).stdout, 'ok');
    const trusted = await selectPython(os.tmpdir(), 5000);
    assert.ok('launcher' in trusted);
    const exe = path.join(dir, 'python.exe');
    process.env.CERTAL_WINDOWS_PYTHON = exe;
    const missing = await run();
    assert.deepEqual([missing.exitCode, missing.stdout, missing.stderr], [null, '', 'Windows Python unavailable']);
    fs.writeFileSync(exe, 'not a signed executable');
    fs.writeFileSync(path.join(dir, 'python314.dll'), 'not a signed runtime');
    const untrusted = await run();
    assert.deepEqual([untrusted.exitCode, untrusted.stdout, untrusted.stderr], [null, '', 'Windows Python trust check failed']);
    const probe = (cwd: string) => runCommand([process.execPath, '-e', "process.stdout.write('unexpected')"], {}, cwd, 5000, undefined, { timings: true });
    assert.equal((await probe(os.tmpdir())).windowsTimings?.trustStage, 'selection');
    const cwd = path.join(dir, 'work');
    fs.mkdirSync(cwd);
    const invalid = await probe(cwd);
    assert.deepEqual([invalid.timedOut, invalid.exitCode, invalid.stdout, invalid.stderr], [false, null, '', 'Windows Python trust check failed']);
    assert.equal(invalid.windowsTimings?.trustStage, 'interpreter');
    assert.ok(typeof invalid.windowsTimings.trustMs === 'number' && invalid.windowsTimings.trustMs <= invalid.wallMs);
    const bad = spawnSync(process.execPath, [cli, 'doctor'], { cwd: os.tmpdir(), encoding: 'utf8', timeout: 15000 });
    assert.equal(bad.status, 1);
    assert.match(bad.stderr, /trust check failed/);
    fs.copyFileSync(trusted.launcher, exe);
    const invalidDll = await probe(cwd);
    assert.deepEqual([invalidDll.timedOut, invalidDll.exitCode, invalidDll.stdout, invalidDll.stderr], [false, null, '', 'Windows Python trust check failed']);
    assert.equal(invalidDll.windowsTimings?.trustStage, 'runtime');
  });

  test('Windows rejects batch commands before spawning a shell', async () => {
    for (const program of ['unused.CmD', 'unused.bat', 'unused.cmd. ']) {
      const result = await runCommand([program], {}, os.tmpdir(), 3000);
      assert.deepEqual([result.exitCode, result.timedOut, result.stderr], [null, false, 'Windows batch command refused']);
    }
  });
}
