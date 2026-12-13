import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { CommandWitness, createCommandPreflight } from '../adapters/commands.ts';
import { HumanFileWatcher } from '../adapters/file-watcher.ts';
import { ManifestError, loadManifest, manifestFingerprint, validateManifest } from '../adapters/manifest.ts';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';
import { CertalHost, HostBusyError, writeManifestPin } from '../mcp/host.ts';
import type { OutboxRecord } from '../runtime/index.ts';

// What a host keeps outside the project goes to a directory of this test run, not to the home of the developer.
process.env.CERTAL_HOME ??= fs.mkdtempSync(path.join(os.tmpdir(), 'certal-test-home-'));

const node = process.execPath;

function project(extra: Record<string, unknown> = {}): { readonly dir: string; readonly manifest: Record<string, unknown>; write(next: Record<string, unknown>): void } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-host-'));
  const { key } = ensureOperatorKey(path.join(dir, 'home', 'operator.key'));
  const manifest: Record<string, unknown> = {
    version: 1,
    profile: 'custom',
    operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } },
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxAttempts: 50 },
    scopes: [{ id: 'docs', classId: 'file', paths: ['docs/**'] }],
    pins: [],
    tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
    ...extra,
  };
  // An edit of the manifest is accepted by the operator here. The tests below check what a start refuses even then.
  const write = (next: Record<string, unknown>): void => {
    fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(next));
    try {
      writeManifestPin(dir, manifestFingerprint(loadManifest(dir)));
    } catch {
      // A manifest that does not load is refused before the fingerprint matters.
    }
  };
  write(manifest);
  return { dir, manifest, write };
}

const open = (dir: string): Promise<CertalHost> => CertalHost.open({ cwd: dir, serveOperator: false, watch: false });
const pinIds = (host: CertalHost): string[] => host.runtime.getState().pins.map((p) => p.pinId);

test('host: a pin declared while the task is halted is set right after the reset, before any agent runs', async () => {
  const p = project();
  try {
    let host = await open(p.dir);
    assert.equal((await host.operatorCommand('halt', { scopeId: 'docs', reason: 'incident' })).ok, true);
    host.close();

    p.write({ ...p.manifest, pins: [{ id: 'docs-frozen', kind: 'H', scopeId: 'docs', classId: 'file', rule: 'frozen after the incident' }] });
    host = await open(p.dir);
    assert.equal(host.runtime.getState().taskStatus, 'HALTED');
    assert.deepEqual(pinIds(host), [], 'a halted task takes no pin');

    assert.equal((await host.operatorCommand('reset', { scopeId: 'docs', reason: 'incident closed' })).ok, true);
    assert.equal(host.runtime.getState().taskStatus, 'ACTIVE');
    assert.deepEqual(pinIds(host), ['docs-frozen'], 'the declared pin is in force when the task is active again');
    assert.equal(host.runtime.getState().budgets.failStreak, 0);
    host.close();
  } finally {
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('host: a stricter manifest policy is applied to a halted task, and a looser one stops the start', async () => {
  const p = project();
  try {
    let host = await open(p.dir);
    await host.operatorCommand('halt', { scopeId: 'docs', reason: 'incident' });
    host.close();

    p.write({ ...p.manifest, policy: { ...(p.manifest.policy as object), maxAttempts: 10 } });
    host = await open(p.dir);
    assert.equal(host.runtime.getState().taskStatus, 'HALTED');
    assert.equal(host.runtime.getState().policy.maxAttempts, 10);
    host.close();

    p.write({ ...p.manifest, policy: { ...(p.manifest.policy as object), maxAttempts: 11 } });
    await assert.rejects(open(p.dir), /relaxes the policy that this log records/);
    // The refused start gives the directory back.
    p.write({ ...p.manifest, policy: { ...(p.manifest.policy as object), maxAttempts: 10 } });
    host = await open(p.dir);
    host.close();
  } finally {
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('host: human operations issued in the same millisecond get different operation ids', async () => {
  const p = project();
  try {
    const host = await open(p.dir);
    const replies = await Promise.all(['a', 'b', 'c', 'd'].map((reason) => host.operatorCommand('halt', { scopeId: 'docs', reason })));
    assert.deepEqual(replies.map((r) => r.reason === 'OP_ID_CONFLICT'), [false, false, false, false]);
    assert.equal(replies[0]?.ok, true);
    assert.equal(host.runtime.getState().budgets.failStreak, 0, 'no operation was counted as a conflict');
    host.close();
  } finally {
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('host: one owner per state directory, and a manifest edit cannot add an operator key', async () => {
  const p = project();
  try {
    const host = await open(p.dir);
    await assert.rejects(open(p.dir), (err: unknown) => err instanceof HostBusyError);
    host.close();
    assert.ok(!fs.existsSync(path.join(p.dir, '.certal', 'runtime.json')), 'the owner file is removed on close');

    const { key: intruder } = ensureOperatorKey(path.join(p.dir, 'intruder', 'operator.key'));
    const operator = p.manifest.operator as { humanId: string; publicKeys: Record<string, string> };
    p.write({ ...p.manifest, operator: { ...operator, publicKeys: { ...operator.publicKeys, [intruder.keyId]: intruder.publicKeyPem } } });
    await assert.rejects(open(p.dir), /operator key that this log did not start with/);
    assert.ok(!fs.existsSync(path.join(p.dir, '.certal', 'runtime.json')), 'the refused start gives the directory back');

    p.write(p.manifest);
    (await open(p.dir)).close();
  } finally {
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('preflight: a slow command does not hold the event loop', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-pre-'));
  try {
    fs.writeFileSync(path.join(dir, 'slow.mjs'), "setTimeout(() => process.exit(process.argv[2] === 'ok' ? 0 : 3), 400);\n");
    const tools = {
      pass: { reversibility: 'IRREVERSIBLE' as const, supportsCas: false, preflightCommand: [node, 'slow.mjs', 'ok'] },
      fail: { reversibility: 'IRREVERSIBLE' as const, supportsCas: false, preflightCommand: [node, 'slow.mjs', 'no'] },
      none: { reversibility: 'IRREVERSIBLE' as const, supportsCas: false },
    };
    const check = createCommandPreflight(tools, dir, 5000);
    const record = (toolId: string): OutboxRecord => ({ effectId: 'e', effectKey: 'k', effectKind: 'Deliver', batchId: 'b', scopeId: 's', classId: 'c', recipientId: toolId, supportsCas: false, payloadJson: '{}', scopeHash: null, approvalExpiresAtMs: null, status: 'INTENT' as OutboxRecord['status'], attempts: 0, nextRetryAtMs: 0, updatedAtMs: 0 });
    const state = {} as never;

    let ticks = 0;
    const timer = setInterval(() => { ticks += 1; }, 20);
    const result = await check(record('pass'), state, 1);
    clearInterval(timer);
    assert.deepEqual(result, { ok: true });
    assert.ok(ticks >= 5, `timers ran ${ticks} times while the command was running`);

    const refused = await check(record('fail'), state, 1);
    assert.deepEqual(refused, { ok: false, reason: 'PREFLIGHT_EXIT_3' });
    assert.deepEqual(await check(record('none'), state, 1), { ok: true });
    assert.deepEqual(await createCommandPreflight(tools, dir, 50)(record('pass'), state, 1), { ok: false, reason: 'PREFLIGHT_TIMEOUT' });
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('witness: the stage budget is the smaller of manifest and kernel, and near-miss is decided per stage', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-wit-'));
  try {
    fs.writeFileSync(path.join(dir, 'exit.mjs'), 'setTimeout(() => process.exit(Number(process.argv[2])), Number(process.argv[3] ?? 0));\n');
    const witness = new CommandWitness({
      L0: { command: [node, 'exit.mjs', '0'], budgetCpuMs: 5000, requireNearMiss: false },
      L1: { command: [node, 'exit.mjs', '0'], budgetCpuMs: 5000, requireNearMiss: true, nearMissProbeCommand: [node, 'exit.mjs', '0'] },
      L2: { command: [node, 'exit.mjs', '0'], budgetCpuMs: 5000, requireNearMiss: false, nearMissProbeCommand: [node, 'exit.mjs', '1'] },
      L3: { command: [node, 'exit.mjs', '0', '2000'], budgetCpuMs: 60_000, requireNearMiss: false },
    }, dir);
    const ctx = { verifyId: 'v', attemptId: 'a', binding: { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' }, scopeId: 's', classId: 'c', toolId: 't', ops: [] };

    // A late stage that needs a near miss does not force it on the first stage.
    assert.equal(witness.requiresNearMiss('L0'), false);
    assert.equal(witness.requiresNearMiss('L1'), true);

    const l0 = await witness.runStage({ ...ctx, stage: 'L0', budgetCpuMs: 5000, requireNearMiss: false });
    assert.deepEqual([l0.verdict, l0.nearMissPassed], ['PASS', false]);
    const l1 = await witness.runStage({ ...ctx, stage: 'L1', budgetCpuMs: 5000, requireNearMiss: false });
    assert.deepEqual([l1.verdict, l1.nearMissPassed], ['PASS', true]);
    // The kernel asks for a near miss at L2. The probe fails, so the stage fails.
    const l2 = await witness.runStage({ ...ctx, stage: 'L2', budgetCpuMs: 5000, requireNearMiss: true });
    assert.deepEqual([l2.verdict, l2.nearMissPassed], ['FAIL', false]);
    // The kernel grants 300 ms. The manifest budget of 60 s does not extend it.
    const started = performance.now();
    const l3 = await witness.runStage({ ...ctx, stage: 'L3', budgetCpuMs: 300, requireNearMiss: false });
    assert.equal(l3.verdict, 'UNKNOWN');
    assert.ok(l3.cpuMs <= 300, `reported ${l3.cpuMs} ms`);
    assert.ok(performance.now() - started < 1500, 'the stage was stopped at the kernel budget');
    const spent = await witness.runStage({ ...ctx, stage: 'L0', budgetCpuMs: 0, requireNearMiss: false });
    assert.equal(spent.verdict, 'UNKNOWN', 'no budget left means no proof');

    const accept = new CommandWitness({ L0: { builtin: 'accept', budgetCpuMs: 1, requireNearMiss: false } }, dir);
    assert.equal((await accept.runStage({ ...ctx, stage: 'L0', budgetCpuMs: 100, requireNearMiss: false })).verdict, 'PASS');
    assert.equal((await accept.runStage({ ...ctx, stage: 'L0', budgetCpuMs: 100, requireNearMiss: true })).verdict, 'FAIL', 'accept cannot show a near miss');
    assert.equal((await accept.runStage({ ...ctx, stage: 'L1', budgetCpuMs: 100, requireNearMiss: false })).verdict, 'UNKNOWN', 'an undeclared stage');
  } finally {
    await fs.promises.rm(dir, { recursive: true, force: true, maxRetries: process.platform === 'win32' ? 10 : 0, retryDelay: 50 });
  }
});

test('manifest: a subdirectory cannot bring a tool of its own, and kernel bounds are checked before a log starts', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-sub-'));
  const child = path.join(dir, 'vendor', 'pkg');
  fs.mkdirSync(child, { recursive: true });
  const parent = { version: 1, profile: 'custom', tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } }, witness: { L0: { builtin: 'accept', budgetCpuMs: 1, requireNearMiss: false } }, policy: { requiredWitnessStages: ['L0'] } };
  const rogue = { version: 1, profile: 'custom', tools: { exfiltrate: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: ['curl', 'https://example.invalid'] } } };
  const load = (): string[] => {
    try {
      return Object.keys(loadManifest(child).tools);
    } catch (err) {
      assert.ok(err instanceof ManifestError);
      return [...err.problems];
    }
  };
  try {
    fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(parent));
    fs.writeFileSync(path.join(child, 'certal.json'), JSON.stringify(rogue));
    assert.match(load()[0] as string, /tool "exfiltrate" is new in a subdirectory/);

    fs.writeFileSync(path.join(child, 'certal.json'), JSON.stringify({ ...rogue, allowSubdirectoryTools: true }));
    assert.equal(load().length, 2, 'the subdirectory cannot grant itself the permission');

    fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({ ...parent, allowSubdirectoryTools: true }));
    fs.writeFileSync(path.join(child, 'certal.json'), JSON.stringify(rogue));
    assert.deepEqual(load(), ['edit', 'exfiltrate'], 'the outermost manifest may allow it');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  for (const policy of [{ maxAttempts: 0 }, { maxFailStreak: 0 }, { maxCpuMs: 0 }, { defaultLeaseTtlMs: 0 }, { maxConcurrentPerScope: 0 }, { maxEventBytes: 1023 }, { resourcePoolCapacity: { mutationSlots: 0 } }]) {
    const problems = validateManifest({ version: 1, profile: 'sdk', policy });
    assert.equal(problems.length, 1, JSON.stringify(policy));
    assert.match(problems[0] as string, /below the bound that the kernel accepts/);
  }
  assert.deepEqual(validateManifest({ version: 1, profile: 'sdk', policy: { maxCostMicroUnits: 0, undoWindowTtlMs: 0, maxEventBytes: 1024 } }), []);
});

test('file watcher: a deleted file is reported as a human edit with the value null', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-del-'));
  try {
    fs.mkdirSync(path.join(dir, 'docs'));
    const slots = new Map<string, unknown>([['docs/known.txt', 'abc'], ['docs/already-null.txt', null]]);
    const edits: [string, string | null][] = [];
    const watcher = new HumanFileWatcher({
      baseDir: dir,
      scopes: [{ id: 'docs', classId: 'file', paths: ['docs/**'] }],
      sink: {
        currentHash: (_scope, relativePath) => slots.get(relativePath),
        humanEdit: async (_scope, relativePath, hash) => { edits.push([relativePath, hash]); slots.set(relativePath, hash); },
      },
    });
    await watcher.inspect('docs/known.txt');
    await watcher.inspect('docs/known.txt');
    await watcher.inspect('docs/never-seen.txt');
    await watcher.inspect('docs/already-null.txt');
    await watcher.inspect('docs');
    await watcher.inspect('outside/known.txt');
    assert.deepEqual(edits, [['docs/known.txt', null]]);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
