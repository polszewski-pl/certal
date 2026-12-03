import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';
import { main } from '../cli/main.ts';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway } from '../mcp/server.ts';
import { SQLiteStore } from '../runtime/index.ts';

const node = process.execPath;
// Everything that a host keeps outside the project goes to a directory of this test run.
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-integrity-home-'));
process.env.CERTAL_HOME = HOME;
const { key } = ensureOperatorKey(path.join(HOME, 'operator.key'));

const BASE = {
  version: 1,
  profile: 'custom',
  policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
  scopes: [{ id: 'orders', classId: 'order', paths: ['orders/**'] }],
  tools: { pay: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: [node, 'deliver.mjs'] } },
  witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
};

function project(manifest: Record<string, unknown> = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-integrity-'));
  const full = { ...BASE, ...manifest, operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } } };
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(full));
  return dir;
}

const open = (dir: string, watch = false): Promise<CertalHost> => CertalHost.open({ cwd: dir, serveOperator: false, watch });

function remove(dir: string): void {
  try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* a failed step may still hold the database file */ }
}

/** Runs the CLI in this process and returns its exit code and what it printed. */
async function cli(args: readonly string[]): Promise<{ readonly code: number; readonly out: string }> {
  let out = '';
  const stdoutWrite = process.stdout.write;
  const stderrWrite = process.stderr.write;
  process.stdout.write = ((chunk: string | Uint8Array) => { out += String(chunk); return true; }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => { out += String(chunk); return true; }) as typeof process.stderr.write;
  try {
    return { code: await main(args), out };
  } finally {
    process.stdout.write = stdoutWrite;
    process.stderr.write = stderrWrite;
  }
}

/** One finalized batch without an external effect, so the log holds agent, system and human entries. */
async function oneBatch(host: CertalHost, objectId = 'orders/o1'): Promise<string> {
  const gate = new McpGateway(host);
  const lease = await gate.leaseAcquire('a', { scopeId: 'orders' });
  const attemptId = lease.attemptId as string;
  await gate.proposeBatch('a', { attemptId, toolId: 'pay', ops: [{ objectId, field: 'qty', value: 1 }] });
  assert.equal((await gate.finalizeBatch('a', { attemptId })).reason, 'BATCH_FINALIZED');
  return attemptId;
}

test('certal verify: a change of any field of a stored envelope is found', async () => {
  const dir = project();
  const dbPath = path.join(dir, '.certal', 'certal.db');
  const work = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-integrity-copy-'));
  try {
    const host = await open(dir);
    await oneBatch(host);
    host.close();
    const clean = await cli(['verify', '--offline', dbPath, '--agent']);
    assert.equal(clean.code, 0, clean.out);

    type Envelope = { auth: { authMethod: string; roles: string[]; [extra: string]: unknown }; [extra: string]: unknown };
    const changes: Readonly<Record<string, (envelope: Envelope) => void>> = {
      'auth method': (envelope) => { envelope.auth.authMethod = 'forged'; },
      roles: (envelope) => { envelope.auth.roles = [...envelope.auth.roles, 'admin']; },
      'a field added to the auth context': (envelope) => { envelope.auth.note = 'added'; },
      'a field added to the envelope': (envelope) => { envelope.note = 'added'; },
    };
    const seqs = (new DatabaseSync(dbPath, { readOnly: true }).prepare('SELECT server_seq AS seq FROM log_entries ORDER BY server_seq').all() as { seq: number }[]).map((row) => row.seq);
    assert.ok(seqs.length >= 4);
    for (const [name, change] of Object.entries(changes)) {
      // Every entry in turn: the first one, the last one and the ones between them.
      for (const seq of seqs) {
        const copy = path.join(work, `${seq}-${name.replace(/\W+/g, '-')}.db`);
        fs.copyFileSync(dbPath, copy);
        const db = new DatabaseSync(copy);
        const row = db.prepare('SELECT envelope_json AS json FROM log_entries WHERE server_seq = ?').get(seq) as { json: string };
        const envelope = JSON.parse(row.json) as Envelope;
        change(envelope);
        db.prepare('UPDATE log_entries SET envelope_json = ? WHERE server_seq = ?').run(JSON.stringify(envelope), seq);
        db.close();
        const audit = await cli(['verify', '--offline', copy, '--agent']);
        assert.equal(audit.code, 1, `${name} at seq=${seq}: ${audit.out}`);
        assert.match(audit.out, /REPLAY_ENTRY_HASH_MISMATCH/, `${name} at seq=${seq}`);
      }
    }
  } finally {
    remove(dir);
    remove(work);
  }
});

test('a database written by an earlier schema is refused with a clear message, and an empty one is taken over', async () => {
  const dir = project();
  const dbPath = path.join(dir, '.certal', 'certal.db');
  try {
    const host = await open(dir);
    await oneBatch(host);
    host.close();
    // A database of the first schema has log entries and no schema marker.
    const db = new DatabaseSync(dbPath);
    db.prepare("DELETE FROM meta WHERE key = 'schema_version'").run();
    db.close();
    await assert.rejects(() => open(dir), /STORE_SCHEMA_UNSUPPORTED.*0\.1\.5/s);
    assert.throws(() => new SQLiteStore(dbPath), /STORE_SCHEMA_UNSUPPORTED/);
    const audit = await cli(['verify', '--offline', dbPath, '--agent']);
    assert.equal(audit.code, 1, audit.out);
    assert.match(audit.out, /STORE_SCHEMA_UNSUPPORTED/);

    // A marker of a schema that this version does not know is refused as well.
    const marked = new DatabaseSync(dbPath);
    marked.prepare("INSERT INTO meta (key, value) VALUES ('schema_version', '3')").run();
    marked.close();
    assert.throws(() => new SQLiteStore(dbPath), /STORE_SCHEMA_UNSUPPORTED/);

    // A database without entries holds nothing that the new schema reads differently.
    const emptyPath = path.join(dir, 'empty.db');
    new SQLiteStore(emptyPath).close();
    const empty = new DatabaseSync(emptyPath);
    empty.prepare("DELETE FROM meta WHERE key = 'schema_version'").run();
    empty.exec('ALTER TABLE outbox_intents DROP COLUMN effect_key; DROP TABLE effect_keys;');
    empty.close();
    new SQLiteStore(emptyPath).close();
    const reopened = new DatabaseSync(emptyPath, { readOnly: true });
    assert.ok((reopened.prepare("SELECT name FROM pragma_table_info('outbox_intents')").all() as { name: string }[]).some((column) => column.name === 'effect_key'));
    assert.deepEqual({ ...(reopened.prepare("SELECT value FROM meta WHERE key = 'schema_version'").get() as object) }, { value: '2' });
    reopened.close();
  } finally {
    remove(dir);
  }
});

/** A tool command that records what it was given and answers with the exit code in `mode.txt`. */
const TOOL_SCRIPT = `import fs from 'node:fs';
let text = '';
process.stdin.on('data', (chunk) => { text += chunk; });
process.stdin.on('end', () => {
  fs.appendFileSync('calls.jsonl', JSON.stringify({ step: process.argv[2], ...JSON.parse(text) }) + '\\n');
  process.exit(Number(fs.readFileSync('mode.txt', 'utf8')));
});
`;

interface ToolCall {
  readonly step: string;
  readonly effectKey: string | null;
  readonly effectKind: string;
  readonly payload: unknown;
}

function toolCalls(dir: string): ToolCall[] {
  const file = path.join(dir, 'calls.jsonl');
  if (!fs.existsSync(file)) return [];
  return fs.readFileSync(file, 'utf8').split('\n').filter((line) => line !== '').map((line) => JSON.parse(line) as ToolCall);
}

interface Proposal {
  readonly attemptId: string;
  readonly decision: string;
  readonly reason: string;
}

/** Leases the scope and proposes one operation with an effect. A refused proposal gives its lease back. */
async function propose(host: CertalHost, toolId: string, objectId: string, key: string, payload: unknown): Promise<Proposal> {
  const gate = new McpGateway(host);
  const lease = await gate.leaseAcquire('a', { scopeId: 'orders' });
  assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
  const attemptId = lease.attemptId as string;
  const reply = await gate.proposeBatch('a', { attemptId, toolId, ops: [{ objectId, field: 'qty', value: 1, effect: { key, payload, inversePayload: { cancel: key } } }] });
  if (reply.decision !== 'ALLOW') assert.equal((await gate.leaseRelease('a', { attemptId })).decision, 'ALLOW');
  return { attemptId, decision: reply.decision, reason: reply.reason };
}

async function finalize(host: CertalHost, attemptId: string): Promise<string> {
  return (await new McpGateway(host).finalizeBatch('a', { attemptId })).reason;
}

test('a retry with a used effect key sends nothing, also after an unknown outcome and a restart of the host', async () => {
  const dir = project({
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxAttempts: 1000, maxReconcileAttempts: 1000 },
    tools: { pay: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: [node, 'tool.mjs', 'deliver'] } },
  });
  fs.writeFileSync(path.join(dir, 'tool.mjs'), TOOL_SCRIPT);
  let host = await open(dir);
  try {
    // One pass can hide an order of events that sends twice, so the scenario runs several times, with a
    // restart in each round and with both outcomes of the first delivery: unknown (exit 3) and applied (exit 0).
    const rounds = 6;
    for (let round = 0; round < rounds; round += 1) {
      const key = `pay-${round}`;
      const objectId = `orders/o${round}`;
      const sentFor = (): ToolCall[] => toolCalls(dir).filter((call) => call.step === 'deliver' && call.effectKey === key);
      fs.writeFileSync(path.join(dir, 'mode.txt'), round % 2 === 0 ? '3' : '0');

      const first = await propose(host, 'pay', objectId, key, { amount: round });
      assert.equal(first.decision, 'ALLOW', first.reason);
      assert.equal(await finalize(host, first.attemptId), 'BATCH_FINALIZED');
      const effect = host.runtime.getState().effects.find((e) => e.effectKey === key);
      assert.equal(effect?.status, round % 2 === 0 ? 'UNKNOWN' : 'APPLIED', `round ${round}`);
      // The command gets the key, so it can pass it on as the idempotency key of the recipient.
      assert.deepEqual(sentFor().map((call) => [call.effectKind, call.effectKey, call.payload]), [['Deliver', key, { amount: round }]]);

      for (let again = 0; again < 2; again += 1) {
        const retry = await propose(host, 'pay', objectId, key, { amount: round });
        assert.equal(`${retry.decision} ${retry.reason}`, 'REJECT EFFECT_KEY_ALREADY_USED', `round ${round}, retry ${again}`);
      }
      const changed = await propose(host, 'pay', objectId, key, { amount: round + 100 });
      assert.equal(`${changed.decision} ${changed.reason}`, 'REJECT EFFECT_KEY_CONFLICT', `round ${round}`);

      host.close();
      host = await open(dir);
      const afterRestart = await propose(host, 'pay', objectId, key, { amount: round });
      assert.equal(`${afterRestart.decision} ${afterRestart.reason}`, 'REJECT EFFECT_KEY_ALREADY_USED', `round ${round}, after a restart`);
      assert.equal(sentFor().length, 1, `round ${round}: the effect was sent ${sentFor().length} times`);
    }
    assert.equal(toolCalls(dir).filter((call) => call.step === 'deliver').length, rounds);
    assert.equal(host.runtime.getState().taskStatus, 'ACTIVE');
  } finally {
    host.close();
    remove(dir);
  }
});

test('certal undo: a delivered effect of a reversible tool is compensated or handed to the operator', async () => {
  const dir = project({
    tools: {
      pay: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: [node, 'tool.mjs', 'deliver'] },
      book: { reversibility: 'REVERSIBLE', supportsCas: true, deliverCommand: [node, 'tool.mjs', 'deliver'], compensateCommand: [node, 'tool.mjs', 'compensate'] },
    },
  });
  fs.writeFileSync(path.join(dir, 'tool.mjs'), TOOL_SCRIPT);
  fs.writeFileSync(path.join(dir, 'mode.txt'), '0');
  let host: CertalHost | null = null;
  try {
    host = await open(dir);
    const paid = await propose(host, 'pay', 'orders/o1', 'pay-1', { amount: 1 });
    assert.equal(await finalize(host, paid.attemptId), 'BATCH_FINALIZED');
    assert.equal(host.runtime.getState().effects[0]?.status, 'APPLIED');
    // The tool has no way to take the payment back, so the undo must not answer with a plain success.
    const manual = await host.operatorCommand('undo', { batchId: paid.attemptId });
    assert.equal(`${manual.decision} ${manual.reason}`, 'PAUSE MANUAL_COMPENSATION_REQUIRED');
    assert.equal((manual.data as { compensationMode: string }).compensationMode, 'MANUAL_REQUIRED');
    assert.equal(host.runtime.getState().effects[0]?.status, 'MANUAL_COMPENSATION_REQUIRED');
    assert.equal((await host.operatorCommand('resume', { scopeId: 'orders' })).reason, 'RESUMED');

    const booked = await propose(host, 'book', 'orders/o2', 'book-1', { seats: 2 });
    assert.equal(await finalize(host, booked.attemptId), 'BATCH_FINALIZED');
    const queued = await host.operatorCommand('undo', { batchId: booked.attemptId });
    assert.equal(`${queued.decision} ${queued.reason}`, 'ALLOW ORIGIN_UNDO_APPLIED');
    assert.equal((queued.data as { compensationMode: string }).compensationMode, 'QUEUED');
    // The compensation ran once, with the inverse payload and a key of its own.
    assert.deepEqual(
      toolCalls(dir).filter((call) => call.step === 'compensate').map((call) => [call.effectKind, call.effectKey, call.payload]),
      [['Compensate', 'book-1/undo', { cancel: 'book-1' }]],
    );
    assert.equal(host.runtime.getState().effects.find((e) => e.compensating)?.status, 'COMPENSATED');
  } finally {
    host?.close();
    remove(dir);
  }
});

const WATCHED = {
  scopes: [
    { id: 'orders', classId: 'order', paths: ['orders/**'] },
    { id: 'billing', classId: 'bill', paths: ['billing/**'] },
  ],
  pins: [{ id: 'freeze-billing', kind: 'H', scopeId: 'billing', classId: 'bill', rule: 'billing is closed' }],
};

/** Writes a file by hand and waits until the watcher has reported it. Returns the pin that the edit set. */
async function editByHand(host: CertalHost, dir: string, relativePath: string, text: string): Promise<{ readonly pinId: string; readonly expiresAtMs?: number }> {
  const before = host.runtime.getState().serverSeq;
  fs.mkdirSync(path.dirname(path.join(dir, relativePath)), { recursive: true });
  fs.writeFileSync(path.join(dir, relativePath), text);
  // The file system reports a change with a delay that differs between platforms.
  for (let waited = 0; waited < 200 && host.runtime.getState().serverSeq === before; waited += 1) {
    await new Promise((resolve) => setTimeout(resolve, 25));
    await host.watcherSettled();
  }
  const pin = host.runtime.getState().pins.find((p) => p.pinId.startsWith('auto-t:orders:order:'));
  assert.ok(pin, `no automatic pin after the edit of ${relativePath}`);
  return pin;
}

async function agentTry(host: CertalHost, objectId: string): Promise<string> {
  const gate = new McpGateway(host);
  const lease = await gate.leaseAcquire('a', { scopeId: 'orders' });
  assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
  const attemptId = lease.attemptId as string;
  const reply = await gate.proposeBatch('a', { attemptId, toolId: 'pay', ops: [{ objectId, field: 'qty', value: 1 }] });
  assert.equal((await gate.leaseRelease('a', { attemptId })).decision, 'ALLOW');
  return reply.reason;
}

test('file watcher: the pin of a manual edit ends after the time of the policy, and the operator can release it earlier', async () => {
  const dir = project({ ...WATCHED, policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxAttempts: 1000, maxConflictStreak: 1000 } });
  let host = await open(dir, true);
  try {
    assert.equal(host.runtime.getState().policy.autoPinTtlMs, 600_000);
    // Several edits in a row: every one of them must leave a pin with an end, never one without.
    for (let round = 0; round < 5; round += 1) {
      const pin = await editByHand(host, dir, `orders/note-${round}.txt`, `round ${round}`);
      const edited = host.runtime.getStore().readLogFrom(0).filter((row) => row.entry.kind === 'HumanEdit').at(-1);
      assert.ok(edited);
      assert.equal(pin.expiresAtMs, edited.entry.timestampMs + 600_000, `round ${round}`);
      assert.deepEqual(host.status().pins.filter((p) => p.pinId === pin.pinId).map((p) => [p.kind, p.scopeId, p.declared, p.expiresInMs !== null && p.expiresInMs > 0]), [['T', 'orders', false, true]]);
      assert.equal(await agentTry(host, `orders/o${round}`), 'PIN_TEMP_BLOCKED', `round ${round}`);

      // The operator ends the pin by hand: through the host, and through the command line when no server runs.
      if (round % 2 === 0) {
        const reply = await host.operatorCommand('unpin', { pinId: pin.pinId, reason: 'done' });
        assert.equal(`${reply.decision} ${reply.reason}`, 'ALLOW PIN_REMOVED');
      } else {
        host.close();
        const out = await cli(['unpin', pin.pinId, '--cwd', dir, '--agent']);
        assert.equal(out.code, 0, out.out);
        assert.match(out.out, /PIN_REMOVED/);
        host = await open(dir, true);
      }
      assert.equal(host.runtime.getState().pins.some((p) => p.pinId === pin.pinId), false);
      assert.equal(await agentTry(host, `orders/o${round}`), 'WITNESS_VERIFIED', `round ${round}`);
    }
    // A pin that the manifest declares is not released this way: the next start would set it again.
    const declared = await host.operatorCommand('unpin', { pinId: 'freeze-billing' });
    assert.deepEqual([declared.ok, declared.reason], [false, 'PIN_DECLARED_IN_MANIFEST']);
    assert.deepEqual([(await host.operatorCommand('unpin', { pinId: 'no-such-pin' })).ok, (await host.operatorCommand('unpin', { pinId: 'no-such-pin' })).reason], [false, 'PIN_NOT_FOUND']);
    assert.equal(host.runtime.getState().pins.some((p) => p.pinId === 'freeze-billing'), true);
  } finally {
    host.close();
    remove(dir);
  }
});

test('file watcher: after the time of the policy an agent works in the scope again without any release', async () => {
  const dir = project({ ...WATCHED, policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], maxAttempts: 1000, autoPinTtlMs: 40 } });
  const host = await open(dir, true);
  try {
    for (let round = 0; round < 5; round += 1) {
      const pin = await editByHand(host, dir, `orders/note-${round}.txt`, `round ${round}`);
      const expiresAtMs = pin.expiresAtMs;
      assert.ok(expiresAtMs !== undefined, `round ${round}: the pin has no end`);
      // The test waits for the clock of the runtime, not for a fixed time, so a slow machine cannot fail it.
      while (host.runtime.getNowMs() < expiresAtMs) await new Promise((resolve) => setTimeout(resolve, 5));
      assert.equal(await agentTry(host, `orders/o${round}`), 'WITNESS_VERIFIED', `round ${round}`);
      assert.deepEqual(host.status().pins.filter((p) => p.kind === 'T'), [], `round ${round}: an ended pin is not shown`);
    }
  } finally {
    host.close();
    remove(dir);
  }
});

/** A witness or probe command that records its stdin document and passes. */
const RECORDING_WITNESS = `import fs from 'node:fs';
let text = '';
process.stdin.on('data', (chunk) => { text += chunk; });
process.stdin.on('end', () => {
  fs.appendFileSync('witness.jsonl', JSON.stringify({ step: process.argv[2], input: JSON.parse(text) }) + '\\n');
  process.exit(0);
});
`;

test('witness input: an operation has the names that the agent used, and the names of the kernel', async () => {
  const dir = project({
    tools: {
      edit: { reversibility: 'REVERSIBLE', supportsCas: false },
      pay: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: [node, 'tool.mjs', 'deliver'] },
    },
    witness: { L0: { command: [node, 'witness.mjs', 'witness'], nearMissProbeCommand: [node, 'witness.mjs', 'probe'], budgetCpuMs: 20_000, requireNearMiss: true } },
  });
  fs.writeFileSync(path.join(dir, 'witness.mjs'), RECORDING_WITNESS);
  fs.writeFileSync(path.join(dir, 'tool.mjs'), TOOL_SCRIPT);
  fs.writeFileSync(path.join(dir, 'mode.txt'), '0');
  const host = await open(dir);
  try {
    const gate = new McpGateway(host);
    const recorded = (): { step: string; input: Record<string, unknown> & { ops: Record<string, unknown>[] } }[] =>
      fs.readFileSync(path.join(dir, 'witness.jsonl'), 'utf8').split('\n').filter((line) => line !== '').map((line) => JSON.parse(line));

    // File mode: the agent declares the hash of a file as `value`.
    const first = await gate.leaseAcquire('a', { scopeId: 'orders' });
    const declared = await gate.proposeBatch('a', { attemptId: first.attemptId, toolId: 'edit', ops: [{ objectId: 'orders/a.txt', field: 'sha256', value: 'abc123' }] });
    assert.equal(declared.decision, 'ALLOW', JSON.stringify(declared));
    assert.deepEqual(recorded().map((entry) => entry.step), ['witness', 'probe']);
    for (const { step, input } of recorded()) {
      // The document that README describes: these fields, no others.
      assert.deepEqual(Object.keys(input).sort(), ['attemptId', 'binding', 'budgetCpuMs', 'classId', 'ops', 'requireNearMiss', 'scopeId', 'stage', 'toolId', 'verifyId'], step);
      assert.deepEqual([input.attemptId, input.scopeId, input.classId, input.toolId, input.stage], [first.attemptId, 'orders', 'order', 'edit', 'L0'], step);
      const op = input.ops[0] as Record<string, unknown>;
      assert.deepEqual(Object.keys(op).sort(), ['afterValue', 'beforeValue', 'classId', 'expectedBeforeRev', 'field', 'objectId', 'opIndex', 'reversibility', 'value'], step);
      // A witness written from the tool schema reads `value`. It must find what the agent sent there.
      assert.equal(op.value, 'abc123', step);
      assert.equal(op.afterValue, 'abc123', step);
      assert.deepEqual([op.objectId, op.field, op.beforeValue, op.expectedBeforeRev, op.reversibility], ['orders/a.txt', 'sha256', null, 0, 'REVERSIBLE'], step);
    }
    assert.equal((await gate.finalizeBatch('a', { attemptId: first.attemptId })).reason, 'BATCH_FINALIZED');

    // Effect mode: the agent sends `effect: { key, payload }`, and the witness checks what will be delivered.
    fs.rmSync(path.join(dir, 'witness.jsonl'));
    const second = await gate.leaseAcquire('a', { scopeId: 'orders' });
    const proposed = await gate.proposeBatch('a', { attemptId: second.attemptId, toolId: 'pay', ops: [{ objectId: 'orders/o1', field: 'qty', value: { n: 2 }, effect: { key: 'pay-7', payload: { amount: 7 }, inversePayload: { refund: 7 } } }] });
    assert.equal(proposed.decision, 'ALLOW', JSON.stringify(proposed));
    for (const { step, input } of recorded()) {
      const op = input.ops[0] as Record<string, unknown>;
      assert.deepEqual(op.value, { n: 2 }, step);
      assert.deepEqual(op.afterValue, { n: 2 }, step);
      assert.deepEqual(op.effect, { key: 'pay-7', payload: { amount: 7 }, inversePayload: { refund: 7 } }, step);
      assert.deepEqual(op.externalEffect, { effectKey: 'pay-7', recipientId: 'pay', supportsCas: false, actionPayload: { amount: 7 }, inversePayload: { refund: 7 } }, step);
    }
    // The kernel still gets its own form only: the added names are for the command, not for the log.
    const attempt = host.runtime.getState().activeAttempts.find((a) => a.attemptId === second.attemptId);
    assert.deepEqual(Object.keys(attempt?.ops[0] ?? {}).sort(), ['afterValue', 'beforeValue', 'classId', 'expectedBeforeRev', 'externalEffect', 'field', 'objectId', 'opIndex', 'reversibility']);
  } finally {
    host.close();
    remove(dir);
  }
});
