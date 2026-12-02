import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { CommandTransport, createCommandPreflight } from '../adapters/commands.ts';
import { ManifestError, loadManifest } from '../adapters/manifest.ts';
import { ensureOperatorKey, signApprovalToken } from '../adapters/operator-auth.ts';
import { main } from '../cli/main.ts';
import { computeStateHash } from '../kernel/index.ts';
import type { KernelState } from '../kernel/index.ts';
import { CertalHost, pendingApprovalsOf } from '../mcp/host.ts';
import { McpGateway } from '../mcp/server.ts';
import type { OutboxRecord } from '../runtime/index.ts';

const node = process.execPath;
// Everything that a host keeps outside the project goes to a directory of this test run.
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-startup-home-'));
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
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-startup-'));
  write(dir, manifest);
  return dir;
}

function write(dir: string, manifest: Record<string, unknown>, spaces = 0): void {
  const full = { ...BASE, ...manifest, operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } } };
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(full, null, spaces));
}

const open = (dir: string): Promise<CertalHost> => CertalHost.open({ cwd: dir, serveOperator: false, watch: false });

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

test('host start: a manifest that changed since the last start is refused until the operator accepts it', async () => {
  const dir = project();
  try {
    (await open(dir)).close();
    // The same manifest starts again, also when only its layout changed.
    (await open(dir)).close();
    write(dir, {}, 2);
    (await open(dir)).close();

    // A new deliver command, a new witness, a webhook, a removed scope and a new pin: every one stops the start.
    const changes: readonly (readonly [string, Record<string, unknown>])[] = [
      ['tools', { tools: { pay: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: [node, 'other.mjs'] } } }],
      ['witness', { witness: { L0: { command: [node, 'check.mjs'], budgetCpuMs: 1000, requireNearMiss: false } } }],
      ['approvals', { approvals: { channel: 'webhook', url: 'https://example.invalid/hook' } }],
      ['scopes', { scopes: [{ id: 'orders', classId: 'order', paths: ['orders/**', 'other/**'] }] }],
      ['pins', { pins: [{ id: 'p', kind: 'H', scopeId: 'orders', classId: '*', rule: 'r' }] }],
    ];
    for (const [section, change] of changes) {
      write(dir, change);
      await assert.rejects(open(dir), (err: Error) => {
        assert.match(err.message, /manifest changed/i, section);
        assert.match(err.message, new RegExp(`\\b${section}\\b`), err.message);
        assert.match(err.message, /certal accept-manifest/);
        return true;
      });
      assert.ok(!fs.existsSync(path.join(dir, '.certal', 'runtime.json')), 'a refused start leaves no owner file');
    }

    // The operator reads the change and accepts it. The record of what was accepted is not in the project.
    write(dir, changes[0]?.[1] ?? {});
    const accepted = await cli(['accept-manifest', '--cwd', dir]);
    assert.equal(accepted.code, 0, accepted.out);
    assert.match(accepted.out, /tools/);
    (await open(dir)).close();
    const inProject = fs.readdirSync(path.join(dir, '.certal')).filter((name) => /manifest/i.test(name));
    assert.deepEqual(inProject, []);

    // The command that runs is the accepted one, and going back to the old manifest is a change again.
    write(dir, {});
    await assert.rejects(open(dir), /manifest changed/i);

    // A read of the state needs no acceptance.
    assert.equal((await cli(['status', '--cwd', dir, '--agent'])).code, 0);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('commands: the text that a command prints is not stored', async () => {
  const dir = project();
  const secret = 'exchange refused: invalid key AK9f8e7d6c5b4a39281706f5e4d3c2b1a0 for client anna@example.com';
  try {
    fs.writeFileSync(path.join(dir, 'deliver.mjs'), `console.error(${JSON.stringify(secret)}); process.exit(2);`);
    fs.writeFileSync(path.join(dir, 'coded.mjs'), `console.error('INSUFFICIENT_FUNDS ${secret}'); process.exit(2);`);
    const record = { effectId: 'e1', effectKind: 'EXTERNAL', batchId: 'b', scopeId: 'orders', classId: 'order', recipientId: 'pay', payloadJson: '{}' } as unknown as OutboxRecord;
    const tools = {
      pay: { reversibility: 'REVERSIBLE' as const, supportsCas: false, deliverCommand: [node, 'deliver.mjs'], preflightCommand: [node, 'deliver.mjs'] },
      coded: { reversibility: 'REVERSIBLE' as const, supportsCas: false, deliverCommand: [node, 'coded.mjs'], preflightCommand: [node, 'coded.mjs'] },
    };
    const transport = new CommandTransport(tools, dir);
    assert.deepEqual(await transport.deliver(record), { status: 'REFUSED', reason: 'REFUSED_BY_COMMAND' });
    // A command may name its reason with one word in capitals at the start of stderr. Nothing after it is kept.
    assert.deepEqual(await transport.deliver({ ...record, recipientId: 'coded' }), { status: 'REFUSED', reason: 'INSUFFICIENT_FUNDS' });
    const preflight = createCommandPreflight(tools, dir);
    assert.deepEqual(await preflight(record, {} as KernelState, 0), { ok: false, reason: 'PREFLIGHT_EXIT_2' });
    assert.deepEqual(await preflight({ ...record, recipientId: 'coded' }, {} as KernelState, 0), { ok: false, reason: 'INSUFFICIENT_FUNDS' });

    // End to end: after a refused delivery no table of the database holds the text.
    const host = await open(dir);
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'orders' });
    const proposed = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'pay', ops: [{ objectId: 'orders/o1', field: 'qty', value: 1, effect: { key: 'k1', payload: { amount: 1 } } }] });
    assert.equal(proposed.decision, 'ALLOW', JSON.stringify(proposed));
    assert.equal((await gate.finalizeBatch('a', { attemptId: lease.attemptId })).reason, 'BATCH_FINALIZED');
    for (let i = 0; i < 60 && host.runtime.getState().effects.every((e) => e.status === 'INTENT' || e.status === 'IN_FLIGHT'); i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
    assert.notEqual(host.runtime.getState().effects[0]?.status, 'APPLIED');
    host.close();
    const db = new DatabaseSync(path.join(dir, '.certal', 'certal.db'));
    try {
      const tables = (db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all() as { name: string }[]).map((row) => row.name);
      for (const table of tables) {
        const text = JSON.stringify(db.prepare(`SELECT * FROM ${table}`).all(), (_k, v) => (v instanceof Uint8Array ? Buffer.from(v).toString('utf8') : v));
        assert.doesNotMatch(text, /AK9f8e7d|anna@example\.com|invalid key/, `table ${table}`);
      }
    } finally {
      db.close();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('manifest: an approval webhook goes over https, or over http to this machine only', () => {
  const problems = (url: string): string => {
    const dir = project({ approvals: { channel: 'webhook', url } });
    try {
      loadManifest(dir);
      return '';
    } catch (err) {
      assert.ok(err instanceof ManifestError);
      return err.problems.join('\n');
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  };
  for (const url of ['https://hooks.example.com/certal', 'http://127.0.0.1:8080/hook', 'http://localhost:8080/hook', 'http://[::1]:8080/hook']) {
    assert.equal(problems(url), '', url);
  }
  for (const url of ['http://hooks.example.com/certal', 'http://192.168.1.10/hook', 'http://localhost.example.com/hook', 'ftp://example.com/x', 'file:///etc/passwd', 'not a url', 'https://user:pass@example.com/hook']) {
    assert.match(problems(url), /approvals\.url/, url);
  }
});

test('certal init: the state directory is kept out of version control', async () => {
  const fresh = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-init-'));
  const existing = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-init-'));
  try {
    assert.equal((await cli(['init', '--preset', 'sdk', '--cwd', fresh])).code, 0);
    assert.match(fs.readFileSync(path.join(fresh, '.gitignore'), 'utf8'), /^\.certal\/$/m);

    fs.writeFileSync(path.join(existing, '.gitignore'), 'node_modules/\ndist/');
    assert.equal((await cli(['init', '--preset', 'sdk', '--cwd', existing])).code, 0);
    assert.equal(fs.readFileSync(path.join(existing, '.gitignore'), 'utf8'), 'node_modules/\ndist/\n.certal/\n');
    // A second run does not add the line again.
    assert.equal((await cli(['init', '--preset', 'sdk', '--force', '--cwd', existing])).code, 0);
    assert.equal(fs.readFileSync(path.join(existing, '.gitignore'), 'utf8').match(/\.certal\//g)?.length, 1);
  } finally {
    fs.rmSync(fresh, { recursive: true, force: true });
    fs.rmSync(existing, { recursive: true, force: true });
  }
});

test('certal verify: a repeated request, which leaves no log entry, does not fail the audit of a checkpoint', async () => {
  const dir = project({ tools: { pay: { reversibility: 'IRREVERSIBLE', supportsCas: false } } });
  const dbPath = path.join(dir, '.certal', 'certal.db');
  try {
    const host = await open(dir);
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'orders' });
    await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'pay', ops: [{ objectId: 'orders/o1', field: 'qty', value: 1 }] });
    assert.equal((await gate.finalizeBatch('a', { attemptId: lease.attemptId })).decision, 'PAUSE');
    const pending = pendingApprovalsOf(host.runtime.getState()).find((p) => p.attemptId === lease.attemptId);
    assert.ok(pending);
    const token = signApprovalToken(key, { approvalId: 'ap-1', humanId: 'operator', attemptId: lease.attemptId as string, binding: pending.binding, expiresAtMs: Date.now() + 60_000 });
    assert.equal((await host.operatorCommand('grant', { token })).reason, 'APPROVAL_GRANTED');
    assert.equal((await gate.finalizeBatch('a', { attemptId: lease.attemptId })).reason, 'BATCH_FINALIZED');
    // The operator sends the same grant again. The kernel answers from its record and writes no entry.
    const entries = host.runtime.getState().serverSeq;
    assert.equal((await host.operatorCommand('grant', { token })).reason, 'APPROVAL_GRANTED');
    assert.equal(host.runtime.getState().serverSeq, entries);
    assert.equal(host.runtime.getState().metrics.idempotentReplays, 1);
    host.close();

    const audit = await cli(['verify', '--offline', dbPath, '--agent']);
    assert.equal(audit.code, 0, audit.out);
    assert.match(audit.out, /LOG_VERIFIED/);

    // A checkpoint that differs in anything else is still found.
    const db = new DatabaseSync(dbPath);
    const cp = db.prepare('SELECT server_seq AS seq, snapshot_json AS json FROM checkpoints ORDER BY server_seq DESC LIMIT 1').get() as { seq: number; json: string };
    const snapshot = JSON.parse(cp.json) as { state: KernelState; stateHash: string };
    const state = { ...snapshot.state, scopeEpochs: { ...snapshot.state.scopeEpochs, orders: 99 } } as KernelState;
    const stateHash = computeStateHash(state);
    db.prepare('UPDATE checkpoints SET snapshot_json = ?, state_hash = ? WHERE server_seq = ?').run(JSON.stringify({ ...snapshot, state, stateHash }), stateHash, cp.seq);
    db.close();
    const forged = await cli(['verify', '--offline', dbPath, '--agent']);
    assert.equal(forged.code, 1, forged.out);
    assert.match(forged.out, /CHECKPOINT_STATE_MISMATCH/);
  } finally {
    try { fs.rmSync(dir, { recursive: true, force: true }); } catch { /* a failed step may still hold the database file */ }
  }
});
