import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { normalizeObjectPath, scopeOfPath } from '../adapters/file-watcher.ts';
import { ManifestError, loadManifest } from '../adapters/manifest.ts';
import type { ManifestScope } from '../adapters/manifest.ts';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';
import { main } from '../cli/main.ts';
import { computeStateHash } from '../kernel/index.ts';
import type { KernelState } from '../kernel/index.ts';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, serveHttp } from '../mcp/server.ts';

// What a host keeps outside the project goes to a directory of this test run, not to the home of the developer.
process.env.CERTAL_HOME ??= fs.mkdtempSync(path.join(os.tmpdir(), 'certal-test-home-'));

const node = process.execPath;
const repoRoot = path.resolve(import.meta.dirname, '..', '..');

function project(manifest: Record<string, unknown>): { readonly dir: string; readonly home: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-adv-'));
  const home = path.join(dir, 'home');
  const { key } = ensureOperatorKey(path.join(home, 'operator.key'));
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({
    version: 1,
    profile: 'custom',
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
    ...manifest,
    operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } },
  }));
  return { dir, home };
}

const open = (dir: string): Promise<CertalHost> => CertalHost.open({ cwd: dir, serveOperator: false, watch: false });
const op = (objectId: string): { objectId: string; field: string; value: string } => ({ objectId, field: 'sha256', value: 'h' });
const scope = (id: string, ...paths: string[]): ManifestScope => ({ id, classId: 'file', paths });
const PIN = { id: 'human-only', kind: 'H', scopeId: 'secrets', classId: '*', rule: 'changed by a human' };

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

test('scopes: no overlap lets a lease on another scope finalize a pinned object', async () => {
  const p = project({
    scopes: [
      { id: 'typescript', classId: 'file', paths: ['**/*.ts'] },
      { id: 'src', classId: 'file', paths: ['src/**'] },
      { id: 'secrets', classId: 'secret', paths: ['src/secrets/**'] },
    ],
    pins: [PIN],
  });
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    for (const [agent, scopeId] of [['a', 'typescript'], ['b', 'src']] as const) {
      const lease = await gate.leaseAcquire(agent, { scopeId });
      assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
      const res = await gate.proposeBatch(agent, { attemptId: lease.attemptId, toolId: 'edit', ops: [op('src/secrets/api.ts')] });
      assert.equal(res.decision, 'REJECT', `${scopeId}: ${JSON.stringify(res)}`);
      assert.match(res.reason, /^OBJECT_(OUT_OF_SCOPE|SCOPE_AMBIGUOUS)$/);
      await gate.leaseRelease(agent, { attemptId: lease.attemptId });
    }
    assert.equal(host.runtime.getState().batches.length, 0);
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }

  // A pattern without a wildcard names a file or a directory with everything below it.
  const bare = [scope('access', 'policies'), scope('rest', '**')];
  assert.equal(scopeOfPath(bare, 'policies/x.sql')?.id, 'access');
  assert.equal(scopeOfPath(bare, 'policies')?.id, 'access');
  assert.equal(scopeOfPath(bare, 'policies2/x.sql')?.id, 'rest');

  // Syntax that the matcher does not have would match nothing, so a pin behind it would protect nothing.
  for (const pattern of ['policies/{a,b}.sql', 'policies/[ab].sql', 'policies/', 'src\\\\**', '/abs/**', '../up/**', 'a//b']) {
    const bad = project({ scopes: [{ id: 'access', classId: 'rls', paths: [pattern] }] });
    try {
      assert.throws(() => loadManifest(bad.dir), (err: unknown) => err instanceof ManifestError && /scope "access".*pattern/.test(err.problems.join('\n')), pattern);
    } finally {
      fs.rmSync(bad.dir, { recursive: true, force: true });
    }
  }
});

test('scopes: a scope without paths takes plain ids only', async () => {
  const p = project({
    scopes: [
      { id: 'secrets', classId: 'secret', paths: ['policies/**'] },
      { id: 'orders', classId: 'order', paths: [] },
    ],
    pins: [PIN],
  });
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'orders' });
    assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
    for (const objectId of ['POLICIES/x.sql', 'policies', 'Policies', '.git/hooks/pre-commit', 'a/b', 'a\\b']) {
      const res = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op(objectId)] });
      assert.deepEqual([res.decision, res.reason], ['REJECT', 'OBJECT_OUT_OF_SCOPE'], objectId);
    }
    assert.equal((await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('order-42')] })).decision, 'ALLOW');
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('object ids: control and direction characters are refused, and one text has one spelling', () => {
  const at = (code: number): string => `a${String.fromCharCode(code)}b`;
  // NUL, line feed, tab, DEL, a C1 control, the direction marks and the direction overrides and isolates.
  for (const code of [0x00, 0x0a, 0x09, 0x7f, 0x85, 0x200e, 0x200f, 0x202a, 0x202e, 0x2066, 0x2069]) {
    assert.equal(normalizeObjectPath(at(code)), null, `U+${code.toString(16)}`);
  }
  assert.equal(normalizeObjectPath('x'.repeat(1025)), null);
  assert.equal(normalizeObjectPath('x'.repeat(1024)), 'x'.repeat(1024));
  // The same letter written as one code point and as a letter with a combining mark is one id.
  const composed = `caf${String.fromCharCode(0xe9)}.txt`;
  const decomposed = `cafe${String.fromCharCode(0x301)}.txt`;
  assert.notEqual(composed, decomposed);
  assert.equal(normalizeObjectPath(decomposed), composed);
  assert.equal(normalizeObjectPath(composed), composed);
});

test('scopes: a hostile object id cannot stall the matcher', () => {
  const watcher = pathToFileURL(path.join(repoRoot, 'core', 'adapters', 'file-watcher.ts')).href;
  // The match runs in a child process with a time limit, so a slow matcher fails this test instead of hanging it.
  const script = `import { scopeOfPath } from ${JSON.stringify(watcher)};
const scopes = [{ id: 'backups', classId: 'file', paths: ['**/*.*.*.*.bak', 'a/**/b/**/c/**/*.x?z'] }];
const ids = ['a' + '.'.repeat(1000) + 'x', 'a/'.repeat(300) + 'b', ('a' + '.'.repeat(30) + '/').repeat(30) + 'x'];
const started = performance.now();
for (const id of ids) scopeOfPath(scopes, id);
console.log(Math.round(performance.now() - started));`;
  const run = spawnSync(node, ['--input-type=module', '-e', script], { encoding: 'utf8', timeout: 10_000 });
  assert.equal(run.status, 0, `the matcher did not end in 10 s (signal ${run.signal}) ${run.stderr}`);
  assert.ok(Number(run.stdout.trim()) < 200, `matching took ${run.stdout.trim()} ms`);
});

test('file mode: a symbolic link or a hard link cannot carry a write into another scope', async () => {
  const p = project({
    scopes: [
      { id: 'secrets', classId: 'secret', paths: ['policies/**'] },
      { id: 'src', classId: 'file', paths: ['src/**'] },
    ],
    pins: [PIN],
  });
  fs.mkdirSync(path.join(p.dir, 'policies'));
  fs.mkdirSync(path.join(p.dir, 'src'));
  fs.writeFileSync(path.join(p.dir, 'policies', 'x.sql'), 'policy');
  fs.writeFileSync(path.join(p.dir, 'src', 'plain.ts'), 'plain');
  // A directory link into the pinned scope, a link out of the project, and a second name of a pinned file.
  fs.symlinkSync(path.join(p.dir, 'policies'), path.join(p.dir, 'src', 'link'), 'junction');
  fs.symlinkSync(os.tmpdir(), path.join(p.dir, 'src', 'out'), 'junction');
  fs.linkSync(path.join(p.dir, 'policies', 'x.sql'), path.join(p.dir, 'src', 'hard.sql'));
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'src' });
    assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
    for (const [objectId, reason] of [['src/link/x.sql', 'OBJECT_OUT_OF_SCOPE'], ['src/link/new.sql', 'OBJECT_OUT_OF_SCOPE'], ['src/out/x.txt', 'OBJECT_OUT_OF_SCOPE'], ['src/hard.sql', 'OBJECT_HARD_LINKED']] as const) {
      const res = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op(objectId)] });
      assert.deepEqual([res.decision, res.reason, res.nextLegalAction], ['REJECT', reason, 'stop'], objectId);
    }
    // A link that appears between the proposal and the finalize is caught at the finalize.
    const proposed = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('src/plain.ts'), op('src/late.sql')] });
    assert.equal(proposed.decision, 'ALLOW', JSON.stringify(proposed));
    fs.linkSync(path.join(p.dir, 'policies', 'x.sql'), path.join(p.dir, 'src', 'late.sql'));
    const finalized = await gate.finalizeBatch('a', { attemptId: lease.attemptId });
    assert.deepEqual([finalized.decision, finalized.reason], ['REJECT', 'OBJECT_HARD_LINKED']);
    assert.equal(host.runtime.getState().batches.length, 0);
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('certal verify: a changed log entry and a forged checkpoint are found', async () => {
  const p = project({ scopes: [{ id: 'src', classId: 'file', paths: ['src/**'] }] });
  const previousHome = process.env.CERTAL_HOME;
  process.env.CERTAL_HOME = p.home;
  const dbPath = path.join(p.dir, '.certal', 'certal.db');
  try {
    const host = await open(p.dir);
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'src' });
    assert.equal((await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('src/a.ts')] })).decision, 'ALLOW');
    assert.equal((await gate.finalizeBatch('a', { attemptId: lease.attemptId })).reason, 'BATCH_FINALIZED');
    assert.equal((await host.operatorCommand('halt', { scopeId: 'src', reason: 'test' })).ok, true);
    host.close();
    assert.equal((await cli(['verify', '--offline', dbPath])).code, 0);

    // 1. One field of a stored entry is changed. The entry hash inside it is left as it was.
    const edited = path.join(p.dir, 'edited.db');
    fs.copyFileSync(dbPath, edited);
    let db = new DatabaseSync(edited);
    const row = db.prepare("SELECT server_seq AS seq, entry_json AS json FROM log_entries WHERE entry_json LIKE '%\"applied\":true%' ORDER BY server_seq LIMIT 1").get() as { seq: number; json: string };
    db.prepare('UPDATE log_entries SET entry_json = ? WHERE server_seq = ?').run(row.json.replace('"applied":true', '"applied":false'), row.seq);
    db.close();
    const editedRun = await cli(['verify', '--offline', edited, '--agent']);
    assert.equal(editedRun.code, 1, editedRun.out);
    assert.match(editedRun.out, /REPLAY_ENTRY_MISMATCH/);

    // 2. The checkpoint says the task is active, with a state hash that fits the forged state.
    const forged = path.join(p.dir, 'forged.db');
    fs.copyFileSync(dbPath, forged);
    db = new DatabaseSync(forged);
    const cp = db.prepare('SELECT server_seq AS seq, snapshot_json AS json FROM checkpoints ORDER BY server_seq DESC LIMIT 1').get() as { seq: number; json: string };
    const snapshot = JSON.parse(cp.json) as { state: KernelState; stateHash: string };
    assert.equal(snapshot.state.taskStatus, 'HALTED');
    const state = { ...snapshot.state, taskStatus: 'ACTIVE' } as KernelState;
    const stateHash = computeStateHash(state);
    db.prepare('UPDATE checkpoints SET snapshot_json = ?, state_hash = ? WHERE server_seq = ?').run(JSON.stringify({ ...snapshot, state, stateHash }), stateHash, cp.seq);
    db.close();
    const forgedRun = await cli(['verify', '--offline', forged, '--agent']);
    assert.equal(forgedRun.code, 1, forgedRun.out);
    assert.match(forgedRun.out, /CHECKPOINT_STATE_MISMATCH/);

    // 3. An approval or an operation that the index tables hold and the log does not.
    const extra = path.join(p.dir, 'extra.db');
    fs.copyFileSync(dbPath, extra);
    db = new DatabaseSync(extra);
    db.prepare('DELETE FROM op_index WHERE server_seq = (SELECT MIN(server_seq) FROM op_index)').run();
    db.close();
    const extraRun = await cli(['verify', '--offline', extra, '--agent']);
    assert.equal(extraRun.code, 1, extraRun.out);
    assert.match(extraRun.out, /INDEX_MISMATCH/);
  } finally {
    if (previousHome === undefined) delete process.env.CERTAL_HOME;
    else process.env.CERTAL_HOME = previousHome;
    try { fs.rmSync(p.dir, { recursive: true, force: true }); } catch { /* a failed step may still hold the database file */ }
  }
});

test('mcp over HTTP: only JSON requests are read, and a call without an id changes nothing', async () => {
  const p = project({ scopes: [{ id: 'src', classId: 'file', paths: ['src/**'] }] });
  const host = await open(p.dir);
  const served = await serveHttp(new McpGateway(host), '127.0.0.1', 0, ['agent-a']);
  try {
    const url = `http://127.0.0.1:${served.port}/mcp`;
    const authorization = `Bearer ${served.tokens['agent-a']}`;
    const call = { jsonrpc: '2.0', method: 'tools/call', params: { name: 'certal_lease_acquire', arguments: { scopeId: 'src' } } };
    for (const type of ['text/plain', 'application/x-www-form-urlencoded', '']) {
      const res = await fetch(url, { method: 'POST', headers: { authorization, ...(type ? { 'content-type': type } : {}) }, body: JSON.stringify({ ...call, id: 1 }) });
      assert.equal(res.status, 415, type);
    }
    assert.equal(host.runtime.getState().leases.length, 0);

    // A notification has no id, so the caller could never learn the attempt id. It must not take a lease.
    const silent = await fetch(url, { method: 'POST', headers: { authorization, 'content-type': 'application/json' }, body: JSON.stringify(call) });
    assert.equal(silent.status, 202);
    assert.equal(host.runtime.getState().leases.length, 0);

    const ok = await fetch(url, { method: 'POST', headers: { authorization, 'content-type': 'application/json; charset=utf-8' }, body: JSON.stringify({ ...call, id: 2 }) });
    assert.equal(ok.status, 200);
    assert.equal(host.runtime.getState().leases.length, 1);
  } finally {
    served.server.close();
    served.server.closeAllConnections();
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});
