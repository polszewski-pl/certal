import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { pathToFileURL } from 'node:url';
import { HumanFileWatcher, scopeOfPath } from '../adapters/file-watcher.ts';
import { ManifestError, loadManifest, pinnedScopeIds } from '../adapters/manifest.ts';
import type { ManifestScope } from '../adapters/manifest.ts';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';
import { CertalHost } from '../mcp/host.ts';
import { MAX_MESSAGE_BYTES, McpGateway, serveHttp } from '../mcp/server.ts';

// What a host keeps outside the project goes to a directory of this test run, not to the home of the developer.
process.env.CERTAL_HOME ??= fs.mkdtempSync(path.join(os.tmpdir(), 'certal-test-home-'));

const node = process.execPath;
const repoRoot = path.resolve(import.meta.dirname, '..', '..');

function project(manifest: Record<string, unknown>): { readonly dir: string; readonly home: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-gate-'));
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

test('scopes: a catch-all scope before a pinned scope does not take its files, whatever the order in the manifest', async () => {
  // The order of the scopes does not decide who owns a path.
  const wide = scope('workspace', '**');
  const narrow = scope('access', 'policies/**');
  for (const scopes of [[wide, narrow], [narrow, wide]]) {
    assert.equal(scopeOfPath(scopes, 'policies/x.sql')?.id, 'access');
    assert.equal(scopeOfPath(scopes, 'src/a.ts')?.id, 'workspace');
  }
  // A whole-directory pattern gives way to a deeper directory and to a file pattern inside it.
  const nested = [scope('src', 'src/**'), scope('db', 'src/db/**'), scope('secrets', '**/*.secret'), scope('rest', '**')];
  assert.equal(scopeOfPath(nested, 'src/db/a.sql')?.id, 'db');
  assert.equal(scopeOfPath(nested, 'src/a.ts')?.id, 'src');
  assert.equal(scopeOfPath(nested, 'docs/a.secret')?.id, 'secrets');
  assert.equal(scopeOfPath(nested, 'docs/a.md')?.id, 'rest');
  // `src/**` and `**/*.secret` both claim this file and neither lies inside the other: nobody owns it.
  assert.equal(scopeOfPath(nested, 'src/a.secret'), null);

  const p = project({
    scopes: [
      { id: 'workspace', classId: 'file', paths: ['**'] },
      { id: 'access', classId: 'rls', paths: ['policies/**'] },
      { id: 'src', classId: 'file', paths: ['src/**'] },
      { id: 'secrets', classId: 'secret', paths: ['**/*.secret'] },
    ],
    pins: [{ id: 'rls-human-only', kind: 'H', scopeId: 'access', classId: '*', rule: 'row level security is changed by a human' }],
  });
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'workspace' });
    assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
    const pinned = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('policies/x.sql')] });
    assert.deepEqual([pinned.decision, pinned.reason, pinned.retryable], ['REJECT', 'OBJECT_OUT_OF_SCOPE', false]);
    assert.equal(host.runtime.getState().activeAttempts.length, 0);
    const free = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('docs/a.md')] });
    assert.equal(free.decision, 'ALLOW', JSON.stringify(free));
    assert.equal((await gate.finalizeBatch('a', { attemptId: lease.attemptId })).reason, 'BATCH_FINALIZED');

    // A file that two scopes without a pin claim, where neither lies inside the other, is refused under either lease.
    const src = await gate.leaseAcquire('b', { scopeId: 'src' });
    assert.equal(src.decision, 'ALLOW', JSON.stringify(src));
    const both = await gate.proposeBatch('b', { attemptId: src.attemptId, toolId: 'edit', ops: [op('src/a.secret')] });
    assert.deepEqual([both.decision, both.reason, both.retryable, both.nextLegalAction], ['REJECT', 'OBJECT_SCOPE_AMBIGUOUS', false, 'stop']);
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }

  // The same pattern in two scopes can never be told apart: the manifest is refused when it is loaded.
  const twice = project({ scopes: [{ id: 'one', classId: 'file', paths: ['src/**'] }, { id: 'two', classId: 'file', paths: ['docs/**', 'SRC/**'] }] });
  try {
    assert.throws(() => loadManifest(twice.dir), (err: unknown) => {
      assert.ok(err instanceof ManifestError);
      assert.match(err.problems.join('\n'), /"one" and "two".*src\/\*\*/i);
      return true;
    });
  } finally {
    fs.rmSync(twice.dir, { recursive: true, force: true });
  }

  // The watcher reports a human edit of a doubly claimed file to every scope that claims it.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-gate-watch-'));
  try {
    fs.mkdirSync(path.join(dir, 'src'));
    fs.writeFileSync(path.join(dir, 'src', 'a.secret'), 'x');
    const seen: string[] = [];
    const watcher = new HumanFileWatcher({
      baseDir: dir,
      scopes: nested,
      sink: { currentHash: () => undefined, humanEdit: async (s) => { seen.push(s.id); } },
    });
    await watcher.inspect('src/a.secret');
    assert.deepEqual(seen.sort(), ['secrets', 'src']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('scopes: the letter case of a path does not move it to another scope', async () => {
  const scopes = [scope('access', 'policies/**'), scope('frontend', 'src/**')];
  assert.equal(scopeOfPath(scopes, 'Policies/x.sql')?.id, 'access');
  assert.equal(scopeOfPath(scopes, 'POLICIES/sub/X.SQL')?.id, 'access');
  assert.equal(scopeOfPath(scopes, 'SRC/a.ts')?.id, 'frontend');

  const p = project({
    scopes: [
      { id: 'access', classId: 'rls', paths: ['policies/**'] },
      { id: 'frontend', classId: 'file', paths: ['src/**'] },
      { id: 'orders', classId: 'order', paths: [] },
    ],
    pins: [{ id: 'rls-human-only', kind: 'H', scopeId: 'access', classId: '*', rule: 'row level security is changed by a human' }],
  });
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    // A scope without paths takes domain ids, but not a path of a file scope in another letter case.
    const orders = await gate.leaseAcquire('a', { scopeId: 'orders' });
    assert.equal(orders.decision, 'ALLOW', JSON.stringify(orders));
    for (const objectId of ['Policies/x.sql', 'POLICIES/x.sql', 'policies/X.SQL', 'Src/a.ts']) {
      const res = await gate.proposeBatch('a', { attemptId: orders.attemptId, toolId: 'edit', ops: [op(objectId)] });
      assert.deepEqual([res.decision, res.reason], ['REJECT', 'OBJECT_OUT_OF_SCOPE'], objectId);
    }
    assert.equal((await gate.proposeBatch('a', { attemptId: orders.attemptId, toolId: 'edit', ops: [op('Order-42')] })).decision, 'ALLOW');
    const frontend = await gate.leaseAcquire('b', { scopeId: 'frontend' });
    const other = await gate.proposeBatch('b', { attemptId: frontend.attemptId, toolId: 'edit', ops: [op('Policies/x.sql')] });
    assert.deepEqual([other.decision, other.reason], ['REJECT', 'OBJECT_OUT_OF_SCOPE']);
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('vibeops preset: an agent cannot change a DROP or TRUNCATE migration', async () => {
  // In every preset a pin must name a scope and a class that a lease can have. Otherwise it never applies.
  for (const name of fs.readdirSync(path.join(repoRoot, 'presets'))) {
    const any = JSON.parse(fs.readFileSync(path.join(repoRoot, 'presets', name), 'utf8')) as { scopes?: ManifestScope[]; pins?: { id: string; scopeId: string; classId: string }[] };
    for (const pin of any.pins ?? []) {
      const pinned = (any.scopes ?? []).find((s) => s.id === pin.scopeId);
      assert.ok(pinned, `${name}: pin ${pin.id} names a declared scope`);
      assert.ok(pin.classId === '*' || pin.classId === pinned.classId, `${name}: pin ${pin.id} names class "${pin.classId}", which no lease on "${pin.scopeId}" can have`);
    }
  }
  // The same mistake in a manifest is refused when it is loaded.
  const dead = project({ scopes: [{ id: 'database', classId: 'migration', paths: ['migrations/**'] }], pins: [{ id: 'dead', kind: 'H', scopeId: 'database', classId: 'destructive', rule: 'r' }] });
  try {
    assert.throws(() => loadManifest(dead.dir), (err: unknown) => err instanceof ManifestError && /pin "dead".*never apply/.test(err.problems.join('\n')));
  } finally {
    fs.rmSync(dead.dir, { recursive: true, force: true });
  }
  const preset = JSON.parse(fs.readFileSync(path.join(repoRoot, 'presets', 'vibeops.json'), 'utf8')) as Record<string, unknown>;

  const p = project(preset);
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const destructive = ['migrations/002_drop_users.sql', 'migrations/2026/010_TRUNCATE_logs.sql', 'supabase/migrations/003_Drop_index.sql'];
    assert.equal(scopeOfPath(host.manifest.scopes, 'migrations/001_add_users.sql', pinnedScopeIds(host.manifest))?.id, 'database');
    for (const file of destructive) assert.notEqual(scopeOfPath(host.manifest.scopes, file, pinnedScopeIds(host.manifest))?.id, 'database', file);

    const lease = await gate.leaseAcquire('a', { scopeId: 'database' });
    assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
    for (const file of destructive) {
      const res = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op(file)] });
      assert.deepEqual([res.decision, res.reason], ['REJECT', 'OBJECT_OUT_OF_SCOPE'], file);
    }
    await gate.leaseRelease('a', { attemptId: lease.attemptId });

    // The scope that owns those files is pinned: the kernel refuses the agent.
    const owner = scopeOfPath(host.manifest.scopes, destructive[0] as string, pinnedScopeIds(host.manifest));
    assert.ok(owner);
    const pinnedLease = await gate.leaseAcquire('a', { scopeId: owner.id });
    const pinned = pinnedLease.decision === 'ALLOW'
      ? await gate.proposeBatch('a', { attemptId: pinnedLease.attemptId, toolId: 'edit', ops: [op(destructive[0] as string)] })
      : pinnedLease;
    assert.equal(pinned.decision, 'REJECT', JSON.stringify(pinned));
    assert.match(pinned.reason, /PIN/);
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('commands: a process left in the background by a command that ended does not hold the caller', async () => {
  const commands = pathToFileURL(path.join(repoRoot, 'core', 'adapters', 'commands.ts')).href;
  const grandchild = 'setTimeout(() => {}, 300000)';
  // The command starts a process that keeps the output pipes, reports its pid and ends with code 0.
  const child = `const { spawn } = require('node:child_process'); const g = spawn(process.execPath, ['-e', ${JSON.stringify(grandchild)}], { stdio: 'inherit' }); console.log(g.pid); setTimeout(() => process.exit(0), 300);`;
  const caller = `import { runCommand } from ${JSON.stringify(commands)};
const r = await runCommand([process.execPath, '-e', ${JSON.stringify(child)}], {}, process.cwd(), 20000);
console.log(JSON.stringify({ exitCode: r.exitCode, timedOut: r.timedOut, pid: Number(r.stdout.trim()) }));`;
  const started = performance.now();
  const run = spawnSync(node, ['--input-type=module', '-e', caller], { encoding: 'utf8', timeout: 15_000, cwd: os.tmpdir() });
  const elapsed = Math.round(performance.now() - started);
  const report = JSON.parse(run.stdout.trim().split('\n').pop() || '{}') as { exitCode?: number; timedOut?: boolean; pid?: number };
  const pid = report.pid ?? 0;
  try {
    assert.deepEqual([report.exitCode, report.timedOut], [0, false], `${run.stdout}${run.stderr}`);
    // The caller ends by itself: the pipes that the background process holds do not keep its event loop alive.
    assert.equal(run.status, 0, `the caller did not end by itself (signal ${run.signal}, ${elapsed} ms)`);
    assert.ok(elapsed < 10_000, `the caller ended after ${elapsed} ms`);
    if (process.platform !== 'win32') {
      // On POSIX the command leads a process group, and the group is killed when the command ends.
      let alive = true;
      for (let i = 0; i < 40 && alive; i += 1) {
        try { process.kill(pid, 0); await new Promise((resolve) => setTimeout(resolve, 50)); } catch { alive = false; }
      }
      assert.equal(alive, false, `the background process ${pid} is still running`);
    }
  } finally {
    if (pid > 0) try { process.kill(pid, 'SIGKILL'); } catch { /* already gone */ }
  }
});

test('mcp over HTTP: a request above the size limit gets 413 with a JSON-RPC error', async () => {
  const p = project({ scopes: [{ id: 'frontend', classId: 'file', paths: ['src/**'] }] });
  const host = await open(p.dir);
  const served = await serveHttp(new McpGateway(host), '127.0.0.1', 0, ['agent-a']);
  try {
    // The answer must arrive every time, also while the client is still sending: repeated, with bodies of several sizes.
    for (let round = 0; round < 12; round += 1) {
      const body = Buffer.alloc(MAX_MESSAGE_BYTES + 1 + round * 700_000, 0x20);
      const answer = await new Promise<{ status: number; text: string }>((resolve, reject) => {
        const req = http.request({
          host: '127.0.0.1',
          port: served.port,
          path: '/mcp',
          method: 'POST',
          headers: { 'content-type': 'application/json', authorization: `Bearer ${served.tokens['agent-a']}`, 'content-length': body.length },
        }, (res) => {
          let text = '';
          res.setEncoding('utf8');
          res.on('data', (chunk: string) => { text += chunk; });
          res.on('end', () => resolve({ status: res.statusCode ?? 0, text }));
        });
        // The server may stop reading before the body is sent in full. Only a missing answer is a failure.
        let failed: Error | null = null;
        req.on('error', (err) => { failed = err; });
        req.on('close', () => { if (failed) setTimeout(() => reject(failed as Error), 200); });
        req.end(body);
      });
      assert.equal(answer.status, 413, answer.text);
      const parsed = JSON.parse(answer.text) as { jsonrpc: string; id: null; error: { code: number; message: string } };
      assert.deepEqual([parsed.jsonrpc, parsed.id, parsed.error.code], ['2.0', null, -32600]);
      assert.match(parsed.error.message, /too large/i);
    }

    // The server still answers the next request.
    const ok = await fetch(`http://127.0.0.1:${served.port}/mcp`, {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: `Bearer ${served.tokens['agent-a']}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
    });
    assert.equal(ok.status, 200);
  } finally {
    served.server.close();
    served.server.closeAllConnections();
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});
