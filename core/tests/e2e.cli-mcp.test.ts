import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import type { ChildProcessWithoutNullStreams } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';
import { test } from 'node:test';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';
import { CertalHost } from '../mcp/host.ts';
import { TOOLS } from '../mcp/server.ts';

const repoRoot = path.resolve(import.meta.dirname, '..', '..');
const CLI = path.join(repoRoot, 'bin', 'certal.mjs');
const sha256 = (text: string): string => createHash('sha256').update(text).digest('hex');

interface Project {
  readonly dir: string;
  readonly home: string;
  readonly env: NodeJS.ProcessEnv;
}

/** A project with two file scopes, a reversible tool, an irreversible tool with a deliver command and one witness stage. */
function makeProject(): Project {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-e2e-'));
  const home = path.join(dir, 'operator-home');
  const { key } = ensureOperatorKey(path.join(home, 'operator.key'));
  fs.writeFileSync(path.join(dir, 'witness.mjs'), "let input = '';\nprocess.stdin.on('data', (c) => (input += c));\nprocess.stdin.on('end', () => process.exit(JSON.parse(input).ops.length > 0 ? 0 : 1));\n");
  fs.writeFileSync(path.join(dir, 'deliver.mjs'), "import fs from 'node:fs';\nlet input = '';\nprocess.stdin.on('data', (c) => (input += c));\nprocess.stdin.on('end', () => { fs.appendFileSync('delivered.log', JSON.stringify(JSON.parse(input).payload) + '\\n'); process.exit(0); });\n");
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({
    version: 1,
    profile: 'custom',
    operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } },
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    scopes: [
      { id: 'scopeA', classId: 'file', paths: ['a/**'] },
      { id: 'scopeB', classId: 'file', paths: ['b/**'] },
      { id: 'scopeLocked', classId: 'locked', paths: ['b/locked/**'] },
    ],
    pins: [{ id: 'b-locked', kind: 'H', scopeId: 'scopeLocked', classId: '*', rule: 'locked objects are changed by a human' }],
    tools: {
      edit: { reversibility: 'REVERSIBLE', supportsCas: false },
      pay: { reversibility: 'IRREVERSIBLE', supportsCas: false, deliverCommand: [process.execPath, 'deliver.mjs'] },
    },
    witness: { L0: { command: [process.execPath, 'witness.mjs'], budgetCpuMs: 20_000, requireNearMiss: false } },
    watch: true,
  }));
  return { dir, home, env: { ...process.env, CERTAL_HOME: home } };
}

function cli(project: Project, args: readonly string[]): { readonly status: number | null; readonly out: Record<string, unknown>; readonly raw: string } {
  const res = spawnSync(process.execPath, [CLI, ...args, '--agent', '--cwd', project.dir], { env: project.env, encoding: 'utf8' });
  const raw = `${res.stdout}${res.stderr}`;
  let out: Record<string, unknown> = {};
  try { out = JSON.parse(res.stdout.trim().split('\n').pop() ?? '{}') as Record<string, unknown>; } catch { /* the caller asserts on raw */ }
  return { status: res.status, out, raw };
}

/** Everything a server has written to stderr so far. One collector per process, attached on first use. */
const stderrOf = new WeakMap<ChildProcessWithoutNullStreams, { text: string }>();

function collectStderr(child: ChildProcessWithoutNullStreams): { text: string } {
  let seen = stderrOf.get(child);
  if (!seen) {
    const fresh = { text: '' };
    child.stderr.on('data', (chunk: Buffer) => { fresh.text += chunk.toString('utf8'); });
    stderrOf.set(child, fresh);
    seen = fresh;
  }
  return seen;
}

/** Waits for a stderr line. It also finds a line that arrived before the call, so two waits in a row cannot miss one. */
function waitForLine(child: ChildProcessWithoutNullStreams, pattern: RegExp, timeoutMs = 20_000): Promise<RegExpExecArray> {
  const seen = collectStderr(child);
  return new Promise((resolve, reject) => {
    const cleanup = (): void => {
      clearTimeout(timer);
      child.stderr.off('data', check);
      child.off('exit', onExit);
    };
    const check = (): void => {
      const match = pattern.exec(seen.text);
      if (match) { cleanup(); resolve(match); }
    };
    const onExit = (code: number | null): void => { cleanup(); reject(new Error(`the server exited with ${String(code)}:\n${seen.text}`)); };
    const timer = setTimeout(() => { cleanup(); reject(new Error(`no line matching ${String(pattern)} in:\n${seen.text}`)); }, timeoutMs);
    child.stderr.on('data', check);
    child.on('exit', onExit);
    check();
  });
}

const exited = (child: ChildProcessWithoutNullStreams): Promise<number | null> =>
  new Promise((resolve) => (child.exitCode !== null ? resolve(child.exitCode) : child.on('exit', resolve)));

type Reply = Record<string, unknown> & { decision?: string; reason?: string; nextLegalAction?: string; attemptId?: string; batchId?: string };

function unwrap(answer: { result?: { content?: { text: string }[] }; error?: unknown }): Reply {
  assert.equal(answer.error, undefined, JSON.stringify(answer.error));
  return JSON.parse(answer.result?.content?.[0]?.text ?? '{}') as Reply;
}

test('certal mcp over HTTP: two agents, a human cut-in, a signed approval, undo and an offline audit', async () => {
  const project = makeProject();
  const server = spawn(process.execPath, [CLI, 'mcp', '--transport', 'http', '--listen', '127.0.0.1:0', '--agents', 'alice,bob,mallory', '--cwd', project.dir], { env: project.env });
  collectStderr(server);
  try {
    const url = (await waitForLine(server, /certal mcp: (http:\/\/\S+)/))[1] as string;
    const tokenDir = (await waitForLine(server, /agent tokens are in (.+) \(alice, bob, mallory\)/))[1] as string;
    // The tokens are kept with the operator key, not in the project: an agent that reads project files must not find them.
    assert.ok(tokenDir.startsWith(project.home), tokenDir);
    assert.ok(!fs.existsSync(path.join(project.dir, '.certal', 'agents')));
    // Every agent has a token of its own. The token decides who the caller is.
    const tokenOf = (agent: string): string => fs.readFileSync(path.join(tokenDir, `${agent}.token`), 'utf8');
    let rpcId = 0;
    const nextRpcId = (): number => {
      rpcId += 1;
      return rpcId;
    };
    const rpc = async (agent: string, method: string, params: unknown, auth = `Bearer ${tokenOf(agent)}`): Promise<Response> =>
      fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', authorization: auth }, body: JSON.stringify({ jsonrpc: '2.0', id: nextRpcId(), method, params }) });
    const call = async (agent: string, name: string, args: unknown): Promise<Reply> =>
      unwrap((await (await rpc(agent, 'tools/call', { name, arguments: args })).json()) as never);

    // No endpoint without the token.
    assert.equal((await rpc('alice', 'tools/list', {}, 'Bearer wrong')).status, 401);
    assert.equal((await fetch(url, { method: 'POST', body: '{}' })).status, 401);
    assert.deepEqual(fs.readdirSync(tokenDir).sort(), ['alice.token', 'bob.token', 'mallory.token']);
    // Mallory cannot borrow a name: the header must match the owner of the token.
    const borrowed = await fetch(url, { method: 'POST', headers: { 'content-type': 'application/json', authorization: `Bearer ${tokenOf('mallory')}`, 'x-certal-agent': 'bob' }, body: '{}' });
    assert.equal(borrowed.status, 403);

    // The agent sees five tools and none of the operator's.
    const listed = ((await (await rpc('alice', 'tools/list', {})).json()) as { result: { tools: { name: string }[] } }).result.tools.map((t) => t.name);
    assert.deepEqual(listed, TOOLS.map((t) => t.name));
    assert.deepEqual(listed, ['certal_lease_acquire', 'certal_lease_release', 'certal_propose_batch', 'certal_finalize_batch', 'certal_status']);
    for (const name of listed) assert.doesNotMatch(name, /approve|grant|reset|undo|halt|resume|pin|policy|key/);
    const init = (await (await rpc('alice', 'initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } })).json()) as { result: { serverInfo: { name: string } } };
    assert.equal(init.result.serverInfo.name, 'certal');

    // Two agents work in parallel in two scopes.
    const [leaseA, leaseB] = await Promise.all([
      call('alice', 'certal_lease_acquire', { scopeId: 'scopeA' }),
      call('bob', 'certal_lease_acquire', { scopeId: 'scopeB' }),
    ]);
    assert.equal(leaseA.decision, 'ALLOW', JSON.stringify(leaseA));
    assert.equal(leaseB.decision, 'ALLOW', JSON.stringify(leaseB));
    assert.equal(leaseA.nextLegalAction, 'certal_propose_batch');
    const agentText = 'written by the agent\n';
    const [propA, propB] = await Promise.all([
      call('alice', 'certal_propose_batch', { attemptId: leaseA.attemptId, toolId: 'edit', ops: [{ objectId: 'a/one.txt', field: 'sha256', value: sha256(agentText) }] }),
      call('bob', 'certal_propose_batch', { attemptId: leaseB.attemptId, toolId: 'edit', ops: [{ objectId: 'b/one.txt', field: 'sha256', value: sha256(agentText) }] }),
    ]);
    assert.equal(propA.decision, 'ALLOW', JSON.stringify(propA));
    assert.equal(propB.decision, 'ALLOW', JSON.stringify(propB));
    assert.equal(propB.nextLegalAction, 'certal_finalize_batch');

    // A second agent cannot take a scope that is leased, and cannot finalize another agent's attempt.
    const taken = await call('mallory', 'certal_lease_acquire', { scopeId: 'scopeA' });
    assert.notEqual(taken.decision, 'ALLOW');
    const stolen = await call('mallory', 'certal_finalize_batch', { attemptId: leaseB.attemptId });
    assert.deepEqual([stolen.decision, stolen.reason, stolen.retryable], ['REJECT', 'NOT_YOUR_ATTEMPT', false]);

    // The human saves a file in scope A while Alice is mid-flight.
    const before = ((await call('alice', 'certal_status', {})) as { scopeEpochs: Record<string, number> }).scopeEpochs;
    const epochA = (before.scopeA ?? 0) + 1;
    fs.mkdirSync(path.join(project.dir, 'a'), { recursive: true });
    fs.writeFileSync(path.join(project.dir, 'a', 'one.txt'), 'written by the human\n');
    let epochs: Record<string, number> = {};
    for (let i = 0; i < 100 && epochs.scopeA !== epochA; i += 1) {
      await new Promise((resolve) => setTimeout(resolve, 50));
      epochs = ((await call('alice', 'certal_status', {})) as { scopeEpochs: Record<string, number> }).scopeEpochs;
    }
    assert.equal(epochs.scopeA, epochA, 'the human edit raises the epoch of scope A by one');
    assert.equal(epochs.scopeB, before.scopeB, 'scope B keeps its epoch');

    // Alice is stale. Bob, in the other scope, is not disturbed.
    const finA = await call('alice', 'certal_finalize_batch', { attemptId: leaseA.attemptId });
    assert.notEqual(finA.decision, 'ALLOW', JSON.stringify(finA));
    assert.equal(finA.scopeEpoch, epochA);
    const finB = await call('bob', 'certal_finalize_batch', { attemptId: leaseB.attemptId });
    assert.deepEqual([finB.decision, finB.reason, finB.nextLegalAction], ['ALLOW', 'BATCH_FINALIZED', 'done'], JSON.stringify(finB));
    assert.ok(finB.batchId);

    // The human edit also pins scope A for a while. Alice is told to wait, not to give up.
    const leaseA2 = await call('alice', 'certal_lease_acquire', { scopeId: 'scopeA' });
    assert.equal(leaseA2.decision, 'ALLOW', JSON.stringify(leaseA2));
    const propA2 = await call('alice', 'certal_propose_batch', { attemptId: leaseA2.attemptId, toolId: 'edit', ops: [{ objectId: 'a/two.txt', field: 'sha256', value: sha256(agentText) }] });
    assert.deepEqual([propA2.decision, propA2.reason, propA2.nextLegalAction, propA2.retryable], ['REJECT', 'PIN_TEMP_BLOCKED', 'wait_for_pin_expiry', true], JSON.stringify(propA2));

    // Bob writes the file he declared. The watcher sees the declared hash and reports no human edit.
    fs.mkdirSync(path.join(project.dir, 'b'), { recursive: true });
    fs.writeFileSync(path.join(project.dir, 'b', 'one.txt'), agentText);
    await new Promise((resolve) => setTimeout(resolve, 400));
    const afterWrite = ((await call('bob', 'certal_status', {})) as { scopeEpochs: Record<string, number> }).scopeEpochs;
    assert.equal(afterWrite.scopeB, before.scopeB, 'a declared agent write is not a human edit');

    // A hard pin from the manifest blocks the agent.
    const leasePin = await call('bob', 'certal_lease_acquire', { scopeId: 'scopeLocked' });
    const pinned = leasePin.decision === 'ALLOW'
      ? await call('bob', 'certal_propose_batch', { attemptId: leasePin.attemptId, toolId: 'edit', ops: [{ objectId: 'b/locked/x.txt', field: 'sha256', value: sha256('x') }] })
      : leasePin;
    assert.notEqual(pinned.decision, 'ALLOW', JSON.stringify(pinned));
    assert.match(String(pinned.reason), /PIN/, 'the refusal comes from the pin');
    if (leasePin.decision === 'ALLOW' && pinned.attemptId) await call('bob', 'certal_lease_release', { attemptId: leasePin.attemptId });

    // An irreversible change waits for the operator. The agent gets PAUSE and the attempt id.
    const leasePay = await call('bob', 'certal_lease_acquire', { scopeId: 'scopeB' });
    assert.equal(leasePay.decision, 'ALLOW', JSON.stringify(leasePay));
    const propPay = await call('bob', 'certal_propose_batch', {
      attemptId: leasePay.attemptId,
      toolId: 'pay',
      ops: [{ objectId: 'b/invoice-7', field: 'status', value: 'paid', effect: { key: 'pay-invoice-7', payload: { invoice: 7, amount: 120 } } }],
    });
    assert.deepEqual([propPay.decision, propPay.nextLegalAction, propPay.retryable], ['PAUSE', 'wait_for_operator_approval', true], JSON.stringify(propPay));
    const early = await call('bob', 'certal_finalize_batch', { attemptId: leasePay.attemptId });
    assert.deepEqual([early.decision, early.attemptId], ['PAUSE', leasePay.attemptId]);
    assert.ok(!fs.existsSync(path.join(project.dir, 'delivered.log')), 'nothing is sent before the approval');

    const status = cli(project, ['status']);
    assert.deepEqual(status.out.pendingApprovals, [leasePay.attemptId], status.raw);

    // An approval signed with a key that the manifest does not know is refused.
    const stranger = { ...project, env: { ...project.env, CERTAL_HOME: path.join(project.dir, 'stranger-home') } };
    ensureOperatorKey(path.join(stranger.env.CERTAL_HOME as string, 'operator.key'));
    const forged = cli(stranger, ['approve', leasePay.attemptId as string]);
    assert.equal(forged.status, 1, forged.raw);
    assert.equal(forged.out.reason, 'BAD_SIGNATURE', forged.raw);
    assert.equal((await call('bob', 'certal_finalize_batch', { attemptId: leasePay.attemptId })).decision, 'PAUSE');

    // The operator signs the approval with the Ed25519 key.
    const approved = cli(project, ['approve', leasePay.attemptId as string, '--ttl', '120s']);
    assert.equal(approved.status, 0, approved.raw);
    assert.deepEqual([approved.out.decision, approved.out.reason, approved.out.nextLegalAction], ['ALLOW', 'APPROVAL_GRANTED', 'certal_finalize_batch'], approved.raw);
    const finPay = await call('bob', 'certal_finalize_batch', { attemptId: leasePay.attemptId });
    assert.deepEqual([finPay.decision, finPay.reason], ['ALLOW', 'BATCH_FINALIZED'], JSON.stringify(finPay));
    assert.equal(fs.readFileSync(path.join(project.dir, 'delivered.log'), 'utf8'), '{"amount":120,"invoice":7}\n');

    // The operator undoes Bob's first batch.
    const undone = cli(project, ['undo', finB.batchId as string, '--policy', 'abort']);
    assert.equal(undone.status, 0, undone.raw);
    assert.equal(undone.out.decision, 'ALLOW', undone.raw);
    assert.deepEqual(undone.out.appliedFields, ['b/one.txt.sha256'], undone.raw);
    assert.deepEqual(undone.out.skippedConflicts, [], undone.raw);

    // Halt stops every agent. Reset brings the task back.
    assert.equal(cli(project, ['halt', 'scopeB', '--reason', 'drill']).status, 0);
    const halted = await call('bob', 'certal_lease_acquire', { scopeId: 'scopeB' });
    assert.deepEqual([halted.decision, halted.nextLegalAction, halted.retryable], ['HALT', 'stop', false], JSON.stringify(halted));
    assert.equal(cli(project, ['reset', 'scopeB', '--reason', 'drill over']).status, 0);
    assert.equal(cli(project, ['status']).out.decision, 'ALLOW');

    const stopped = cli(project, ['stop']);
    assert.equal(stopped.status, 0, stopped.raw);
    assert.equal(await exited(server), 0);
    assert.ok(!fs.existsSync(tokenDir), 'the tokens are removed when the server stops');

    // Offline audit of the database file, with no manifest and no server.
    const dbPath = path.join(project.dir, '.certal', 'certal.db');
    const audit = spawnSync(process.execPath, [CLI, 'verify', '--offline', dbPath, '--agent'], { cwd: os.tmpdir(), encoding: 'utf8' });
    assert.equal(audit.status, 0, audit.stdout + audit.stderr);
    const report = JSON.parse(audit.stdout) as { decision: string; reason: string; entries: number; operatorKeys: string[]; taskStatus: string };
    assert.deepEqual([report.decision, report.reason, report.taskStatus], ['ALLOW', 'LOG_VERIFIED', 'ACTIVE']);
    assert.ok(report.entries >= 20, `entries: ${report.entries}`);
    assert.equal(report.operatorKeys.length, 1);

    // A log with one changed byte of history does not verify.
    const tampered = path.join(project.dir, 'tampered.db');
    fs.copyFileSync(dbPath, tampered);
    for (const suffix of ['-wal', '-shm']) if (fs.existsSync(dbPath + suffix)) fs.copyFileSync(dbPath + suffix, tampered + suffix);
    const { DatabaseSync } = await import('node:sqlite');
    const db = new DatabaseSync(tampered);
    const tables = db.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").all().map((row) => String(row.name));
    const logTable = tables.find((name) => /log/i.test(name)) as string;
    const columns = db.prepare(`PRAGMA table_info(${logTable})`).all().map((row) => String(row.name));
    const jsonColumn = columns.find((name) => /envelope/i.test(name)) as string;
    const seqColumn = columns.find((name) => /seq/i.test(name)) as string;
    assert.ok(jsonColumn && seqColumn, `log table ${logTable}: ${columns.join(', ')}`);
    db.prepare(`UPDATE ${logTable} SET ${jsonColumn} = replace(${jsonColumn}, 'written by', 'forged by') WHERE ${seqColumn} > 0`).run();
    db.prepare(`UPDATE ${logTable} SET ${jsonColumn} = replace(${jsonColumn}, '"amount":120', '"amount":999')`).run();
    db.close();
    const bad = spawnSync(process.execPath, [CLI, 'verify', '--offline', tampered, '--agent'], { cwd: os.tmpdir(), encoding: 'utf8' });
    assert.equal(bad.status, 1, bad.stdout + bad.stderr);
    assert.equal((JSON.parse(bad.stdout) as { decision: string }).decision, 'REJECT');
  } finally {
    server.kill();
    await exited(server);
    fs.rmSync(project.dir, { recursive: true, force: true });
  }
});

test('certal mcp over stdio: one agent runs a full cycle and a second server on the same state is refused', async () => {
  const project = makeProject();
  const server = spawn(process.execPath, [CLI, 'mcp', '--agent-id', 'solo', '--cwd', project.dir], { env: project.env });
  collectStderr(server);
  try {
    await waitForLine(server, /certal mcp: stdio, agent solo/);
    const answers = readline.createInterface({ input: server.stdout });
    const queue: Record<string, unknown>[] = [];
    const waiters: ((value: Record<string, unknown>) => void)[] = [];
    answers.on('line', (line) => {
      const message = JSON.parse(line) as Record<string, unknown>;
      const waiter = waiters.shift();
      if (waiter) waiter(message); else queue.push(message);
    });
    let rpcId = 0;
    const nextRpcId = (): number => {
      rpcId += 1;
      return rpcId;
    };
    const request = (method: string, params: unknown): Promise<Record<string, unknown>> => {
      server.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id: nextRpcId(), method, params })}\n`);
      const ready = queue.shift();
      return ready ? Promise.resolve(ready) : new Promise((resolve) => waiters.push(resolve));
    };
    const call = async (name: string, args: unknown): Promise<Reply> => unwrap((await request('tools/call', { name, arguments: args })) as never);

    const init = (await request('initialize', { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'test', version: '0' } })) as { result: { protocolVersion: string; capabilities: { tools: unknown } } };
    assert.equal(init.result.protocolVersion, '2025-06-18');
    server.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
    const tools = (await request('tools/list', {})) as { result: { tools: unknown[] } };
    assert.equal(tools.result.tools.length, 5);
    assert.equal(((await request('no/such', {})) as { error: { code: number } }).error.code, -32601);

    const lease = await call('certal_lease_acquire', { scopeId: 'scopeA' });
    assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
    const proposed = await call('certal_propose_batch', { attemptId: lease.attemptId, toolId: 'edit', ops: [{ objectId: 'a/solo.txt', field: 'sha256', value: sha256('solo') }] });
    assert.equal(proposed.decision, 'ALLOW', JSON.stringify(proposed));
    const unknownTool = await call('certal_propose_batch', { attemptId: lease.attemptId, toolId: 'nope', ops: [{ objectId: 'a/x', field: 'f', value: 1 }] });
    assert.deepEqual([unknownTool.decision, unknownTool.reason], ['REJECT', 'UNKNOWN_TOOL']);
    const done = await call('certal_finalize_batch', { attemptId: lease.attemptId });
    assert.deepEqual([done.decision, done.nextLegalAction], ['ALLOW', 'done'], JSON.stringify(done));
    // Every answer for an agent is short.
    assert.ok(JSON.stringify(done).length < 480, 'an agent answer stays under about 120 tokens');

    // One state directory has one writer.
    const second = spawnSync(process.execPath, [CLI, 'mcp', '--cwd', project.dir], { env: project.env, encoding: 'utf8', input: '' });
    assert.equal(second.status, 1);
    assert.match(second.stderr, /owns this state directory/);

    server.stdin.end();
    assert.equal(await exited(server), 0);
    assert.equal(cli(project, ['status']).out.decision, 'ALLOW');
  } finally {
    server.kill();
    await exited(server);
    fs.rmSync(project.dir, { recursive: true, force: true });
  }
});

test('webhook approval channel: only a token signed by a known operator key over the same binding comes back', async () => {
  const http = await import('node:http');
  const { WebhookApprovalChannel } = await import('../adapters/approval-channel.ts');
  const { signApprovalToken } = await import('../adapters/operator-auth.ts');
  const { hashBinding } = await import('../kernel/index.ts');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-hook-'));
  const { key } = ensureOperatorKey(path.join(dir, 'operator.key'));
  const { key: stranger } = ensureOperatorKey(path.join(dir, 'stranger.key'));
  const binding = { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' };
  const notice = { attemptId: 'att-1', scopeId: 'scopeA', toolId: 'pay', reason: null, binding, bindingHash: hashBinding('d', 's', 'i'), diffSummary: ['a.b IRREVERSIBLE'], expiresAtMs: Date.now() + 60_000 };
  const token = (signer: typeof key, over = binding) => signApprovalToken(signer, { approvalId: 'appr-1', humanId: 'operator', attemptId: 'att-1', binding: over, expiresAtMs: notice.expiresAtMs });

  let answer: unknown = {};
  const received: Record<string, unknown>[] = [];
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => (body += chunk));
    req.on('end', () => {
      received.push(JSON.parse(body) as Record<string, unknown>);
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify(answer));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const address = server.address() as { port: number };
    const channel = new WebhookApprovalChannel(`http://127.0.0.1:${address.port}/hook`, { [key.keyId]: key.publicKeyPem });

    answer = {};
    assert.equal(await channel.notify(notice), null, 'no token in the answer');
    assert.deepEqual(Object.keys(received[0] as object).sort(), ['attemptId', 'binding', 'bindingHash', 'diffSummary', 'expiresAtMs', 'reason', 'scopeId', 'toolId']);

    answer = { approvalToken: token(key) };
    assert.equal((await channel.notify(notice))?.approvalId, 'appr-1', 'a token signed by the operator');

    answer = { approvalToken: token(stranger) };
    assert.equal(await channel.notify(notice), null, 'a token signed by an unknown key');

    answer = { approvalToken: token(key, { ...binding, diffHash: 'other' }) };
    assert.equal(await channel.notify(notice), null, 'a token over another change');

    answer = { approvalToken: { ...token(key), expiresAtMs: notice.expiresAtMs + 1 } };
    assert.equal(await channel.notify(notice), null, 'a token changed after signing');

    const { signature: _dropped, ...unsigned } = token(key);
    answer = { approvalToken: unsigned };
    assert.equal(await channel.notify(notice), null, 'a token without a signature');

    const dead = new WebhookApprovalChannel('http://127.0.0.1:1/hook', { [key.keyId]: key.publicKeyPem }, 500);
    assert.equal(await dead.notify(notice), null, 'an unreachable webhook');
  } finally {
    server.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

/** The environment of a process that sees `version` as its Node version. */
function onNode(project: Project, version: string): NodeJS.ProcessEnv {
  const preload = path.join(project.dir, `node-${version}.cjs`);
  fs.writeFileSync(preload, `Object.defineProperty(process, 'version', { value: ${JSON.stringify(version)} });\n`);
  return { ...project.env, NODE_OPTIONS: `--require "${preload.replaceAll('\\', '/')}"` };
}

test('a server on a vulnerable Node says so at the start, and certal status names the Node of the server', async () => {
  const project = makeProject();
  const status = (env: NodeJS.ProcessEnv) => spawnSync(process.execPath, [CLI, 'status', '--cwd', project.dir], { env, encoding: 'utf8' });
  const runtimeFile = path.join(project.dir, '.certal', 'runtime.json');
  const server = spawn(process.execPath, [CLI, 'mcp', '--agent-id', 'solo', '--cwd', project.dir], { env: onNode(project, 'v26.15.0') });
  const log = collectStderr(server);
  let stdout = '';
  server.stdout.on('data', (chunk: Buffer) => { stdout += chunk.toString('utf8'); });
  try {
    await waitForLine(server, /certal mcp: stdio, agent solo/);
    assert.match(log.text, /WARNING: Node v26\.15\.0 .*CVE-2026-143945/);

    // The operator runs a fixed version. The answer is still about the server.
    const seen = status(onNode(project, 'v26.15.1'));
    assert.equal(seen.status, 0, seen.stderr);
    assert.match(seen.stdout, /^server {6}running on Node v26\.15\.0, log entries \d+$/m);
    assert.match(seen.stderr, /WARNING: Node v26\.15\.0 .*CVE-2026-143945/);

    // A file of an older release has no version. A forged one does not reach the terminal.
    const info = JSON.parse(fs.readFileSync(runtimeFile, 'utf8')) as Record<string, unknown>;
    for (const node of [undefined, 26, 'v26.15.0\u001b[2J']) {
      fs.writeFileSync(runtimeFile, JSON.stringify({ ...info, node }));
      const plain = status(project.env);
      assert.equal(plain.status, 0, plain.stderr);
      assert.match(plain.stdout, /^server {6}running, log entries \d+$/m);
      assert.doesNotMatch(plain.stderr, /WARNING/);
      assert.equal(`${plain.stdout}${plain.stderr}`.includes('\u001b[2J'), false);
    }

    // The client closes stdin. The warning changed neither the exit code nor the protocol stream.
    server.stdin.end();
    await exited(server);
    assert.equal(server.exitCode, 0);
    assert.equal(stdout, '');
  } finally {
    server.kill();
    await exited(server);
    fs.rmSync(project.dir, { recursive: true, force: true });
  }
});

test('a command without a server is not reported as a server on its own Node', async () => {
  const project = makeProject();
  const host = await CertalHost.open({ cwd: project.dir, serveOperator: false, watch: false });
  try {
    const seen = spawnSync(process.execPath, [CLI, 'status', '--cwd', project.dir], { env: project.env, encoding: 'utf8' });
    assert.equal(seen.status, 0, seen.stderr);
    assert.doesNotMatch(seen.stdout, /on Node/);
  } finally {
    host.close();
    fs.rmSync(project.dir, { recursive: true, force: true });
  }
});

test('a server that cannot open its project still names a vulnerable Node', () => {
  const project = makeProject();
  try {
    fs.writeFileSync(path.join(project.dir, 'certal.json'), '{');
    const result = spawnSync(process.execPath, [CLI, 'mcp', '--cwd', project.dir], { env: onNode(project, 'v26.15.0'), encoding: 'utf8', timeout: 20_000 });
    assert.equal(result.status, 1, result.stderr);
    assert.match(result.stderr, /WARNING: Node v26\.15\.0 .*CVE-2026-143945/);
  } finally {
    fs.rmSync(project.dir, { recursive: true, force: true });
  }
});

test('a server on a fixed Node starts without a runtime notice', async () => {
  const project = makeProject();
  const server = spawn(process.execPath, [CLI, 'mcp', '--agent-id', 'solo', '--cwd', project.dir], { env: onNode(project, 'v26.15.1') });
  const log = collectStderr(server);
  try {
    await waitForLine(server, /certal mcp: stdio, agent solo/);
    assert.doesNotMatch(log.text, /WARNING/);
  } finally {
    server.kill();
    await exited(server);
    fs.rmSync(project.dir, { recursive: true, force: true });
  }
});

test('certal doctor reports a vulnerable Node without failing the launch check', () => {
  const project = makeProject();
  try {
    const run = (version: string) => spawnSync(process.execPath, [CLI, 'doctor'], { env: onNode(project, version), cwd: os.tmpdir(), encoding: 'utf8' });
    const old = run('v26.15.0');
    assert.equal(old.status, 0, old.stderr);
    assert.match(old.stdout, /: OK\n$/);
    assert.match(old.stderr, /WARNING: Node v26\.15\.0 .*CVE-2026-143945/);
    const fixed = run('v26.15.1');
    assert.equal(fixed.status, 0, fixed.stderr);
    assert.doesNotMatch(fixed.stderr, /CVE-2026-143945/);
  } finally {
    fs.rmSync(project.dir, { recursive: true, force: true });
  }
});
