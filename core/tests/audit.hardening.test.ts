import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';
import { runCommand } from '../adapters/commands.ts';
import { normalizeObjectPath, scopeOfPath } from '../adapters/file-watcher.ts';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';
import { main } from '../cli/main.ts';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, SUPPORTED_PROTOCOL_VERSIONS, handleRpc, serveHttp, serveStdio } from '../mcp/server.ts';
import type { AgentReply } from '../mcp/server.ts';

// What a host keeps outside the project goes to a directory of this test run, not to the home of the developer.
process.env.CERTAL_HOME ??= fs.mkdtempSync(path.join(os.tmpdir(), 'certal-test-home-'));

const node = process.execPath;
const CLI = path.resolve(import.meta.dirname, '..', '..', 'bin', 'certal.mjs');

function project(extra: Record<string, unknown> = {}): { readonly dir: string; readonly home: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-audit-'));
  const home = path.join(dir, 'home');
  const { key } = ensureOperatorKey(path.join(home, 'operator.key'));
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({
    version: 1,
    profile: 'custom',
    operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } },
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    scopes: [
      { id: 'access', classId: 'rls', paths: ['policies/**'] },
      { id: 'frontend', classId: 'file', paths: ['src/**'] },
      { id: 'orders', classId: 'order', paths: [] },
    ],
    pins: [{ id: 'rls-human-only', kind: 'H', scopeId: 'access', classId: '*', rule: 'row level security is changed by a human' }],
    tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
    ...extra,
  }));
  return { dir, home };
}

const open = (dir: string): Promise<CertalHost> => CertalHost.open({ cwd: dir, serveOperator: false, watch: false });
const op = (objectId: string): { objectId: string; field: string; value: string } => ({ objectId, field: 'sha256', value: 'h' });

test('mcp gate: a lease on one scope cannot reach an object of another scope, whatever the spelling of the path', async () => {
  assert.equal(normalizeObjectPath('./policies/x.sql'), 'policies/x.sql');
  assert.equal(normalizeObjectPath('policies\\x.sql'), 'policies/x.sql');
  assert.equal(normalizeObjectPath('policies//x.sql'), 'policies/x.sql');
  assert.equal(normalizeObjectPath('order-42'), 'order-42');
  for (const bad of ['frontend/../policies/x.sql', '../x', '..', '/etc/passwd', 'C:\\Windows\\x', 'c:/x', '\\\\server\\share\\x', '']) {
    assert.equal(normalizeObjectPath(bad), null, bad);
  }
  const scopes = [{ id: 'access', classId: 'rls', paths: ['policies/**'] }];
  assert.equal(scopeOfPath(scopes, '.\\policies\\x.sql')?.id, 'access');
  assert.equal(scopeOfPath(scopes, 'src/../policies/x.sql'), null);

  const p = project();
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const undeclared = await gate.leaseAcquire('a', { scopeId: 'whatever' });
    assert.deepEqual([undeclared.decision, undeclared.reason], ['REJECT', 'SCOPE_UNDECLARED']);
    const wrongClass = await gate.leaseAcquire('a', { scopeId: 'frontend', classId: 'rls' });
    assert.deepEqual([wrongClass.decision, wrongClass.reason], ['REJECT', 'CLASS_MISMATCH']);

    const lease = await gate.leaseAcquire('a', { scopeId: 'frontend' });
    assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
    for (const objectId of ['policies/x.sql', './policies/x.sql', 'frontend/../policies/x.sql', 'policies\\x.sql', '/etc/passwd', 'C:\\x.sql', 'elsewhere/x.txt', 'order-42']) {
      const res = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('src/ok.ts'), op(objectId)] });
      assert.deepEqual([res.decision, res.reason, res.retryable], ['REJECT', 'OBJECT_OUT_OF_SCOPE', false], objectId);
    }
    assert.equal(host.runtime.getState().activeAttempts.length, 0, 'a refused proposal opens no attempt');
    assert.equal(host.runtime.getState().slots && Object.keys(host.runtime.getState().slots).length, 0);
    const ok = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('./src\\ok.ts')] });
    assert.equal(ok.decision, 'ALLOW', JSON.stringify(ok));
    assert.equal(host.runtime.getState().activeAttempts[0]?.ops[0]?.objectId, 'src/ok.ts', 'the object id is stored in its normal form');
    assert.equal((await gate.finalizeBatch('a', { attemptId: lease.attemptId })).decision, 'ALLOW');

    // None of the refusals above reached the kernel, so none counts as a failure of the agent.
    assert.equal(host.runtime.getState().budgets.failStreak, 0);

    // The pinned scope itself is closed to agents by the kernel.
    const pinnedLease = await gate.leaseAcquire('a', { scopeId: 'access' });
    const pinned = pinnedLease.decision === 'ALLOW'
      ? await gate.proposeBatch('a', { attemptId: pinnedLease.attemptId, toolId: 'edit', ops: [op('policies/x.sql')] })
      : pinnedLease;
    assert.notEqual(pinned.decision, 'ALLOW', JSON.stringify(pinned));
    assert.match(pinned.reason, /PIN/);
    if (pinnedLease.decision === 'ALLOW') await gate.leaseRelease('a', { attemptId: pinnedLease.attemptId });

    // A scope without paths takes domain ids, but not an id that belongs to a file scope.
    const orders = await gate.leaseAcquire('b', { scopeId: 'orders' });
    assert.equal(orders.decision, 'ALLOW', JSON.stringify(orders));
    const stray = await gate.proposeBatch('b', { attemptId: orders.attemptId, toolId: 'edit', ops: [op('policies/x.sql')] });
    assert.deepEqual([stray.decision, stray.reason], ['REJECT', 'OBJECT_OUT_OF_SCOPE']);
    assert.equal((await gate.proposeBatch('b', { attemptId: orders.attemptId, toolId: 'edit', ops: [op('order-42')] })).decision, 'ALLOW');
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('mcp over HTTP: the agent is the owner of the token, not the name in a header', async () => {
  const p = project();
  const host = await open(p.dir);
  const served = await serveHttp(new McpGateway(host), '127.0.0.1', 0, ['agent-a', 'agent-b']);
  try {
    assert.deepEqual(Object.keys(served.tokens).sort(), ['agent-a', 'agent-b']);
    assert.notEqual(served.tokens['agent-a'], served.tokens['agent-b']);
    const url = `http://127.0.0.1:${served.port}/mcp`;
    let id = 0;
    const nextId = (): number => {
      id += 1;
      return id;
    };
    const post = (token: string, name: string, args: unknown, header?: string): Promise<Response> =>
      fetch(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: `Bearer ${token}`, ...(header !== undefined ? { 'x-certal-agent': header } : {}) },
        body: JSON.stringify({ jsonrpc: '2.0', id: nextId(), method: 'tools/call', params: { name, arguments: args } }),
      });
    const call = async (agent: string, name: string, args: unknown): Promise<AgentReply & { isError: boolean }> => {
      const body = (await (await post(served.tokens[agent] as string, name, args)).json()) as { result: { isError: boolean; content: { text: string }[] } };
      return { ...(JSON.parse(body.result.content[0]?.text ?? '{}') as AgentReply), isError: body.result.isError };
    };

    const lease = await call('agent-a', 'certal_lease_acquire', { scopeId: 'frontend' });
    assert.deepEqual([lease.decision, lease.isError], ['ALLOW', false], JSON.stringify(lease));
    assert.match(lease.attemptId as string, /^agent-a-/);
    assert.equal((await call('agent-a', 'certal_propose_batch', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('src/a.ts')] })).decision, 'ALLOW');

    // agent-b names itself agent-a in the header.
    const spoofed = await post(served.tokens['agent-b'] as string, 'certal_finalize_batch', { attemptId: lease.attemptId }, 'agent-a');
    assert.equal(spoofed.status, 403);
    assert.equal(((await spoofed.json()) as { error: string }).error, 'AGENT_IDENTITY_MISMATCH');
    // Without the header agent-b is still agent-b.
    const stolen = await call('agent-b', 'certal_finalize_batch', { attemptId: lease.attemptId });
    assert.deepEqual([stolen.decision, stolen.reason, stolen.isError], ['REJECT', 'NOT_YOUR_ATTEMPT', true]);
    const released = await call('agent-b', 'certal_lease_release', { attemptId: lease.attemptId });
    assert.deepEqual([released.decision, released.reason], ['REJECT', 'LEASE_NOT_HELD']);
    assert.equal(host.runtime.getState().leases.length, 1, 'the lease of agent-a is still there');

    assert.equal((await post('0'.repeat(64), 'certal_status', {})).status, 401);
    assert.equal((await post('', 'certal_status', {})).status, 401);
    assert.equal((await post(served.tokens['agent-a'] as string, 'certal_status', {}, 'agent-a')).status, 200, 'a matching header is accepted');
    const done = await call('agent-a', 'certal_finalize_batch', { attemptId: lease.attemptId });
    assert.deepEqual([done.decision, done.isError], ['ALLOW', false]);
  } finally {
    served.server.close();
    served.server.closeAllConnections();
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('commands: a timeout kills the whole process tree and returns at once', async (t) => {
  const stages = ({ windowsTimings }: Awaited<ReturnType<typeof runCommand>>) =>
    windowsTimings ? `, windowsTimings=${JSON.stringify(windowsTimings)}` : '';
  // Verify a complete launch before deliberately interrupting one. Windows
  // includes any launcher preparation in the same deadline as the command.
  const quick = await runCommand([node, '-e', "process.stdin.resume(); process.stdin.on('end', () => { console.log('done'); process.exit(3); })"], { a: 1 }, os.tmpdir(), 5000, undefined, { timings: true });
  t.diagnostic(`initial command: ${quick.wallMs} ms, timedOut=${quick.timedOut}, exit=${quick.exitCode}${stages(quick)}`);
  assert.deepEqual([quick.timedOut, quick.exitCode, quick.stdout.trim()], [false, 3, 'done']);

  const grandchild = "setTimeout(() => {}, 300000)";
  const child = `const { spawn } = require('node:child_process'); const g = spawn(process.execPath, ['-e', ${JSON.stringify(grandchild)}], { stdio: 'inherit' }); console.log(g.pid); setTimeout(() => {}, 300000);`;
  // The call returns close to the limit, although a grandchild holds the output pipes.
  const started = performance.now();
  const fast = await runCommand([node, '-e', child], {}, os.tmpdir(), 500, undefined, { timings: true });
  const elapsed = performance.now() - started;
  t.diagnostic(`short deadline: ${Math.round(elapsed)} ms, timedOut=${fast.timedOut}${stages(fast)}`);
  assert.deepEqual([fast.timedOut, fast.exitCode], [true, null]);
  assert.ok(elapsed < 2000, `returned after ${Math.round(elapsed)} ms`);

  // With time to start, the child reports the grandchild, and the grandchild is gone after the timeout.
  const result = await runCommand([node, '-e', child], {}, os.tmpdir(), 3000, undefined, { timings: true });
  t.diagnostic(`process tree: ${result.wallMs} ms, timedOut=${result.timedOut}, outputBytes=${Buffer.byteLength(result.stdout)}${stages(result)}`);
  assert.equal(result.timedOut, true);
  const pid = Number(result.stdout.trim());
  assert.ok(Number.isInteger(pid) && pid > 0, `the child reported the grandchild pid: ${result.stdout}`);
  let alive = true;
  for (let i = 0; i < 40 && alive; i += 1) {
    try { process.kill(pid, 0); await new Promise((resolve) => setTimeout(resolve, 50)); } catch { alive = false; }
  }
  assert.equal(alive, false, `the grandchild ${pid} is still running`);

  const missing = await runCommand(['certal-no-such-program'], {}, os.tmpdir(), 1000, undefined, { timings: true });
  t.diagnostic(`missing program: ${missing.wallMs} ms, timedOut=${missing.timedOut}, exit=${missing.exitCode}${stages(missing)}`);
  assert.deepEqual([missing.timedOut, missing.exitCode], [false, null]);
});

test('commands: opt-in launcher timing keeps the command streams and exit code intact', async () => {
  const command = [node, '-e', "process.stdout.write('out'); process.stderr.write('err'); process.exitCode = 4"] as const;
  const result = await runCommand(command, {}, os.tmpdir(), 5000, undefined, { timings: true });
  assert.deepEqual([result.stdout, result.stderr, result.exitCode], ['out', 'err', 4]);
  if (process.platform === 'win32') {
    const stages = result.windowsTimings;
    assert.ok(stages);
    for (const ms of [stages.launcherMs, stages.compileMs, stages.launchMs, stages.commandMs]) {
      assert.ok(typeof ms === 'number' && ms >= 0);
    }
    const again = await runCommand(command, {}, os.tmpdir(), 5000, undefined, { timings: true });
    assert.deepEqual([again.stdout, again.stderr, again.exitCode], ['out', 'err', 4]);
    assert.equal(again.windowsTimings?.reused, true);
    assert.equal(again.windowsTimings?.compileMs, 0);
  } else assert.equal(result.windowsTimings, undefined);
});

test('certal mcp: a bad --listen or a busy port ends the process with code 1 and leaves no owner file', async () => {
  const p = project();
  const env = { ...process.env, CERTAL_HOME: p.home };
  const run = (listen: string): { status: number | null; ms: number; stderr: string } => {
    const started = performance.now();
    const res = spawnSync(node, [CLI, 'mcp', '--transport', 'http', '--listen', listen, '--cwd', p.dir], { env, encoding: 'utf8', timeout: 15_000 });
    return { status: res.status, ms: performance.now() - started, stderr: res.stderr };
  };
  const blocker = net.createServer();
  await new Promise<void>((resolve) => blocker.listen(0, '127.0.0.1', resolve));
  try {
    const busyPort = (blocker.address() as net.AddressInfo).port;
    for (const listen of ['127.0.0.1:99999', '127.0.0.1:abc', '127.0.0.1', '10.1.2.3:7391', '0.0.0.0:7391', `127.0.0.1:${busyPort}`]) {
      const res = run(listen);
      assert.equal(res.status, 1, `${listen}: ${res.stderr}`);
      assert.ok(res.ms < 2000, `${listen}: ended after ${Math.round(res.ms)} ms`);
      assert.ok(!fs.existsSync(path.join(p.dir, '.certal', 'runtime.json')), `${listen}: runtime.json was left behind`);
    }
    // The directory is free: an in-process host can take it.
    (await open(p.dir)).close();
  } finally {
    blocker.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('mcp over stdio: a line above 4 MiB is refused before it is complete', async () => {
  const p = project();
  const host = await open(p.dir);
  try {
    const input = new PassThrough();
    const output = new PassThrough();
    const answers: Record<string, unknown>[] = [];
    let buffered = '';
    output.on('data', (chunk: Buffer) => {
      buffered += chunk.toString('utf8');
      for (let nl = buffered.indexOf('\n'); nl >= 0; nl = buffered.indexOf('\n')) {
        answers.push(JSON.parse(buffered.slice(0, nl)) as Record<string, unknown>);
        buffered = buffered.slice(nl + 1);
      }
    });
    const served = serveStdio(new McpGateway(host), 'solo', input, output);
    const settle = (): Promise<void> => new Promise((resolve) => setTimeout(resolve, 50));

    const chunk = Buffer.alloc(1024 * 1024, 0x61);
    for (let i = 0; i < 5; i += 1) input.write(chunk);
    await settle();
    assert.equal(answers.length, 1, 'the refusal comes while the line is still open');
    assert.deepEqual((answers[0] as { error: { code: number } }).error.code, -32600);
    assert.match((answers[0] as { error: { message: string } }).error.message, /4 MiB/);

    // The rest of the oversized line is dropped, and the next line is served.
    input.write(Buffer.concat([chunk, Buffer.from('\n')]));
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 7, method: 'ping' })}\n`);
    await settle();
    assert.equal(answers.length, 2);
    assert.deepEqual(answers[1], { jsonrpc: '2.0', id: 7, result: {} });

    // A line just under the limit is parsed.
    input.write(`${JSON.stringify({ jsonrpc: '2.0', id: 8, method: 'ping', params: { pad: 'x'.repeat(3 * 1024 * 1024) } })}\n`);
    input.write('not json\n');
    await settle();
    assert.equal((answers[2] as { id: number }).id, 8);
    assert.equal((answers[3] as { error: { code: number } }).error.code, -32700);
    input.end();
    await served;
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('mcp protocol: known versions are negotiated, and a refusal is marked as an error result', async () => {
  const p = project();
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const init = async (protocolVersion: unknown): Promise<string> =>
      ((await handleRpc(gate, 'a', { jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion } })) as { result: { protocolVersion: string } }).result.protocolVersion;
    const latest = SUPPORTED_PROTOCOL_VERSIONS[0] as string;
    assert.ok(SUPPORTED_PROTOCOL_VERSIONS.length >= 2);
    for (const version of SUPPORTED_PROTOCOL_VERSIONS) assert.equal(await init(version), version);
    assert.equal(await init('1999-01-01'), latest);
    assert.equal(await init('2099-12-31'), latest);
    assert.equal(await init(undefined), latest);
    assert.equal(await init(42), latest);

    const call = async (name: string, args: unknown): Promise<{ isError: boolean; content: { text: string }[] }> =>
      ((await handleRpc(gate, 'a', { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name, arguments: args } })) as { result: { isError: boolean; content: { text: string }[] } }).result;
    assert.equal((await call('certal_status', {})).isError, false);
    assert.equal((await call('certal_lease_acquire', { scopeId: 'frontend' })).isError, false);
    assert.equal((await call('certal_finalize_batch', { attemptId: 'none' })).isError, true, 'REJECT');
    assert.equal((await call('certal_lease_acquire', { scopeId: 'nope' })).isError, true, 'REJECT');
    await host.operatorCommand('halt', { scopeId: 'frontend', reason: 'drill' });
    const halted = await call('certal_lease_acquire', { scopeId: 'frontend' });
    assert.equal(halted.isError, true, 'HALT');
    assert.equal((JSON.parse(halted.content[0]?.text ?? '{}') as AgentReply).decision, 'HALT');
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

/** Runs the CLI in this process and captures what it prints. */
async function cli(args: readonly string[], home?: string): Promise<{ readonly code: number; readonly out: string; readonly err: string; readonly json: Record<string, unknown> }> {
  let out = '';
  let err = '';
  const stdoutWrite = process.stdout.write;
  const stderrWrite = process.stderr.write;
  const previousHome = process.env.CERTAL_HOME;
  process.stdout.write = ((chunk: string | Uint8Array) => { out += String(chunk); return true; }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => { err += String(chunk); return true; }) as typeof process.stderr.write;
  if (home !== undefined) process.env.CERTAL_HOME = home;
  let code: number;
  try {
    code = await main(args);
  } finally {
    process.stdout.write = stdoutWrite;
    process.stderr.write = stderrWrite;
    if (previousHome === undefined) delete process.env.CERTAL_HOME; else process.env.CERTAL_HOME = previousHome;
  }
  let json: Record<string, unknown> = {};
  try { json = JSON.parse(out.trim().split('\n').pop() ?? '{}') as Record<string, unknown>; } catch { /* plain text output */ }
  return { code, out, err, json };
}

test('cli: usage errors, a missing or invalid manifest and unknown commands end with code 1 and a clear message', async () => {
  const empty = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-cli-'));
  const p = project();
  try {
    assert.equal((await cli([])).code, 0);
    assert.match((await cli(['--help'])).out, /certal init/);
    assert.match((await cli(['help'])).out, /certal verify --offline/);

    const unknown = await cli(['frobnicate']);
    assert.equal(unknown.code, 1);
    assert.match(unknown.err, /unknown command: frobnicate/);
    const unknownAgent = await cli(['frobnicate', '--agent']);
    assert.deepEqual([unknownAgent.code, unknownAgent.json.decision, unknownAgent.json.reason, unknownAgent.json.retryable], [1, 'REJECT', 'USAGE', false]);

    // No manifest.
    const none = await cli(['status', '--cwd', empty]);
    assert.equal(none.code, 1);
    assert.match(none.err, /no certal\.json found/);
    const noneAgent = await cli(['status', '--agent', '--cwd', empty]);
    assert.deepEqual([noneAgent.code, noneAgent.json.reason], [1, 'MANIFEST_INVALID']);
    assert.equal((noneAgent.json.errors as string[]).length, 1);

    // An invalid manifest: the agent form carries every problem.
    const broken = path.join(empty, 'broken');
    fs.mkdirSync(broken);
    fs.writeFileSync(path.join(broken, 'certal.json'), JSON.stringify({ version: 2, profile: 'nope', extra: 1 }));
    const invalid = await cli(['status', '--agent', '--cwd', broken]);
    assert.deepEqual([invalid.code, invalid.json.decision, invalid.json.reason], [1, 'REJECT', 'MANIFEST_INVALID']);
    assert.ok((invalid.json.errors as string[]).length >= 3, JSON.stringify(invalid.json));
    assert.match((invalid.json.errors as string[]).join('\n'), /"version" must be 1/);
    assert.match((invalid.json.errors as string[]).join('\n'), /"profile" must be one of/);
    assert.match((invalid.json.errors as string[]).join('\n'), /unknown key "extra"/);
    fs.writeFileSync(path.join(broken, 'certal.json'), '{ not json');
    assert.match((await cli(['status', '--cwd', broken])).err, /not valid JSON/);

    // Flags and arguments.
    for (const [args, pattern] of [
      [['approve'], /usage: certal approve/],
      [['approve', 'att-1', '--ttl', 'soon'], /bad duration/],
      [['undo'], /usage: certal undo/],
      [['undo', 'b-1', '--policy', 'maybe'], /unknown undo policy/],
      [['halt', 'frontend'], /usage: certal halt/],
      [['halt'], /usage: certal halt/],
      [['reset', 'frontend'], /usage: certal reset/],
      [['resume'], /usage: certal resume/],
      [['verify'], /usage: certal verify/],
      [['verify', '--offline', path.join(empty, 'nope.db')], /no such file/],
      [['init', '--preset', 'nope'], /unknown preset/],
      [['init'], /already exists/],
      [['mcp', '--transport', 'carrier-pigeon'], /--transport must be stdio or http/],
      [['mcp', '--agent-id', 'bad id'], /--agent-id may hold/],
      [['mcp', '--transport', 'http', '--agents', 'ok,bad id'], /--agents/],
      [['mcp', '--transport', 'http', '--listen', '127.0.0.1:70000'], /--listen/],
      [['mcp', '--transport', 'http', '--listen', 'example.com:80'], /loopback/],
    ] as [string[], RegExp][]) {
      const res = await cli([...args, '--cwd', p.dir], p.home);
      assert.equal(res.code, 1, args.join(' '));
      assert.match(res.err, pattern, args.join(' '));
    }
    assert.ok(!fs.existsSync(path.join(p.dir, '.certal', 'runtime.json')), 'no refused command left an owner file');

    // Operator commands on a project without a server run in this process.
    const status = await cli(['status', '--cwd', p.dir], p.home);
    assert.equal(status.code, 0);
    assert.match(status.out, /task {8}ACTIVE/);
    assert.match(status.out, /server {6}not running/);
    assert.match(status.out, /approvals {3}none waiting/);
    const noPending = await cli(['approve', 'att-1', '--agent', '--cwd', p.dir], p.home);
    assert.deepEqual([noPending.code, noPending.json.reason], [1, 'NO_PENDING_APPROVAL']);
    const noKey = await cli(['approve', 'att-1', '--cwd', p.dir], path.join(empty, 'no-home'));
    assert.match(noKey.err, /no operator key/);
    const noBatch = await cli(['undo', 'b-1', '--agent', '--cwd', p.dir], p.home);
    assert.deepEqual([noBatch.code, noBatch.json.decision, noBatch.json.reason], [1, 'REJECT', 'BATCH_NOT_FOUND']);
    const halted = await cli(['halt', 'frontend', '--reason', 'drill', '--cwd', p.dir], p.home);
    assert.deepEqual([halted.code, halted.out.trim()], [0, 'HALT: drill']);
    assert.match((await cli(['status', '--cwd', p.dir], p.home)).out, /task {8}HALTED \(drill\)/);
    assert.deepEqual((await cli(['status', '--agent', '--cwd', p.dir], p.home)).json.nextLegalAction, 'stop');
    const reset = await cli(['reset', 'frontend', '--reason', 'over', '--agent', '--cwd', p.dir], p.home);
    assert.deepEqual([reset.code, reset.json.decision, reset.json.nextLegalAction], [0, 'ALLOW', 'done']);
    assert.equal((await cli(['resume', 'frontend', '--agent', '--cwd', p.dir], p.home)).code, 1, 'the task is not paused');
    assert.equal((await cli(['stop', '--cwd', p.dir], p.home)).code, 0);

    // init in a fresh directory, in both output forms, and the offline audit of the log written above.
    const fresh = path.join(empty, 'fresh');
    fs.mkdirSync(fresh);
    const init = await cli(['init', '--preset', 'solver', '--agent', '--cwd', fresh], p.home);
    assert.deepEqual([init.code, init.json.reason, init.json.keyCreated, init.json.mcpConfigWritten], [0, 'INITIALISED', false, true]);
    const again = await cli(['init', '--force', '--cwd', fresh], p.home);
    assert.match(again.out, /Using the operator key/);
    assert.match(again.out, /\.mcp\.json exists/);
    const audit = await cli(['verify', '--offline', path.join(p.dir, '.certal', 'certal.db')]);
    assert.equal(audit.code, 0, audit.out + audit.err);
    assert.match(audit.out, /hash chain intact/);
    const auditAgent = await cli(['verify', path.join(p.dir, '.certal', 'certal.db'), '--agent']);
    assert.deepEqual([auditAgent.json.decision, auditAgent.json.reason], ['ALLOW', 'LOG_VERIFIED']);
    fs.writeFileSync(path.join(empty, 'garbage.db'), 'this is not a database');
    assert.equal((await cli(['verify', '--offline', path.join(empty, 'garbage.db'), '--agent'])).code, 1);
  } finally {
    fs.rmSync(empty, { recursive: true, force: true });
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});
