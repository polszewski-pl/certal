// The reference MCP consumer in tools/examples/mcp-consumer, over the real gateway, both transports and a real receiver command.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { PassThrough, Transform } from 'node:stream';
import { after, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, serveHttp, serveStdio } from '../mcp/server.ts';

interface Batch { attemptId: string; inputHash: string; effects: number; batchId?: string }
interface Outcome { outcome: string; delivered: boolean; next: string; reason: string; batchId?: string; effects: { effectId: string; status: string }[] }
interface Client { call(name: string, args: object): Promise<unknown>; close(): Promise<void>; child?: { kill(signal?: string): boolean } }
type Connect = () => Promise<Client>;
interface Limits { checks?: number; intervalMs?: number }

const example = new URL('../../tools/examples/mcp-consumer/', import.meta.url);
const { readReceipt } = await import(new URL('receipt.mjs', example).href) as {
  readReceipt(message: unknown, batch: Batch): Outcome;
};
const { checkStatus, connectHttp, connectStdio, connectStreams, finalizeOnce } = await import(new URL('client.mjs', example).href) as {
  checkStatus(connect: Connect, batch: Batch, limits?: Limits): Promise<Outcome>;
  finalizeOnce(connect: Connect, batch: Batch, limits?: Limits): Promise<Outcome>;
  connectHttp(url: string, token: string, options?: { timeoutMs?: number }): Promise<Client>;
  connectStreams(input: NodeJS.ReadableStream, output: NodeJS.WritableStream, options?: { timeoutMs?: number }): Promise<Client>;
  connectStdio(command: string, args: string[], options?: { timeoutMs?: number; closeMs?: number }): Promise<Client>;
};

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-consumer-'));
process.env.CERTAL_HOME = home;
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

const quick = { checks: 3, intervalMs: 1 };
const receiver = `
import fs from 'node:fs';
const { effectKey } = JSON.parse(fs.readFileSync(0, 'utf8'));
const phase = process.argv[2];
fs.appendFileSync('events', phase + ' ');
if (phase === 'deliver' && effectKey.startsWith('hang')) await new Promise((resolve) => setTimeout(resolve, 20000));
if (phase === 'deliver' && effectKey.startsWith('slow')) { await new Promise((resolve) => setTimeout(resolve, 3000)); fs.appendFileSync('events', 'delivered '); }
if (phase === 'deliver' && effectKey.startsWith('refuse')) process.exitCode = 2;
if (phase === 'deliver' && /^(silent|late)/.test(effectKey)) process.exitCode = 1;
if (phase === 'lookup' && effectKey.startsWith('silent')) process.exitCode = 1;
`;

function writeProject(reversibility = 'COMPENSABLE'): string {
  const cwd = fs.mkdtempSync(path.join(home, 'case-'));
  const command = (phase: string) => [process.execPath, 'receiver.mjs', phase];
  fs.writeFileSync(path.join(cwd, 'receiver.mjs'), receiver);
  fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
    version: 1, profile: 'custom',
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }],
    tools: {
      save: {
        reversibility, supportsCas: true, preflightCommand: command('check'),
        deliverCommand: command('deliver'), reconcileCommand: command('lookup'), compensateCommand: command('compensate'),
      },
    },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
  }));
  return cwd;
}

const operations = (keys: string[]) => keys.map((key, index) => ({
  objectId: `items/${index}`, field: 'name', value: 'new',
  ...(key ? { effect: { key, payload: { number: 42 }, inversePayload: { number: 0 } } } : {}),
}));

/** One host with one proposed batch. The clock stands still until the test moves it. */
async function scenario(transport: 'stdio' | 'http', keys: string[], reversibility?: string) {
  const cwd = writeProject(reversibility);
  let now = Date.now();
  const host = await CertalHost.open({ cwd, serveOperator: false, watch: false, clock: () => now });
  const gate = new McpGateway(host);
  const { attemptId } = await gate.leaseAcquire('alice', { scopeId: 'items' });
  assert.ok(attemptId);
  const proposal = await gate.proposeBatch('alice', { attemptId, toolId: 'save', ops: operations(keys) });
  assert.equal(proposal.decision, reversibility ? 'PAUSE' : 'ALLOW', proposal.reason);
  const batch: Batch = { attemptId, inputHash: (proposal as { inputHash?: string }).inputHash as string, effects: keys.filter(Boolean).length };

  // The wire between the consumer and the gateway: it records the tools that were called and can lose one reply.
  const calls: string[] = [];
  let loseFinalize = false;
  const toolOf = (text: string): string => {
    const name = (JSON.parse(text) as { params?: { name?: string } }).params?.name ?? '';
    if (name) calls.push(name);
    return name;
  };
  const loses = (name: string): boolean => {
    if (!loseFinalize || name !== 'certal_finalize_batch') return false;
    loseFinalize = false;
    return true;
  };

  const served = transport === 'http' ? await serveHttp(gate, '127.0.0.1', 0, ['alice']) : null;
  const wire = http.createServer((request, response) => {
    const chunks: Buffer[] = [];
    request.on('data', (chunk: Buffer) => chunks.push(chunk));
    request.on('end', async () => {
      const body = Buffer.concat(chunks).toString('utf8');
      const lost = loses(toolOf(body));
      const answer = await fetch(`http://127.0.0.1:${served?.port}/mcp`, {
        method: 'POST', body, headers: { authorization: String(request.headers.authorization), 'content-type': 'application/json' },
      });
      const text = await answer.text();
      if (lost) return request.socket.destroy();
      response.writeHead(answer.status, { 'content-type': 'application/json' });
      response.end(text);
    });
  });
  if (served) await new Promise<void>((resolve) => { wire.listen(0, '127.0.0.1', resolve); });

  const connect: Connect = () => {
    if (served) return connectHttp(`http://127.0.0.1:${(wire.address() as { port: number }).port}/mcp`, served.tokens.alice as string);
    const requests = new PassThrough();
    const replies = new PassThrough();
    let lost = false;
    const toServer = new Transform({ transform(chunk, _encoding, done) { lost ||= loses(toolOf(String(chunk))); done(null, chunk); } });
    const toClient = new Transform({ transform(chunk, _encoding, done) { if (lost) { this.push(null); done(); } else done(null, chunk); } });
    void serveStdio(gate, 'alice', requests.pipe(toServer), replies);
    return connectStreams(replies.pipe(toClient), requests);
  };

  return {
    batch, calls, connect, gate, host,
    loseFinalizeReply: () => { loseFinalize = true; },
    events: () => fs.existsSync(path.join(cwd, 'events')) ? fs.readFileSync(path.join(cwd, 'events'), 'utf8').trim().split(' ') : [],
    seq: () => host.runtime.getState().serverSeq,
    /** Runs the next lookup that Certal has scheduled. */
    nextLookup: async () => {
      const due = host.runtime.getStore().nextActionAt?.();
      assert.ok(due);
      now = due;
      await host.drainOutbox();
    },
    close: () => { served?.server.close(); wire.close(); wire.closeAllConnections(); host.close(); },
  };
}

for (const transport of ['stdio', 'http'] as const) {
  test(`${transport}: only an applied effect counts as delivered, and a read changes nothing`, async () => {
    const s = await scenario(transport, ['ok']);
    try {
      const open = await checkStatus(s.connect, s.batch, quick);
      assert.deepEqual([open.outcome, open.delivered, open.next], ['PENDING', false, 'check_status']);
      assert.deepEqual(s.calls, ['certal_status', 'certal_status', 'certal_status']);
      assert.deepEqual(s.events(), []);
      const done = await finalizeOnce(s.connect, s.batch, quick);
      assert.deepEqual([done.outcome, done.delivered, done.next], ['APPLIED', true, 'done']);
      const seq = s.seq();
      assert.deepEqual(await checkStatus(s.connect, { ...s.batch, batchId: done.batchId as string }, quick), done);
      assert.equal(s.seq(), seq);
      assert.deepEqual(s.events(), ['check', 'deliver']);
    } finally { s.close(); }
  });

  test(`${transport}: a refused delivery is not complete, although the decision is ALLOW`, async () => {
    const s = await scenario(transport, ['ok', 'refuse']);
    try {
      const refused = await finalizeOnce(s.connect, s.batch, quick);
      assert.deepEqual([refused.outcome, refused.delivered, refused.next], ['REFUSED', false, 'ask_operator']);
      assert.deepEqual(refused.effects.map((effect) => effect.status), ['APPLIED', 'DELIVERY_FAILED', 'COMPENSATED']);
      assert.equal(s.calls.filter((name) => name === 'certal_finalize_batch').length, 1);
    } finally { s.close(); }
  });

  test(`${transport}: a batch without an effect is finished, but nothing was delivered`, async () => {
    const s = await scenario(transport, ['']);
    try {
      const local = await finalizeOnce(s.connect, s.batch, quick);
      assert.deepEqual([local.outcome, local.delivered, local.next], ['NOT_REQUESTED', false, 'done']);
      assert.deepEqual(s.events(), []);
    } finally { s.close(); }
  });

  test(`${transport}: a lost reply is recovered by status, with one finalize and one delivery`, async () => {
    const s = await scenario(transport, ['late']);
    try {
      s.loseFinalizeReply();
      const unknown = await finalizeOnce(s.connect, s.batch, quick);
      assert.deepEqual([unknown.outcome, unknown.delivered, unknown.next], ['UNKNOWN', false, 'check_status']);
      assert.deepEqual(s.calls, ['certal_finalize_batch', 'certal_status', 'certal_status', 'certal_status']);
      await s.nextLookup();
      const seq = s.seq();
      const applied = await checkStatus(s.connect, s.batch, quick);
      assert.deepEqual([applied.outcome, applied.delivered, applied.next], ['APPLIED', true, 'done']);
      assert.equal(s.seq(), seq);
      assert.deepEqual(s.events(), ['check', 'deliver', 'lookup']);
    } finally { s.close(); }
  });

  test(`${transport}: exhausted reconciliation stays unknown and goes to the operator`, async () => {
    const s = await scenario(transport, ['silent']);
    try {
      await finalizeOnce(s.connect, s.batch, quick);
      for (let lookup = 0; lookup < 10 && s.host.runtime.getState().taskStatus === 'ACTIVE'; lookup += 1) await s.nextLookup();
      assert.equal(s.host.runtime.getState().haltReason, 'RECONCILE_EXHAUSTED');
      s.calls.length = 0;
      const stopped = await checkStatus(s.connect, s.batch, quick);
      assert.deepEqual([stopped.outcome, stopped.delivered, stopped.next], ['UNKNOWN', false, 'ask_operator']);
      assert.deepEqual(s.calls, ['certal_status']);
      assert.equal(s.events().filter((event) => event === 'deliver').length, 1);
    } finally { s.close(); }
  });

  test(`${transport}: an effect that the operator reversed is no longer delivered`, async () => {
    const s = await scenario(transport, ['ok']);
    try {
      const { batchId } = await finalizeOnce(s.connect, s.batch, quick);
      const undone = await s.host.operatorCommand('undo', { batchId });
      assert.equal(undone.ok, true, undone.reason);
      const reversed = await checkStatus(s.connect, s.batch, quick);
      assert.deepEqual([reversed.outcome, reversed.delivered, reversed.next], ['REVERSED', false, 'ask_operator']);
    } finally { s.close(); }
  });

  test(`${transport}: a lookup with another attempt or other operations is never read as an outcome`, async () => {
    const s = await scenario(transport, ['ok']);
    try {
      await finalizeOnce(s.connect, s.batch, quick);
      for (const wrong of [{ attemptId: 'absent' }, { inputHash: '0'.repeat(64) }]) {
        const answer = await checkStatus(s.connect, { ...s.batch, ...wrong }, quick);
        assert.deepEqual([answer.outcome, answer.delivered, answer.next], ['UNKNOWN', false, 'ask_operator'], JSON.stringify(wrong));
      }
    } finally { s.close(); }
  });
}

test('a server that cannot be reached leaves the outcome unknown', async () => {
  const batch = { attemptId: 'a', inputHash: '0'.repeat(64), effects: 1 };
  let connections = 0;
  const answer = await checkStatus(() => { connections += 1; return Promise.reject(new Error('refused')); }, batch, quick);
  assert.deepEqual([answer.outcome, answer.delivered, answer.next, answer.reason], ['UNKNOWN', false, 'check_status', 'NO_REPLY']);
  assert.equal(connections, 3);
  const missing = await checkStatus(() => connectStdio(path.join(home, 'no-such-program'), []), batch, quick);
  assert.deepEqual([missing.outcome, missing.reason], ['UNKNOWN', 'NO_REPLY']);
});

test('a missing approval ends the call without a second finalize', async () => {
  const s = await scenario('http', ['ok'], 'IRREVERSIBLE');
  try {
    const answer = await finalizeOnce(s.connect, s.batch, quick);
    assert.deepEqual([answer.outcome, answer.delivered, answer.next], ['PENDING', false, 'wait_for_approval'], answer.reason);
    assert.deepEqual(s.calls, ['certal_finalize_batch']);
    assert.deepEqual(s.events(), []);
  } finally { s.close(); }
});

test('an aborted attempt is refused and is not asked about again', async () => {
  const s = await scenario('http', ['ok']);
  try {
    const { attemptId } = s.batch;
    const cancelled = await s.host.runtime.submit('cancel', { origin: { kind: 'Human', actorId: 'operator' }, roles: ['operator'], authMethod: 'session' }, { kind: 'CancelAttempt', attemptId, reason: 'test' });
    assert.equal(cancelled.decision.code, 'ALLOW', cancelled.decision.reason);
    const answer = await checkStatus(s.connect, s.batch, quick);
    assert.deepEqual([answer.outcome, answer.delivered, answer.next], ['REFUSED', false, 'ask_operator'], answer.reason);
    assert.deepEqual(s.calls, ['certal_status']);
  } finally { s.close(); }
});

const saved: Batch = { attemptId: 'a', inputHash: '0'.repeat(64), effects: 1 };
const confirmed = {
  decision: 'ALLOW', reason: 'BATCH_FINALIZED', attemptId: 'a', inputHash: saved.inputHash, batchId: 'b', deliveryStatus: 'APPLIED', recoveryStatus: 'APPLIED',
  effects: [{ effectId: 'e', status: 'APPLIED' }], canRedeliver: false, nextLegalAction: 'done',
};

test('a delivery in a stopped task is reported, but the work is not done', () => {
  assert.equal(readReceipt(envelope(confirmed), saved).next, 'done');
  const stopped = readReceipt(envelope({ ...confirmed, nextLegalAction: 'stop_and_ask_operator' }), saved);
  assert.deepEqual([stopped.outcome, stopped.delivered, stopped.next], ['APPLIED', true, 'ask_operator']);
  const named = readReceipt(envelope({ ...confirmed, deliveryStatus: 'NONE', recoveryStatus: 'toString', effects: [] }), { ...saved, effects: 0 });
  assert.deepEqual([named.outcome, named.reason], ['UNKNOWN', 'INVALID_RECEIPT']);
});

test('the batch that the first receipt names must stay the same', async () => {
  const pending = { ...confirmed, deliveryStatus: 'PENDING', recoveryStatus: 'PENDING', effects: [{ effectId: 'e', status: 'IN_FLIGHT' }], nextLegalAction: 'certal_status' };
  for (const ask of [finalizeOnce, checkStatus]) {
    const replies = [envelope(pending), envelope({ ...confirmed, batchId: 'other' })];
    const answer = await ask(async () => ({ call: async () => replies.shift(), close: async () => {} }), saved, quick);
    assert.deepEqual([answer.outcome, answer.delivered, answer.reason], ['UNKNOWN', false, 'OTHER_BATCH'], ask.name);
  }
});

/** Answers the handshake and nothing else. */
function silentServer() {
  const requests = new PassThrough();
  const replies = new PassThrough();
  requests.on('data', (chunk) => {
    const { id, method } = JSON.parse(String(chunk).split('\n')[0] as string) as { id?: number; method: string };
    if (method === 'initialize') replies.write(`${JSON.stringify({ jsonrpc: '2.0', id, result: {} })}\n`);
  });
  return { replies, connect: () => connectStreams(replies, requests, { timeoutMs: 200 }) };
}

test('a stream that stays silent or breaks ends the call and not the client', async () => {
  const silent = await silentServer().connect();
  await assert.rejects(silent.call('certal_status', {}), /did not answer in time/);
  await silent.close();
  const broken = silentServer();
  const client = await broken.connect();
  const call = client.call('certal_status', {});
  broken.replies.destroy(new Error('connection reset'));
  await assert.rejects(call, /connection reset/);
});

test('over HTTP the token stays at its address and an answer belongs to its request', async () => {
  const seen: (string | undefined)[] = [];
  const target = http.createServer((request, response) => { seen.push(request.headers.authorization); response.end('{}'); });
  await new Promise<void>((resolve) => { target.listen(0, '127.0.0.1', resolve); });
  let answer: (response: http.ServerResponse) => void = () => {};
  const server = http.createServer((request, response) => { request.resume(); answer(response); });
  await new Promise<void>((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  const at = (port: http.Server) => `http://127.0.0.1:${(port.address() as { port: number }).port}/mcp`;
  try {
    answer = (response) => { response.writeHead(307, { location: at(target) }); response.end(); };
    await assert.rejects(connectHttp(at(server), 'secret'));
    assert.deepEqual(seen, []);
    answer = (response) => { response.end(JSON.stringify({ jsonrpc: '2.0', id: 99, result: {} })); };
    await assert.rejects(connectHttp(at(server), 'secret'), /another request/);
    answer = () => {};
    const asked = Date.now();
    await assert.rejects(connectHttp(at(server), 'secret', { timeoutMs: 100 }), { name: 'TimeoutError' });
    assert.ok(Date.now() - asked < 3000, 'the limit of the caller applies');
    const wrong = await checkStatus(() => connectHttp(at(server), 'first\nsecret'), saved, { checks: 1 });
    assert.equal(wrong.reason, 'NO_REPLY');
    assert.doesNotMatch(JSON.stringify(wrong), /secret/);
  } finally {
    for (const open of [server, target]) { open.close(); open.closeAllConnections(); }
  }
});

/** A reply as it arrives over the wire: an undefined field is absent from both copies. */
function envelope(receipt: object, isError = false) {
  const text = JSON.stringify(receipt);
  return { jsonrpc: '2.0', id: 1, result: { content: [{ type: 'text', text }], structuredContent: JSON.parse(text) as object, isError } };
}

test('a receipt with one wrong field never confirms a delivery', async () => {
  const s = await scenario('http', ['ok', 'ok-2']);
  try {
    const { batchId } = await finalizeOnce(s.connect, s.batch, quick);
    const batch = { ...s.batch, batchId: batchId as string };
    const receipt = await s.gate.call('alice', 'certal_status', { attemptId: batch.attemptId }) as Record<string, unknown>;
    const evidence = receipt.evidence as Record<string, unknown>;
    const effects = receipt.effects as { effectId: string; status: string }[];
    assert.equal(readReceipt(envelope(receipt), batch).delivered, true);
    assert.equal(readReceipt(envelope({ ...receipt, evidence: undefined }), batch).delivered, true);
    const [first, second] = effects as [typeof effects[0], typeof effects[0]];
    const other = '0'.repeat(64);
    const wrong: Record<string, object> = {
      'another attempt': { attemptId: 'other' }, 'other operations': { inputHash: other }, 'another batch': { batchId: 'other' },
      'no batch': { batchId: undefined }, 'a refusal': { decision: 'REJECT' }, 'an unknown decision': { decision: 'YES' },
      'an open delivery': { deliveryStatus: 'PENDING' }, 'no delivery': { deliveryStatus: 'NONE' }, 'no delivery status': { deliveryStatus: undefined },
      'an unknown recovery status': { recoveryStatus: 'SENT' }, 'no recovery status': { recoveryStatus: undefined },
      'permission to send again': { canRedeliver: true },
      'no effects': { effects: [] }, 'one effect missing': { effects: [first] }, 'an effect twice': { effects: [first, first] },
      'an effect too many': { effects: [first, second, second] }, 'an extra effect': { effects: [first, second, { effectId: 'x', status: 'APPLIED' }] },
      'an effect in flight': { effects: [first, { ...second, status: 'IN_FLIGHT' }] }, 'an effect without id': { effects: [first, { status: 'APPLIED' }] },
      'evidence of another batch': { evidence: { ...evidence, operationId: 'other' } }, 'evidence of other operations': { evidence: { ...evidence, inputHash: other } },
      'evidence of another attempt': { evidence: { ...evidence, scope: { attemptId: 'other' } } }, 'evidence of another outcome': { evidence: { ...evidence, outcome: 'PENDING' } },
      'evidence of an unknown version': { evidence: { ...evidence, version: 2 } }, 'broken evidence': { evidence: 'yes' },
    };
    for (const [name, change] of Object.entries(wrong)) {
      const read = readReceipt(envelope({ ...receipt, ...change }), batch);
      assert.deepEqual([read.delivered, read.outcome, read.next], [false, 'UNKNOWN', 'ask_operator'], name);
      // The reply to a finalize carries no evidence, so the other fields must hold on their own.
      if ('evidence' in change) continue;
      const short = readReceipt(envelope({ ...receipt, evidence: undefined, ...change }), batch);
      assert.deepEqual([short.delivered, short.outcome, short.next], [false, 'UNKNOWN', 'ask_operator'], `${name}, without evidence`);
    }
    const text = envelope(receipt);
    text.result.content = [{ type: 'text', text: JSON.stringify({ ...receipt, deliveryStatus: 'PENDING' }) }];
    const replies: Record<string, unknown> = {
      'an error flag': envelope(receipt, true), 'text that says something else': text, 'nothing': null, 'no result': { jsonrpc: '2.0', id: 1 },
      'an RPC success without a receipt': { jsonrpc: '2.0', id: 1, result: {} }, 'a bare ALLOW': envelope({ decision: 'ALLOW', reason: 'OK', nextLegalAction: 'done' }),
      'an RPC error': { jsonrpc: '2.0', id: 1, error: { code: -32603, message: 'internal error' } },
    };
    for (const [name, reply] of Object.entries(replies)) {
      const read = readReceipt(reply, batch);
      assert.deepEqual([read.delivered, read.outcome], [false, 'UNKNOWN'], name);
      assert.notEqual(read.next, 'done', name);
    }
  } finally { s.close(); }
});

test('a client that stops waiting lets the server finish the delivery', async () => {
  const cwd = writeProject();
  const events = () => fs.existsSync(path.join(cwd, 'events')) ? fs.readFileSync(path.join(cwd, 'events'), 'utf8').trim().split(' ') : [];
  const connect = () => connectStdio(process.execPath, [path.resolve('bin/certal.mjs'), 'mcp', '--agent-id', 'alice', '--cwd', cwd], { timeoutMs: 60_000, closeMs: 100 });
  const first = await connect();
  const ask = async (name: string, args: object) =>
    ((await first.call(name, args)) as { result: { structuredContent: { attemptId: string; inputHash: string; decision: string; reason: string } } }).result.structuredContent;
  const { attemptId } = await ask('certal_lease_acquire', { scopeId: 'items' });
  const { inputHash, decision, reason } = await ask('certal_propose_batch', { attemptId, toolId: 'save', ops: operations(['slow']) });
  assert.equal(decision, 'ALLOW', reason);
  // The call fails while the receiver works, as it does when the time limit of the client is shorter than the delivery.
  const impatient: Client = {
    close: () => first.close(),
    call: async (name, args) => {
      void first.call(name, args).catch(() => {});
      for (let wait = 0; wait < 600 && !events().includes('deliver'); wait += 1) await delay(50);
      throw new Error('the server did not answer in time');
    },
  };
  let reuse: Client | null = impatient;
  const done = await finalizeOnce(() => {
    const client = reuse;
    reuse = null;
    return client ? Promise.resolve(client) : connect();
  }, { attemptId, inputHash, effects: 1 }, { checks: 60, intervalMs: 250 });
  assert.deepEqual([done.outcome, done.delivered, done.next], ['APPLIED', true, 'done']);
  assert.deepEqual(events(), ['check', 'deliver', 'delivered']);
});

test('a server killed during the delivery is recovered by a new process without a second delivery', async () => {
  const cwd = writeProject();
  const events = () => fs.existsSync(path.join(cwd, 'events')) ? fs.readFileSync(path.join(cwd, 'events'), 'utf8').trim().split(' ') : [];
  const started: Client[] = [];
  const connect: Connect = async () => {
    const client = await connectStdio(process.execPath, [path.resolve('bin/certal.mjs'), 'mcp', '--agent-id', 'alice', '--cwd', cwd], { timeoutMs: 60_000 });
    started.push(client);
    return client;
  };
  const structured = async (client: Client, name: string, args: object) =>
    ((await client.call(name, args)) as { result: { structuredContent: { attemptId: string; inputHash: string; decision: string; reason: string } } }).result.structuredContent;
  const first = await connect();
  try {
    const { attemptId } = await structured(first, 'certal_lease_acquire', { scopeId: 'items' });
    const { inputHash, decision, reason } = await structured(first, 'certal_propose_batch', { attemptId, toolId: 'save', ops: operations(['hang']) });
    assert.equal(decision, 'ALLOW', reason);
    let reuse: Client | null = first;
    const finished = finalizeOnce(() => {
      const client = reuse;
      reuse = null;
      return client ? Promise.resolve(client) : connect();
    }, { attemptId, inputHash, effects: 1 }, { checks: 60, intervalMs: 250 });
    for (let wait = 0; wait < 600 && !events().includes('deliver'); wait += 1) await delay(50);
    assert.ok(events().includes('deliver'));
    first.child?.kill('SIGKILL');
    const done = await finished;
    assert.deepEqual([done.outcome, done.delivered, done.next], ['APPLIED', true, 'done']);
    assert.equal(started.length, 2);
    assert.deepEqual(events(), ['check', 'deliver', 'lookup']);
  } finally { await Promise.all(started.map((client) => client.close())); }
});
