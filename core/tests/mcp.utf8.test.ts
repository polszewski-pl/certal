import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { buffer } from 'node:stream/consumers';
import { after, test } from 'node:test';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, serveHttp, serveStdio } from '../mcp/server.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-encoding-'));
process.env.CERTAL_HOME = home;
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

async function fixture() {
  const cwd = fs.mkdtempSync(path.join(home, 'case-'));
  fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
    version: 1, profile: 'custom',
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }],
    tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
  }));
  const host = await CertalHost.open({ cwd, serveOperator: false, watch: false });
  return { host, gateway: new McpGateway(host) };
}

const parseError = { jsonrpc: '2.0', id: null, error: { code: -32700, message: 'parse error' } };
const validId = 'ż🟢\uFFFD';
const valid = Buffer.from(JSON.stringify({ jsonrpc: '2.0', id: validId, method: 'tools/list' }));
const split = valid.indexOf('🟢') + 1;
const newline = Buffer.from('\n');
const acquire = Buffer.from(JSON.stringify({
  jsonrpc: '2.0', id: 'X', method: 'tools/call',
  params: { name: 'certal_lease_acquire', arguments: { scopeId: 'items' } },
}));
const bad = Buffer.from(acquire);
bad[bad.indexOf('X')] = 0xff;

test('stdio: reject invalid UTF-8 before acquiring a lease, preserve order and recover across chunks', async () => {
  const { host, gateway } = await fixture();
  try {
    const seq = host.runtime.getState().serverSeq;
    const output = new PassThrough();
    // A single read() can return only the first buffered reply on Node 26.
    const replies = buffer(output);
    await serveStdio(gateway, 'alice', Readable.from([
      valid.subarray(0, split), valid.subarray(split), newline, bad, newline,
      valid, newline, bad,
    ]), output);
    output.end();
    const messages = String(await replies).trimEnd().split('\n').map(line => JSON.parse(line));
    const afterSeq = host.runtime.getState().serverSeq;
    assert.equal(afterSeq, seq, 'no state transition on malformed input');
    assert.equal(messages.length, 4);
    assert.equal(messages[0].id, validId);
    assert.ok(messages[0].result.tools.length > 0);
    assert.deepEqual(messages[1], parseError);
    assert.deepEqual(messages[2], messages[0]);
    assert.deepEqual(messages[3], parseError);
  } finally { host.close(); }
});

test('HTTP: reject invalid UTF-8 before acquiring a lease, keep valid replacement characters', async () => {
  const { host, gateway } = await fixture();
  try {
    const http = await serveHttp(gateway, '127.0.0.1', 0, ['alice']);
    try {
      const post = (body: Uint8Array) => fetch('http://127.0.0.1:' + http.port + '/mcp', {
        method: 'POST', headers: { authorization: 'Bearer ' + http.tokens.alice, 'content-type': 'application/json' },
        body: new Uint8Array(body),
      });
      const seq = host.runtime.getState().serverSeq;
      const invalid = await post(bad);
      const response = await invalid.json();
      assert.equal(host.runtime.getState().serverSeq, seq, 'no state transition on malformed input');
      assert.equal(invalid.status, 400);
      assert.deepEqual(response, parseError);
      const ok = await post(valid);
      assert.equal(ok.status, 200);
      const list = await ok.json() as { id: string; result: { tools: unknown[] } };
      assert.equal(list.id, validId);
      assert.ok(list.result.tools.length > 0);
      const positive = await post(acquire);
      assert.equal(positive.status, 200);
      assert.equal((await positive.json() as { result: { isError: boolean } }).result.isError, false);
      assert.ok(host.runtime.getState().serverSeq > seq);
    } finally { http.server.close(); }
  } finally { host.close(); }
});
