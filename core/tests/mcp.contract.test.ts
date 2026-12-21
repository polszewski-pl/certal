import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { after, test } from 'node:test';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, TOOLS, handleRpc, serveHttp, serveStdio } from '../mcp/server.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-contract-'));
process.env.CERTAL_HOME = home;
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));
async function project() {
  const cwd = fs.mkdtempSync(path.join(home, 'case-'));
  fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
    version: 1, profile: 'custom',
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }],
    tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
  }));
  return CertalHost.open({ cwd, serveOperator: false, watch: false });
}

type Obj = Record<string, unknown>;
// The exact keyword subset used by the output contracts. Fail on newly introduced keywords.
function conforms(schema: Obj, value: unknown): boolean {
  const obj = value as Obj;
  for (const [keyword, rule] of Object.entries(schema)) {
    switch (keyword) {
      case 'type': {
        const actual = Array.isArray(value) ? 'array' : value === null ? 'null' : Number.isInteger(value) ? 'integer' : typeof value;
        if (actual !== rule) return false;
        break;
      }
      case 'required': if (!(rule as string[]).every(k => Object.hasOwn(obj, k))) return false; break;
      case 'properties':
        for (const [k, child] of Object.entries(rule as Record<string, Obj>)) {
          if (Object.hasOwn(obj, k) && !conforms(child, obj[k])) return false;
        }
        break;
      case 'items': if (!(value as unknown[]).every(v => conforms(rule as Obj, v))) return false; break;
      case 'enum': if (!(rule as unknown[]).includes(value)) return false; break;
      case 'const': if (rule !== value) return false; break;
      case 'minLength': if (Array.from(value as string).length < Number(rule)) return false; break;
      case 'pattern': if (!new RegExp(String(rule), 'u').test(String(value))) return false; break;
      case 'oneOf': if ((rule as Obj[]).filter(s => conforms(s, value)).length !== 1) return false; break;
      default: assert.fail('Unhandled output keyword: ' + keyword);
    }
  }
  return true;
}
const request = (name: string, args: Obj) => ({ jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name, arguments: args } });
function response(raw: unknown, name: string, error: boolean) {
  const { result } = raw as { result: { isError: boolean; structuredContent: Obj; content: [{ text: string }] } };
  assert.equal(result.isError, error, name);
  const out = JSON.parse(result.content[0].text) as Obj;
  assert.deepEqual(result.structuredContent, out);
  const tool = TOOLS.find(t => t.name === name);
  assert.ok(tool);
  assert.ok(conforms(tool.outputSchema, out), name);
  const corrupt = 'decision' in out ? { ...out, retryable: 'false' } : { ...out, leases: {} };
  assert.equal(conforms(tool.outputSchema, corrupt), false, name);
  return out;
}

test('all five MCP output contracts accept success, refusal and recovered receipts and reject corrupt results', async () => {
  const host = await project();
  try {
    const gate = new McpGateway(host);
    const seen = new Set<string>();
    const call = async (name: string, args: Obj, error = false) => {
      const out = response(await handleRpc(gate, 'alice', request(name, args)), name, error);
      if (!error) seen.add(name);
      return out;
    };
    for (const t of TOOLS) await call(t.name, t.name === 'certal_lease_acquire' ? { scopeId: 'other' } : { attemptId: 'absent' }, true);
    await call('certal_status', {});
    const acquire = () => call('certal_lease_acquire', { scopeId: 'items' });
    await call('certal_lease_release', { attemptId: (await acquire()).attemptId });
    const { attemptId } = await acquire();
    const proposal = await call('certal_propose_batch', { attemptId, toolId: 'edit', ops: [{ objectId: 'items/1', field: 'name', value: 'new' }] });
    const query = { attemptId, inputHash: proposal.inputHash };
    const first = await call('certal_finalize_batch', query);
    const before = host.runtime.getState().serverSeq;
    const receipt = await call('certal_status', { batchId: first.batchId });
    assert.equal(receipt.recoveryStatus, 'APPLIED');
    assert.deepEqual(await call('certal_finalize_batch', query), receipt);
    assert.equal(host.runtime.getState().serverSeq, before);
    assert.equal(seen.size, 5);
    assert.deepEqual(seen, new Set(TOOLS.map(t => t.name)));
    const schema = TOOLS.find(t => t.name === 'certal_status')!.outputSchema;
    for (const invalid of [{ evidence: {} }, { effects: [{ status: 'APPLIED' }] }, { canRedeliver: true }, { inputHash: 'invalid' }]) {
      assert.equal(conforms(schema, { ...receipt, ...invalid }), false);
    }
  } finally { host.close(); }
});

test('MCP rejects oversized identifiers before mutation, without echo, on both transports', async () => {
  const host = await project();
  try {
    const gate = new McpGateway(host);
    const seq = host.runtime.getState().serverSeq;
    const limit = 4096;
    const edge = '🟢'.repeat(limit);
    const acquire = 'certal_lease_acquire';
    const normal = response(await handleRpc(gate, 'alice', request(acquire, { scopeId: edge })), acquire, true);
    assert.equal(normal.scopeId, edge);
    assert.equal(normal.reason, 'SCOPE_UNDECLARED');
    const http = await serveHttp(gate, '127.0.0.1', 0, ['alice']);
    try {
      for (const [name, keys] of Object.entries({
        certal_lease_acquire: ['scopeId', 'classId'], certal_lease_release: ['attemptId'],
        certal_propose_batch: ['attemptId', 'toolId', 'taskId'], certal_finalize_batch: ['attemptId'],
        certal_status: ['attemptId', 'batchId'],
      })) {
        for (const key of keys) {
          const value = key === 'scopeId' ? 'x'.repeat(100_000) : edge + 'X';
          const args = { ...(key === 'classId' ? { scopeId: 'items' } : {}), [key]: value };
          const body = JSON.stringify(request(name, args));
          const output = new PassThrough();
          await serveStdio(gate, 'alice', Readable.from([body + '\n']), output);
          const line = String(output.read());
          assert.ok(Buffer.byteLength(line) < 1024, name + ' ' + key + ' echoed a long identifier');
          const refusal = response(JSON.parse(line), name, true);
          assert.equal(refusal.reason, 'IDENTIFIER_TOO_LONG');
          assert.equal(refusal.scopeId, '*');
          assert.equal(refusal.attemptId, undefined);
          const res = await fetch('http://127.0.0.1:' + http.port + '/mcp', {
            method: 'POST', headers: { authorization: 'Bearer ' + http.tokens.alice, 'content-type': 'application/json' }, body,
          });
          assert.equal(res.status, 200);
          const answer = await res.text();
          assert.ok(Buffer.byteLength(answer) < 1024);
          assert.deepEqual(response(JSON.parse(answer), name, true), refusal);
          const props = TOOLS.find(t => t.name === name)!.inputSchema.properties as Record<string, Obj>;
          assert.equal(props[key]?.maxLength, limit);
          assert.equal(host.runtime.getState().serverSeq, seq);
        }
      }
    } finally { http.server.close(); }
  } finally { host.close(); }
});

test('a generated attempt must fit the recovery query before the lease is taken', async () => {
  const host = await project();
  try {
    const gate = new McpGateway(host);
    const before = host.runtime.getState().serverSeq;
    const reply = await gate.leaseAcquire('a'.repeat(4096), { scopeId: 'items' });
    assert.equal(reply.reason, 'IDENTIFIER_TOO_LONG');
    assert.equal(reply.attemptId, undefined);
    assert.equal(host.runtime.getState().serverSeq, before);
  } finally { host.close(); }
});
