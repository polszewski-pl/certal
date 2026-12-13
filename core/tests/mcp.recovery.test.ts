import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { after, test } from 'node:test';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, TOOLS, handleRpc, serveHttp, serveStdio } from '../mcp/server.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-recovery-'));
process.env.CERTAL_HOME = home;
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

const request = (args: object, name = 'certal_status') => ({
  jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args },
});
function resultOf(message: unknown, error = false) {
  const { result } = message as { result: { content: [{ text: string }]; structuredContent: Record<string, unknown>; isError: boolean } };
  assert.equal(result.isError, error);
  assert.deepEqual(result.structuredContent, JSON.parse(result.content[0].text));
  return result.structuredContent;
}

async function project(key: string) {
  const cwd = fs.mkdtempSync(path.join(home, 'case-'));
  const command = (phase: string) => [process.execPath, 'receiver.mjs', phase];
  fs.writeFileSync(path.join(cwd, 'receiver.mjs'), `
    import fs from 'node:fs';
    const {effectKey} = JSON.parse(fs.readFileSync(0,'utf8'));
    const phase = process.argv[2];
    fs.appendFileSync('events', phase + ' ');
    if (phase === 'deliver') process.exitCode = effectKey === 'refuse' ? 2 : 1;
  `);
  fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
    version: 1, profile: 'custom',
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }],
    tools: { save: { reversibility: 'REVERSIBLE', supportsCas: false, preflightCommand: command('check'), deliverCommand: command('deliver'), reconcileCommand: command('lookup') } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
  }));
  let now = Date.now();
  const open = () => CertalHost.open({ cwd, serveOperator: false, watch: false, clock: () => now });
  const host = await open();
  try {
    const gate = new McpGateway(host);
    const { attemptId } = await gate.leaseAcquire('alice', { scopeId: 'items' });
    assert.ok(attemptId);
    const proposal = await gate.proposeBatch('alice', { attemptId, toolId: 'save', ops: [
      { objectId: 'items/1', field: 'name', value: 'new', effect: { key, payload: { number: 42 } } },
    ] });
    assert.equal(proposal.decision, 'ALLOW', proposal.reason);
    return { gate, host, attemptId, proposal, open, cwd, advance: (due: number) => { now = due; },
      events: () => fs.readFileSync(path.join(cwd, 'events'), 'utf8').trim().split(' ') };
  } catch (error) {
    host.close();
    throw error;
  }
}

test('every MCP tool advertises an object result and preserves the JSON text', async () => {
  for (const tool of TOOLS) assert.equal(tool.outputSchema.type, 'object', tool.name);
  const { gate, host, attemptId } = await project('schema');
  try {
    resultOf(await handleRpc(gate, 'alice', request({})));
    resultOf(await handleRpc(gate, 'bob', request({ attemptId }, 'certal_lease_release')), true);
    for (const invalid of [{ attemptId, batchId: 'other' }, { attemptId: 1 }, { inputHash: '0'.repeat(64) }, { attemptId, inputHash: 'bad' }]) {
      assert.equal(resultOf(await handleRpc(gate, 'alice', request(invalid)), true).reason, 'INVALID_RECEIPT_QUERY');
    }
  } finally { host.close(); }
});

test('lost finalize reply survives restart, stale input and duplicate finalize never deliver again', async () => {
  const p = await project('unknown');
  const { attemptId } = p;
  try {
    assert.equal((await p.gate.finalizeBatch('alice', { attemptId })).decision, 'ALLOW');
  } finally { p.host.close(); }
  const host = await p.open();
  try {
    const gate = new McpGateway(host);
    const before = host.runtime.getState().serverSeq;
    const receipt = resultOf(await handleRpc(gate, 'alice', request({ attemptId })));
    assert.equal(receipt.recoveryStatus, 'UNKNOWN');
    assert.equal(receipt.deliveryStatus, 'PENDING');
    assert.equal(receipt.canCheckStatus, true);
    assert.equal(receipt.canRedeliver, false);
    assert.equal(receipt.retryable, false);
    assert.equal(receipt.nextLegalAction, 'certal_status');
    assert.match(String(receipt.inputHash), /^[a-f0-9]{64}$/);
    assert.equal(receipt.inputHash, (p.proposal as { inputHash?: string }).inputHash);
    const query = { attemptId, inputHash: receipt.inputHash };
    assert.deepEqual(await gate.finalizeBatch('alice', query), receipt);
    assert.deepEqual(await gate.call('alice', 'certal_status', { batchId: receipt.batchId }), receipt);
    for (const name of ['certal_status', 'certal_finalize_batch']) {
      const conflict = resultOf(await handleRpc(gate, 'alice', request({ attemptId, inputHash: '0'.repeat(64) }, name)), true);
      assert.equal(conflict.reason, 'INPUT_HASH_CONFLICT');
      assert.equal(conflict.retryable, false);
      assert.equal(conflict.evidence, undefined);
    }
    assert.equal(host.runtime.getState().serverSeq, before);
    assert.deepEqual(p.events(), ['check', 'deliver']);
    const due = host.runtime.getStore().nextActionAt?.();
    assert.ok(due);
    p.advance(due);
    await host.drainOutbox();
    const applied = resultOf(await handleRpc(gate, 'alice', request(query)));
    assert.equal(applied.recoveryStatus, 'APPLIED');
    assert.equal(applied.nextLegalAction, 'done');
    assert.deepEqual(await gate.finalizeBatch('alice', query), applied);
    assert.deepEqual(p.events(), ['check', 'deliver', 'lookup']);
  } finally { host.close(); }
});

test('CLI, stdio and authenticated HTTP agree on refusal, another agent cannot read either identifier', async () => {
  const { cwd, host, gate, attemptId, proposal } = await project('refuse');
  try {
    const inputHash = (proposal as { inputHash?: string }).inputHash;
    const query = { attemptId, inputHash };
    const pending = resultOf(await handleRpc(gate, 'alice', request(query)));
    assert.equal(pending.recoveryStatus, 'PENDING');
    assert.deepEqual((await gate.call('bob', 'certal_status', {}) as { leases: unknown[] }).leases, []);
    const wrong = await gate.finalizeBatch('alice', { attemptId, inputHash: '0'.repeat(64) });
    assert.equal(wrong.reason, 'INPUT_HASH_CONFLICT');
    assert.equal(host.runtime.getState().batches.length, 0);
    const { batchId } = await gate.finalizeBatch('alice', query);
    assert.ok(batchId);
    const output = new PassThrough();
    await serveStdio(gate, 'alice', Readable.from([JSON.stringify(request(query)) + '\n']), output);
    const receipt = resultOf(JSON.parse(String(output.read())));
    assert.equal(receipt.recoveryStatus, 'REFUSED');
    assert.equal(receipt.deliveryStatus, 'FAILED');
    assert.equal(receipt.nextLegalAction, 'stop_and_ask_operator');
    const http = await serveHttp(gate, '127.0.0.1', 0, ['alice', 'bob']);
    try {
      const call = async (agent: string, args: object) => {
        const response = await fetch('http://127.0.0.1:' + http.port + '/mcp', {
          method: 'POST', headers: { authorization: 'Bearer ' + http.tokens[agent], 'content-type': 'application/json' },
          body: JSON.stringify(request(args)),
        });
        assert.equal(response.status, 200);
        return response.json();
      };
      assert.deepEqual(resultOf(await call('alice', query)), receipt);
      const absent = resultOf(await call('bob', { attemptId: 'absent' }), true);
      assert.equal(absent.reason, 'ATTEMPT_NOT_FOUND');
      assert.equal(absent.evidence, undefined);
      for (const args of [query, { batchId }, { attemptId, inputHash: '0'.repeat(64) }]) {
        assert.deepEqual(resultOf(await call('bob', args), true), absent);
      }
    } finally { http.server.close(); }
    const cli = spawnSync(process.execPath, ['bin/certal.mjs', 'status', '--agent', '--cwd', cwd, '--agent-id', 'alice', '--attempt', attemptId, '--input-hash', String(inputHash)], { encoding: 'utf8' });
    assert.equal(cli.status, 0, cli.stderr);
    assert.deepEqual(JSON.parse(cli.stdout), receipt);
  } finally { host.close(); }
});
