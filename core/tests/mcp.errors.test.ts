import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import { ensureOperatorKey, signOperatorCommand } from '../adapters/operator-auth.ts';
import { CertalHost, readRuntimeInfo } from '../mcp/host.ts';
import { McpGateway, handleRpc, serveHttp } from '../mcp/server.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-errors-'));
process.env.CERTAL_HOME = home;
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

const detail = 'unable to open database file /srv/private/certal.db';
const generic = /^internal error \(ref [0-9a-f]{8}\)$/;
const call = { jsonrpc: '2.0', id: 7, method: 'tools/call', params: { name: 'certal_status', arguments: {} } };

/** Collects what `run` writes to stderr. */
async function stderrOf(run: () => Promise<void>): Promise<string> {
  const original = process.stderr.write;
  let text = '';
  process.stderr.write = ((chunk: string | Uint8Array) => {
    text += String(chunk);
    return true;
  }) as typeof process.stderr.write;
  try {
    await run();
  } finally {
    process.stderr.write = original;
  }
  return text;
}

/** The reply names the log entry, the log entry has the detail, the reply has not. */
function checkReply(message: string, log: string): void {
  assert.match(message, generic);
  assert.ok(log.includes(message.slice(message.indexOf('ref '), -1)), log);
  assert.ok(log.includes(detail), log);
}

async function open(serveOperator: boolean) {
  const cwd = fs.mkdtempSync(path.join(home, 'case-'));
  const { key } = ensureOperatorKey();
  fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
    version: 1, profile: 'custom',
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } },
    scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }],
    tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
  }));
  return { key, host: await CertalHost.open({ cwd, serveOperator, watch: false }) };
}

test('an unexpected failure in a tool call reaches the agent without its detail', async () => {
  const gateway = { call: async () => { throw new Error(detail); } } as unknown as McpGateway;
  let reply: unknown;
  const log = await stderrOf(async () => { reply = await handleRpc(gateway, 'alice', call); });
  const { id, error } = reply as { id: number; error: { code: number; message: string } };
  assert.equal(id, 7);
  assert.equal(error.code, -32603);
  checkReply(error.message, log);
});

test('a refused request keeps its own explanation', async () => {
  const { host } = await open(false);
  try {
    const reply = await handleRpc(new McpGateway(host), 'alice', { ...call, params: { name: 'nope', arguments: {} } });
    assert.deepEqual(reply, { jsonrpc: '2.0', id: 7, error: { code: -32602, message: 'unknown tool: nope' } });
  } finally { host.close(); }
});

test('HTTP: a reply that cannot be written answers 500 without the detail', async () => {
  // The text copy is written first, the structured copy with the whole answer. Only the second one fails.
  let copies = 0;
  const out = { toJSON: () => { copies += 1; if (copies > 1) throw new Error(detail); return {}; } };
  const served = await serveHttp({ call: async () => out } as unknown as McpGateway, '127.0.0.1', 0, ['alice']);
  try {
    let status = 0;
    let body = { error: '' };
    const log = await stderrOf(async () => {
      const response = await fetch(`http://127.0.0.1:${served.port}/mcp`, {
        method: 'POST',
        headers: { authorization: `Bearer ${served.tokens.alice}`, 'content-type': 'application/json' },
        body: JSON.stringify(call),
        signal: AbortSignal.timeout(5000),
      });
      status = response.status;
      body = await response.json() as { error: string };
    });
    assert.equal(status, 500);
    checkReply(body.error, log);
  } finally {
    served.server.close();
    served.server.closeAllConnections();
  }
});

test('operator endpoint: a failed command answers 500 without the detail', async () => {
  const { host, key } = await open(true);
  try {
    host.operatorCommand = async () => { throw new Error(detail); };
    const port = readRuntimeInfo(host.manifest.stateDir)?.operatorPort;
    assert.ok(port);
    let status = 0;
    let body = { ok: true, reason: '' };
    const log = await stderrOf(async () => {
      const response = await fetch(`http://127.0.0.1:${port}/operator`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(signOperatorCommand(key, 'status', {}, Date.now())),
        signal: AbortSignal.timeout(5000),
      });
      status = response.status;
      body = await response.json() as { ok: boolean; reason: string };
    });
    assert.equal(status, 500);
    assert.equal(body.ok, false);
    checkReply(body.reason, log);
  } finally { host.close(); }
});
