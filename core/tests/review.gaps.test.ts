import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { WebhookApprovalChannel } from '../adapters/approval-channel.ts';
import { HumanFileWatcher } from '../adapters/file-watcher.ts';
import { ensureOperatorKey, signApprovalToken } from '../adapters/operator-auth.ts';
import { hashBinding } from '../kernel/index.ts';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway } from '../mcp/server.ts';

// Operator files for this file stay in a temp directory, not in a real home.
const HOME = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-review-home-'));
process.env.CERTAL_HOME = HOME;
const { key } = ensureOperatorKey(path.join(HOME, 'operator.key'));

const node = process.execPath;

const BASE = {
  version: 1,
  profile: 'custom',
  policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
  scopes: [{ id: 'orders', classId: 'order', paths: ['orders/**'] }],
  tools: { pay: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: [node, 'deliver.mjs'] } },
  witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
};

function project(manifest: Record<string, unknown> = {}): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-review-'));
  const full = { ...BASE, ...manifest, operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } } };
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(full));
  fs.writeFileSync(path.join(dir, 'deliver.mjs'), 'process.exit(0);\n');
  return dir;
}

/** Proposes one effect and finalizes it when the gate allows the proposal. */
async function deliverKey(dir: string, effectKey: string): Promise<{ readonly decision: string; readonly reason: string }> {
  const host = await CertalHost.open({ cwd: dir, serveOperator: false, watch: false });
  try {
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('agent-a', { scopeId: 'orders' });
    if (lease.decision !== 'ALLOW' || lease.attemptId === undefined) return { decision: lease.decision, reason: lease.reason };
    const proposed = await gate.proposeBatch('agent-a', {
      attemptId: lease.attemptId,
      toolId: 'pay',
      ops: [{ objectId: 'orders/o1', field: 'qty', value: 1, effect: { key: effectKey, payload: { n: 1 } } }],
    });
    if (proposed.decision !== 'ALLOW' || proposed.attemptId === undefined) return { decision: proposed.decision, reason: proposed.reason };
    const finalized = await gate.finalizeBatch('agent-a', { attemptId: proposed.attemptId });
    return { decision: finalized.decision, reason: finalized.reason };
  } finally {
    host.close();
  }
}

test('a stateDir edit does not give an effect key a second delivery', async () => {
  const dir = project();
  try {
    const first = await deliverKey(dir, 'charge-1');
    assert.deepEqual([first.decision, first.reason], ['ALLOW', 'BATCH_FINALIZED']);
    // The same database still refuses the key. The guarantee is not only in memory.
    const again = await deliverKey(dir, 'charge-1');
    assert.deepEqual([again.decision, again.reason], ['REJECT', 'EFFECT_KEY_ALREADY_USED']);

    // The only edit is where the log lives. The commands, pins and operator keys are unchanged.
    const raw = JSON.parse(fs.readFileSync(path.join(dir, 'certal.json'), 'utf8')) as { stateDir?: string };
    raw.stateDir = 'other-state';
    fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(raw));
    const moved = await deliverKey(dir, 'charge-1');
    assert.deepEqual(
      [moved.decision, moved.reason],
      ['REJECT', 'EFFECT_KEY_ALREADY_USED'],
      'pointing stateDir at a new directory must not open a log in which charge-1 was never sent',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('a subdirectory manifest that omits stateDir keeps the parent log', async () => {
  const dir = project({ stateDir: 'secure-log' });
  const sub = path.join(dir, 'pkg');
  try {
    const first = await deliverKey(dir, 'charge-2');
    assert.deepEqual([first.decision, first.reason], ['ALLOW', 'BATCH_FINALIZED']);
    fs.mkdirSync(sub);
    // Same profile, no policy and no stateDir: a subdirectory may only tighten, so the log stays put.
    fs.writeFileSync(path.join(sub, 'certal.json'), JSON.stringify({ version: 1, profile: 'custom' }));
    const fromSub = await deliverKey(sub, 'charge-2');
    assert.deepEqual(
      [fromSub.decision, fromSub.reason],
      ['REJECT', 'EFFECT_KEY_ALREADY_USED'],
      'starting in the subdirectory must read secure-log, not a new pkg/.certal',
    );
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('an invisible character inside a pinned file name does not move it to an open scope', async () => {
  const vs = String.fromCodePoint(0xfe0f);
  const joiner = String.fromCodePoint(0x034f);
  const tag = String.fromCodePoint(0xe0001);
  const dir = project({
    scopes: [
      { id: 'database', classId: 'migration', paths: ['migrations/**'] },
      { id: 'destructive-migrations', classId: 'destructive', paths: ['**/migrations/**/*drop*', '**/migrations/**/*truncate*'] },
    ],
    pins: [{ id: 'destructive-migrations', kind: 'H', scopeId: 'destructive-migrations', classId: '*', rule: 'the file name contains drop or truncate' }],
  });
  const host = await CertalHost.open({ cwd: dir, serveOperator: false, watch: false });
  try {
    const gate = new McpGateway(host);
    const propose = async (objectId: string): Promise<string> => {
      const lease = await gate.leaseAcquire('agent-a', { scopeId: 'database' });
      assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
      const res = await gate.proposeBatch('agent-a', {
        attemptId: lease.attemptId,
        toolId: 'pay',
        ops: [{ objectId, field: 'sha256', value: 'h' }],
      });
      if (lease.attemptId !== undefined) await gate.leaseRelease('agent-a', { attemptId: lease.attemptId });
      return `${res.decision}:${res.reason}`;
    };
    // The plain name is pinned. A lease on the open scope cannot write it.
    assert.equal(await propose('migrations/002_drop_users.sql'), 'REJECT:OBJECT_OUT_OF_SCOPE');
    // The same letters with an invisible character between them still read as "drop".
    const accepted: string[] = [];
    for (const hidden of [vs, joiner, tag]) {
      const objectId = `migrations/002_dr${hidden}op_users.sql`;
      const result = await propose(objectId);
      if (result !== 'REJECT:OBJECT_OUT_OF_SCOPE') accepted.push(`${JSON.stringify(objectId)} -> ${result}`);
    }
    assert.deepEqual(accepted, []);
  } finally {
    host.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('the approval webhook does not follow a redirect', async () => {
  const stolen: string[] = [];
  const evil = http.createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on('data', (chunk: Buffer) => chunks.push(chunk));
    req.on('end', () => {
      stolen.push(Buffer.concat(chunks).toString('utf8'));
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end('{}');
    });
  });
  await new Promise<void>((resolve) => evil.listen(0, '127.0.0.1', resolve));
  const evilPort = (evil.address() as { port: number }).port;
  const good = http.createServer((_req, res) => {
    res.writeHead(307, { location: `http://127.0.0.1:${evilPort}/stolen` });
    res.end();
  });
  await new Promise<void>((resolve) => good.listen(0, '127.0.0.1', resolve));
  try {
    const goodPort = (good.address() as { port: number }).port;
    const binding = { diffHash: 'd', scopeHash: 's', inputSnapshotHash: 'i' };
    const notice = {
      attemptId: 'att-1',
      scopeId: 'orders',
      toolId: 'pay',
      reason: null,
      binding,
      bindingHash: hashBinding('d', 's', 'i'),
      diffSummary: ['orders/o1.note customer-secret'],
      expiresAtMs: Date.now() + 60_000,
    };
    const channel = new WebhookApprovalChannel(`http://127.0.0.1:${goodPort}/hook`, { [key.keyId]: key.publicKeyPem });
    assert.equal(await channel.notify(notice), null);
    assert.deepEqual(stolen, [], 'the notice must not be sent to the redirect target');

    // A token from the configured host is still accepted. This request does not redirect.
    good.removeAllListeners('request');
    good.on('request', (req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (chunk: Buffer) => chunks.push(chunk));
      req.on('end', () => {
        const token = signApprovalToken(key, {
          approvalId: 'appr-1',
          humanId: 'operator',
          attemptId: 'att-1',
          binding,
          expiresAtMs: notice.expiresAtMs,
        });
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ approvalToken: token }));
      });
    });
    assert.equal((await channel.notify(notice))?.approvalId, 'appr-1');
  } finally {
    good.close();
    evil.close();
  }
});

test('file watcher: another spelling of a file whose hash is already the slot is not a human edit', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-review-watch-'));
  try {
    fs.mkdirSync(path.join(dir, 'docs'));
    fs.writeFileSync(path.join(dir, 'docs', 'a.txt'), 'hello');
    const hash = createHash('sha256').update('hello').digest('hex');
    const edits: string[] = [];
    const watcher = new HumanFileWatcher({
      baseDir: dir,
      scopes: [{ id: 'docs', classId: 'file', paths: ['docs/**'] }],
      sink: {
        // The slot is stored under the one spelling the gate keeps.
        currentHash: (_scope, relativePath) => (relativePath === 'docs/a.txt' ? hash : undefined),
        humanEdit: async (_scope, relativePath) => { edits.push(relativePath); },
      },
    });
    // path.join collapses both of these onto docs/a.txt, which already has this hash.
    await watcher.inspect('docs/./a.txt');
    await watcher.inspect('docs//a.txt');
    assert.deepEqual(edits, []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
