import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { CommandWitness } from '../adapters/commands.ts';
import { validateManifest } from '../adapters/manifest.ts';
import { toStateOps } from '../mcp/server.ts';

import { digest, examples, fixture, main, timeout } from './git-receiver-fixture.ts';

test('Git receiver: structured witness and preflight are read-only, lost reply is reconciled from Git', async (t) => {
  const f = fixture(t);
  const { record, payload, target } = f.candidate('one').proposal();
  const witness = new CommandWitness({ L0: { command: f.command('witness'), budgetCpuMs: timeout,
    requireNearMiss: false, resultMode: 'json-v1' } }, f.root);
  const ctx = {
    verifyId: 'v', attemptId: 'a', scopeId: record.scopeId, classId: record.classId, toolId: record.recipientId,
    stage: 'L0' as const, budgetCpuMs: timeout, requireNearMiss: false,
    binding: { inputSnapshotHash: digest('state'), scopeHash: digest('project'), diffHash: digest('diff') },
    ops: [{ opIndex: 0, objectId: 'main', classId: record.classId, field: 'head', expectedBeforeRev: 1,
      beforeValue: f.base, afterValue: target, reversibility: 'IRREVERSIBLE' as const,
      externalEffect: { effectKey: record.effectKey, recipientId: 'promote', supportsCas: true, actionPayload: payload } }],
  };
  const proof = await witness.runStage(ctx);
  assert.equal(proof.verdict, 'PASS');
  assert.match(proof.evidenceDigest ?? '', /^[a-f0-9]{64}$/);
  assert.equal((await witness.runStage({ ...ctx, ops: ctx.ops.map(op => ({ ...op, afterValue: f.base })) })).verdict, 'FAIL');
  assert.deepEqual(await f.check(record), { ok: true });
  assert.equal(f.head(), f.base);
  assert.equal(f.receipts(), '');
  await f.transport().deliver(record); // The caller lost the answer. A fresh process reads only Git.
  assert.deepEqual(await f.transport().reconcile(record), { status: 'APPLIED' });
  assert.equal(f.head(), target);
  const ref = f.receipts();
  assert.equal(ref, 'refs/certal/receipts/' + digest(record.effectKey));
  assert.deepEqual(await f.transport().deliver(record), { status: 'APPLIED' });
  assert.equal(f.receipts(), ref);
  const next = f.commit('next', target).target;
  f.run(['update-ref', main, next, target]);
  assert.deepEqual(await f.transport().reconcile(record), { status: 'APPLIED' });
  assert.equal(f.head(), next);
});

test('Git receiver: two processes propose different successors to the same base', async (t) => {
  const f = fixture(t);
  const attempts = ['first', 'second'].map(name => f.candidate(name).proposal());
  const results = await Promise.all(attempts.map(({ record }) => f.transport().deliver(record)));
  const winners = results.flatMap((r, i) => r.status === 'APPLIED' ? [attempts[i]!] : []);
  assert.equal(winners.length, 1);
  assert.equal(f.head(), winners[0]!.target);
  assert.equal(f.receipts(), 'refs/certal/receipts/' + digest(winners[0]!.record.effectKey));
  const other = attempts.find(a => a !== winners[0])!;
  assert.equal((await f.transport().reconcile(other.record)).status, 'UNKNOWN');
  assert.equal((await f.transport().deliver(other.record)).status, 'REFUSED');
  assert.equal(f.head(), winners[0]!.target);
});

test('Git receiver: branch movement after preflight is never proof of delivery', async (t) => {
  const f = fixture(t);
  const { record, target } = f.candidate('pending').proposal();
  assert.deepEqual(await f.check(record), { ok: true });
  f.run(['update-ref', main, target, f.base]);
  assert.equal((await f.check(record)).ok, false);
  assert.deepEqual(await f.transport().deliver(record), { status: 'REFUSED', reason: 'STALE_BASE' });
  assert.equal((await f.transport().reconcile(record)).status, 'UNKNOWN');
  assert.equal(f.head(), target);
  assert.equal(f.receipts(), '');
});

test('Git receiver: evidence must describe the target commit and its actual index snapshot', (t) => {
  const f = fixture(t);
  const c = f.candidate('unrelated', f.commit('other-root').target);
  assert.equal(c.issue().status, 2);
  const d = f.candidate('changed');
  const fake = digest('different files');
  d.report.repository.snapshot = d.report.repository.workingTreeSnapshot = fake;
  d.report.evidence.inputHash = d.report.evidence.scope.countedSnapshot = fake;
  d.report.evidence.operationId = 'stopbar:' + d.report.log.sha256 + ':' + fake;
  assert.equal(d.issue().status, 2);
  const e = f.candidate('not-tested');
  e.report.evidence.scope.fullTests = 'UNKNOWN';
  assert.equal(e.issue().status, 2);
  assert.deepEqual(fs.readdirSync(f.reviews), []);
  assert.equal(f.head(), f.base);
});

test('Git receiver: changed scope, changed payload, key reuse and damaged evidence cannot advance main', async (t) => {
  const f = fixture(t);
  const { record, payload, target } = f.candidate('a').proposal();
  const other = f.candidate('b').proposal();
  const wrong = { ...record, scopeId: 'elsewhere' };
  assert.equal((await f.check(wrong)).ok, false);
  assert.equal((await f.transport().deliver(wrong)).status, 'REFUSED');
  const changed = { ...record, payloadJson: JSON.stringify({ ...payload, tree: other.payload.tree }) };
  assert.equal((await f.transport().deliver(changed)).status, 'REFUSED');
  fs.appendFileSync(path.join(f.reviews, other.payload.review + '.json'), ' ');
  assert.equal((await f.transport().deliver(other.record)).status, 'REFUSED');
  assert.equal(f.head(), f.base);
  assert.equal(f.receipts(), '');
  assert.equal((await f.transport().deliver(record)).status, 'APPLIED');
  const reuse = { ...record, effectId: 'another-effect' };
  assert.deepEqual(await f.transport().deliver(reuse), { status: 'REFUSED', reason: 'KEY_CONFLICT' });
  assert.equal((await f.transport().reconcile(reuse)).status, 'REFUSED');
  assert.equal(f.head(), target);
});

test('Git receiver: failed ref transaction leaves no receipt and no branch movement', async (t) => {
  const f = fixture(t);
  const { record } = f.candidate('locked').proposal();
  const lock = path.join(f.root, 'bare', main + '.lock');
  fs.writeFileSync(lock, '', { flag: 'wx' });
  assert.equal((await f.transport().deliver(record)).status, 'UNKNOWN');
  assert.equal((await f.transport().reconcile(record)).status, 'UNKNOWN');
  assert.equal(f.head(), f.base);
  assert.equal(f.receipts(), '');
});

test('Git receiver: documented manifest and first MCP proposal need no automatic compensation', async (t) => {
  const docs = fs.readFileSync(path.join(examples, 'README.md'), 'utf8');
  const [manifest, sample] = [...docs.matchAll(/~~~json([\s\S]*?)~~~/g)].map(m => JSON.parse(m[1]!));
  assert.deepEqual(validateManifest(manifest), []);
  const tool = manifest.tools.promote;
  assert.equal(tool.supportsCas, false);
  const f = fixture(t);
  const { payload, target } = f.candidate('first-promotion').proposal();
  const proposal = { ...sample, value: target, effect: { ...sample.effect, payload } };
  const ops = toStateOps([proposal], [proposal.objectId], 'branch', 'promote', tool, () => undefined);
  const stage = manifest.witness.L0;
  const witness = new CommandWitness({ L0: { ...stage, command: f.command(stage.command[2]) } }, f.root);
  const proof = await witness.runStage({
    verifyId: 'v', attemptId: 'a', scopeId: manifest.scopes[0].id, classId: manifest.scopes[0].classId, toolId: 'promote',
    stage: 'L0', budgetCpuMs: stage.budgetCpuMs, requireNearMiss: false, ops,
    binding: { inputSnapshotHash: digest('state'), scopeHash: digest('project'), diffHash: digest('diff') },
  });
  assert.equal(proof.verdict, 'PASS');
  assert.equal(f.head(), payload.base);
  assert.equal(f.receipts(), '');
});
