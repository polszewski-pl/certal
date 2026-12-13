import assert from 'node:assert/strict';
import { randomBytes } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { test, type TestContext } from 'node:test';
import { AgentGateway, CommandWitness, InMemoryReferenceAdapter, OperatorConsole, WitnessService } from '../adapters/index.ts';
import { createKeyringSignatureVerifier, signApprovalHmac } from '../kernel/index.ts';
import { CertalRuntime, OutboxWorker, SQLiteStore } from '../runtime/index.ts';
import { digest, fixture, main, timeout } from './git-receiver-fixture.ts';

async function queued(t: TestContext) {
  // Close SQLite before the fixture removes its temporary directory on Windows.
  t.after(() => current?.runtime.close());
  let current: ReturnType<typeof open>;
  const f = fixture(t);
  f.run(['config', 'user.name', 'Fixture']);
  f.run(['config', 'user.email', 'fixture@example.invalid']);
  f.run(['config', 'core.logAllRefUpdates', 'always']);
  const { record, payload, target } = f.candidate('promotion').proposal();
  const { scopeId, classId, recipientId: toolId, effectKey } = record;
  const db = path.join(f.root, 'outbox.sqlite');
  const signingMaterial = randomBytes(32).toString('hex');
  const signatureVerifier = createKeyringSignatureVerifier({ hmacSecrets: { reviewer: signingMaterial } });
  let now = 100_000;
  const calls: string[] = [];

  function open() {
    const store = new SQLiteStore(db);
    const runtime = new CertalRuntime({
      store, clock: () => now, hooks: { signatureVerifier },
      // Dedicated SDK fixture as in the quickstart. A new SHADOW tool cannot send effects.
      policyOverrides: { requiredWitnessStages: ['L0'], enforceAutonomyLadder: false },
    });
    const transport = f.transport();
    const worker = new OutboxWorker(store, {
      async deliver(item) {
        calls.push('deliver:' + store.getOutboxRecord(item.effectId)?.status);
        const answer = await transport.deliver(item);
        if (answer.status === 'APPLIED') throw new Error('REPLY_LOST');
        return answer;
      },
      reconcile(item) { calls.push('reconcile'); return transport.reconcile(item); },
      compensate(item) { calls.push('compensate'); return transport.compensate(item); },
    }, runtime, {
      preflightCheck(item, state, time) { calls.push('preflight'); return f.preflight(item, state, time); },
    });
    return { runtime, store, worker };
  }
  current = open();
  const { runtime, store } = current;
  const witness = new CommandWitness({
    L0: { command: f.command('witness'), budgetCpuMs: timeout, requireNearMiss: false, resultMode: 'json-v1' },
  }, f.root);
  // The SDK supplies a verification intent. Read the bound operations from the actual pending attempt.
  class GitAdapter extends InMemoryReferenceAdapter {
    override async runStage(intent: Parameters<InMemoryReferenceAdapter['runStage']>[0]) {
      const attempt = runtime.getState().activeAttempts.find(a => a.attemptId === intent.attemptId);
      assert.ok(attempt?.binding);
      const proof = await witness.runStage({ ...intent, scopeId, classId, toolId, ops: attempt.ops, binding: attempt.binding });
      assert.equal(proof.verdict, 'PASS');
      assert.match(proof.evidenceDigest ?? '', /^[a-f0-9]{64}$/);
      return proof;
    }
  }
  const adapter = new GitAdapter();
  const operator = new OperatorConsole(runtime.createPort(['Human']), data => ({
    algorithm: 'HMAC-SHA256', keyId: 'reviewer', value: signApprovalHmac(signingMaterial, data),
  }));
  const agent = new AgentGateway({
    adapter, agentPort: runtime.createPort(['Agent']), witness: new WitnessService(runtime.createPort(['System']), adapter),
    approvals: {
      async requestApproval({ attemptId }) {
        const decision = { approvalId: 'reviewed', humanId: 'reviewer', ttlMs: 120_000 };
        const granted = await operator.grantApproval('grant', attemptId, decision);
        assert.equal(granted.decision.code, 'ALLOW', granted.decision.reason);
        return decision.approvalId;
      },
    },
  });
  const result = await agent.executeToolCall({
    opId: 'promote', attemptId: 'attempt', taskId: 'task', executorId: 'client', scopeId, classId, toolId,
    domainObjectId: 'main', rawInputs: payload, confidence: 'exact',
    ops: [{
      opIndex: 0, objectId: 'main', classId, field: 'head', expectedBeforeRev: 0, beforeValue: null,
      afterValue: target, reversibility: 'IRREVERSIBLE',
      externalEffect: { effectKey, recipientId: toolId, supportsCas: false, actionPayload: payload },
    }],
  });
  assert.equal(result.finalized, true, result.reason);
  assert.deepEqual(result.state.spentApprovals, ['reviewed']);
  const effect = result.state.effects[0]!;
  const original = store.getOutboxRecord(effect.effectId);
  assert.equal(original?.status, 'INTENT');
  assert.equal(f.head(), f.base);
  return {
    f, calls, operator, target, original, first: current.worker,
    status: () => current.store.getOutboxRecord(effect.effectId)?.status,
    kernel: () => current.runtime.getState().effects[0]?.status,
    async restart() {
      const due = current.store.nextActionAt();
      assert.ok(due !== null && due > now);
      current.runtime.close();
      current = open();
      assert.equal(await current.worker.recoverInFlight(), 0);
      assert.equal(current.store.nextActionAt(), due);
      assert.equal(await current.worker.processOnce(), 0);
      now = due;
      return current.worker;
    },
  };
}

test('Git outbox: lost reply after commit survives restart, lookup only, exact duplicate has no second effect', async t => {
  const q = await queued(t);
  const { f, target, original } = q;
  assert.equal(await q.first.processOnce(), 1);
  assert.equal(q.status(), 'UNKNOWN');
  assert.equal(q.kernel(), 'UNKNOWN');
  assert.equal(f.head(), target);
  const receipt = 'refs/certal/receipts/' + digest(original.effectKey);
  assert.equal(f.receipts(), receipt);
  const headLog = () => f.run(['reflog', 'show', '--format=%H', main]);
  assert.equal(headLog(), target);
  const second = await q.restart();
  assert.equal(q.status(), 'UNKNOWN');
  assert.equal(await second.processOnce(), 1);
  assert.equal(q.status(), 'APPLIED');
  assert.equal(q.kernel(), 'APPLIED');
  assert.equal(await second.processOnce(), 0);
  assert.deepEqual(q.calls, ['preflight', 'deliver:IN_FLIGHT', 'reconcile']);
  // A separate caller submits the exact original request after the worker has finished.
  assert.deepEqual(await f.transport().deliver(original), { status: 'APPLIED' });
  assert.equal(headLog(), target);
  assert.equal(f.head(), target);
  assert.equal(f.receipts(), receipt);
  // git reflog show walks commits and omits blob refs. Read the fixture's files-backend log directly.
  const blob = f.run(['rev-parse', receipt]);
  const entries = fs.readFileSync(path.join(f.root, 'bare', 'logs', receipt), 'utf8').trim().split('\n');
  assert.deepEqual(entries.map(line => line.split(' ').slice(0, 2)), [['0'.repeat(blob.length), blob]]);
});

for (const stale of ['scope', 'base']) {
  test('Git outbox: stale ' + stale + ' after verification stops before delivery', async t => {
    const q = await queued(t);
    const { f } = q;
    let expected = f.base;
    if (stale === 'scope') {
      const edit = await q.operator.humanEdit('reviewer', 'project', 'branch', 'other', 'note', 'changed');
      assert.equal(edit.decision.code, 'ALLOW', edit.decision.reason);
    } else {
      expected = f.commit('independent', f.base).target;
      f.run(['update-ref', main, expected, f.base]);
    }
    assert.equal(await q.first.processOnce(), 1);
    assert.equal(q.status(), 'EXPIRED_BEFORE_SEND');
    assert.equal(q.kernel(), 'ABORTED_EXPIRED');
    assert.deepEqual(q.calls, stale === 'scope' ? [] : ['preflight']);
    assert.equal(f.head(), expected);
    assert.equal(f.receipts(), '');
  });
}

test('Git receiver: a correctly hashed review cannot substitute a different snapshot', async t => {
  const f = fixture(t);
  const { payload, record } = f.candidate('mismatch').proposal();
  const review = JSON.parse(fs.readFileSync(path.join(f.reviews, payload.review + '.json'), 'utf8'));
  review.inputHash = digest('wrong snapshot');
  review.operationId = 'stopbar:' + review.evidenceDigest + ':' + review.inputHash;
  const bytes = JSON.stringify(review);
  const id = digest(bytes);
  fs.writeFileSync(path.join(f.reviews, id + '.json'), bytes, { flag: 'wx' });
  const mismatch = { ...record, payloadJson: JSON.stringify({ ...payload, review: id }) };
  assert.equal((await f.check(mismatch)).ok, false);
  assert.deepEqual(await f.transport().deliver(mismatch), { status: 'REFUSED', reason: 'SNAPSHOT_MISMATCH' });
  assert.equal(f.head(), f.base);
  assert.equal(f.receipts(), '');
});
