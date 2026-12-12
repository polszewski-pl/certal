import assert from 'node:assert/strict';
import test from 'node:test';
import { CertalRuntime, InMemoryStore, SQLiteStore, replayFromStore } from '../runtime/index.ts';

const auth = { origin: { kind: 'Human' as const, actorId: 'tester' }, roles: ['operator'], authMethod: 'session' };
const edit = { kind: 'HumanEdit' as const, scopeId: 'demo', classId: 'style', objectId: 'item', field: 'label', value: 'a' };

for (const kind of ['sqlite', 'memory']) {
  const createStore = () => kind === 'sqlite' ? new SQLiteStore(':memory:') : new InMemoryStore();

  test(`${kind}: cold start reads only the tail, even with repeated conflicts on a checkpoint operation`, async (t) => {
    const store = createStore();
    t.after(() => store.close());
    const rt = new CertalRuntime({ store, clock: () => 1000 });
    const indexes = [
      t.mock.method(store, 'readOpIndexUpTo'),
      t.mock.method(store, 'readSpentApprovalsUpTo'),
      t.mock.method(store, 'readClustersUpTo'),
      t.mock.method(store, 'readEffectKeysUpTo'),
    ];
    assert.equal((await rt.submit('first', auth, edit)).decision.code, 'ALLOW');
    rt.saveCheckpoint();
    const empty = store.replay();
    assert.equal(empty.stateHash, rt.getStateHash());
    assert.equal(empty.replayedEntries, 0);
    assert.equal((await rt.submit('later', auth, { ...edit, value: 'b' })).decision.code, 'ALLOW');
    for (let i = 0; i < 2; i++) {
      const conflict = await rt.submit('first', auth, { ...edit, value: 'c' });
      assert.equal(conflict.decision.reason, 'OP_ID_CONFLICT');
    }
    const current = store.replay();
    assert.equal(current.replayedEntries, 3);
    assert.equal(current.stateHash, rt.getStateHash());
    assert.deepEqual(indexes.map((fn) => fn.mock.callCount()), [0, 0, 0, 0]);
    const audited = replayFromStore(store, undefined, { fromGenesis: true, audit: true });
    assert.equal(audited.stateHash, current.stateHash);
    assert.equal(audited.replayedEntries, 4);
    assert.deepEqual(indexes.map((fn) => fn.mock.callCount()), [1, 1, 0, 1]);
  });

  test(`${kind}: lookups at a checkpoint cannot see newer operations, approvals, effects or cluster outcomes`, async (t) => {
    const source = new InMemoryStore();
    const store = createStore();
    t.after(() => { source.close(); store.close(); });
    const rt = new CertalRuntime({ store: source, clock: () => 1000 });
    await rt.submit('first', auth, edit);
    await rt.submit('later', auth, { ...edit, value: 'b' });
    // The test fixture populates the store's four indexes directly, without running a transport.
    for (const { entry, envelope } of source.readLogFrom(0)) {
      const id = entry.opId;
      store.commitStep(entry, envelope, [{
        kind: 'Deliver', effectId: id, effectKey: id, batchId: id, scopeId: 'demo', classId: 'style',
        recipientId: 'demo', supportsCas: true, payload: { id }, approvalExpiresAtMs: null, postCommitScopeHash: 'scope',
        binding: { diffHash: 'diff', scopeHash: 'scope', inputSnapshotHash: 'snapshot' },
      }], 1000, {
        spentApprovalId: id,
        clusterUpdate: { toolId: 'demo', clusterId: 'c', firstSeq: entry.serverSeq, outcome: id === 'first' ? 'CLEAN' : 'VIOLATION' },
      });
    }
    const at = store.checkpointIndex(1);
    assert.equal(at.lookupOpId('first')?.serverSeq, 1);
    assert.equal(at.lookupOpId('later'), null);
    assert.equal(at.isApprovalSpent('first'), true);
    assert.equal(at.isApprovalSpent('later'), false);
    assert.equal(at.lookupEffectKey('demo', 'first')?.effectId, 'first');
    assert.equal(at.lookupEffectKey('demo', 'later'), null);
    assert.equal(at.lookupEffectKey('other', 'first'), null);
    assert.equal(store.checkpointIndex(0).lookupClusterOutcome('demo', 'c'), null);
    assert.equal(at.lookupClusterOutcome('demo', 'c'), 'CLEAN');
    assert.equal(store.checkpointIndex(2).lookupClusterOutcome('demo', 'c'), 'VIOLATION');
  });
}
