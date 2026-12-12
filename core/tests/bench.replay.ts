// node core/tests/bench.replay.ts
// Each case gets a fresh Node process, one synthetic SQLite database and one warmup.
// RSS and heap are sampled after every replay. Peak RSS includes setup and warmup.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { CertalRuntime, SQLiteStore, replayFromStore } from '../runtime/index.ts';

const samples = 20;
function distribution(values: number[]) {
  const sorted = values.slice().sort((a, b) => a - b);
  assert.equal(sorted.length, samples);
  const p = (fraction: number) => Number(sorted[Math.ceil(sorted.length * fraction) - 1]!.toFixed(3));
  return { p50: p(0.5), p95: p(0.95) };
}

async function measure(entries: number, mode: string) {
  const store = new SQLiteStore(':memory:');
  try {
    const runtime = new CertalRuntime({ store, clock: () => 1000 });
    const auth = { origin: { kind: 'Human' as const, actorId: 'tester' }, roles: ['operator'], authMethod: 'session' };
    const tail = mode === 'tail' ? 10 : 0;
    for (let seq = 1; seq <= entries; seq++) {
      const result = await runtime.submit(`op-${seq}`, auth, {
        kind: 'HumanEdit', scopeId: 'demo', classId: 'style', objectId: 'item', field: 'label', value: String(seq),
      });
      assert.equal(result.decision.code, 'ALLOW');
      if (seq === entries - tail) runtime.saveCheckpoint();
    }
    const expected = runtime.getStateHash();
    const replayed = mode === 'audit' ? entries : tail;
    const timeMs: number[] = [];
    const rssMiB: number[] = [];
    const heapUsedMiB: number[] = [];
    for (let i = 0; i <= samples; i++) {
      const start = performance.now();
      const result = mode === 'audit' ? replayFromStore(store, undefined, { fromGenesis: true, audit: true }) : store.replay();
      const elapsed = performance.now() - start;
      const memory = process.memoryUsage();
      assert.equal(result.replayedEntries, replayed);
      assert.equal(result.stateHash, expected);
      if (i === 0) continue;
      timeMs.push(elapsed);
      rssMiB.push(memory.rss / 1048576);
      heapUsedMiB.push(memory.heapUsed / 1048576);
    }
    return {
      mode, entries, replayed, samples, timeMs: distribution(timeMs), rssMiB: distribution(rssMiB),
      heapUsedMiB: distribution(heapUsedMiB), processPeakRssMiB: process.resourceUsage().maxRSS / 1024,
    };
  } finally { store.close(); }
}

if (process.argv[2] === '--case') {
  console.log(JSON.stringify(await measure(Number(process.argv[3]), process.argv[4]!)));
} else {
  const cases: unknown[] = [];
  for (const entries of [100, 5000]) {
    for (const mode of ['checkpoint', 'tail', 'audit']) {
      const json = execFileSync(process.execPath, [import.meta.filename, '--case', String(entries), mode], { encoding: 'utf8' });
      cases.push(JSON.parse(json));
    }
  }
  console.log(JSON.stringify({ node: process.version, os: process.platform, database: 'SQLite :memory:', cases }, null, 2));
}
