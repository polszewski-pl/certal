// How the states of the recorded effects become the outcome that an agent reads.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, test } from 'node:test';
import type { EffectStatus } from '../kernel/index.ts';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, recoverReceipt } from '../mcp/server.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-receipt-'));
process.env.CERTAL_HOME = home;
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

test('a receipt counts a compensation as a reversal, not as an unknown effect of the batch', async () => {
  const cwd = fs.mkdtempSync(path.join(home, 'case-'));
  fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
    version: 1, profile: 'custom', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }], tools: { save: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
  }));
  const host = await CertalHost.open({ cwd, serveOperator: false, watch: false });
  try {
    const gate = new McpGateway(host);
    const { attemptId } = await gate.leaseAcquire('alice', { scopeId: 'items' });
    await gate.proposeBatch('alice', { attemptId, toolId: 'save', ops: [{ objectId: 'items/1', field: 'name', value: 'new' }] });
    const { decision, batchId } = await gate.finalizeBatch('alice', { attemptId });
    assert.equal(decision, 'ALLOW');

    // The committed batch is real. Only its effects are replaced, one state after another.
    const state = host.runtime.getState();
    const read = (asked: EffectStatus[], compensations: EffectStatus[] = [], missing = 0) => {
      const record = (status: EffectStatus, index: number, compensating: boolean) =>
        ({ effectId: `${compensating ? 'undo' : 'effect'}-${index}`, batchId, status, compensating });
      const effects = [...asked.map((status, index) => record(status, index, false)), ...compensations.map((status, index) => record(status, index, true))];
      const batches = state.batches.map((batch) => ({ ...batch, effectIds: Array.from({ length: asked.length + missing }, (_, index) => `effect-${index}`) }));
      const receipt = recoverReceipt({ ...state, batches, effects } as unknown as typeof state, host.runtime.getStore(), 'alice', { attemptId }) as { recoveryStatus?: string; nextLegalAction: string };
      return `${receipt.recoveryStatus} ${receipt.nextLegalAction}`;
    };
    assert.equal(read(['APPLIED']), 'APPLIED done');
    assert.equal(read(['APPLIED'], ['COMPENSATED']), 'REVERSED stop_and_ask_operator');
    assert.equal(read(['APPLIED', 'APPLIED'], ['COMPENSATED']), 'REVERSED stop_and_ask_operator');
    assert.equal(read(['APPLIED', 'DELIVERY_FAILED'], ['COMPENSATED']), 'REFUSED stop_and_ask_operator');
    assert.equal(read(['APPLIED'], ['COMP_IN_FLIGHT']), 'PENDING certal_status');
    assert.equal(read(['APPLIED'], ['COMP_UNKNOWN']), 'UNKNOWN certal_status');
    assert.equal(read(['APPLIED'], ['COMP_FAILED']), 'UNKNOWN stop_and_ask_operator');
    // An effect that the batch asked for is missing, and a compensation must not fill its place.
    assert.equal(read(['APPLIED'], [], 1), 'UNKNOWN certal_status');
    assert.equal(read(['APPLIED'], ['COMPENSATED'], 1), 'UNKNOWN certal_status');
  } finally { host.close(); }
});
