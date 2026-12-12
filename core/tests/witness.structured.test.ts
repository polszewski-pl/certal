import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { CommandWitness } from '../adapters/commands.ts';
import { loadManifest, validateManifest } from '../adapters/manifest.ts';

const digest = '2'.repeat(64);
const binding = { diffHash: 'first-diff', scopeHash: 'scope-hash', inputSnapshotHash: 'snapshot-hash' };
const ctx = {
  verifyId: 'v', attemptId: 'a', scopeId: 's', classId: 'file', toolId: 't',
  ops: [{ opIndex: 0, objectId: 'docs/info.md', classId: 'file', field: 'sha256', expectedBeforeRev: 0, beforeValue: null, afterValue: 'new', reversibility: 'REVERSIBLE' as const }],
  binding, stage: 'L0' as const, budgetCpuMs: 12000, requireNearMiss: false,
};
const paths = { verifyId: ctx.verifyId, attemptId: ctx.attemptId, binding, paths: ['docs/info.md'] };
const command = (body: string) => [process.execPath, '-e', body];
const program = (patch: Record<string, unknown> = {}) => command(`
const i = JSON.parse(require('node:fs').readFileSync(0,'utf8'));
console.log(JSON.stringify({version:1, sha:i.binding.inputSnapshotHash, scopeHash:i.binding.scopeHash,
  diffHash:i.binding.diffHash, attemptId:i.attemptId, verifyId:i.verifyId, stage:i.stage,
  phase:i.phase, applicability:i.applicability, verdict:'PASS', evidenceDigest:'${digest}',
  metrics:{duration:3.2}, thresholds:{duration:5}, ...${JSON.stringify(patch)}}));`);
const cfg = { command: program(), resultMode: 'json-v1' as const, budgetCpuMs: 12000, requireNearMiss: false };
const stage = (cmd: string[]) => new CommandWitness({ L0: { ...cfg, command: cmd } }, os.tmpdir()).runStage(ctx);

test('structured witness: an empty or malformed response cannot pass with exit code zero', async () => {
  for (const body of ['process.exit(0)', "console.log('no evidence')", "console.log('{}')"]) {
    assert.equal((await stage(command(body))).verdict, 'UNKNOWN');
  }
});

test('structured witness: check version, snapshot, scope, attempt, stage, diff, evidence and metrics', async () => {
  for (const patch of [
    { version: 2 }, { sha: 'old' }, { scopeHash: 'old' }, { attemptId: 'wrong' }, { verifyId: 'old' },
    { stage: 'L1' }, { phase: 'probe' }, { diffHash: 'other' }, { evidenceDigest: 'no' }, { verdict: 'MAYBE' },
    { metrics: ['time'] }, { thresholds: { size: 'any' } }, { applicability: 'NOT_APPLICABLE' },
  ]) assert.equal((await stage(program(patch))).verdict, 'UNKNOWN', JSON.stringify(patch));
  for (const verdict of ['PASS', 'FAIL', 'UNKNOWN']) {
    const checked = await stage(program({ verdict }));
    assert.equal(checked.verdict, verdict);
    assert.equal(checked.evidenceDigest, digest);
  }
});

test('structured witness: a required probe needs its own bound result', async () => {
  const valid = new CommandWitness({ L0: { ...cfg, requireNearMiss: true, nearMissProbeCommand: program() } }, os.tmpdir());
  const result = await valid.runStage(ctx);
  assert.equal(result.verdict, 'PASS');
  assert.equal(result.nearMissPassed, true);
  assert.equal(result.probeEvidenceDigest, digest);
  const stale = new CommandWitness({ L0: { ...cfg, requireNearMiss: true, nearMissProbeCommand: program({ phase: 'main' }) } }, os.tmpdir());
  assert.equal((await stale.runStage(ctx)).verdict, 'UNKNOWN');
});

test('structured witness: independent path evidence must be complete, current and canonical', async () => {
  const witness = new CommandWitness({ L0: { ...cfg, whenPathsMatch: ['src/**'] } }, os.tmpdir());
  for (const evidence of [undefined, { ...paths, paths: [] }, { ...paths, paths: ['other.txt'] }, { ...paths, verifyId: 'old' },
    { ...paths, binding: { ...binding, inputSnapshotHash: 'stale' } }, { ...paths, paths: ['../a'] }]) {
    const result = await witness.runStage(ctx, undefined, evidence);
    assert.equal(result.applicability, 'REQUIRED');
    assert.equal(result.verdict, 'PASS');
    assert.equal(result.evidenceDigest, digest);
  }
  const eligible = await witness.runStage(ctx, undefined, paths);
  assert.equal(eligible.applicability, 'NOT_APPLICABLE');
  assert.equal(eligible.evidenceDigest, digest);
  const mixed = { ...ctx, ops: [...ctx.ops, { ...ctx.ops[0]!, opIndex: 1, objectId: 'SRC/test.ts' }] };
  const required = await witness.runStage(mixed, undefined, { ...paths, paths: ['docs/info.md', 'SRC/test.ts'] });
  assert.equal(required.applicability, 'REQUIRED');
});

test('structured witness: invalid declarations and a nested policy downgrade are refused', () => {
  const manifest = { version: 1, profile: 'custom', policy: { requiredWitnessStages: ['L0'] }, witness: { L0: { ...cfg, whenPathsMatch: ['src/**'] } } };
  assert.deepEqual(validateManifest(manifest), []);
  for (const patch of [{ resultMode: 'xml' }, { resultMode: 'exit-code' }, { whenPathsMatch: [] }, { whenPathsMatch: ['../src'] }]) {
    assert.ok(validateManifest({ ...manifest, witness: { L0: { ...manifest.witness.L0, ...patch } } }).length > 0);
  }
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-conditional-'));
  const child = path.join(dir,'sub');
  try {
    fs.mkdirSync(child);
    fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(manifest));
    for (const stage of [{ ...cfg, resultMode: 'exit-code' }, { ...cfg, whenPathsMatch: ['test/**'] }]) {
      fs.writeFileSync(path.join(child, 'certal.json'), JSON.stringify({ ...manifest, witness: { L0: stage } }));
      assert.throws(() => loadManifest(child), /witness\.L0/);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
