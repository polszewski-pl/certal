// Evidence bundles of real attempts: what the report says, and what makes a bundle invalid.
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { after, test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { main } from '../cli/main.ts';
import { exportEvidence, verifyEvidence } from '../mcp/evidence.ts';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway, recoverReceipt } from '../mcp/server.ts';
import { SQLiteStore } from '../runtime/index.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-bundle-'));
process.env.CERTAL_HOME = home;
after(() => fs.promises.rm(home, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

const HUMAN = { origin: { kind: 'Human', actorId: 'operator' }, roles: ['operator'], authMethod: 'session' } as const;
const sha256 = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex');

/** Answers with the verdict in the proposed value, and keeps a record with one attachment for each phase. */
const WITNESS = `
import fs from 'node:fs'; import { createHash } from 'node:crypto';
const input = JSON.parse(fs.readFileSync(0, 'utf8')); const { attemptId, verifyId, stage, phase, applicability, binding } = input;
const keep = (text) => { const digest = createHash('sha256').update(text).digest('hex'); fs.mkdirSync('kept', { recursive: true }); fs.writeFileSync('kept/' + digest + '.json', text); return digest; };
const verdict = phase === 'probe' ? 'PASS' : input.ops[0].value.split(' ')[0];
const evidenceDigest = keep(JSON.stringify({ attemptId, phase, verdict, attachments: [keep(JSON.stringify([attemptId, phase, 'output']))] }));
process.stdout.write(JSON.stringify({ version: 1, attemptId, verifyId, stage, phase, applicability, sha: binding.inputSnapshotHash, scopeHash: binding.scopeHash, diffHash: binding.diffHash, verdict, evidenceDigest }));
`;
const RECEIVER = "import fs from 'node:fs'; process.exitCode = process.argv[2] === 'deliver' && fs.readFileSync(0, 'utf8').includes('refuse') ? 2 : 0;";

async function setup(witness: Record<string, unknown> | null = {}, policy: Record<string, unknown> = {}) {
  const cwd = fs.mkdtempSync(path.join(home, 'case-'));
  fs.writeFileSync(path.join(cwd, 'witness.mjs'), WITNESS);
  fs.writeFileSync(path.join(cwd, 'receiver.mjs'), RECEIVER);
  const command = [process.execPath, 'witness.mjs'];
  const receiver = (phase: string) => [process.execPath, 'receiver.mjs', phase];
  fs.writeFileSync(path.join(cwd, 'certal.json'), JSON.stringify({
    version: 1, profile: 'custom', policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'], ...policy },
    scopes: [{ id: 'items', classId: 'item', paths: ['items/**'] }, { id: 'other', classId: 'item', paths: ['other/**'] }],
    tools: {
      save: { reversibility: 'REVERSIBLE', supportsCas: false },
      send: { reversibility: 'COMPENSABLE', supportsCas: true, preflightCommand: receiver('check'), deliverCommand: receiver('deliver'), reconcileCommand: receiver('lookup'), compensateCommand: receiver('compensate') },
    },
    witness: { L0: witness === null ? { builtin: 'accept', budgetCpuMs: 1_000, requireNearMiss: false } : { command, nearMissProbeCommand: command, resultMode: 'json-v1', budgetCpuMs: 20_000, requireNearMiss: true, ...witness } },
  }));
  let now = Date.now();
  const host = await CertalHost.open({ cwd, serveOperator: false, watch: false, clock: () => now });
  const gate = new McpGateway(host);

  const propose = async (value: string, toolId = 'save', key?: string, scopeId = 'items', object = '1', field = 'name') => {
    const { attemptId = '' } = await gate.leaseAcquire('alice', { scopeId });
    const effect = key === undefined ? {} : { effect: { key, payload: { key }, inversePayload: {} } };
    const reply = await gate.proposeBatch('alice', { attemptId, toolId, ops: [{ objectId: `${scopeId}/${object}`, field, value, ...effect }] });
    if (value === 'PASS') assert.equal(reply.decision, 'ALLOW', reply.reason);
    return attemptId;
  };
  const accept = async (value = 'PASS', toolId?: string, key?: string, scopeId?: string, object?: string, field?: string) => {
    const attemptId = await propose(value, toolId, key, scopeId, object, field);
    const reply = await gate.finalizeBatch('alice', { attemptId });
    assert.equal(reply.decision, 'ALLOW', reply.reason);
    return attemptId;
  };
  const settled = async (attemptId: string) => {
    for (let i = 0; i < 400; i += 1) {
      const receipt = recoverReceipt(host.runtime.getState(), host.runtime.getStore(), 'alice', { attemptId });
      if (receipt.recoveryStatus !== 'PENDING') return receipt;
      await delay(25);
    }
    return assert.fail('the delivery did not end');
  };
  const edit = (objectId: string, field = 'name', scopeId = 'items') =>
    host.runtime.submit(`edit-${now += 1}`, HUMAN, { kind: 'HumanEdit', scopeId, classId: 'item', objectId, field, value: 'x' });
  let count = 0;
  const bundle = (attemptId: string, artifacts: string | null = path.join(cwd, 'kept')) => {
    const dir = path.join(cwd, `bundle-${count += 1}`);
    exportEvidence(path.join(cwd, '.certal/certal.db'), attemptId, artifacts, dir);
    return dir;
  };
  const report = (dir: string) => {
    const { status, problems, report: found } = verifyEvidence(dir);
    assert.deepEqual([status, problems], ['VERIFIED', []]);
    assert.ok(found);
    return found;
  };
  const wait = (ms: number) => { now += ms; };
  return { cwd, host, gate, wait, edit, propose, accept, settled, bundle, report };
}

const contents = (dir: string) => fs.readdirSync(dir, { recursive: true, encoding: 'utf8' }).sort()
  .map((file) => [file, fs.statSync(path.join(dir, file)).isDirectory() ? '' : sha256(fs.readFileSync(path.join(dir, file)))]);

test('a delivered batch has four separate findings, and its bundle holds without the project', async () => {
  const s = await setup();
  const attemptId = await s.accept('PASS', 'send', 'k1');
  const receipt = await s.settled(attemptId);
  const dir = s.bundle(attemptId);
  s.host.close();
  const moved = path.join(home, 'moved');
  fs.cpSync(dir, moved, { recursive: true });
  fs.rmSync(s.cwd, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 });
  const before = contents(moved);
  const report = s.report(moved);
  assert.deepEqual(contents(moved), before);

  assert.deepEqual([report.result.outcome, report.result.reason], ['ACCEPTED', 'BATCH_FINALIZED']);
  assert.deepEqual([report.trajectory.status, report.trajectory.refusals, report.trajectory.outsideChanges], ['CLEAN', [], []]);
  assert.equal(report.trajectory.toSeq, report.result.seq);
  assert.deepEqual([report.coverage.status, report.coverage.gaps], ['COMPLETE', []]);
  assert.deepEqual(Object.keys(report.coverage.stages[0]?.evidence ?? {}), ['main', 'probe']);
  assert.deepEqual([report.delivery.status, report.delivery.effects.length], ['APPLIED', 1]);
  assert.equal(report.delivery.receiptDigest, receipt.evidence?.evidenceDigest);
  assert.deepEqual([report.attempt.agentId, report.attempt.toolId, report.attempt.inputHash], ['alice', 'send', receipt.inputHash]);
  assert.equal(before.filter(([file]) => /^evidence.[a-f0-9]{64}\.json$/.test(file ?? '')).length, 4);
});

test('a refused delivery and an undone batch stay visible next to the accepted decision', async () => {
  const s = await setup();
  const refused = await s.accept('PASS', 'send', 'refuse');
  await s.settled(refused);
  const undone = await s.accept('PASS');
  assert.equal((await s.host.operatorCommand('undo', { batchId: undone })).ok, true);
  const reports = [s.bundle(refused), s.bundle(undone)].map(s.report);
  assert.deepEqual(reports.map(({ result, delivery }) => [result.outcome, delivery.status]), [['ACCEPTED', 'REFUSED'], ['UNDONE', 'NOT_REQUESTED']]);
  s.host.close();
});

test('an accepted retry does not clear the refusals before it', async () => {
  const s = await setup();
  const first = await s.propose('FAIL');
  await s.accept('PASS', undefined, undefined, 'other');
  const second = await s.accept('PASS');
  const third = await s.accept('PASS');
  const blocked = s.report(s.bundle(first));
  assert.deepEqual([blocked.result.outcome, blocked.result.reason, blocked.delivery.status], ['REFUSED', 'WITNESS_FAIL', 'NOT_COMMITTED']);
  assert.deepEqual([blocked.coverage.status, blocked.coverage.stages[0]?.verdict], ['COMPLETE', 'FAIL']);
  const retried = s.report(s.bundle(second));
  assert.equal(retried.result.outcome, 'ACCEPTED');
  assert.equal(retried.trajectory.status, 'REFUSALS');
  assert.deepEqual(retried.trajectory.refusals.map(({ attemptId, kind, reason }) => [attemptId, kind, reason]), [[first, 'WitnessVerdict', 'WITNESS_FAIL']]);
  assert.equal(retried.delivery.status, 'NOT_REQUESTED');
  // The window of a batch starts after the batch before it.
  const clean = s.report(s.bundle(third));
  assert.equal(clean.trajectory.status, 'CLEAN');
  assert.ok(clean.trajectory.fromSeq > retried.trajectory.toSeq);
  s.host.close();
});

test('a change from outside is told apart from a refused operation, and other scopes do not count', async () => {
  const s = await setup();
  await s.propose('FAIL');
  await s.edit('other/2', 'name', 'other');
  await s.edit('items/2');
  s.wait(3_600_000); // the pin that protects the edit has expired
  const { result, trajectory } = s.report(s.bundle(await s.accept()));
  assert.equal(result.outcome, 'ACCEPTED');
  assert.equal(trajectory.status, 'OUTSIDE_CHANGE');
  assert.deepEqual(trajectory.outsideChanges.map(({ actorId, kind, target }) => [actorId, kind, target]), [['operator', 'HumanEdit', 'items/2']]);
  assert.equal(trajectory.refusals.length, 1);
  s.host.close();
});

test('missing observations are gaps, and an unfinished attempt is open', async () => {
  const s = await setup();
  const attemptId = await s.propose('PASS');
  const kept = path.join(s.cwd, 'kept');
  const { result, coverage, delivery } = s.report(s.bundle(attemptId));
  assert.deepEqual([result.outcome, coverage.status, delivery.status], ['OPEN', 'COMPLETE', 'NOT_COMMITTED']);
  const { main: record = '', probe = '' } = coverage.stages[0]?.evidence ?? {};
  const { attachments: [output] } = JSON.parse(fs.readFileSync(path.join(kept, `${record}.json`), 'utf8'));
  const gaps = (artifacts: string | null = kept) => {
    const found = s.report(s.bundle(attemptId, artifacts)).coverage;
    return [found.status, ...found.gaps];
  };
  fs.rmSync(path.join(kept, `${output}.json`));
  assert.deepEqual(gaps(), ['PARTIAL', 'L0:main:attachment:FILE_MISSING']);
  fs.rmSync(path.join(kept, `${probe}.json`));
  assert.deepEqual(gaps(), ['PARTIAL', 'L0:main:attachment:FILE_MISSING', 'L0:probe:FILE_MISSING']);
  assert.deepEqual(gaps(null), ['NONE', 'L0:main:FILE_MISSING', 'L0:probe:FILE_MISSING']);
  s.host.close();
});

test('an attempt that could not start is refused, not unknown', async () => {
  const s = await setup({}, { maxAttempts: 1 });
  await s.accept();
  const { result, coverage, delivery } = s.report(s.bundle(await s.propose('BLOCKED')));
  assert.deepEqual([result.outcome, result.decision, coverage.gaps, delivery.status], ['REFUSED', 'PAUSE', ['L0:NO_VERDICT'], 'NOT_COMMITTED']);
  s.host.close();
});

test('the refusal that halts a task is part of its history', async () => {
  const s = await setup({}, { maxFailStreak: 2 });
  await s.propose('FAIL');
  const { result, trajectory } = s.report(s.bundle(await s.propose('FAIL')));
  assert.deepEqual([result.outcome, result.decision], ['REFUSED', 'HALT']);
  assert.deepEqual(trajectory.refusals.map(({ decision }) => decision), ['REJECT', 'HALT']);
  s.host.close();
});

test('later entries do not change what a report says', async () => {
  const s = await setup();
  const attemptId = await s.accept();
  const before = s.report(s.bundle(attemptId));
  await s.propose('FAIL');
  await s.host.systemPort.submit('policy', { origin: { kind: 'System', actorId: 'certal-runtime' }, roles: ['system'], authMethod: 'internal' }, { kind: 'PolicyUpdated', policy: { requiredWitnessStages: ['L0', 'L1'] } });
  assert.deepEqual(s.host.runtime.getState().policy.requiredWitnessStages, ['L0', 'L1']);
  assert.deepEqual(s.report(s.bundle(attemptId)), before);
  s.host.close();
});

test('work on another object does not clear a refusal, and a refusal of another object does not count', async () => {
  const s = await setup();
  const failed = await s.propose('FAIL');
  const elsewhere = await s.accept('PASS', undefined, undefined, undefined, '2');
  const { trajectory } = s.report(s.bundle(await s.accept()));
  assert.deepEqual([trajectory.status, trajectory.refusals.map(({ attemptId }) => attemptId)], ['REFUSALS', [failed]]);
  assert.equal(s.report(s.bundle(elsewhere)).trajectory.status, 'CLEAN');
  s.host.close();
});

test('a spent budget is a refusal, and a wait for an approval is not', async () => {
  const s = await setup({}, { maxAttempts: 1 });
  await s.accept();
  const stopped = await s.propose('BLOCKED');
  assert.equal(s.report(s.bundle(stopped)).trajectory.status, 'REFUSALS');
  assert.equal((await s.host.runtime.submit('resume', HUMAN, { kind: 'HumanResume', scopeId: '*', extraAttempts: 5 })).decision.code, 'ALLOW');
  assert.equal((await s.gate.leaseRelease('alice', { attemptId: stopped })).decision, 'ALLOW');
  const { trajectory } = s.report(s.bundle(await s.accept()));
  assert.deepEqual(trajectory.refusals.map(({ attemptId, decision, reason }) => [attemptId, decision, reason]), [[stopped, 'PAUSE', 'BUDGET_EXHAUSTED']]);
  s.host.close();

  const shadow = await setup({}, { enforceAutonomyLadder: true });
  const { result, trajectory: waiting } = shadow.report(shadow.bundle(await shadow.propose('PASS wait')));
  assert.deepEqual([result.outcome, result.decision, waiting.status], ['OPEN', 'PAUSE', 'CLEAN']);
  shadow.host.close();
});

test('what the operator does is told apart from a refusal', async () => {
  const s = await setup();
  await s.propose('FAIL');
  await s.host.operatorCommand('halt', { reason: 'look at this' });
  await s.edit('items/1'); // not taken over by the halted task, but it took place
  await s.host.operatorCommand('reset', { reason: 'continue' });
  s.wait(3_600_000);
  const { trajectory } = s.report(s.bundle(await s.accept()));
  assert.equal(trajectory.status, 'OUTSIDE_CHANGE');
  assert.deepEqual(trajectory.refusals.map(({ reason }) => reason), ['WITNESS_FAIL']);
  assert.deepEqual(trajectory.outsideChanges.map(({ kind, target }) => [kind, target]), [['HumanEdit', 'items/1']]);
  s.host.close();
});

test('an undone batch does not count as an accepted version', async () => {
  const s = await setup();
  await s.propose('FAIL');
  const undone = await s.accept();
  assert.equal((await s.host.operatorCommand('undo', { batchId: undone })).ok, true);
  const { trajectory } = s.report(s.bundle(await s.accept()));
  assert.deepEqual(trajectory.refusals.map(({ reason }) => reason), ['WITNESS_FAIL']);
  assert.deepEqual(trajectory.outsideChanges.map(({ kind, target }) => [kind, target]), [['OriginUndo', undone]]);
  s.host.close();
});

test('an undo counts for the fields that it restored', async () => {
  const s = await setup();
  const outcome = async (attemptId: string) => {
    assert.equal((await s.host.operatorCommand('undo', { batchId: attemptId })).ok, true);
    return s.report(s.bundle(attemptId)).result.outcome;
  };
  const { attemptId = '' } = await s.gate.leaseAcquire('alice', { scopeId: 'items' });
  await s.gate.proposeBatch('alice', { attemptId, toolId: 'save', ops: ['name', 'size'].map((field) => ({ objectId: 'items/1', field, value: 'PASS' })) });
  assert.equal((await s.gate.finalizeBatch('alice', { attemptId })).decision, 'ALLOW');
  await s.edit('items/1');
  assert.equal(await outcome(attemptId), 'PARTLY_UNDONE');
  s.wait(3_600_000);
  const replaced = await s.accept('PASS', undefined, undefined, undefined, '3');
  await s.edit('items/3');
  assert.equal(await outcome(replaced), 'ACCEPTED');
  s.host.close();
});

test('a released lease does not hide the refusal before it', async () => {
  const s = await setup();
  await s.edit('items/1');
  const attemptId = await s.propose('BLOCKED');
  assert.equal((await s.gate.leaseRelease('alice', { attemptId })).decision, 'ALLOW');
  const { result } = s.report(s.bundle(attemptId));
  assert.deepEqual([result.outcome, result.decision], ['REFUSED', 'REJECT']);
  s.host.close();
});

test('a report stays the same after the state has dropped the attempt', async () => {
  const s = await setup(null, { maxAttempts: 1_000 });
  const delivered = await s.accept('PASS', 'send', 'k1');
  await s.settled(delivered);
  await s.edit('items/9');
  const refused = await s.propose('BLOCKED', undefined, undefined, undefined, '9');
  const before = [delivered, refused].map((attemptId) => s.report(s.bundle(attemptId)));
  assert.deepEqual(before.map(({ delivery }) => delivery.status), ['APPLIED', 'NOT_COMMITTED']);
  s.wait(7 * 24 * 3_600_000);
  for (let i = 0; i < 135; i += 1) await s.accept('PASS', undefined, undefined, undefined, '2');
  const state = s.host.runtime.getState();
  assert.ok(!state.batches.some((batch) => batch.batchId === delivered) && !state.recentArchivedAttempts.some((attempt) => attempt.attemptId === refused));
  assert.deepEqual([delivered, refused].map((attemptId) => s.report(s.bundle(attemptId))), before);
  s.host.close();
});

test('a check that died without an answer is a gap', async () => {
  const died = [process.execPath, '-e', 'process.exit(3)'];
  for (const [witness, status, gap] of [[{ command: died }, 'NONE', 'L0:NO_DIGEST'], [{ nearMissProbeCommand: died }, 'PARTIAL', 'L0:probe:NO_DIGEST']] as const) {
    const s = await setup(witness);
    const { coverage } = s.report(s.bundle(await s.propose('PASS here')));
    assert.deepEqual([coverage.stages[0]?.verdict, coverage.status, coverage.gaps], ['UNKNOWN', status, [gap]]);
    s.host.close();
  }
});

test('a check without a digest or without a verdict is a gap', async () => {
  const plain = await setup({ command: [process.execPath, '-e', '0'], nearMissProbeCommand: [process.execPath, '-e', '0'], resultMode: 'exit-code' });
  assert.deepEqual(plain.report(plain.bundle(await plain.accept())).coverage.gaps, ['L0:NO_DIGEST']);
  await plain.edit('items/1');
  const attemptId = await plain.propose('BLOCKED');
  const { result, coverage } = plain.report(plain.bundle(attemptId));
  assert.deepEqual([result.outcome, coverage.status, coverage.gaps], ['REFUSED', 'NONE', ['L0:NO_VERDICT']]);
  plain.host.close();
});

test('every change of a bundle is found', async () => {
  const s = await setup();
  const attemptId = await s.accept('PASS');
  const original = s.bundle(attemptId);
  s.host.close();
  const index = JSON.parse(fs.readFileSync(path.join(original, 'bundle.json'), 'utf8'));
  const artifact = `evidence/${index.report.coverage.stages[0].evidence.main}.json`;
  const [attachment] = JSON.parse(fs.readFileSync(path.join(original, artifact), 'utf8')).attachments;
  let count = 0;
  const check = (change: (dir: string, write: (next: unknown) => void) => void) => {
    const dir = path.join(home, `changed-${count += 1}`);
    fs.cpSync(original, dir, { recursive: true });
    change(dir, (next) => fs.writeFileSync(path.join(dir, 'bundle.json'), JSON.stringify(next)));
    const { status, problems } = verifyEvidence(dir);
    assert.equal(status, 'REJECTED');
    return problems;
  };
  assert.deepEqual(check((dir) => fs.appendFileSync(path.join(dir, 'certal.db'), ' ')), ['FILE_CHANGED:certal.db']);
  assert.deepEqual(check((dir) => fs.appendFileSync(path.join(dir, artifact), ' ')), [`FILE_CHANGED:${artifact}`]);
  assert.deepEqual(check((dir) => fs.rmSync(path.join(dir, artifact))), [`FILE_MISSING:${artifact}`]);
  assert.deepEqual(check((dir) => fs.writeFileSync(path.join(dir, 'evidence/note.txt'), '')), ['FILE_UNKNOWN:evidence/note.txt']);
  assert.deepEqual(check((_dir, write) => write({ ...index, files: { ...index.files, '../x': sha256('') } })), ['FILE_NOT_ALLOWED:../x']);
  assert.deepEqual(check((_dir, write) => write({ ...index, version: 2 })), ['UNSUPPORTED_VERSION:2']);
  assert.deepEqual(check((_dir, write) => write({ ...index, format: 'other' })), ['INVALID_INDEX']);
  assert.deepEqual(check((dir) => fs.rmSync(path.join(dir, 'bundle.json'))), ['INVALID_INDEX']);
  assert.deepEqual(check((_dir, write) => write({ ...index, report: undefined })), ['INVALID_INDEX']);
  assert.deepEqual(check((_dir, write) => write({ ...index, lastEntryHash: sha256('') })), ['REPORT_DIFFERS:lastEntryHash']);
  for (const name of ['attempt', 'result', 'trajectory', 'coverage', 'delivery']) {
    assert.deepEqual(check((_dir, write) => write({ ...index, report: { ...index.report, [name]: { ...index.report[name], status: 'OTHER' } } })), [`REPORT_DIFFERS:${name}`]);
  }
  assert.deepEqual(check((_dir, write) => write({ ...index, report: { ...index.report, approvedBy: 'me' } })), ['REPORT_DIFFERS:approvedBy']);
  assert.deepEqual(check((_dir, write) => write({ ...index, report: { ...index.report, attempt: { ...index.report.attempt, attemptId: 'other' } } })), ['ATTEMPT_NOT_FOUND']);

  // A consistent index does not help a changed log, a removed file or an added one.
  const extra = sha256('extra');
  assert.deepEqual(check((dir, write) => { fs.writeFileSync(path.join(dir, `evidence/${extra}.json`), 'extra'); write({ ...index, files: { ...index.files, [`evidence/${extra}.json`]: extra } }); }), [`FILE_NOT_REFERENCED:evidence/${extra}.json`]);
  const renamed = sha256('renamed');
  assert.deepEqual(check((dir, write) => { fs.writeFileSync(path.join(dir, `evidence/${extra}.json`), 'renamed'); write({ ...index, files: { ...index.files, [`evidence/${extra}.json`]: renamed } }); }), [`FILE_CHANGED:evidence/${extra}.json`]);
  assert.deepEqual(check((dir, write) => { fs.rmSync(path.join(dir, artifact)); const { [artifact]: _removed, ...files } = index.files; write({ ...index, files }); }), ['REPORT_DIFFERS:coverage', `FILE_NOT_REFERENCED:evidence/${attachment}.json`]);
  const [problem = ''] = check((dir, write) => {
    const db = new DatabaseSync(path.join(dir, 'certal.db'));
    db.exec('DELETE FROM log_entries WHERE server_seq = 3');
    db.close();
    write({ ...index, files: { ...index.files, 'certal.db': sha256(fs.readFileSync(path.join(dir, 'certal.db'))) } });
  });
  assert.match(problem, /^LOG_NOT_VALID:/);
});

test('an export refuses changed files, and leaves nothing behind when it fails', async () => {
  const s = await setup();
  const attemptId = await s.accept('PASS');
  const kept = path.join(s.cwd, 'kept');
  const dir = s.bundle(attemptId);
  assert.throws(() => exportEvidence(path.join(s.cwd, '.certal/certal.db'), attemptId, kept, dir), /TARGET_EXISTS/);
  assert.throws(() => s.bundle('nobody'), /ATTEMPT_NOT_FOUND/);
  const { main: record } = s.report(dir).coverage.stages[0]?.evidence ?? {};
  fs.appendFileSync(path.join(kept, `${record}.json`), ' ');
  assert.throws(() => s.bundle(attemptId), new RegExp(`FILE_CHANGED:${record}`));
  assert.deepEqual(fs.readdirSync(s.cwd).filter((name) => name.startsWith('bundle')), ['bundle-1']);
  // A directory of somebody else next to the target is not used and not removed.
  fs.mkdirSync(path.join(s.cwd, 'bundle-5.partial'));
  fs.writeFileSync(path.join(s.cwd, 'bundle-5.partial/mine.txt'), '');
  exportEvidence(path.join(s.cwd, '.certal/certal.db'), attemptId, null, path.join(s.cwd, 'bundle-5'));
  assert.deepEqual(contents(path.join(s.cwd, 'bundle-5')).map(([file]) => file), ['bundle.json', 'certal.db', 'evidence']);
  assert.ok(fs.existsSync(path.join(s.cwd, 'bundle-5.partial/mine.txt')));
  s.host.close();
});

test('the command line exports and verifies a bundle', async () => {
  const s = await setup();
  const attemptId = await s.accept('PASS');
  s.host.close();
  const cli = async (...args: string[]) => {
    let out = '';
    const write = process.stdout.write;
    const writeError = process.stderr.write;
    process.stdout.write = process.stderr.write = ((chunk: string) => { out += chunk; return true; }) as typeof process.stdout.write;
    try { return { code: await main([...args, '--cwd', s.cwd]), out }; } finally { process.stdout.write = write; process.stderr.write = writeError; }
  };
  const dir = path.join(s.cwd, 'out');
  const made = await cli('evidence', 'export', '--attempt', attemptId, '--artifacts', 'kept', '--out', 'out');
  assert.equal(made.code, 0, made.out);
  assert.match(made.out, /result +ACCEPTED/);
  const checked = await cli('evidence', 'verify', 'out', '--agent');
  assert.equal(checked.code, 0, checked.out);
  const answer = JSON.parse(checked.out);
  assert.deepEqual([answer.decision, answer.reason, answer.report.result.outcome], ['ALLOW', 'EVIDENCE_VERIFIED', 'ACCEPTED']);
  assert.match((await cli('evidence', 'verify', 'out')).out, /coverage +COMPLETE/);
  fs.writeFileSync(path.join(s.cwd, 'text.db'), 'no database');
  const text = JSON.parse((await cli('verify', '--offline', path.join(s.cwd, 'text.db'), '--agent')).out);
  assert.deepEqual([text.decision, text.reason, text.retryable], ['REJECT', 'ERROR', false]);
  fs.appendFileSync(path.join(dir, 'certal.db'), ' ');
  const changed = await cli('evidence', 'verify', 'out', '--agent');
  assert.equal(changed.code, 1);
  assert.deepEqual([JSON.parse(changed.out).decision, JSON.parse(changed.out).problems], ['REJECT', ['FILE_CHANGED:certal.db']]);
  for (const args of [[], ['other'], ['verify'], ['export', '--attempt', attemptId], ['export', '--out', 'x']]) assert.match((await cli('evidence', ...args)).out, /usage: certal evidence/);
  assert.match((await cli('evidence', 'export', '--attempt', 'nobody', '--out', 'x')).out, /ATTEMPT_NOT_FOUND/);
});

// The compatibility rule of docs/evidence-bundle.md. If this test fails, the way a report is derived has changed: use a new version.
test('a recorded bundle of version 1 still holds', () => {
  const { index, evidence, tables } = JSON.parse(fs.readFileSync(new URL('./fixtures/evidence-bundle-v1.json', import.meta.url), 'utf8')) as
    { index: Record<string, unknown>; evidence: string[]; tables: Record<string, Record<string, string | number | null>[]> };
  const dir = path.join(home, 'version-1');
  fs.mkdirSync(path.join(dir, 'evidence'), { recursive: true });
  const files: Record<string, string> = {};
  for (const text of evidence) {
    fs.writeFileSync(path.join(dir, `evidence/${sha256(text)}.json`), text);
    files[`evidence/${sha256(text)}.json`] = sha256(text);
  }
  const log = path.join(dir, 'certal.db');
  new SQLiteStore(log).close();
  const db = new DatabaseSync(log);
  db.exec('PRAGMA journal_mode = DELETE; DELETE FROM meta');
  for (const [table, rows] of Object.entries(tables)) {
    for (const row of rows) db.prepare(`INSERT INTO ${table} (${Object.keys(row).join()}) VALUES (${Object.keys(row).map(() => '?').join()})`).run(...Object.values(row));
  }
  db.close();
  fs.writeFileSync(path.join(dir, 'bundle.json'), JSON.stringify({ ...index, files: { ...files, 'certal.db': sha256(fs.readFileSync(log)) } }));
  const { status, problems, report } = verifyEvidence(dir);
  assert.deepEqual([status, problems], ['VERIFIED', []]);
  assert.deepEqual(report, index.report);
});
