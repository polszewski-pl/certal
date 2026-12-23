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
const verdict = phase === 'probe' ? 'PASS' : input.ops[0].value;
const evidenceDigest = keep(JSON.stringify({ attemptId, phase, verdict, attachments: [keep(JSON.stringify([attemptId, phase, 'output']))] }));
process.stdout.write(JSON.stringify({ version: 1, attemptId, verifyId, stage, phase, applicability, sha: binding.inputSnapshotHash, scopeHash: binding.scopeHash, diffHash: binding.diffHash, verdict, evidenceDigest }));
`;
const RECEIVER = "import fs from 'node:fs'; process.exitCode = process.argv[2] === 'deliver' && fs.readFileSync(0, 'utf8').includes('refuse') ? 2 : 0;";

async function setup(witness: Record<string, unknown> = {}, policy: Record<string, unknown> = {}) {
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
    witness: { L0: { command, nearMissProbeCommand: command, resultMode: 'json-v1', budgetCpuMs: 20_000, requireNearMiss: true, ...witness } },
  }));
  let now = Date.now();
  const host = await CertalHost.open({ cwd, serveOperator: false, watch: false, clock: () => now });
  const gate = new McpGateway(host);

  const propose = async (value: string, toolId = 'save', key?: string, scopeId = 'items') => {
    const { attemptId = '' } = await gate.leaseAcquire('alice', { scopeId });
    const effect = key === undefined ? {} : { effect: { key, payload: { key }, inversePayload: {} } };
    const reply = await gate.proposeBatch('alice', { attemptId, toolId, ops: [{ objectId: `${scopeId}/1`, field: 'name', value, ...effect }] });
    if (value === 'PASS') assert.equal(reply.decision, 'ALLOW', reply.reason);
    return attemptId;
  };
  const accept = async (value = 'PASS', toolId?: string, key?: string, scopeId?: string) => {
    const attemptId = await propose(value, toolId, key, scopeId);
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
  return { cwd, host, gate, wait, propose, accept, settled, bundle, report };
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
  assert.deepEqual(report.trajectory, { status: 'CLEAN', refusals: [], outsideChanges: [] });
  assert.deepEqual([report.coverage.status, report.coverage.gaps, report.coverage.fromSeq], ['COMPLETE', [], 1]);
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
  assert.equal(clean.coverage.fromSeq, retried.coverage.toSeq + 1);
  s.host.close();
});

test('a change from outside is told apart from a refused operation, and other scopes do not count', async () => {
  const s = await setup();
  const edit = (scopeId: string) => s.host.runtime.submit(`edit-${scopeId}`, HUMAN, { kind: 'HumanEdit', scopeId, classId: 'item', objectId: `${scopeId}/2`, field: 'name', value: 'x' });
  await edit('other');
  await s.propose('FAIL');
  await edit('items');
  s.wait(3_600_000); // the pin that protects the edit has expired
  const { result, trajectory } = s.report(s.bundle(await s.accept()));
  assert.equal(result.outcome, 'ACCEPTED');
  assert.equal(trajectory.status, 'OUTSIDE_CHANGE');
  assert.deepEqual(trajectory.outsideChanges.map(({ actorId, objectId }) => [actorId, objectId]), [['operator', 'items/2']]);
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

test('a check without a digest or without a verdict is a gap', async () => {
  const plain = await setup({ command: [process.execPath, '-e', '0'], nearMissProbeCommand: [process.execPath, '-e', '0'], resultMode: 'exit-code' });
  assert.deepEqual(plain.report(plain.bundle(await plain.accept())).coverage.gaps, ['L0:NO_DIGEST']);
  await plain.host.runtime.submit('edit', HUMAN, { kind: 'HumanEdit', scopeId: 'items', classId: 'item', objectId: 'items/1', field: 'name', value: 'x' });
  const attemptId = await plain.propose('BLOCKED');
  const { result, coverage } = plain.report(plain.bundle(attemptId));
  assert.deepEqual([result.outcome, coverage.status, coverage.gaps], ['OPEN', 'NONE', ['L0:NO_VERDICT']]);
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
  fs.appendFileSync(path.join(dir, 'certal.db'), ' ');
  const changed = await cli('evidence', 'verify', 'out', '--agent');
  assert.equal(changed.code, 1);
  assert.deepEqual([JSON.parse(changed.out).decision, JSON.parse(changed.out).problems], ['REJECT', ['FILE_CHANGED:certal.db']]);
  for (const args of [[], ['other'], ['verify'], ['export', '--attempt', attemptId], ['export', '--out', 'x']]) assert.match((await cli('evidence', ...args)).out, /usage: certal evidence/);
  assert.match((await cli('evidence', 'export', '--attempt', 'nobody', '--out', 'x')).out, /ATTEMPT_NOT_FOUND/);
});
