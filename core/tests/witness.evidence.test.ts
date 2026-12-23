// The evidence that the reference test witness keeps, and its check without running anything.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test, { type TestContext } from 'node:test';
import { fileURLToPath } from 'node:url';
import { BAD, CHECK, example, GOOD, project, type Setup, sha256 } from './test-witness-fixture.ts';

const verifier = fileURLToPath(new URL('verify.mjs', example));

function verify(cwd: string, args: string[]) {
  const child = spawnSync(process.execPath, [verifier, ...args], { cwd, encoding: 'utf8' });
  assert.equal(child.stderr, '');
  const answer = JSON.parse(child.stdout);
  assert.equal(child.status, { VERIFIED: 0, REJECTED: 1, INCOMPLETE: 2 }[answer.status as string]);
  return answer;
}

async function recorded(t: TestContext, setup: Setup = {}) {
  const p = project({ nearMiss: true, ...setup, config: { evidence: 'evidence', ...setup.config } });
  t.after(p.remove);
  const result = await p.check();
  const digests = [result.evidenceDigest, result.probeEvidenceDigest].filter((digest) => digest !== undefined);
  const file = (digest: string | undefined) => path.join(p.cwd, 'evidence', `${digest}.json`);
  const read = (digest: string | undefined) => JSON.parse(fs.readFileSync(file(digest), 'utf8'));
  return { ...p, result, digests, file, read };
}

/** Stores a changed copy of a record under its own digest, as someone who can write the directory would. */
function forge(p: Awaited<ReturnType<typeof recorded>>, digest: string | undefined, change: (record: ReturnType<typeof p.read>) => void) {
  const record = p.read(digest);
  change(record);
  const bytes = `${JSON.stringify(record)}\n`;
  fs.writeFileSync(p.file(sha256(bytes)), bytes);
  return sha256(bytes);
}

test('the recorded digests lead to evidence that another machine can check without the project', async (t) => {
  const p = await recorded(t);
  assert.equal(p.result.verdict, 'PASS');
  assert.equal(p.digests.length, 2);
  const elsewhere = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-evidence-'));
  t.after(() => fs.rmSync(elsewhere, { recursive: true, force: true }));
  fs.cpSync(path.join(p.cwd, 'evidence'), path.join(elsewhere, 'evidence'), { recursive: true });
  const before = fs.readdirSync(elsewhere, { recursive: true });
  assert.deepEqual(verify(elsewhere, ['evidence', ...p.digests, '--attempt', 'a1']), {
    status: 'VERIFIED', problems: [],
    records: [
      { phase: 'main', verdict: 'PASS', reason: 'REQUIRED_TESTS_PASSED' },
      { phase: 'probe', verdict: 'PASS', reason: 'KNOWN_BAD_VERSION_REJECTED' },
    ],
  });
  assert.deepEqual(fs.readdirSync(elsewhere, { recursive: true }), before);
});

test('a record names every input of the check by its digest', async (t) => {
  const p = await recorded(t);
  const main = p.read(p.result.evidenceDigest);
  assert.equal(main.attemptId, 'a1');
  assert.deepEqual(main.binding, { diffHash: 'diff', scopeHash: 'scope', inputSnapshotHash: 'snapshot' });
  assert.deepEqual(main.proposal, [{ path: 'src/price.mjs', sha256: sha256(GOOD) }]);
  assert.deepEqual(main.node, { version: process.version, platform: process.platform, arch: process.arch, sha256: sha256(fs.readFileSync(process.execPath)) });
  assert.deepEqual(main.files.tree, { 'src/price.mjs': sha256(GOOD) });
  assert.deepEqual(main.files.knownBad, { 'src/price.mjs': sha256(BAD) });
  assert.deepEqual(main.files.checks, { 'checks/empty.test.mjs': sha256(''), 'checks/price.test.mjs': sha256(CHECK) });
  assert.deepEqual(Object.keys(main.files.witness), ['config.mjs', 'evidence.mjs', 'judge.mjs', 'report.mjs', 'witness.mjs']);
  assert.deepEqual(p.read(p.result.probeEvidenceDigest).files, main.files);
});

test('changed bytes of a record or a report are found', async (t) => {
  const p = await recorded(t);
  const [main, probe] = [p.result.evidenceDigest, p.result.probeEvidenceDigest];
  const files: [string | undefined, string][] = [
    [main, 'RECORD_CHANGED:main'], [probe, 'RECORD_CHANGED:probe'],
    [p.read(main).attachments[0], 'REPORT_CHANGED:main'], [p.read(probe).attachments[0], 'REPORT_CHANGED:probe'],
  ];
  for (const [digest, problem] of files) {
    const bytes = fs.readFileSync(p.file(digest));
    fs.writeFileSync(p.file(digest), Buffer.concat([bytes, Buffer.from(' ')]));
    const answer = verify(p.cwd, ['evidence', ...p.digests]);
    assert.equal(answer.status, 'REJECTED');
    assert.deepEqual(answer.problems, [problem]);
    fs.writeFileSync(p.file(digest), bytes);
  }
  assert.equal(verify(p.cwd, ['evidence', ...p.digests]).status, 'VERIFIED');
});

test('missing files leave the check incomplete', async (t) => {
  const p = await recorded(t);
  const { attachments: [report] } = p.read(p.result.evidenceDigest);
  fs.rmSync(p.file(report));
  assert.deepEqual(verify(p.cwd, ['evidence', ...p.digests]).problems, ['REPORT_MISSING:main']);
  assert.equal(verify(p.cwd, ['evidence', ...p.digests]).status, 'INCOMPLETE');
  assert.equal(verify(p.cwd, ['evidence', ...p.digests, '--attempt', 'a2']).status, 'REJECTED');
  fs.rmSync(p.file(p.result.probeEvidenceDigest));
  assert.deepEqual(verify(p.cwd, ['evidence', ...p.digests]).problems, ['REPORT_MISSING:main', 'RECORD_MISSING:probe']);
});

test('evidence does not transfer to another attempt, phase or setup', async (t) => {
  const p = await recorded(t);
  const [main = '', probe = ''] = p.digests;
  const problems = (args: string[]) => {
    const answer = verify(p.cwd, ['evidence', ...args]);
    assert.equal(answer.status, 'REJECTED');
    return answer.problems;
  };
  assert.deepEqual(problems([main, probe, '--attempt', 'a2']), ['OTHER_ATTEMPT:main', 'OTHER_ATTEMPT:probe']);
  assert.deepEqual(problems([probe]), ['OTHER_PHASE:main']);
  assert.deepEqual(problems([main, main]), ['OTHER_PHASE:probe']);
  for (const change of [
    (record: Record<string, any>) => { record.verifyId = 'v2'; },
    (record: Record<string, any>) => { record.binding.diffHash = 'other'; },
    (record: Record<string, any>) => { record.files.checks['checks/price.test.mjs'] = sha256('other'); },
    (record: Record<string, any>) => { record.node.sha256 = sha256('other'); },
  ]) assert.deepEqual(problems([main, forge(p, probe, change)]), ['PHASES_DIFFER']);
});

test('a verdict that its report does not support is rejected', async (t) => {
  const p = await recorded(t, { check: CHECK.replace("it('rounds", "it.skip('rounds") });
  assert.equal(p.result.verdict, 'UNKNOWN');
  assert.deepEqual(verify(p.cwd, ['evidence', ...p.digests]).records, [{ phase: 'main', verdict: 'UNKNOWN', reason: 'REQUIRED_TEST_NOT_RUN' }]);
  const pass = { verdict: 'PASS', reason: 'REQUIRED_TESTS_PASSED' };
  for (const change of [
    (record: object) => Object.assign(record, pass),
    (record: object) => Object.assign(record, pass, { attachments: [] }),
    (record: object) => Object.assign(record, { reason: 'INVALID_REPORT' }),
  ]) {
    const answer = verify(p.cwd, ['evidence', forge(p, p.result.evidenceDigest, change)]);
    assert.equal(answer.status, 'REJECTED');
    assert.deepEqual(answer.problems, ['VERDICT_NOT_SUPPORTED:main']);
  }
  const broken = 'not a record';
  fs.writeFileSync(p.file(sha256(broken)), broken);
  const other = [forge(p, p.result.evidenceDigest, (record) => { record.version = 2; }), forge(p, p.result.evidenceDigest, (record) => { delete record.attachments; })];
  for (const digest of [sha256(broken), ...other]) assert.deepEqual(verify(p.cwd, ['evidence', digest]).problems, ['INVALID_RECORD:main']);
});

test('evidence describes the present setup only while nothing in it has changed', async (t) => {
  const p = await recorded(t);
  const now = () => verify(p.cwd, ['evidence', ...p.digests, '--current', 'witness.json']);
  assert.deepEqual(now().problems, ['NOT_CURRENT:tree/src/price.mjs']);
  p.write('src/price.mjs', GOOD);
  assert.equal(now().status, 'VERIFIED');
  const changes: Record<string, string> = {
    'certal.json': 'manifest/certal.json', 'witness.json': 'config/witness.json',
    'witness/witness.mjs': 'witness/witness.mjs', 'witness/config.mjs': 'witness/config.mjs', 'witness/judge.mjs': 'witness/judge.mjs', 'witness/report.mjs': 'witness/report.mjs', 'witness/evidence.mjs': 'witness/evidence.mjs',
    'checks/price.test.mjs': 'checks/checks/price.test.mjs', 'known-bad/src/price.mjs': 'knownBad/src/price.mjs', 'src/price.mjs': 'tree/src/price.mjs',
  };
  const local = path.join(p.cwd, 'witness/verify.mjs');
  const current = () => JSON.parse(spawnSync(process.execPath, [local, 'evidence', ...p.digests, '--current', 'witness.json'], { cwd: p.cwd, encoding: 'utf8' }).stdout);
  assert.equal(current().status, 'VERIFIED');
  for (const [file, name] of Object.entries(changes)) {
    const text = fs.readFileSync(path.join(p.cwd, file), 'utf8');
    p.write(file, `${text}\n`);
    assert.deepEqual(current().problems, [`NOT_CURRENT:${name}`], file);
    p.write(file, text);
  }
  const upgraded = p.digests.map((digest) => forge(p, digest, (record) => { record.node.version = 'v0.0.0'; }));
  assert.deepEqual(verify(p.cwd, ['evidence', ...upgraded, '--current', 'witness.json']).problems, ['NOT_CURRENT:node']);
  p.write('src/new.mjs', '');
  p.write('checks/helper.mjs', '');
  assert.deepEqual(current().problems, ['NOT_CURRENT:checks/checks/helper.mjs', 'NOT_CURRENT:tree/src/new.mjs']);
  fs.rmSync(path.join(p.cwd, 'src/new.mjs'));
  fs.rmSync(path.join(p.cwd, 'checks'), { recursive: true });
  assert.deepEqual(current().problems, ['NOT_CURRENT:checks/checks/empty.test.mjs', 'NOT_CURRENT:checks/checks/price.test.mjs']);
});

test('checks inside a copied directory are recorded as checks only', async (t) => {
  const p = await recorded(t, { config: { copy: ['src', 'checks'] } });
  assert.equal(p.result.verdict, 'PASS');
  const { files } = p.read(p.result.evidenceDigest);
  assert.deepEqual(Object.keys(files.tree), ['src/price.mjs']);
  assert.deepEqual(Object.keys(files.checks), ['checks/empty.test.mjs', 'checks/price.test.mjs']);
});

test('a check that could not run leaves a record with its reason', async (t) => {
  const p = await recorded(t, { op: { afterValue: sha256('something else') } });
  assert.deepEqual(p.result.reasons, ['STAGED_FILE_DIFFERS']);
  assert.deepEqual(verify(p.cwd, ['evidence', ...p.digests]), {
    status: 'VERIFIED', problems: [], records: [{ phase: 'main', verdict: 'UNKNOWN', reason: 'STAGED_FILE_DIFFERS' }],
  });
});

test('a verdict is not given when its evidence cannot be kept', async (t) => {
  const p = project({ config: { evidence: 'evidence' } });
  t.after(p.remove);
  p.write('evidence', 'a file in the way');
  const result = await p.check();
  assert.equal(result.verdict, 'UNKNOWN');
  assert.deepEqual(result.reasons, ['EVIDENCE_NOT_KEPT']);
});

test('the evidence stays outside everything that a check reads', async (t) => {
  for (const evidence of ['src/evidence', 'checks/evidence', 'staged', 'known-bad/evidence', '../evidence']) {
    const p = project({ config: { evidence } });
    t.after(p.remove);
    assert.deepEqual((await p.check()).reasons, ['INVALID_CONFIG'], evidence);
  }
});

test('wrong arguments give no answer', () => {
  for (const args of [[], ['evidence'], ['evidence', '../x'], Array(4).fill('a'.repeat(64)), ['evidence', 'a'.repeat(64), '--attempt'], ['evidence', 'a'.repeat(64), '--other', 'x']]) {
    const child = spawnSync(process.execPath, [verifier, ...args], { encoding: 'utf8' });
    assert.equal(child.status, 3);
    assert.equal(child.stdout, '');
    assert.match(child.stderr, /^usage: /);
  }
});
