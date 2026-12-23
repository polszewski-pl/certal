// The reference test witness in tools/examples/test-witness, run by the real command adapter with real test files.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';
import { validateManifest } from '../adapters/manifest.ts';
import { BAD, CHECK, example, GOOD, HEAD, run, type Setup, sha256 } from './test-witness-fixture.ts';

const { judge } = await import(new URL('judge.mjs', example).href);

/** What happened, the reason that the witness must name, and the project that leads to it. */
type Cases = Record<string, [reason: string, setup: Setup]>;

async function inconclusive(cases: Cases) {
  const results = await Promise.all(Object.values(cases).map(([, setup]) => run(setup)));
  assert.deepEqual(
    Object.keys(cases).map((name, i) => [name, results[i]?.verdict, results[i]?.reasons]),
    Object.entries(cases).map(([name, [reason]]) => [name, 'UNKNOWN', [reason]]),
  );
}

test('a correct change passes and the known bad version is rejected by the same tests', async () => {
  const result = await run({ nearMiss: true });
  assert.equal(result.verdict, 'PASS');
  assert.equal(result.nearMissPassed, true);
  assert.match(result.evidenceDigest ?? '', /^[a-f0-9]{64}$/);
  assert.match(result.probeEvidenceDigest ?? '', /^[a-f0-9]{64}$/);
  assert.notEqual(result.evidenceDigest, result.probeEvidenceDigest);
  assert.deepEqual(result.reasons, ['REQUIRED_TESTS_PASSED', 'KNOWN_BAD_VERSION_REJECTED']);
});

test('the configuration and the manifest in the guide work', async () => {
  const guide = fs.readFileSync(new URL('README.md', example), 'utf8');
  const [config, manifest] = [...guide.matchAll(/```json\r?\n([\s\S]*?)```/g)].map((block) => JSON.parse(block[1] ?? ''));
  assert.deepEqual(validateManifest(manifest), []);
  assert.equal(manifest.witness.L0.resultMode, 'json-v1');
  const result = await run({ config: { ...config, copy: ['src'] }, nearMiss: manifest.witness.L0.requireNearMiss });
  assert.deepEqual(result.reasons, ['REQUIRED_TESTS_PASSED', 'KNOWN_BAD_VERSION_REJECTED']);
});

test('a wrong answer fails', async () => {
  const nested = `${HEAD}test('cents', async (t) => { await t.test('rounds 0.29 to 29', () => assert.equal(cents(0.29), 29)); });\n`;
  for (const check of [CHECK, nested]) {
    const result = await run({ staged: BAD, check, nearMiss: true });
    assert.equal(result.verdict, 'FAIL');
    assert.deepEqual(result.reasons, ['ASSERTION_FAILED']);
  }
});

test('the evidence of two equal runs differs, because each report names its run', async () => {
  const [first, second] = await Promise.all([run(), run()]);
  assert.equal(first.verdict, 'PASS');
  assert.equal(second.verdict, 'PASS');
  assert.notEqual(first.evidenceDigest, second.evidenceDigest);
});

test('tests that did not run the required case prove nothing', async () => {
  const other = "test('keeps whole prices', () => assert.equal(cents(2), 200));\n";
  const cases: Cases = {
    'required test skipped': ['REQUIRED_TEST_NOT_RUN', { check: CHECK.replace("it('rounds", "it.skip('rounds") }],
    'required test marked todo': ['REQUIRED_TEST_NOT_RUN', { check: CHECK.replace("it('rounds", "it.todo('rounds") }],
    'suite skipped': ['REQUIRED_TEST_MISSING', { check: CHECK.replace("describe('cents'", "describe.skip('cents'") }],
    'required test missing': ['REQUIRED_TEST_MISSING', { check: HEAD + other }],
    'same name outside the suite': ['REQUIRED_TEST_MISSING', { check: `${HEAD}test('rounds 0.29 to 29', () => {});\n` }],
    'no tests in the file': ['REQUIRED_TEST_MISSING', { check: HEAD }],
    'the change ends the process with exit code 0': ['REQUIRED_TEST_MISSING', { staged: `${GOOD}process.exit(0);\n` }],
  };
  await inconclusive(cases);
});

test('a run that broke is not reported as a wrong answer', async () => {
  const cases: Cases = {
    'the change throws': ['TEST_DID_NOT_COMPLETE', { staged: 'export const cents = () => missing.value;\n' }],
    'the change does not parse': ['TEST_DID_NOT_COMPLETE', { staged: 'export const = ;\n' }],
    'the test file does not exist': ['INVALID_REPORT', { config: { tests: ['checks/other.test.mjs'] } }],
    'a hook fails': ['TEST_DID_NOT_COMPLETE', { check: `${CHECK}import { after } from 'node:test'; after(() => { throw new Error('cleanup'); });\n` }],
    'the change never returns': ['TESTS_TIMED_OUT', { staged: 'export const cents = () => { while (true); };\n', budgetCpuMs: 6000 }],
  };
  await inconclusive(cases);
});

test('only the proposed bytes of a declared file are tested', async () => {
  const cases: Cases = {
    'staged file differs from the proposal': ['STAGED_FILE_DIFFERS', { op: { afterValue: sha256('something else') } }],
    'no staged file': ['NO_STAGED_FILE', { config: { staged: 'nowhere' } }],
    'undeclared file': ['UNDECLARED_FILE', { op: { objectId: 'src/other.mjs' } }],
    'path that leaves the project': ['INVALID_CONFIG', { config: { files: ['../price.mjs'] }, op: { objectId: '../price.mjs' } }],
    'a test as the changed file': ['INVALID_CONFIG', { config: { files: ['checks/price.test.mjs'] }, op: { objectId: 'checks/price.test.mjs' } }],
    'value that is no hash': ['UNSUPPORTED_OPERATION', { op: { field: 'content', afterValue: GOOD } }],
    'operation on another field': ['UNSUPPORTED_OPERATION', { op: { field: 'mode' } }],
    'no required test declared': ['INVALID_CONFIG', { config: { required: [] } }],
    'too few tests passed': ['TOO_FEW_TESTS', { config: { minPassed: 3 } }],
    'a file without tests does not count': ['TOO_FEW_TESTS', { config: { minPassed: 3, tests: ['checks/price.test.mjs', 'checks/empty.test.mjs'] } }],
  };
  await inconclusive(cases);
});

test('a probe that does not reject the known bad version stops the batch', async () => {
  const blind = CHECK.replace('assert.equal(cents(0.29), 29)', 'cents(0.29)');
  const cases: [string, Setup][] = [
    ['KNOWN_BAD_VERSION_NOT_REJECTED', { check: blind }],
    ['NO_KNOWN_BAD_VERSION', { bad: null }],
    ['KNOWN_BAD_VERSION_NOT_REJECTED', { bad: 'export const cents = () => missing.value;\n' }],
  ];
  for (const [reason, setup] of cases) {
    const result = await run({ ...setup, nearMiss: true });
    assert.deepEqual(result.reasons, ['REQUIRED_TESTS_PASSED', reason]);
    assert.equal(result.verdict, 'UNKNOWN');
    assert.equal(result.nearMissPassed, false);
  }
});

test('the default result mode never passes', async () => {
  for (const staged of [GOOD, BAD]) {
    const result = await run({ staged, resultMode: 'exit-code' });
    assert.equal(result.verdict, 'UNKNOWN');
    assert.deepEqual(result.reasons, ['NEEDS_JSON_RESULT_MODE']);
  }
});

test('the tested code does not see the environment of the operator', async () => {
  process.env.CERTAL_TEST_SECRET = 'operator only';
  try {
    const check = `${HEAD}describe('cents', () => { it('rounds 0.29 to 29', () => { assert.equal(process.env.CERTAL_TEST_SECRET, undefined); }); });\n`;
    assert.equal((await run({ check })).verdict, 'PASS');
  } finally { delete process.env.CERTAL_TEST_SECRET; }
});

test('a report counts only when it belongs to this run and agrees with itself', () => {
  type Entry = { name: string; kind: string; outcome: string };
  const entry = (name: string, outcome = 'passed', kind = 'test'): Entry => ({ name, kind, outcome });
  const report = (tests: Entry[], patch: Record<string, unknown> = {}) => {
    const n = (...outcomes: string[]) => tests.filter((t) => outcomes.includes(t.outcome)).length;
    return { version: 1, run: 'this', tests, counts: { tests: tests.length, passed: n('passed'), failed: n('assertion', 'error'), cancelled: 0, skipped: n('skipped'), todo: n('todo') }, ...patch };
  };
  const verdict = (value: unknown, exitCode: number | null = 0, minPassed = 1) => {
    const { verdict: v, reason } = judge(value, { id: 'this', exitCode, required: ['a'], minPassed });
    return `${v} ${reason}`;
  };
  const a = entry('a');
  assert.equal(verdict(report([a])), 'PASS REQUIRED_TESTS_PASSED');
  assert.equal(verdict(report([a, entry('b', 'assertion')]), 1), 'FAIL ASSERTION_FAILED');
  assert.equal(verdict(report([entry('a', 'assertion')]), 1), 'FAIL ASSERTION_FAILED');
  assert.equal(verdict(report([a], { run: 'earlier' })), 'UNKNOWN REPORT_OF_ANOTHER_RUN');
  assert.equal(verdict(report([entry('a', 'assertion')], { run: 'earlier' }), 1), 'UNKNOWN REPORT_OF_ANOTHER_RUN');
  for (const broken of [undefined, null, [], {}, report([a], { version: 2 }), report([a], { counts: null }), report([a], { tests: 'a' }), report([entry('a', 'fine')]), report([a], { tests: [null] })]) {
    assert.equal(verdict(broken), 'UNKNOWN INVALID_REPORT', JSON.stringify(broken));
  }
  for (const key of ['tests', 'passed', 'failed', 'cancelled', 'skipped', 'todo']) {
    const whole = report([a]);
    assert.equal(verdict({ ...whole, counts: { ...whole.counts, [key]: 5 } }), 'UNKNOWN INCONSISTENT_COUNTS', key);
  }
  assert.equal(verdict(report([])), 'UNKNOWN REQUIRED_TEST_MISSING');
  assert.equal(verdict(report([entry('a', 'passed', 'file')])), 'UNKNOWN REQUIRED_TEST_MISSING');
  assert.equal(verdict(report([a, a])), 'UNKNOWN REQUIRED_TEST_AMBIGUOUS');
  assert.equal(verdict(report([entry('a', 'skipped'), entry('b')])), 'UNKNOWN REQUIRED_TEST_NOT_RUN');
  assert.equal(verdict(report([entry('a', 'todo'), entry('b')])), 'UNKNOWN REQUIRED_TEST_NOT_RUN');
  assert.equal(verdict(report([a, entry('b', 'error')]), 1), 'UNKNOWN TEST_DID_NOT_COMPLETE');
  assert.equal(verdict(report([a, entry('price.test.mjs', 'passed', 'file')]), 0, 2), 'UNKNOWN TOO_FEW_TESTS');
  for (const exitCode of [1, 7, null]) assert.equal(verdict(report([a]), exitCode), 'UNKNOWN RUNNER_EXIT');
  assert.equal(verdict(report([entry('a', 'assertion')]), 0), 'UNKNOWN RUNNER_EXIT');
});
