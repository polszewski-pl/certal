// Decides what a test report proves. It has no side effects.
const OUTCOMES = ['passed', 'expected-failure', 'assertion', 'error', 'skipped', 'todo'];

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
const isList = (list, valid) => Array.isArray(list) && list.every(valid);
const isTest = (test) => isObject(test) && typeof test.name === 'string' && OUTCOMES.includes(test.outcome);

/**
 * `expected` has the `id` of the run, the `exitCode` of the test runner, the `tests`
 * files, the `required` test names and `minPassed`.
 * FAIL needs an assertion that failed in this run. PASS needs every declared file of `tests` to end and every
 * required test to pass. Anything else is UNKNOWN.
 */
export function judge(report, expected) {
  const unknown = (reason) => ({ verdict: 'UNKNOWN', reason });
  if (!isObject(report) || report.version !== 1 || !isObject(report.counts) || !isList(report.tests, isTest) || !isList(report.files, (file) => typeof file === 'string')) return unknown('INVALID_REPORT');
  if (report.run !== expected.id) return unknown('REPORT_OF_ANOTHER_RUN');

  const { counts, tests } = report;
  const count = (outcome) => tests.filter((test) => test.outcome === outcome).length;
  if (counts.tests !== tests.length || counts.passed !== count('passed') + count('expected-failure') || counts.skipped !== count('skipped') || counts.todo !== count('todo') ||
      counts.failed + counts.cancelled !== count('assertion') + count('error')) return unknown('INCONSISTENT_COUNTS');

  const broken = count('assertion') + count('error') > 0;
  if (expected.exitCode !== (broken ? 1 : 0)) return unknown('RUNNER_EXIT');
  if (count('assertion') > 0) {
    // An assertion in a subtest also breaks the test around it.
    const required = tests.some((test) => test.outcome === 'assertion' && expected.required.some((name) => test.name === name || test.name.startsWith(`${name} > `)));
    return { verdict: 'FAIL', reason: required ? 'REQUIRED_TEST_FAILED' : 'ASSERTION_FAILED' };
  }
  if (broken) return unknown('TEST_DID_NOT_COMPLETE');
  if (!expected.tests.every((file) => report.files.includes(file))) return unknown('TEST_FILE_INCOMPLETE');

  for (const name of expected.required) {
    const found = tests.filter((test) => test.name === name);
    if (found.length === 0) return unknown('REQUIRED_TEST_MISSING');
    if (found.length > 1) return unknown('REQUIRED_TEST_AMBIGUOUS');
    if (found[0].outcome !== 'passed') return unknown('REQUIRED_TEST_NOT_RUN');
  }
  if (count('passed') < expected.minPassed) return unknown('TOO_FEW_TESTS');
  return { verdict: 'PASS', reason: 'REQUIRED_TESTS_PASSED' };
}

/** The verdict of a phase. The probe passes when a required test rejects the known bad version. */
export function conclude(phase, result) {
  if (phase !== 'probe') return result;
  return result.reason === 'REQUIRED_TEST_FAILED' ? { verdict: 'PASS', reason: 'KNOWN_BAD_VERSION_REJECTED' } : { verdict: 'UNKNOWN', reason: 'KNOWN_BAD_VERSION_NOT_REJECTED' };
}
