// Decides what a test report proves. It has no side effects.
const OUTCOMES = ['passed', 'assertion', 'error', 'skipped', 'todo'];

const isObject = (value) => typeof value === 'object' && value !== null && !Array.isArray(value);
const isTest = (test) => isObject(test) && typeof test.name === 'string' && (test.kind === 'test' || test.kind === 'file') && OUTCOMES.includes(test.outcome);

/**
 * `expected` has the `id` of the run, the `exitCode` of the test runner, the `required` test names and `minPassed`.
 * FAIL needs an assertion that failed in this run. PASS needs every required test. Anything else is UNKNOWN.
 */
export function judge(report, expected) {
  const unknown = (reason) => ({ verdict: 'UNKNOWN', reason });
  if (!isObject(report) || report.version !== 1 || !isObject(report.counts) || !Array.isArray(report.tests) || !report.tests.every(isTest)) return unknown('INVALID_REPORT');
  if (report.run !== expected.id) return unknown('REPORT_OF_ANOTHER_RUN');

  const { counts, tests } = report;
  const count = (outcome) => tests.filter((test) => test.outcome === outcome).length;
  if (counts.tests !== tests.length || counts.passed !== count('passed') || counts.skipped !== count('skipped') || counts.todo !== count('todo') ||
      counts.failed + counts.cancelled !== count('assertion') + count('error')) return unknown('INCONSISTENT_COUNTS');

  const broken = count('assertion') + count('error') > 0;
  if (expected.exitCode !== (broken ? 1 : 0)) return unknown('RUNNER_EXIT');
  if (count('assertion') > 0) return { verdict: 'FAIL', reason: 'ASSERTION_FAILED' };
  if (broken) return unknown('TEST_DID_NOT_COMPLETE');

  const executed = tests.filter((test) => test.kind === 'test');
  for (const name of expected.required) {
    const found = executed.filter((test) => test.name === name);
    if (found.length === 0) return unknown('REQUIRED_TEST_MISSING');
    if (found.length > 1) return unknown('REQUIRED_TEST_AMBIGUOUS');
    if (found[0].outcome !== 'passed') return unknown('REQUIRED_TEST_NOT_RUN');
  }
  if (executed.filter((test) => test.outcome === 'passed').length < expected.minPassed) return unknown('TOO_FEW_TESTS');
  return { verdict: 'PASS', reason: 'REQUIRED_TESTS_PASSED' };
}

/** The verdict of a phase. The probe passes when the same tests reject the known bad version. */
export function conclude(phase, result) {
  if (phase !== 'probe') return result;
  return result.verdict === 'FAIL' ? { verdict: 'PASS', reason: 'KNOWN_BAD_VERSION_REJECTED' } : { verdict: 'UNKNOWN', reason: 'KNOWN_BAD_VERSION_NOT_REJECTED' };
}
