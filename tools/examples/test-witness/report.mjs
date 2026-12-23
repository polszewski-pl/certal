// A reporter for `node --test`. It writes one JSON report when the whole run has ended.
import path from 'node:path';

function outcome(type, data) {
  if (data.todo !== undefined && data.todo !== false) return 'todo';
  if (data.skip !== undefined && data.skip !== false) return 'skipped';
  if (type === 'test:pass') return 'passed';
  const error = data.details.error;
  return error?.failureType === 'testCodeFailure' && error.cause?.code === 'ERR_ASSERTION' ? 'assertion' : 'error';
}

export default async function* report(source) {
  const names = [];
  const tests = [];
  let counts = null;
  for await (const { type, data } of source) {
    if (type === 'test:start') {
      names.length = data.nesting;
      names.push(data.name);
    } else if ((type === 'test:pass' || type === 'test:fail') && data.details.type !== 'suite') {
      // Node reports a file without tests, or one that broke, as a test with the name of the file.
      const kind = data.nesting === 0 && data.file !== undefined && path.resolve(data.name) === path.resolve(data.file) ? 'file' : 'test';
      tests.push({ name: [...names.slice(0, data.nesting), data.name].join(' > '), kind, outcome: outcome(type, data) });
    } else if (type === 'test:summary') {
      // The summary of the whole run comes last, after one for each file.
      const { tests: total, passed, failed, cancelled, skipped, todo } = data.counts;
      counts = { tests: total, passed, failed, cancelled, skipped, todo };
    }
  }
  yield `${JSON.stringify({ version: 1, run: process.env.CERTAL_TEST_RUN ?? null, counts, tests })}\n`;
}
