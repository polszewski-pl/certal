// A reporter for `node --test`. It writes one JSON report when the whole run has ended.
import fs from 'node:fs';
import path from 'node:path';
import { inspect } from 'node:util';

const project = fs.realpathSync.native('.');

/** The path of a file in the project, with forward slashes. */
function local(file) {
  const full = path.resolve(file);
  return path.relative(project, fs.existsSync(full) ? fs.realpathSync.native(full) : full).split(path.sep).join('/');
}

// Node sends an error between processes as text when it holds a promise or a function. Then only the text names it.
const isAssertion = (cause) => cause?.code === 'ERR_ASSERTION' || inspect(cause).startsWith('AssertionError [ERR_ASSERTION]');

function outcome(type, data) {
  if (data.todo !== undefined && data.todo !== false) return 'todo';
  if (data.skip !== undefined && data.skip !== false) return 'skipped';
  if (data.expectFailure !== undefined && data.expectFailure !== false) return type === 'test:pass' ? 'expected-failure' : 'error';
  if (type === 'test:pass') return 'passed';
  const error = data.details.error;
  return error?.failureType === 'testCodeFailure' && isAssertion(error.cause) ? 'assertion' : 'error';
}

export default async function* report(source) {
  const names = [];
  const tests = [];
  const files = [];
  let counts = null;
  for await (const { type, data } of source) {
    if (type === 'test:start') {
      names.length = data.nesting;
      names.push(data.name);
    } else if ((type === 'test:pass' || type === 'test:fail') && data.details.type !== 'suite') {
      tests.push({ name: [...names.slice(0, data.nesting), data.name].join(' > '), outcome: outcome(type, data) });
    } else if (type === 'test:summary' && data.file !== undefined) {
      // A file gets its own summary only when it ran to its end.
      files.push(local(data.file));
    } else if (type === 'test:summary') {
      const { tests: total, passed, failed, cancelled, skipped, todo } = data.counts;
      counts = { tests: total, passed, failed, cancelled, skipped, todo };
    }
  }
  yield `${JSON.stringify({ version: 1, run: process.env.CERTAL_TEST_RUN ?? null, files, counts, tests })}\n`;
}
