import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { test } from 'node:test';
import { examples, fixture, timeout } from './git-receiver-fixture.ts';

test('Git receiver: an explicit absolute Git executable is required before reading a proposal', (t) => {
  const f = fixture(t);
  const args = [path.join(examples, 'receiver.mjs'), 'preflight', path.join(f.root, 'bare'), 'project', f.reviews, 'v1'];
  for (const extra of [[], ['git'], [f.root], [path.join(f.root, 'missing-git')]]) {
    const result = spawnSync(process.execPath, [...args, ...extra], { input: '{}', encoding: 'utf8', timeout });
    assert.equal(result.status, 2);
    assert.equal(result.stderr.trim(), 'INVALID_GIT_EXECUTABLE');
  }
  assert.equal(f.head(), f.base);
  assert.equal(f.receipts(), '');
});

test('Git receiver: operator Git works without an inherited search path or Git configuration', (t) => {
  const f = fixture(t);
  const candidate = f.candidate('isolated');
  const args = f.command('preflight').slice(3);
  assert.equal(args.length, 5);
  assert.ok(path.isAbsolute(args[4]!));
  const result = spawnSync(process.execPath, [path.join(examples, 'seal.mjs'), ...args,
    f.base, candidate.report.repository.head], {
    input: JSON.stringify(candidate.report), encoding: 'utf8', timeout,
    env: { SystemRoot: process.env.SystemRoot, PATH: f.reviews, GIT_CONFIG_COUNT: 'invalid' },
  });
  assert.equal(result.status, 0, result.stderr);
  assert.match(JSON.parse(result.stdout).review, /^[0-9a-f]{64}$/);
  assert.equal(f.head(), f.base);
  assert.equal(f.receipts(), '');
});

for (const policy of ['hooks directory', 'hooks path', 'configured hook', 'included configuration'] as const) {
  test('Git receiver: refuse ' + policy + ' without writing a branch or receipt', async (t) => {
    const f = fixture(t);
    const candidate = f.candidate('policy');
    const { record } = candidate.proposal();
    const hooks = path.join(f.root, 'bare', 'hooks');
    if (policy === 'hooks directory') {
      fs.mkdirSync(hooks, { recursive: true });
      fs.writeFileSync(path.join(hooks, 'reference-transaction'), '', { flag: 'wx' });
    } else if (policy === 'hooks path') {
      f.run(['config', 'core.hooksPath', f.reviews]);
    } else if (policy === 'configured hook') {
      f.run(['config', 'hook.fixture.event', 'pre-commit']);
    } else {
      const file = path.join(f.root, 'other.config');
      fs.writeFileSync(file, '');
      f.run(['config', 'include.path', file]);
    }
    const seal = candidate.issue();
    assert.equal(seal.status, 2);
    assert.equal(seal.stderr.trim(), 'UNSUPPORTED_GIT_POLICY');
    assert.equal((await f.check(record)).ok, false);
    assert.deepEqual(await f.transport().deliver(record), { status: 'REFUSED', reason: 'UNSUPPORTED_GIT_POLICY' });
    assert.equal(f.head(), f.base);
    assert.equal(f.receipts(), '');
  });
}
