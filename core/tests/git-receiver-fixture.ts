import assert from 'node:assert/strict';
import { execFileSync, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { TestContext } from 'node:test';
import { CommandTransport, createCommandPreflight } from '../adapters/commands.ts';
import { createInitialState } from '../kernel/index.ts';
import type { OutboxRecord } from '../runtime/index.ts';

export const examples = path.resolve(import.meta.dirname, '../../tools/examples/git-receiver');
const receiver = path.join(examples, 'receiver.mjs');
const seal = path.join(examples, 'seal.mjs');
export const main = 'refs/heads/main';
export const digest = (s: string) => createHash('sha256').update(s).digest('hex');
export const timeout = 30_000;

export function fixture(t: TestContext) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'certal git '));
  t.after(() => fs.rmSync(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));
  const bare = path.join(root, 'bare');
  const reviews = path.join(root, 'reviews');
  fs.mkdirSync(reviews);
  const env = Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/i.test(k)));
  const git = (args: string[], input = '') => execFileSync('git', [
    '-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', ...args,
  ], { cwd: root, env: { ...env, GIT_CONFIG_GLOBAL: path.join(root, 'empty.gitconfig'), GIT_CONFIG_NOSYSTEM: '1' }, input, encoding: 'utf8' }).trim();
  git(['init', '--bare', '--initial-branch=main', '--template=', bare]);
  const run = (args: string[], input = '') => git(['--git-dir', bare, ...args], input);
  const head = () => run(['rev-parse', main]);
  const receipts = () => run(['for-each-ref', '--format=%(refname)', 'refs/certal/receipts']);
  function commit(text: string, parent?: string) {
    const blob = run(['hash-object', '-w', '--stdin'], text);
    const tree = run(['mktree'], '100644 blob ' + blob + '\tf.txt\n');
    const target = run(['commit-tree', tree, ...(parent ? ['-p', parent] : []), '-m', text]);
    return { target, tree, snapshot: digest('100644 ' + blob + ' f.txt\0') };
  }
  const base = commit('base').target;
  run(['update-ref', main, base]);
  // Only test setup resolves Git on PATH. The receiver gets an absolute operator path.
  const gitFile = (process.env.PATH ?? '').split(path.delimiter).filter(dir => path.isAbsolute(dir))
    .map(dir => path.join(dir, process.platform === 'win32' ? 'git.exe' : 'git'))
    .find(file => fs.statSync(file, { throwIfNoEntry: false })?.isFile());
  assert.ok(gitFile, 'Git is available for the test fixture');
  const args = [bare, 'project', reviews, 'v1', gitFile];
  const command = (mode: string) => [process.execPath, receiver, mode, ...args];
  const tools = { promote: { reversibility: 'IRREVERSIBLE' as const, supportsCas: true,
    preflightCommand: command('preflight'), deliverCommand: command('deliver'), reconcileCommand: command('reconcile') } };
  const transport = () => new CommandTransport(tools, root, timeout);
  const preflight = createCommandPreflight(tools, root, timeout);
  function candidate(text: string, parent = base) {
    const { target, tree, snapshot } = commit(text, parent);
    const log = digest(text);
    const report = {
      consistent: true, gates: { commitAllowedNow: true, build: true, fullTests: true },
      repository: { head: target, headTree: tree, snapshot, workingTreeSnapshot: snapshot },
      log: { sha256: log, chain: { ok: true, status: 'ok' } },
      evidence: {
        version: 1, tool: 'stopbar', toolVersion: '1.4.1', decision: 'ALLOW', outcome: 'PASS',
        inputHash: snapshot, operationId: 'stopbar:' + log + ':' + snapshot, evidenceDigest: log,
        scope: { build: 'PASS', fullTests: 'PASS', head: target, countedSnapshot: snapshot },
      },
    };
    const issue = () => spawnSync(process.execPath, [seal, ...args, base, target],
      { cwd: root, input: JSON.stringify(report), encoding: 'utf8', timeout });
    function proposal() {
      assert.ok(fs.existsSync(seal), 'a reviewer can issue a Git-bound Stopbar review');
      const result = issue();
      assert.equal(result.status, 0, result.stderr);
      const payload = JSON.parse(result.stdout);
      assert.deepEqual(payload, { base, target, tree, review: payload.review });
      assert.match(payload.review, /^[0-9a-f]{64}$/);
      const record: OutboxRecord = {
        effectId: 'e-' + text, effectKey: 'key-' + text, effectKind: 'Deliver', batchId: 'b-' + text,
        scopeId: 'project', classId: 'branch', recipientId: 'promote', supportsCas: true,
        payloadJson: JSON.stringify(payload), scopeHash: null, approvalExpiresAtMs: null, status: 'INTENT',
        attempts: 0, nextRetryAtMs: 0, updatedAtMs: 0,
      };
      return { payload, record, target };
    }
    return { report, issue, proposal };
  }
  return { root, reviews, run, base, head, receipts, commit, candidate, command, transport, preflight,
    check: (r: OutboxRecord) => preflight(r, createInitialState(), 1) };
}
