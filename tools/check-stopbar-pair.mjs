// CI supplies the three npm archives. This check is also runnable offline.
// Verify exactly the bytes passed to tar and never execute npm lifecycle scripts.
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { after, before, test } from 'node:test';
import { pathToFileURL } from 'node:url';

const checkout = path.resolve(import.meta.dirname, '..');
const read = file => fs.readFileSync(file, 'utf8');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-pair-'));
after(() => fs.promises.rm(root, { recursive: true, force: true, maxRetries: 10, retryDelay: 50 }));

const pins = [
  ['stopbar', '1.6.1', '64e986111ea68a5c4f31fff48deca25843c08905bc365b1602e6e8aaa24fbd37'],
  ['certal', '0.6.3', '4d3bbcf9d42017f55e299e01da3b39e3c83f00405de25db95e97f23bf71de0a4'],
  ['gdp-wired', '0.60.0', 'ec5998c2d56bb1d203b35412aa607b9567dc7fcd55760c5091323127b6960ef8'],
];
const modules = path.join(root, 'node_modules');
const cli = path.join(modules, 'stopbar/bin/stopbar.mjs');
const versionOf = dir => JSON.parse(read(path.join(dir, 'package.json'))).version;
const candidate = versionOf(checkout);
const docs = read(path.join(checkout, 'docs/stopbar.md'));
before(() => {
  assert.ok(docs.includes('Stopbar 1.6.1') && docs.includes('Certal 0.6.3'));
  assert.ok(process.env.CERTAL_PAIR_ARCHIVES, 'Set CERTAL_PAIR_ARCHIVES to the directory containing the three npm tarballs.');
  for (const [name, version, digest] of pins) {
    const file = `${name}-${version}.tgz`;
    const bytes = fs.readFileSync(path.resolve(process.env.CERTAL_PAIR_ARCHIVES, file));
    assert.equal(sha(bytes), digest, 'SHA-256 mismatch for ' + file);
    const target = path.join(modules, name);
    fs.mkdirSync(target, { recursive: true });
    execFileSync('tar', ['-xzf', '-', '--strip-components=1'], { cwd: target, input: bytes, timeout: 30000 });
    const pkg = JSON.parse(read(path.join(target, 'package.json')));
    assert.deepEqual([pkg.name, pkg.version], [name, version]);
  }
});

// Isolate Git from any parent worktree or user configuration in this test process.
for (const key of Object.keys(process.env)) if (/^GIT_/i.test(key)) delete process.env[key];
process.env.GIT_CONFIG_NOSYSTEM = '1';
process.env.GIT_CONFIG_GLOBAL = path.join(root, 'empty.gitconfig');

for (const [label, certal, version] of [
  ['published', path.join(modules, 'certal'), '0.6.3'],
  ['candidate', checkout, candidate],
]) {
  test(`Stopbar 1.6.1 and ${label} Certal ${version}: commit a fresh review and refuse stale evidence`, async () => {
    const cwd = path.join(root, label);
    fs.mkdirSync(cwd);
    process.env.CERTAL_HOME = path.join(root, label + '-home');
    const { CertalHost, McpGateway } = await import(pathToFileURL(path.join(certal, 'dist/mcp/index.js')).href);
    const open = () => CertalHost.open({ cwd, serveOperator: false, watch: false });
    const run = (file, ...args) => execFileSync(file, args, { cwd, encoding: 'utf8', timeout: 30000, windowsHide: true });
    const git = (...args) => run('git', ...args);
    const sb = (...args) => run(process.execPath, cli, ...args);
    const write = (file, bytes) => fs.writeFileSync(path.join(cwd, file), bytes);

    // Reuse the documented declarations. Use absolute paths to the tested packages.
    // Only this disposable, effect-free fixture runs without a human approval.
    const manifest = JSON.parse(docs.split('```json')[1].split('```')[0]);
    assert.deepEqual(manifest.witness.L0.command, ['node', 'node_modules/certal/tools/stopbar-witness.mjs', 'node_modules/stopbar/bin/stopbar.mjs']);
    manifest.witness.L0.command = [process.execPath, path.join(certal, 'tools/stopbar-witness.mjs'), cli];
    manifest.policy.enforceAutonomyLadder = false;
    git('init', '--quiet', '--initial-branch=main');
    write('.gitignore', '.certal/\n');
    write('certal.json', JSON.stringify({ version: 1, profile: 'custom', ...manifest }));
    write('example.cjs', 'module.exports = 2;\n');
    write('example.test.cjs', "require('node:assert/strict').equal(require('./example.cjs'), 2);\n");
    git('add', '--all');
    git('-c', 'user.name=Pair', '-c', 'user.email=pair@example.invalid', 'commit', '-qm', 'Fixture');
    const head = git('rev-parse', 'HEAD').trim();
    sb('init', '--build', 'node --check example.cjs', '--test', 'node example.test.cjs', '--require-run');
    sb('run', 'build');
    sb('run', 'test');

    const attest = () => sb('attest', '--format', 'json');
    const fresh = attest();
    const report = JSON.parse(fresh);
    const hash = report.evidence.inputHash;
    assert.equal(report.evidence.toolVersion, '1.6.1');
    assert.equal(report.evidence.outcome, 'PASS');
    assert.equal(report.evidence.decision, 'ALLOW');
    assert.match(hash, /^[a-f0-9]{64}$/);
    assert.equal(report.repository.workingTreeSnapshot, hash);

    async function propose(host, value, bytes, expected) {
      const gate = new McpGateway(host);
      const lease = await gate.leaseAcquire('reviewer', { scopeId: 'review' });
      assert.equal(lease.decision, 'ALLOW', lease.reason);
      const { attemptId } = lease;
      const proposal = await gate.proposeBatch('reviewer', {
        attemptId, toolId: 'review', ops: [{ objectId: 'checkout', field: 'snapshot', value }],
      });
      const log = host.runtime.getStore().readLogFrom(0);
      const verdicts = log.filter(({ envelope: { event } }) => event.kind === 'WitnessVerdict' && event.attemptId === attemptId);
      assert.equal(verdicts.length, 1);
      const { entry, envelope } = verdicts[0];
      assert.equal(envelope.event.verdict, expected, proposal.reason);
      assert.equal(entry.opId, `${attemptId}:witness:L0:v1:REQUIRED:${sha(bytes)}:-`);
      return { gate, attemptId, proposal };
    }

    const host = await open();
    let batchId;
    try {
      const { gate, attemptId, proposal } = await propose(host, hash, fresh, 'PASS');
      assert.equal(proposal.decision, 'ALLOW', proposal.reason);
      const done = await gate.finalizeBatch('reviewer', { attemptId, inputHash: proposal.inputHash });
      assert.equal(done.decision, 'ALLOW', done.reason);
      batchId = done.batchId;
      const { batches } = host.runtime.getState();
      assert.equal(batches.length, 1);
      assert.equal(batches[0].batchId, batchId);
      assert.equal(batches[0].ops[0].afterValue, hash);
      assert.deepEqual(batches[0].effectIds, []);
    } finally { host.close(); }

    const reopened = await open();
    try {
      const receipt = await new McpGateway(reopened).call('reviewer', 'certal_status', { batchId });
      assert.equal(receipt.evidence.toolVersion, version);
      assert.equal(receipt.evidence.operationId, batchId);
      assert.equal(receipt.recoveryStatus, 'APPLIED');
      assert.equal(receipt.deliveryStatus, 'NONE');
      assert.deepEqual(receipt.effects, []);

      const wrong = await propose(reopened, sha('different snapshot'), fresh, 'FAIL');
      assert.deepEqual([wrong.proposal.decision, wrong.proposal.reason], ['REJECT', 'WITNESS_FAIL']);
      write('example.cjs', 'module.exports = 3;\n');
      const stale = attest();
      const changed = JSON.parse(stale);
      assert.notEqual(changed.repository.workingTreeSnapshot, hash);
      assert.equal(changed.evidence.decision, 'BLOCK');
      const refused = await propose(reopened, hash, stale, 'FAIL');
      assert.deepEqual([refused.proposal.decision, refused.proposal.reason], ['REJECT', 'WITNESS_FAIL']);
      const state = reopened.runtime.getState();
      assert.deepEqual(state.batches.map(batch => batch.batchId), [batchId]);
      assert.deepEqual(state.effects, []);
      assert.equal(git('rev-parse', 'HEAD').trim(), head);
      assert.equal(git('status', '--porcelain').trim(), 'M example.cjs');
      assert.equal(read(path.join(cwd, 'example.cjs')), 'module.exports = 3;\n');
    } finally { reopened.close(); }
  });
}
