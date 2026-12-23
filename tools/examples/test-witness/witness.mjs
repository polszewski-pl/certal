// A witness that runs declared tests against the proposed files. Usage: node witness.mjs <config.json>
import { spawnSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { Inconclusive, need, readConfig } from './config.mjs';
import { describeFiles, describeNode, filesBelow, keep, sha256 } from './evidence.mjs';
import { conclude, judge } from './judge.mjs';

const RESERVE_MS = 2000;
const ENVIRONMENT = ['PATH', 'SystemRoot', 'TEMP', 'TMP', 'TMPDIR'];

/** Builds a private copy: the project with the proposal, the checks and, for the probe, the known bad version. Returns what is in it. */
function prepare(work, configFile, config, input) {
  // Copies the content behind links, so that nothing in the copy leads back to the project.
  const copy = (root, entry) => {
    need(fs.existsSync(path.join(root, entry)), 'PATH_MISSING');
    for (const file of filesBelow(root, entry)) {
      fs.mkdirSync(path.dirname(path.join(work, file)), { recursive: true });
      fs.copyFileSync(path.join(root, file), path.join(work, file));
    }
  };
  for (const entry of config.copy) copy('.', entry);
  for (const op of input.ops) {
    need(config.files.includes(op.objectId), 'UNDECLARED_FILE');
    need(op.field === 'sha256' && typeof op.value === 'string' && /^[a-f0-9]{64}$/.test(op.value), 'UNSUPPORTED_OPERATION');
    const staged = path.join(config.staged, op.objectId);
    need(fs.existsSync(staged), 'NO_STAGED_FILE');
    const bytes = fs.readFileSync(staged);
    need(sha256(bytes) === op.value, 'STAGED_FILE_DIFFERS');
    fs.mkdirSync(path.dirname(path.join(work, op.objectId)), { recursive: true });
    fs.writeFileSync(path.join(work, op.objectId), bytes);
  }
  copy('.', config.checks);
  const files = describeFiles(configFile, config, work, work);
  if (input.phase === 'probe') {
    need(config.knownBad !== undefined, 'NO_KNOWN_BAD_VERSION');
    need(filesBelow(config.knownBad, '.').every((file) => config.files.includes(file)), 'UNDECLARED_FILE');
    copy(config.knownBad, '.');
  }
  return files;
}

function runTests(dir, work, config, budgetMs) {
  const id = randomUUID();
  const file = path.join(dir, 'report.json');
  const timeout = Math.floor(budgetMs - performance.now() - RESERVE_MS);
  need(timeout > 0, 'BUDGET_TOO_SMALL');
  const env = Object.fromEntries(ENVIRONMENT.filter((name) => process.env[name] !== undefined).map((name) => [name, process.env[name]]));
  const reporter = new URL('report.mjs', import.meta.url).href;
  const child = spawnSync(process.execPath, ['--test', `--test-reporter=${reporter}`, `--test-reporter-destination=${file}`, ...config.tests], {
    cwd: work, env: { ...env, CERTAL_TEST_RUN: id }, timeout, killSignal: 'SIGKILL', stdio: 'ignore', windowsHide: true,
  });
  need(child.error?.code !== 'ETIMEDOUT', 'TESTS_TIMED_OUT');
  const run = { id, exitCode: child.status, tests: config.tests, required: config.required, minPassed: config.minPassed ?? config.required.length };
  return { run, bytes: fs.existsSync(file) ? fs.readFileSync(file) : Buffer.alloc(0) };
}

/** Runs one phase. Returns the record of it, the bytes of its report and the directory that keeps both. */
function check(input, configFile) {
  const { attemptId, verifyId, stage, phase, applicability, binding, ops } = input;
  const record = {
    version: 1, attemptId, verifyId, stage, applicability, binding, proposal: ops.map((op) => ({ path: op.objectId, sha256: op.value })),
    node: null, files: null, phase, run: null, attachments: [],
  };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-tests-'));
  let evidence;
  let bytes = null;
  let report;
  try {
    const config = readConfig(configFile);
    evidence = config.evidence;
    const work = path.join(dir, 'work');
    fs.mkdirSync(work);
    record.node = describeNode();
    record.files = prepare(work, configFile, config, input);
    ({ run: record.run, bytes } = runTests(dir, work, config, input.budgetCpuMs));
    record.attachments = [sha256(bytes)];
    try { report = JSON.parse(bytes.toString('utf8')); } catch { /* judge() refuses a missing or cut report */ }
    Object.assign(record, conclude(phase, judge(report, record.run)));
  } catch (error) {
    Object.assign(record, { verdict: 'UNKNOWN', reason: error instanceof Inconclusive ? error.message : 'WITNESS_ERROR' });
    if (!(error instanceof Inconclusive)) process.stderr.write(`${error.stack}\n`);
  } finally {
    // A test that never returns can still hold the directory on Windows. Certal ends it with this command.
    try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 }); } catch { /* left in the temporary directory */ }
  }
  return { record, bytes, counts: report?.counts, evidence };
}

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
if (input.resultVersion !== 1) {
  // Exit code 0 would mean PASS in the default result mode.
  process.stderr.write('NEEDS_JSON_RESULT_MODE: set "resultMode": "json-v1" for this stage\n');
  process.exit(2);
}
const { record, bytes, counts, evidence } = check(input, process.argv[2]);
const recordBytes = Buffer.from(`${JSON.stringify(record)}\n`);
let { verdict, reason } = record;
if (evidence !== undefined) {
  try {
    if (bytes !== null) keep(evidence, bytes);
    keep(evidence, recordBytes);
  } catch {
    verdict = 'UNKNOWN';
    reason = 'EVIDENCE_NOT_KEPT';
  }
}
const { attemptId, verifyId, stage, phase, applicability, binding } = input;
process.stderr.write(`${reason}\n`);
process.stdout.write(JSON.stringify({
  version: 1, attemptId, verifyId, stage, phase, applicability, sha: binding.inputSnapshotHash, scopeHash: binding.scopeHash, diffHash: binding.diffHash,
  verdict, evidenceDigest: sha256(recordBytes),
  ...(verdict !== 'UNKNOWN' ? { metrics: { passed: counts.passed, failed: counts.failed }, thresholds: { passed: record.run.minPassed } } : {}),
}));
