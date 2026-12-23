// A witness that runs declared tests against the proposed files. Usage: node witness.mjs <config.json>
import { spawnSync } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { judge } from './judge.mjs';

const RESERVE_MS = 1000;
const ENVIRONMENT = ['PATH', 'SystemRoot', 'TEMP', 'TMP', 'TMPDIR'];
const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

class Inconclusive extends Error {}
const need = (condition, reason) => { if (!condition) throw new Inconclusive(reason); };

/** A relative path with forward slashes that stays in the project. */
const isInside = (file) => typeof file === 'string' && file !== '' && !path.isAbsolute(file) && !/[\\:]/.test(file) &&
  file.split('/').every((part) => part !== '' && part !== '.' && part !== '..');
const isBelow = (file, dir) => file === dir || file.startsWith(`${dir}/`);

function readConfig(file) {
  const config = JSON.parse(fs.readFileSync(file, 'utf8'));
  const paths = (list) => Array.isArray(list) && list.length > 0 && list.every(isInside);
  need(config.version === 1 && paths(config.copy) && paths(config.files) && paths(config.tests) && isInside(config.staged) && isInside(config.checks), 'INVALID_CONFIG');
  need(config.knownBad === undefined || isInside(config.knownBad), 'INVALID_CONFIG');
  need(Array.isArray(config.required) && config.required.length > 0 && config.required.every((name) => typeof name === 'string' && name !== ''), 'INVALID_CONFIG');
  need(config.minPassed === undefined || (Number.isInteger(config.minPassed) && config.minPassed > 0), 'INVALID_CONFIG');
  need(config.tests.every((file) => isBelow(file, config.checks)) && !config.files.some((file) => isBelow(file, config.checks)), 'INVALID_CONFIG');
  return config;
}

/** Builds a private copy of the project: its files, then the proposal, then the known bad version, then the checks. */
function prepare(work, config, input) {
  const copy = (from, to) => fs.cpSync(from, path.join(work, to), { recursive: true, dereference: true });
  for (const entry of config.copy) copy(entry, entry);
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
  if (input.phase === 'probe') {
    need(config.knownBad !== undefined, 'NO_KNOWN_BAD_VERSION');
    copy(config.knownBad, '.');
  }
  fs.rmSync(path.join(work, config.checks), { recursive: true, force: true });
  copy(config.checks, config.checks);
}

function runTests(dir, work, config, input) {
  const run = randomUUID();
  const file = path.join(dir, 'report.json');
  const timeout = Math.floor(input.budgetCpuMs - performance.now() - RESERVE_MS);
  need(timeout > 0, 'BUDGET_TOO_SMALL');
  const env = Object.fromEntries(ENVIRONMENT.filter((name) => process.env[name] !== undefined).map((name) => [name, process.env[name]]));
  const reporter = new URL('report.mjs', import.meta.url).href;
  const child = spawnSync(process.execPath, ['--test', `--test-reporter=${reporter}`, `--test-reporter-destination=${file}`, ...config.tests], {
    cwd: work, env: { ...env, CERTAL_TEST_RUN: run }, timeout, killSignal: 'SIGKILL', stdio: 'ignore', windowsHide: true,
  });
  need(child.error?.code !== 'ETIMEDOUT', 'TESTS_TIMED_OUT');
  const bytes = fs.existsSync(file) ? fs.readFileSync(file) : Buffer.alloc(0);
  let report;
  try { report = JSON.parse(bytes.toString('utf8')); } catch { /* judge() refuses a missing or cut report */ }
  const minPassed = config.minPassed ?? config.required.length;
  return { ...judge(report, { run, exitCode: child.status, required: config.required, minPassed }), bytes, counts: report?.counts, minPassed };
}

function check(input, configFile) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-tests-'));
  try {
    const config = readConfig(configFile);
    const work = path.join(dir, 'work');
    fs.mkdirSync(work);
    prepare(work, config, input);
    const result = runTests(dir, work, config, input);
    if (input.phase !== 'probe') return result;
    // The probe passes when the same tests reject the known bad version.
    return result.verdict === 'FAIL' ? { ...result, verdict: 'PASS', reason: 'KNOWN_BAD_VERSION_REJECTED' }
      : { ...result, verdict: 'UNKNOWN', reason: 'KNOWN_BAD_VERSION_NOT_REJECTED' };
  } catch (error) {
    if (error instanceof Inconclusive) return { verdict: 'UNKNOWN', reason: error.message };
    return { verdict: 'UNKNOWN', reason: 'WITNESS_ERROR', detail: error.message };
  } finally {
    // A test that never returns can still hold the directory on Windows. Certal ends it with this command.
    try { fs.rmSync(dir, { recursive: true, force: true, maxRetries: 3, retryDelay: 50 }); } catch { /* left in the temporary directory */ }
  }
}

const input = JSON.parse(fs.readFileSync(0, 'utf8'));
if (input.resultVersion !== 1) {
  // Exit code 0 would mean PASS in the default result mode.
  process.stderr.write('NEEDS_JSON_RESULT_MODE: set "resultMode": "json-v1" for this stage\n');
  process.exit(2);
}
const { attemptId, verifyId, stage, phase, applicability, binding } = input;
const { verdict, reason, detail, bytes, counts, minPassed } = check(input, process.argv[2]);
process.stderr.write(`${reason}${detail ? `: ${detail}` : ''}\n`);
process.stdout.write(JSON.stringify({
  version: 1, attemptId, verifyId, stage, phase, applicability, sha: binding.inputSnapshotHash, scopeHash: binding.scopeHash, diffHash: binding.diffHash,
  verdict, evidenceDigest: sha256(bytes ?? reason), ...(verdict !== 'UNKNOWN' ? { metrics: { passed: counts.passed, failed: counts.failed }, thresholds: { passed: minPassed } } : {}),
}));
