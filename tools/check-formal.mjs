// Formal gate: Lean 4 proofs plus differential conformance with the TypeScript kernel.
//
// Steps:
//   1. scan formal/**/*.lean for forbidden tokens (comments and string literals removed first),
//   2. clean, timed build (`lake clean && lake build`),
//   3. axiom audit (`PrintAxioms.lean`) of T01–T27, R01, I01–I05 and V01–V04,
//   4. differential conformance: export vectors from TypeScript, run `certal_conformance` (failed == 0),
//   5. negative control: a corrupted vector must be detected,
//   6. six model mutations in .tmp-formal/mut1 to mut6: the proof build must fail.
//
// Runner: a local `lake`, otherwise Docker with a Lean image and `--network none`.
// Environment: CERTAL_LEAN_RUNNER=local|docker, CERTAL_LEAN_IMAGE=<image>.
// The working directory .tmp-formal/ is removed in `finally`.

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';

const root = path.resolve(import.meta.dirname, '..');
const formalDir = path.join(root, 'formal');
const tmpDir = path.join(root, '.tmp-formal');
const IMAGE = process.env.CERTAL_LEAN_IMAGE ?? 'certal-lean:4.34.0';
const EXPECTED_THEOREMS = [
  ...Array.from({ length: 27 }, (_, i) => `CertalKernel.T${String(i + 1).padStart(2, '0')}`),
  'CertalKernel.R01',
  ...Array.from({ length: 5 }, (_, i) => `CertalKernel.I${String(i + 1).padStart(2, '0')}`),
  ...Array.from({ length: 4 }, (_, i) => `CertalKernel.V${String(i + 1).padStart(2, '0')}`),
];
const ALLOWED_AXIOMS = new Set(['propext', 'Classical.choice', 'Quot.sound']);
const FORBIDDEN_TOKENS = ['sorry', 'admit', 'sorryAx', 'native_decide', 'axiom', 'unsafe', 'partial', 'implemented_by', 'extern', 'opaque'];
const MIN_VECTORS = 5000;

class GateError extends Error {}

function fail(message) {
  throw new GateError(message);
}

function probe(command, args) {
  const res = spawnSync(command, args, { encoding: 'utf8', shell: false });
  return res.status === 0;
}

function detectRunner() {
  const forced = process.env.CERTAL_LEAN_RUNNER;
  if (forced === 'local' || forced === 'docker') return forced;
  if (forced) fail(`Unknown CERTAL_LEAN_RUNNER: ${forced}`);
  if (probe('lake', ['--version'])) return 'local';
  if (probe('docker', ['image', 'inspect', IMAGE])) return 'docker';
  fail(`No Lean runner: found neither a local 'lake' nor the Docker image '${IMAGE}'.`);
}

/** Runs a Lean command in `cwdRel`, relative to the project root. */
function lean(runner, cwdRel, argv, { allowFailure = false } = {}) {
  const started = process.hrtime.bigint();
  const res =
    runner === 'local'
      ? spawnSync(argv[0], argv.slice(1), { cwd: path.join(root, cwdRel), encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 })
      : spawnSync(
          'docker',
          ['run', '--rm', '--network', 'none', '-v', `${root}:/work`, '-w', `/work/${cwdRel.split(path.sep).join('/')}`, IMAGE, ...argv],
          { encoding: 'utf8', maxBuffer: 256 * 1024 * 1024 },
        );
  const seconds = Number(process.hrtime.bigint() - started) / 1e9;
  const output = `${res.stdout ?? ''}${res.stderr ?? ''}`;
  if (res.error) fail(`Could not run ${argv.join(' ')}: ${res.error.message}`);
  if (res.status !== 0 && !allowFailure) {
    fail(`Command ${argv.join(' ')} exited with code ${res.status}:\n${output.split('\n').slice(-40).join('\n')}`);
  }
  return { status: res.status, output, seconds };
}

/** Removes Lean comments (`--`, nested `/- -/`) and string literals. */
function stripLean(source) {
  let out = '';
  let i = 0;
  let depth = 0;
  while (i < source.length) {
    const two = source.slice(i, i + 2);
    if (depth > 0) {
      if (two === '/-') { depth += 1; i += 2; } else if (two === '-/') { depth -= 1; i += 2; } else { if (source[i] === '\n') out += '\n'; i += 1; }
    } else if (two === '/-') {
      depth = 1; i += 2;
    } else if (two === '--') {
      while (i < source.length && source[i] !== '\n') i += 1;
    } else if (source[i] === '"') {
      i += 1;
      while (i < source.length && source[i] !== '"') i += source[i] === '\\' ? 2 : 1;
      i += 1;
      out += '""';
    } else {
      out += source[i];
      i += 1;
    }
  }
  return out;
}

function leanSources() {
  const files = [path.join(formalDir, 'CertalKernel.lean')];
  for (const name of fs.readdirSync(path.join(formalDir, 'CertalKernel')).sort()) {
    if (name.endsWith('.lean')) files.push(path.join(formalDir, 'CertalKernel', name));
  }
  return files;
}

function scanForbiddenTokens() {
  const hits = [];
  const files = leanSources();
  for (const file of files) {
    const lines = stripLean(fs.readFileSync(file, 'utf8')).split('\n');
    lines.forEach((line, idx) => {
      for (const token of FORBIDDEN_TOKENS) {
        if (new RegExp(`(?<![A-Za-z0-9_.'])${token}(?![A-Za-z0-9_'])`).test(line)) {
          hits.push(`${path.relative(root, file)}:${idx + 1}: ${token}`);
        }
      }
    });
  }
  if (hits.length > 0) fail(`Forbidden tokens in Lean code:\n${hits.join('\n')}`);
  return files.length;
}

function checkAxioms(runner) {
  const { output } = lean(runner, 'formal', ['lake', 'env', 'lean', 'CertalKernel/PrintAxioms.lean']);
  const seen = new Map();
  for (const line of output.split('\n')) {
    const withAxioms = line.match(/^'([^']+)' depends on axioms: \[(.*)\]\s*$/);
    const without = line.match(/^'([^']+)' does not depend on any axioms\s*$/);
    if (withAxioms) seen.set(withAxioms[1], withAxioms[2].split(',').map((s) => s.trim()).filter(Boolean));
    if (without) seen.set(without[1], []);
  }
  for (const name of EXPECTED_THEOREMS) {
    const axioms = seen.get(name);
    if (!axioms) fail(`Axiom audit: no result for ${name}`);
    const extra = axioms.filter((a) => !ALLOWED_AXIOMS.has(a));
    if (extra.length > 0) fail(`Axiom audit: ${name} depends on axioms that are not allowed: ${extra.join(', ')}`);
  }
  if (seen.size !== EXPECTED_THEOREMS.length) {
    fail(`Axiom audit: expected ${EXPECTED_THEOREMS.length} theorems, got ${seen.size}`);
  }
  return seen.size;
}

function exportVectors(target) {
  const res = spawnSync(process.execPath, [path.join(root, 'core', 'tests', 'export.conformance.ts'), target], {
    cwd: root,
    encoding: 'utf8',
  });
  if (res.status !== 0) fail(`Vector export failed:\n${res.stdout}${res.stderr}`);
  const count = Number((res.stdout.match(/^Vectors: (\d+)/m) ?? [])[1] ?? 0);
  if (count < MIN_VECTORS) fail(`Too few conformance vectors: ${count} < ${MIN_VECTORS}`);
  return { count, summary: res.stdout.trim().split('\n').slice(0, 3).join('\n') };
}

function conformanceBinary(runner) {
  if (runner === 'docker') return '.lake/build/bin/certal_conformance';
  const base = path.join(formalDir, '.lake', 'build', 'bin', 'certal_conformance');
  return fs.existsSync(`${base}.exe`) ? `${base}.exe` : base;
}

function vectorsArg(runner, file) {
  return runner === 'docker' ? `/work/${path.relative(root, file).split(path.sep).join('/')}` : file;
}

function runConformance(runner, file, { allowFailure = false } = {}) {
  const res = lean(runner, 'formal', [conformanceBinary(runner), vectorsArg(runner, file)], { allowFailure });
  const m = res.output.match(/conformance: total=(\d+) passed=(\d+) failed=(\d+) kinds=(\d+)\/20/);
  return { ...res, total: Number(m?.[1] ?? 0), passed: Number(m?.[2] ?? 0), failed: Number(m?.[3] ?? -1), kinds: Number(m?.[4] ?? 0) };
}

/** Negative control: changing one expected field must produce exactly one mismatch. */
function negativeConformance(runner, vectorsFile) {
  const lines = fs.readFileSync(vectorsFile, 'utf8').split('\n').filter((l) => l.length > 0);
  const index = lines.findIndex((l) => JSON.parse(l).expected.logEntry !== null);
  if (index < 0) fail('Negative control: no vector with a log entry');
  const vector = JSON.parse(lines[index]);
  vector.expected.state.budgets.failStreak += 1;
  const corrupted = path.join(tmpDir, 'vectors.corrupted.jsonl');
  fs.writeFileSync(corrupted, `${[...lines.slice(0, index), JSON.stringify(vector), ...lines.slice(index + 1)].join('\n')}\n`);
  const res = runConformance(runner, corrupted, { allowFailure: true });
  if (res.status === 0 || res.failed !== 1) {
    fail(`Negative control did not detect the corrupted vector (status=${res.status}, failed=${res.failed})`);
  }
}

const MUTATIONS = [
  {
    id: 'mut1',
    file: 'CertalKernel/Step.lean',
    describe: 'clock regression returns a different reason (breaks T02)',
    from: '{ code := .REJECT, reason := "CLOCK_REGRESSION" }',
    to: '{ code := .REJECT, reason := "CLOCK_SKEW" }',
  },
  {
    id: 'mut2',
    file: 'CertalKernel/Common.lean',
    describe: 'recordFailStreak degrades HALTED to PAUSED (breaks T01)',
    from: 'taskStatus := if shouldHalt then .HALTED else state.taskStatus',
    to: 'taskStatus := if shouldHalt then .PAUSED else state.taskStatus',
  },
  {
    id: 'mut3',
    file: 'CertalKernel/Step.lean',
    describe: 'HumanEdit does not raise the epoch of its own scope (breaks T24)',
    from: 'scopeEpochs := bumpScopeEpoch state.scopeEpochs evScope',
    to: 'scopeEpochs := state.scopeEpochs',
  },
  {
    id: 'mut4',
    file: 'CertalKernel/Step.lean',
    describe: 'a repeated request counts its redacted secrets in the state (breaks T03)',
    from: '              state := state\n              decision := existingOp.decision',
    to: '              state := stateAfterRedact\n              decision := existingOp.decision',
  },
  {
    id: 'mut5',
    file: 'CertalKernel/Step.lean',
    describe: 'the pin of a human edit has no end unless the event names one (breaks T26)',
    from: 'expiresAtMs := some (envelope.nowMs + autoPinTtlOpt.getD state.policy.autoPinTtlMs)',
    to: 'expiresAtMs := autoPinTtlOpt.map (fun ttl => envelope.nowMs + ttl)',
  },
  {
    id: 'mut6',
    file: 'CertalKernel/Effects.lean',
    describe: 'a used effect key is not looked up (breaks T25)',
    from: '  else firstUsedEffectKey state o ops',
    to: '  else none',
  },
];

function copyFormal(target) {
  fs.mkdirSync(path.join(target, 'CertalKernel'), { recursive: true });
  for (const name of ['lakefile.toml', 'lean-toolchain', 'lake-manifest.json', 'CertalKernel.lean']) {
    fs.copyFileSync(path.join(formalDir, name), path.join(target, name));
  }
  for (const name of fs.readdirSync(path.join(formalDir, 'CertalKernel'))) {
    if (name.endsWith('.lean')) fs.copyFileSync(path.join(formalDir, 'CertalKernel', name), path.join(target, 'CertalKernel', name));
  }
}

function runMutation(runner, mutation) {
  const target = path.join(tmpDir, mutation.id);
  copyFormal(target);
  const file = path.join(target, mutation.file);
  const source = fs.readFileSync(file, 'utf8');
  const occurrences = source.split(mutation.from).length - 1;
  if (occurrences !== 1) fail(`Mutation ${mutation.id}: pattern occurs ${occurrences} times (expected 1)`);
  fs.writeFileSync(file, source.replace(mutation.from, mutation.to));
  const rel = path.relative(root, target);
  const res = lean(runner, rel, ['lake', 'build', 'CertalKernel.Proofs'], { allowFailure: true });
  if (res.status === 0) fail(`Mutation ${mutation.id} survived: the proofs still build (${mutation.describe})`);
  if (!/error/i.test(res.output)) fail(`Mutation ${mutation.id}: the build failed for a reason other than a proof error:\n${res.output.slice(-2000)}`);
  return res.seconds;
}

function main() {
  const runner = detectRunner();
  console.log(`Lean runner: ${runner}${runner === 'docker' ? ` (${IMAGE}, --network none)` : ''}`);
  fs.rmSync(tmpDir, { recursive: true, force: true });
  fs.mkdirSync(tmpDir, { recursive: true });
  try {
    const scanned = scanForbiddenTokens();
    console.log(`1/6 Forbidden-token scan: ${scanned} Lean files, 0 hits`);

    lean(runner, 'formal', ['lake', 'clean']);
    const build = lean(runner, 'formal', ['lake', 'build']);
    if (!/Build completed successfully/.test(build.output)) fail(`The build did not report success:\n${build.output.slice(-2000)}`);
    if (/declaration uses 'sorry'/.test(build.output)) fail('The build reports a use of sorry');
    console.log(`2/6 Clean build (lake clean && lake build): ${build.seconds.toFixed(1)} s`);

    const theorems = checkAxioms(runner);
    console.log(`3/6 Axiom audit: ${theorems}/${EXPECTED_THEOREMS.length} theorems, only [propext, Classical.choice, Quot.sound]`);

    const vectorsFile = path.join(tmpDir, 'vectors.jsonl');
    const exported = exportVectors(vectorsFile);
    const conf = runConformance(runner, vectorsFile);
    if (conf.failed !== 0 || conf.total !== exported.count || conf.kinds !== 20) {
      fail(`Differential conformance: total=${conf.total} failed=${conf.failed} kinds=${conf.kinds} (exported: ${exported.count})`);
    }
    console.log(`4/6 Differential conformance: total=${conf.total} passed=${conf.passed} failed=0 kinds=20/20 (${conf.seconds.toFixed(1)} s)`);

    negativeConformance(runner, vectorsFile);
    console.log('5/6 Negative control: corrupted vector detected');

    for (const mutation of MUTATIONS) {
      const seconds = runMutation(runner, mutation);
      console.log(`6/6 Mutation ${mutation.id} killed (${seconds.toFixed(1)} s): ${mutation.describe}`);
    }
    console.log('Formal gate: OK');
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

try {
  main();
} catch (err) {
  if (err instanceof GateError) {
    console.error(`Formal gate: FAILED\n${err.message}`);
    process.exit(1);
  }
  throw err;
}
