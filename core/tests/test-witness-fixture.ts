import { createHash } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { CommandWitness } from '../adapters/commands.ts';

export const example = new URL('../../tools/examples/test-witness/', import.meta.url);
export const GOOD = 'export const cents = (price) => Math.round(price * 100);\n';
export const BAD = 'export const cents = (price) => Math.floor(price * 100);\n';
export const REQUIRED = 'cents > rounds 0.29 to 29';
export const HEAD = ["import assert from 'node:assert/strict';", "import test, { describe, it } from 'node:test';", `import { cents } from ${JSON.stringify('../src/price.mjs')};\n`].join('\n');
export const CHECK = `${HEAD}describe('cents', () => { it('rounds 0.29 to 29', () => assert.equal(cents(0.29), 29)); });
test('keeps whole prices', () => assert.equal(cents(2), 200));\n`;
export const sha256 = (bytes: string | Buffer) => createHash('sha256').update(bytes).digest('hex');

export type Setup = {
  staged?: string; check?: string; bad?: string | null; budgetCpuMs?: number; resultMode?: 'exit-code' | 'json-v1';
  config?: Record<string, unknown>; op?: Record<string, unknown>; nearMiss?: boolean; attemptId?: string;
};

/** A project with the example set up as its guide says. `check` runs the stage through the real command adapter. */
export function project(setup: Setup = {}) {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-test-witness-'));
  const write = (file: string, text: string) => {
    fs.mkdirSync(path.dirname(path.join(cwd, file)), { recursive: true });
    fs.writeFileSync(path.join(cwd, file), text);
  };
  const staged = setup.staged ?? GOOD;
  const bad = setup.bad === undefined ? BAD : setup.bad;
  for (const file of fs.readdirSync(example).filter((name) => name.endsWith('.mjs'))) write(`witness/${file}`, fs.readFileSync(new URL(file, example), 'utf8'));
  write('certal.json', '{}');
  write('src/price.mjs', 'export const cents = () => 0;\n');
  write('staged/src/price.mjs', staged);
  write('checks/price.test.mjs', setup.check ?? CHECK);
  write('checks/empty.test.mjs', '');
  if (bad !== null) write('known-bad/src/price.mjs', bad);
  write('witness.json', JSON.stringify({
    version: 1, copy: ['src'], staged: 'staged', files: ['src/price.mjs'], checks: 'checks',
    tests: ['checks/price.test.mjs'], required: [REQUIRED], ...(bad === null ? {} : { knownBad: 'known-bad' }), ...setup.config,
  }));
  // The adapter does not keep stderr, so this wrapper records the reasons.
  write('wrapper.mjs', `import { spawnSync } from 'node:child_process'; import fs from 'node:fs';
const stderr = fs.openSync('reasons.txt', 'a');
process.exitCode = spawnSync(process.execPath, process.argv.slice(2), { stdio: ['inherit', 'inherit', stderr] }).status ?? 9;`);
  const command = [process.execPath, 'wrapper.mjs', 'witness/witness.mjs', 'witness.json'];
  const budgetCpuMs = setup.budgetCpuMs ?? 30_000;
  const resultMode = setup.resultMode ?? 'json-v1';
  const binding = { diffHash: 'diff', scopeHash: 'scope', inputSnapshotHash: 'snapshot' };
  const op = {
    opIndex: 0, objectId: 'src/price.mjs', classId: 'file', field: 'sha256', expectedBeforeRev: 0,
    beforeValue: null, afterValue: sha256(staged), reversibility: 'REVERSIBLE' as const, ...setup.op,
  };
  const check = async () => {
    const witness = new CommandWitness({ L0: { command, nearMissProbeCommand: command, resultMode, budgetCpuMs, requireNearMiss: setup.nearMiss === true } }, cwd);
    const result = await witness.runStage({
      verifyId: 'v1', attemptId: setup.attemptId ?? 'a1', scopeId: 's', classId: 'file', toolId: 'edit', ops: [op], binding, stage: 'L0', budgetCpuMs, requireNearMiss: false,
    });
    const reasons = fs.readFileSync(path.join(cwd, 'reasons.txt'), 'utf8').trim().split('\n').map((line) => line.split(':')[0]);
    return { ...result, reasons };
  };
  const remove = () => fs.rmSync(cwd, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  return { cwd, write, check, remove };
}

export async function run(setup: Setup = {}) {
  const { check, remove } = project(setup);
  try { return await check(); } finally { remove(); }
}
