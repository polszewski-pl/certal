import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { ManifestError, loadManifest, policyRelaxations, validateManifest } from '../adapters/manifest.ts';
import { matchGlob, scopeOfPath } from '../adapters/file-watcher.ts';
import { DEFAULT_POLICY } from '../kernel/index.ts';

const repoRoot = path.resolve(import.meta.dirname, '..', '..');

const PARENT = {
  version: 1,
  profile: 'custom',
  operator: { humanId: 'operator', publicKeys: { 'op-parent': 'PEM-PARENT' } },
  policy: { maxAttempts: 20, maxCpuMs: 10_000, requiredWitnessStages: ['L0', 'L1'], enforceApprovalSignature: true },
  scopes: [{ id: 'src', classId: 'file', paths: ['src/**'] }],
  pins: [{ id: 'no-secrets', kind: 'H', scopeId: 'src', classId: '*', rule: 'secrets are set by a human' }],
  tools: { edit: { reversibility: 'COMPENSABLE', supportsCas: false } },
  witness: {
    L0: { command: ['node', 'check.mjs'], budgetCpuMs: 5000, requireNearMiss: true, nearMissProbeCommand: ['node', 'probe.mjs'] },
    L1: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false },
  },
};

function tree(child: Record<string, unknown>): { readonly dir: string; readonly childDir: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-fed-'));
  const childDir = path.join(dir, 'packages', 'app');
  fs.mkdirSync(childDir, { recursive: true });
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(PARENT));
  fs.writeFileSync(path.join(childDir, 'certal.json'), JSON.stringify({ version: 1, profile: 'custom', ...child }));
  return { dir, childDir };
}

function problemsOf(child: Record<string, unknown>): readonly string[] {
  const { dir, childDir } = tree(child);
  try {
    loadManifest(childDir);
    return [];
  } catch (err) {
    assert.ok(err instanceof ManifestError, String(err));
    return err.problems;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

test('federation: a subdirectory adds pins and lowers budgets', () => {
  const { dir, childDir } = tree({
    policy: { maxAttempts: 5, enforceAutonomyLadder: true, requiredWitnessStages: ['L0', 'L1', 'L2'] },
    scopes: [{ id: 'app', classId: 'file', paths: ['app/**'] }],
    pins: [{ id: 'app-config', kind: 'H', scopeId: 'app', classId: '*', rule: 'configuration is set by a human' }],
    tools: { edit: { reversibility: 'IRREVERSIBLE', supportsCas: false } },
    witness: {
      L0: { command: ['node', 'check.mjs'], budgetCpuMs: 2000, requireNearMiss: true, nearMissProbeCommand: ['node', 'probe.mjs'] },
      L2: { builtin: 'accept', budgetCpuMs: 100, requireNearMiss: false },
    },
  });
  try {
    const merged = loadManifest(childDir);
    assert.equal(merged.sources.length, 2);
    assert.equal(merged.baseDir, childDir);
    assert.equal(merged.policy.maxAttempts, 5);
    assert.equal(merged.policy.maxCpuMs, 10_000);
    assert.deepEqual(merged.policy.requiredWitnessStages, ['L0', 'L1', 'L2']);
    assert.deepEqual(merged.pins.map((p) => p.id), ['no-secrets', 'app-config']);
    assert.deepEqual(merged.scopes.map((s) => s.id), ['src', 'app']);
    assert.equal(merged.tools.edit?.reversibility, 'IRREVERSIBLE');
    assert.equal(merged.witness.L0?.budgetCpuMs, 2000);
    assert.deepEqual(Object.keys(merged.operator?.publicKeys ?? {}), ['op-parent']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('federation: a subdirectory cannot weaken or remove a hard pin of its parent', () => {
  // A child that declares no pins still inherits every parent pin.
  const { dir, childDir } = tree({ pins: [] });
  try {
    assert.deepEqual(loadManifest(childDir).pins.map((p) => `${p.id}:${p.kind}`), ['no-secrets:H']);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
  const soft = problemsOf({ pins: [{ id: 'no-secrets', kind: 'N', scopeId: 'src', classId: '*', rule: 'secrets are set by a human' }] });
  assert.equal(soft.length, 1);
  assert.match(soft[0] as string, /pin "no-secrets" is declared by a parent and cannot change/);
  const moved = problemsOf({ pins: [{ id: 'no-secrets', kind: 'H', scopeId: 'src', classId: 'file', rule: 'secrets are set by a human' }] });
  assert.match(moved[0] as string, /pin "no-secrets"/);
});

test('federation: a subdirectory cannot raise a budget or switch off a check of its parent', () => {
  assert.match(problemsOf({ policy: { maxAttempts: 30 } })[0] as string, /policy\.maxAttempts = 30 raises the parent limit 20/);
  assert.match(problemsOf({ policy: { maxCpuMs: 10_001 } })[0] as string, /policy\.maxCpuMs/);
  // A limit that the parent leaves at its default is bound by the default.
  assert.match(problemsOf({ policy: { maxCostMicroUnits: DEFAULT_POLICY.maxCostMicroUnits + 1 } })[0] as string, /policy\.maxCostMicroUnits/);
  assert.match(problemsOf({ policy: { enforceApprovalSignature: false } })[0] as string, /switches off a check/);
  assert.match(problemsOf({ policy: { requiredWitnessStages: ['L0'] } })[0] as string, /drops the stage L1/);
  assert.match(problemsOf({ policy: { undoWindowTtlMs: DEFAULT_POLICY.undoWindowTtlMs + 1 } })[0] as string, /cannot change in a subdirectory/);
  assert.match(problemsOf({ tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } } })[0] as string, /REVERSIBLE is weaker than the parent COMPENSABLE/);
  assert.match(problemsOf({ witness: { L0: { ...PARENT.witness.L0, budgetCpuMs: 9000 } } })[0] as string, /raises the parent budget 5000/);
  assert.match(problemsOf({ witness: { L0: { ...PARENT.witness.L0, requireNearMiss: false } } })[0] as string, /requireNearMiss cannot be switched off/);
  assert.match(problemsOf({ witness: { L0: { ...PARENT.witness.L0, command: ['node', 'always-pass.mjs'] } } })[0] as string, /commands cannot change/);
  assert.match(problemsOf({ operator: { humanId: 'operator', publicKeys: { 'op-parent': 'PEM-PARENT', 'op-agent': 'PEM-AGENT' } } })[0] as string, /cannot add an approver/);
  assert.match(problemsOf({ scopes: [{ id: 'src', classId: 'file', paths: ['other/**'] }] })[0] as string, /scope "src"/);
  // Every violation is reported, not only the first one.
  assert.equal(problemsOf({ policy: { maxAttempts: 30, enforceApprovalSignature: false } }).length, 2);
});

test('manifest: shape errors, required witness stages and policy drift', () => {
  assert.deepEqual(validateManifest({ version: 1, profile: 'sdk' }), []);
  assert.match(validateManifest({ version: 2, profile: 'sdk' })[0] as string, /"version" must be 1/);
  assert.match(validateManifest({ version: 1, profile: 'sdk', extra: true })[0] as string, /unknown key "extra"/);
  assert.match(validateManifest({ version: 1, profile: 'sdk', policy: { maxAttempts: -1 } })[0] as string, /non-negative integer/);
  assert.match(validateManifest({ version: 1, profile: 'sdk', witness: { L0: { budgetCpuMs: 1, requireNearMiss: false } } })[0] as string, /exactly one of "command" and "builtin"/);
  assert.match(validateManifest({ version: 1, profile: 'sdk', tools: { t: { reversibility: 'REVERSIBLE', supportsCas: false, deliverCommand: 'rm -rf' } } })[0] as string, /list of strings/);
  assert.match(validateManifest({ version: 1, profile: 'sdk', pins: [{ id: 'p', kind: 'T', scopeId: 's', classId: 'c', rule: 'r' }] })[0] as string, /timed pin/);

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-man-'));
  try {
    fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({ version: 1, profile: 'custom', policy: { requiredWitnessStages: ['L0', 'L3'] }, witness: { L0: { builtin: 'accept', budgetCpuMs: 1, requireNearMiss: false } } }));
    assert.throws(() => loadManifest(dir), /witness\.L3 is required by the policy and has no declaration/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  assert.deepEqual(policyRelaxations(DEFAULT_POLICY, { maxAttempts: DEFAULT_POLICY.maxAttempts - 1, enforceAutonomyLadder: true }), []);
  assert.equal(policyRelaxations(DEFAULT_POLICY, { maxAttempts: DEFAULT_POLICY.maxAttempts + 1, enforceApprovalSignature: false }).length, 2);
});

test('manifest: a tool that can take an effect back names the command that does it', () => {
  const withTool = (tool: Record<string, unknown>): string[] => validateManifest({ version: 1, profile: 'custom', tools: { book: tool } });
  const deliver = { deliverCommand: ['node', 'book.mjs'] };
  // `supportsCas` makes an undo queue a compensation. Without a command it could only end as an unknown outcome.
  const missing = withTool({ reversibility: 'REVERSIBLE', supportsCas: true, ...deliver });
  assert.equal(missing.length, 1, JSON.stringify(missing));
  assert.match(missing[0] as string, /tools\.book: "supportsCas": true needs a "compensateCommand"/);
  for (const reversibility of ['REVERSIBLE', 'COMPENSABLE', 'IRREVERSIBLE']) {
    assert.equal(withTool({ reversibility, supportsCas: true }).length, 1, reversibility);
    assert.deepEqual(withTool({ reversibility, supportsCas: true, ...deliver, compensateCommand: ['node', 'cancel.mjs'] }), [], reversibility);
    // A tool that cannot take an effect back needs no such command, and may still have one for a refused batch.
    assert.deepEqual(withTool({ reversibility, supportsCas: false, ...deliver }), [], reversibility);
    assert.deepEqual(withTool({ reversibility, supportsCas: false, ...deliver, compensateCommand: ['node', 'cancel.mjs'] }), [], reversibility);
  }

  // The start of a project stops on such a manifest, with the reason, before any log is written.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-cas-'));
  try {
    fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({ version: 1, profile: 'custom', tools: { book: { reversibility: 'COMPENSABLE', supportsCas: true, ...deliver } }, witness: { L0: { builtin: 'accept', budgetCpuMs: 1, requireNearMiss: false } }, policy: { requiredWitnessStages: ['L0'] } }));
    assert.throws(() => loadManifest(dir), (err: unknown) => err instanceof ManifestError && err.problems.some((p) => /needs a "compensateCommand"/.test(p)));
    assert.equal(fs.existsSync(path.join(dir, '.certal')), false);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // Every preset keeps the rule, and the schema states it for an editor.
  for (const name of fs.readdirSync(path.join(repoRoot, 'presets'))) {
    const preset = JSON.parse(fs.readFileSync(path.join(repoRoot, 'presets', name), 'utf8')) as { tools?: Record<string, { supportsCas: boolean; compensateCommand?: unknown }> };
    for (const [id, tool] of Object.entries(preset.tools ?? {})) {
      assert.ok(!tool.supportsCas || tool.compensateCommand !== undefined, `${name}: tools.${id}`);
    }
  }
  const schema = JSON.parse(fs.readFileSync(path.join(repoRoot, 'certal.schema.json'), 'utf8')) as { properties: { tools: { additionalProperties: { if?: unknown; then?: { required?: string[] } } } } };
  assert.deepEqual(schema.properties.tools.additionalProperties.then?.required, ['compensateCommand']);
});

test('presets and schema: every preset is a valid manifest and the schema names the same keys', () => {
  const schema = JSON.parse(fs.readFileSync(path.join(repoRoot, 'certal.schema.json'), 'utf8')) as { properties: Record<string, { properties?: Record<string, unknown> }> };
  const presets = fs.readdirSync(path.join(repoRoot, 'presets')).filter((name) => name.endsWith('.json')).sort();
  assert.deepEqual(presets, ['exchange-firewall.json', 'sdk.json', 'solver.json', 'vibeops.json']);
  for (const name of presets) {
    const preset = JSON.parse(fs.readFileSync(path.join(repoRoot, 'presets', name), 'utf8')) as Record<string, unknown>;
    assert.deepEqual(validateManifest(preset, name), []);
    for (const key of Object.keys(preset)) assert.ok(key in schema.properties, `${name}: the schema has no key ${key}`);
    for (const key of Object.keys((preset.policy ?? {}) as object)) assert.ok(key in (schema.properties.policy?.properties ?? {}), `${name}: the schema has no policy.${key}`);
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-preset-'));
    try {
      fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify(preset));
      assert.equal(loadManifest(dir).profile, preset.profile);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  }
  // The validator rejects a key that the schema does not know, and the other way round.
  for (const key of Object.keys(schema.properties)) {
    assert.ok(!validateManifest({ version: 1, profile: 'sdk', [key]: undefined }).some((p) => p.includes('unknown key')), key);
  }
  for (const key of Object.keys(DEFAULT_POLICY)) {
    if (key === 'schemaVersion') continue;
    assert.ok(key in (schema.properties.policy?.properties ?? {}), `the schema has no policy.${key}`);
  }
});

test('scopes: glob patterns map a path to its scope', () => {
  assert.ok(matchGlob('src/**', 'src/a/b.ts'));
  assert.ok(matchGlob('src/**/*.ts', 'src/b.ts'));
  assert.ok(!matchGlob('src/*.ts', 'src/a/b.ts'));
  assert.ok(!matchGlob('src/**', 'srcx/a.ts'));
  assert.ok(matchGlob('a?.txt', 'ab.txt'));
  const scopes = [{ id: 'a', classId: 'file', paths: ['a/**'] }, { id: 'rest', classId: 'file', paths: ['**'] }];
  assert.equal(scopeOfPath(scopes, 'a/one.txt')?.id, 'a');
  assert.equal(scopeOfPath(scopes, path.join('b', 'two.txt'))?.id, 'rest');
  assert.equal(scopeOfPath([scopes[0] as (typeof scopes)[0]], 'b/two.txt'), null);
});
