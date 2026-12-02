import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DatabaseSync } from 'node:sqlite';
import { test } from 'node:test';
import { claimantsOfPath, matchGlob, normalizeObjectPath, scopeOfPath } from '../adapters/file-watcher.ts';
import { ManifestError, loadManifest, pinnedScopeIds } from '../adapters/manifest.ts';
import type { ManifestScope } from '../adapters/manifest.ts';
import { ensureOperatorKey } from '../adapters/operator-auth.ts';
import { main } from '../cli/main.ts';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway } from '../mcp/server.ts';

// What a host keeps outside the project goes to a directory of this test run, not to the home of the developer.
process.env.CERTAL_HOME ??= fs.mkdtempSync(path.join(os.tmpdir(), 'certal-test-home-'));

const repoRoot = path.resolve(import.meta.dirname, '..', '..');

function project(manifest: Record<string, unknown>): { readonly dir: string; readonly home: string } {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-own-'));
  const home = path.join(dir, 'home');
  const { key } = ensureOperatorKey(path.join(home, 'operator.key'));
  fs.writeFileSync(path.join(dir, 'certal.json'), JSON.stringify({
    version: 1,
    profile: 'custom',
    policy: { enforceAutonomyLadder: false, requiredWitnessStages: ['L0'] },
    tools: { edit: { reversibility: 'REVERSIBLE', supportsCas: false } },
    witness: { L0: { builtin: 'accept', budgetCpuMs: 1000, requireNearMiss: false } },
    ...manifest,
    operator: { humanId: 'operator', publicKeys: { [key.keyId]: key.publicKeyPem } },
  }));
  return { dir, home };
}

const open = (dir: string): Promise<CertalHost> => CertalHost.open({ cwd: dir, serveOperator: false, watch: false });
const op = (objectId: string): { objectId: string; field: string; value: string } => ({ objectId, field: 'sha256', value: 'h' });
const scope = (id: string, ...paths: string[]): ManifestScope => ({ id, classId: 'file', paths });
const problemsOf = (dir: string): string => {
  try {
    loadManifest(dir);
    return '';
  } catch (err) {
    assert.ok(err instanceof ManifestError);
    return err.problems.join('\n');
  }
};

/** Runs the CLI in this process and returns its exit code and what it printed. */
async function cli(args: readonly string[]): Promise<{ readonly code: number; readonly out: string }> {
  let out = '';
  const stdoutWrite = process.stdout.write;
  const stderrWrite = process.stderr.write;
  process.stdout.write = ((chunk: string | Uint8Array) => { out += String(chunk); return true; }) as typeof process.stdout.write;
  process.stderr.write = ((chunk: string | Uint8Array) => { out += String(chunk); return true; }) as typeof process.stderr.write;
  try {
    return { code: await main(args), out };
  } finally {
    process.stdout.write = stdoutWrite;
    process.stderr.write = stderrWrite;
  }
}

/** Pairs of a pinned pattern, a pattern of another scope and a path that both match. */
const OVERLAPS: readonly (readonly [string, string, string])[] = [
  ['policies/**', 'policies/*', 'policies/x.sql'],
  ['policies/**', 'policies/?*', 'policies/x.sql'],
  ['policies/**', 'policies/**/**', 'policies/a/x.sql'],
  ['policies/**', 'policies/*.md', 'policies/a.md'],
  ['config/**', 'config/**/*', 'config/a/b.json'],
  ['secrets', 'secrets/*', 'secrets/x'],
  ['**', 'src/**', 'src/a.ts'],
  ['**/*.secret', 'src/**', 'src/a.secret'],
  ['src/secrets/**', '**/*.ts', 'src/secrets/api.ts'],
];

test('ownership: a pinned scope never loses a file to a scope without a pin', async () => {
  for (const [pinnedPattern, otherPattern, file] of OVERLAPS) {
    const pinned = scope('pinned', pinnedPattern);
    const other = scope('other', otherPattern);
    assert.ok(matchGlob(pinnedPattern, file) && matchGlob(otherPattern, file), `${pinnedPattern} and ${otherPattern} both match ${file}`);
    for (const scopes of [[pinned, other], [other, pinned]]) {
      assert.deepEqual(claimantsOfPath(scopes, file, new Set(['pinned'])).map((s) => s.id), ['pinned'], `${pinnedPattern} against ${otherPattern}`);
    }
    // Two pinned scopes that claim one file: nobody owns it.
    assert.equal(scopeOfPath([pinned, other], file, new Set(['pinned', 'other'])), null);
  }

  // The same through the gate, in both orders of the manifest.
  for (const [pinnedPattern, otherPattern, file] of OVERLAPS) {
    for (const flip of [false, true]) {
      const declared = [{ id: 'pinned', classId: 'secret', paths: [pinnedPattern] }, { id: 'other', classId: 'file', paths: [otherPattern] }];
      const p = project({
        scopes: flip ? [...declared].reverse() : declared,
        pins: [{ id: 'human-only', kind: 'H', scopeId: 'pinned', classId: '*', rule: 'changed by a human' }],
      });
      const host = await open(p.dir);
      try {
        const gate = new McpGateway(host);
        const lease = await gate.leaseAcquire('a', { scopeId: 'other' });
        assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
        const res = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op(file)] });
        assert.deepEqual([res.decision, res.reason], ['REJECT', 'OBJECT_OUT_OF_SCOPE'], `${pinnedPattern} against ${otherPattern}`);
        // Under a lease on the owner the kernel applies the pin.
        const own = await gate.leaseAcquire('b', { scopeId: 'pinned' });
        const blocked = own.decision === 'ALLOW' ? await gate.proposeBatch('b', { attemptId: own.attemptId, toolId: 'edit', ops: [op(file)] }) : own;
        assert.equal(blocked.decision, 'REJECT', JSON.stringify(blocked));
        assert.match(blocked.reason, /PIN/);
        assert.equal(host.runtime.getState().batches.length, 0);
      } finally {
        host.close();
        fs.rmSync(p.dir, { recursive: true, force: true });
      }
    }
  }
});

test('ownership: in random manifests no file of a pinned scope has another owner', () => {
  // A small generator with a fixed seed, so a failure can be repeated.
  let seed = 20261202;
  const next = (n: number): number => {
    seed = (Math.imul(seed, 1103515245) + 12345) >>> 0;
    return (seed >>> 8) % n;
  };
  const pick = <T,>(items: readonly T[]): T => items[next(items.length)] as T;
  const names = ['policies', 'src', 'a', 'b', 'secrets', 'x.sql', 'a.md', 'k.ts'];
  const pieces = ['**', '*', '?*', '*.md', '*.sql', '*.ts', '?', ...names];
  const pattern = (): string => Array.from({ length: 1 + next(3) }, () => pick(pieces)).join('/');
  const file = (): string => Array.from({ length: 1 + next(3) }, () => pick(names)).join('/');

  let overlapsSeen = 0;
  for (let round = 0; round < 1500; round += 1) {
    const scopes = Array.from({ length: 2 + next(3) }, (_unused, i) => scope(`s${i}`, ...Array.from({ length: 1 + next(2) }, pattern)));
    const pinned = new Set(scopes.filter(() => next(3) === 0).map((s) => s.id));
    for (let i = 0; i < 12; i += 1) {
      const candidate = file();
      const matching = scopes.filter((s) => s.paths.some((p) => matchGlob(p, candidate)));
      const pinnedMatching = matching.filter((s) => pinned.has(s.id));
      const claimants = claimantsOfPath(scopes, candidate, pinned);
      const context = `round ${round}: ${JSON.stringify(scopes)} pinned ${[...pinned].join(',')} file ${candidate}`;
      // Whoever owns the file must be one of the scopes that match it.
      for (const owner of claimants) assert.ok(matching.includes(owner), context);
      assert.equal(claimants.length === 0, matching.length === 0, context);
      if (pinnedMatching.length === 0) continue;
      if (matching.length > 1) overlapsSeen += 1;
      // One pinned scope: it is the only owner. Several: nobody is.
      if (pinnedMatching.length === 1) assert.deepEqual(claimants.map((s) => s.id), [pinnedMatching[0]?.id], context);
      else assert.ok(claimants.length > 1 && claimants.every((s) => pinned.has(s.id)), context);
    }
  }
  assert.ok(overlapsSeen > 500, `the generator made ${overlapsSeen} overlaps with a pinned scope`);
});

test('patterns: a glued "**" is refused, and letters are compared in one form', () => {
  for (const pattern of ['**.sql', 'src/**.ts', 'a**/x', 'src/x**']) {
    const bad = project({ scopes: [{ id: 'access', classId: 'rls', paths: [pattern] }] });
    try {
      assert.match(problemsOf(bad.dir), /scope "access": the pattern .*"\*\*"/, pattern);
    } finally {
      fs.rmSync(bad.dir, { recursive: true, force: true });
    }
  }
  const composed = `caf${String.fromCharCode(0xe9)}`;
  const decomposed = `cafe${String.fromCharCode(0x301)}`;
  // A pattern typed with a combining mark matches the id in its stored form, and the other way round.
  assert.ok(matchGlob(`${decomposed}/**`, `${composed}/x`));
  assert.ok(matchGlob(`${composed}/**`, normalizeObjectPath(`${decomposed}/x`) as string));
  // Letters that a case-insensitive reader takes for the same word: long s, the Kelvin sign, full-width letters.
  const longS = `${String.fromCharCode(0x17f)}ecrets/x`;
  const kelvin = `${String.fromCharCode(0x212a)}eys/x`;
  const wide = `${String.fromCharCode(0xff53)}ecrets/x`;
  const scopes = [scope('secrets', 'secrets/**', 'keys/**'), scope('rest', '**')];
  for (const id of [longS, kelvin, wide, 'SECRETS/x', 'Keys/x']) {
    assert.equal(scopeOfPath(scopes, normalizeObjectPath(id) as string, new Set(['secrets']))?.id, 'secrets', JSON.stringify(id));
  }
});

test('object ids: invisible characters are refused, and the length is counted in the stored form', () => {
  const at = (code: number): string => `a${String.fromCharCode(code)}b`;
  // Line and paragraph separators, the Arabic letter mark, zero-width characters, the byte order mark and the Hangul fillers.
  for (const code of [0x2028, 0x2029, 0x061c, 0x200b, 0x200c, 0x200d, 0xfeff, 0x115f, 0x1160, 0x3164, 0x2060, 0x00ad]) {
    assert.equal(normalizeObjectPath(at(code)), null, `U+${code.toString(16)}`);
  }
  // 1024 letters with a combining mark each are 2048 code units as typed and 1024 in NFC.
  const decomposed = `e${String.fromCharCode(0x301)}`.repeat(1024);
  assert.equal(normalizeObjectPath(decomposed)?.length, 1024);
  assert.equal(normalizeObjectPath(`${decomposed}x`), null);
  // An input that is far too long is refused before it is normalized.
  assert.equal(normalizeObjectPath('x'.repeat(100_000)), null);
});

test('vibeops preset: a destructive migration in any migrations directory is closed to agents', async () => {
  const preset = JSON.parse(fs.readFileSync(path.join(repoRoot, 'presets', 'vibeops.json'), 'utf8')) as Record<string, unknown>;
  const p = project(preset);
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const pinned = pinnedScopeIds(host.manifest);
    for (const file of ['migrations/002_drop_users.sql', 'src/migrations/009_drop.sql', 'app/db/migrations/2026/010_TRUNCATE_logs.sql', 'supabase/migrations/003_Drop_index.sql']) {
      assert.equal(scopeOfPath(host.manifest.scopes, file, pinned)?.id, 'destructive-migrations', file);
      for (const scopeId of ['frontend', 'database']) {
        const lease = await gate.leaseAcquire(`agent-${scopeId}`, { scopeId });
        assert.equal(lease.decision, 'ALLOW', JSON.stringify(lease));
        const res = await gate.proposeBatch(`agent-${scopeId}`, { attemptId: lease.attemptId, toolId: 'edit', ops: [op(file)] });
        assert.deepEqual([res.decision, res.reason], ['REJECT', 'OBJECT_OUT_OF_SCOPE'], `${scopeId}: ${file}`);
        await gate.leaseRelease(`agent-${scopeId}`, { attemptId: lease.attemptId });
      }
    }
    // The rule reads the file name. The pin text says so, because a file with another name is not covered.
    const pin = (preset.pins as { id: string; rule: string }[]).find((x) => x.id === 'destructive-migrations');
    assert.match(pin?.rule ?? '', /name/);
    assert.equal(scopeOfPath(host.manifest.scopes, 'migrations/007_cleanup.sql', pinned)?.id, 'database');
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});

test('certal verify: an index column that disagrees with its entry is found', async () => {
  const p = project({ scopes: [{ id: 'src', classId: 'file', paths: ['src/**'] }] });
  const previousHome = process.env.CERTAL_HOME;
  process.env.CERTAL_HOME = p.home;
  const dbPath = path.join(p.dir, '.certal', 'certal.db');
  try {
    const host = await open(p.dir);
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'src' });
    assert.equal((await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('src/a.ts')] })).decision, 'ALLOW');
    assert.equal((await gate.finalizeBatch('a', { attemptId: lease.attemptId })).reason, 'BATCH_FINALIZED');
    host.close();
    assert.equal((await cli(['verify', '--offline', dbPath])).code, 0);
    for (const [column, value] of [['op_id', 'forged-op'], ['entry_hash', 'f'.repeat(64)], ['prev_entry_hash', 'e'.repeat(64)]] as const) {
      const copy = path.join(p.dir, `${column}.db`);
      fs.copyFileSync(dbPath, copy);
      const db = new DatabaseSync(copy);
      db.prepare(`UPDATE log_entries SET ${column} = ? WHERE server_seq = (SELECT MAX(server_seq) FROM log_entries)`).run(value);
      db.close();
      const run = await cli(['verify', '--offline', copy, '--agent']);
      assert.equal(run.code, 1, `${column}: ${run.out}`);
      assert.match(run.out, /LOG_COLUMN_MISMATCH/);
    }
  } finally {
    if (previousHome === undefined) delete process.env.CERTAL_HOME;
    else process.env.CERTAL_HOME = previousHome;
    try { fs.rmSync(p.dir, { recursive: true, force: true }); } catch { /* a failed step may still hold the database file */ }
  }
});

test('manifest and gate messages: one mistake gives one message, and a hard link is explained', async () => {
  // A typing mistake in one field must not bring messages about fields that are right.
  const typo = project({ tools: { edit: { reversibility: 'REVERSIBEL', supportsCas: false } }, scopes: [{ id: 'src', classId: 'file', paths: ['src/**'] }] });
  try {
    const problems = problemsOf(typo.dir);
    assert.match(problems, /reversibility/);
    assert.doesNotMatch(problems, /witness\.L\d is required/);
  } finally {
    fs.rmSync(typo.dir, { recursive: true, force: true });
  }

  const p = project({ scopes: [{ id: 'src', classId: 'file', paths: ['src/**'] }] });
  fs.mkdirSync(path.join(p.dir, 'src'));
  fs.writeFileSync(path.join(p.dir, 'src', 'a.ts'), 'a');
  fs.linkSync(path.join(p.dir, 'src', 'a.ts'), path.join(p.dir, 'src', 'a.backup.ts'));
  const host = await open(p.dir);
  try {
    const gate = new McpGateway(host);
    const lease = await gate.leaseAcquire('a', { scopeId: 'src' });
    const res = await gate.proposeBatch('a', { attemptId: lease.attemptId, toolId: 'edit', ops: [op('src/a.ts')] });
    assert.deepEqual([res.decision, res.reason], ['REJECT', 'OBJECT_HARD_LINKED']);
    assert.match(res.detail ?? '', /src\/a\.ts has 2 names/);
  } finally {
    host.close();
    fs.rmSync(p.dir, { recursive: true, force: true });
  }
});
