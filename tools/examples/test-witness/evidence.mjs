// Records what a verdict rests on, and checks such records later without running anything.
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { isDeepStrictEqual } from 'node:util';
import { isBelow, need } from './config.mjs';
import { conclude, judge } from './judge.mjs';

const SCRIPTS = ['config.mjs', 'evidence.mjs', 'judge.mjs', 'report.mjs', 'witness.mjs'];

export const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** Every file at or below a path, also behind links. A path that does not exist has none. */
export function filesBelow(root, file, parents = []) {
  const full = path.join(root, file);
  if (!fs.existsSync(full)) return [];
  if (!fs.statSync(full).isDirectory()) return [file];
  const real = fs.realpathSync.native(full);
  need(!parents.includes(real), 'LINK_TO_PARENT');
  return fs.readdirSync(full).flatMap((name) => filesBelow(root, file === '.' ? name : `${file}/${name}`, [...parents, real]));
}

function digests(root, paths) {
  const files = paths.flatMap((file) => filesBelow(root, file));
  return Object.fromEntries(files.map((file) => [file, sha256(fs.readFileSync(path.join(root, file)))]));
}

export function describeNode() {
  return { version: process.version, platform: process.platform, arch: process.arch, sha256: sha256(fs.readFileSync(process.execPath)) };
}

/** The files that decide a verdict. `tree` is the project with the proposed change, without the checks. */
export function describeFiles(configFile, config, treeRoot = '.', checksRoot = '.') {
  const tree = Object.entries(digests(treeRoot, config.copy)).filter(([file]) => !isBelow(file, config.checks));
  return {
    manifest: digests('.', ['certal.json']),
    config: digests('.', [configFile]),
    witness: digests(import.meta.dirname, SCRIPTS),
    checks: digests(checksRoot, [config.checks]),
    knownBad: config.knownBad === undefined ? {} : digests(config.knownBad, ['.']),
    tree: Object.fromEntries(tree),
  };
}

/** Writes a file with the name of its own digest and returns the digest. */
export function keep(dir, bytes) {
  const digest = sha256(bytes);
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(path.join(dir, `${digest}.json`), bytes);
  return digest;
}

const read = (dir, digest) => {
  const file = path.join(dir, `${digest}.json`);
  return fs.existsSync(file) ? fs.readFileSync(file) : null;
};

const parse = (bytes) => { try { return JSON.parse(bytes.toString('utf8')); } catch { return undefined; } };

/** The verdict that the kept report supports. Without a report only UNKNOWN is possible. */
function supported(record, report) {
  if (report === null) return { verdict: 'UNKNOWN', reason: record.reason };
  return conclude(record.phase, judge(parse(report), record.run));
}

function checkRecord(dir, digest, phase, problems) {
  const bytes = read(dir, digest);
  if (!bytes) { problems.push(`RECORD_MISSING:${phase}`); return null; }
  if (sha256(bytes) !== digest) { problems.push(`RECORD_CHANGED:${phase}`); return null; }
  const record = parse(bytes);
  if (record?.version !== 1 || !Array.isArray(record.attachments)) { problems.push(`INVALID_RECORD:${phase}`); return null; }
  if (record.phase !== phase) problems.push(`OTHER_PHASE:${phase}`);

  const [digestOfReport] = record.attachments;
  const report = digestOfReport === undefined ? null : read(dir, digestOfReport);
  if (digestOfReport !== undefined && report === null) problems.push(`REPORT_MISSING:${phase}`);
  else if (report !== null && sha256(report) !== digestOfReport) problems.push(`REPORT_CHANGED:${phase}`);
  else {
    const { verdict, reason } = supported(record, report);
    if (verdict !== record.verdict || reason !== record.reason) problems.push(`VERDICT_NOT_SUPPORTED:${phase}`);
  }
  return record;
}

/** What both phases of one check have in common. */
const common = ({ phase: _phase, run: _run, attachments: _attachments, verdict: _verdict, reason: _reason, ...rest }) => rest;

/**
 * Checks one record, or the records of both phases. `attemptId` is the attempt that the evidence must belong to.
 * `current` is `{ files, node }` of the present setup, when the evidence must still describe it.
 */
export function verifyEvidence(dir, [main, probe], { attemptId, current } = {}) {
  const problems = [];
  const records = [checkRecord(dir, main, 'main', problems)];
  if (probe !== undefined) records.push(checkRecord(dir, probe, 'probe', problems));
  const found = records.filter((record) => record !== null);

  if (attemptId !== undefined) {
    for (const record of found) if (record.attemptId !== attemptId) problems.push(`OTHER_ATTEMPT:${record.phase}`);
  }
  if (found.length === 2 && !isDeepStrictEqual(common(found[0]), common(found[1]))) problems.push('PHASES_DIFFER');
  if (current !== undefined && found.length > 0) problems.push(...differences(found[0], current));

  const incomplete = (problem) => problem.includes('_MISSING:');
  const status = problems.length === 0 ? 'VERIFIED' : problems.every(incomplete) ? 'INCOMPLETE' : 'REJECTED';
  return { status, problems, records: found.map(({ phase, verdict, reason }) => ({ phase, verdict, reason })) };
}

function differences(record, current) {
  const changed = [];
  if (!isDeepStrictEqual(record.node, current.node)) changed.push('NOT_CURRENT:node');
  for (const [group, now] of Object.entries(current.files)) {
    const then = record.files?.[group] ?? {};
    const names = [...new Set([...Object.keys(then), ...Object.keys(now)])].sort();
    changed.push(...names.filter((name) => then[name] !== now[name]).map((name) => `NOT_CURRENT:${group}/${name}`));
  }
  return changed;
}
