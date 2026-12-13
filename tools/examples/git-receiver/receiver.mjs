import fs from 'node:fs';
import path from 'node:path';
import { check, configuration, digest, failure, main, Refusal, sha256, snapshot, text } from './common.mjs';

function proposal(cfg, input, payload) {
  check(input.scopeId === cfg.binding.scopeId && input.toolId === 'promote' && input.classId === 'branch', 'WRONG_SCOPE');
  check(payload && Object.keys(payload).length === 4 && cfg.oid(payload.base) && cfg.oid(payload.target)
    && cfg.oid(payload.tree) && sha256(payload.review), 'INVALID_PROPOSAL');
  const { base, target, tree, review } = payload;
  return { base, target, tree, review };
}

function validate(cfg, { base, target, tree, review }) {
  const bytes = fs.readFileSync(path.join(cfg.reviewDir, review + '.json'));
  check(digest(bytes) === review, 'REVIEW_MISMATCH');
  const r = JSON.parse(bytes.toString('utf8'));
  check(r.version === 1 && Object.entries(cfg.binding).every(([k, v]) => r[k] === v)
    && r.base === base && r.target === target && r.tree === tree && sha256(r.inputHash)
    && sha256(r.evidenceDigest) && text(r.toolVersion)
    && r.operationId === 'stopbar:' + r.evidenceDigest + ':' + r.inputHash, 'REVIEW_MISMATCH');
  check(cfg.verify(base, target) === tree, 'TREE_MISMATCH');
  check(snapshot(cfg.git, tree) === r.inputHash, 'SNAPSHOT_MISMATCH');
  check(cfg.head() === base, 'STALE_BASE');
}

function witness(cfg, input) {
  const { attemptId, verifyId, stage, phase, applicability, binding, ops } = input;
  const op = ops?.length === 1 ? ops[0] : null;
  let verdict;
  try {
    check(input.resultVersion === 1 && phase === 'main' && applicability === 'REQUIRED'
      && op?.objectId === 'main' && op.classId === 'branch' && op.field === 'head'
      && op.reversibility === 'IRREVERSIBLE' && text(op.effect?.key)
      && op.externalEffect?.recipientId === 'promote' && typeof op.externalEffect.supportsCas === 'boolean'
      && op.externalEffect.effectKey === op.effect.key
      && JSON.stringify(op.externalEffect.actionPayload) === JSON.stringify(op.effect.payload), 'INVALID_OPERATION');
    const p = proposal(cfg, input, op.effect.payload);
    check(op.value === p.target && op.afterValue === p.target && (op.beforeValue === p.base
      || (op.beforeValue === null && op.expectedBeforeRev === 0)), 'INVALID_OPERATION');
    validate(cfg, p);
    verdict = 'PASS';
  } catch (error) {
    verdict = error instanceof Refusal ? 'FAIL' : 'UNKNOWN';
  }
  console.log(JSON.stringify({ version: 1, attemptId, verifyId, stage, phase, applicability,
    sha: binding.inputSnapshotHash, scopeHash: binding.scopeHash, diffHash: binding.diffHash, verdict,
    evidenceDigest: digest(JSON.stringify({ binding, ops, verdict, policy: cfg.binding })) }));
}

function delivery(mode, cfg, input) {
  check(['preflight', 'deliver', 'reconcile'].includes(mode), 'INVALID_MODE');
  const { effectKey, effectId, batchId, effectKind, classId, toolId } = input;
  check(effectKind === 'Deliver' && text(effectKey) && text(effectId) && text(batchId), 'INVALID_DELIVERY');
  const p = proposal(cfg, input, input.payload);
  const ref = 'refs/certal/receipts/' + digest(effectKey);
  const receipt = JSON.stringify({ version: 1, ...cfg.binding, classId, toolId, effectKey, effectId, batchId, ...p });

  function applied() {
    const oid = cfg.git(['rev-parse', '--verify', '--quiet', ref], '', true);
    if (!oid) return false;
    check(cfg.git(['hash-object', '--stdin'], receipt) === oid, 'KEY_CONFLICT');
    // Missing data or a partially visible transaction cannot prove application.
    if (cfg.git(['cat-file', 'blob', oid]) !== receipt || !cfg.ancestor(p.target, cfg.head())) {
      throw new Error('Unconfirmed receipt');
    }
    return true;
  }

  if (applied()) return;
  if (mode === 'reconcile') throw new Error('Unknown outcome');
  try {
    validate(cfg, p);
  } catch (error) {
    // Another process may have completed the same effect since the first read.
    if (error instanceof Refusal && error.message === 'STALE_BASE' && applied()) return;
    throw error;
  }
  if (mode === 'preflight') return;
  const blob = cfg.git(['hash-object', '-w', '--stdin'], receipt);
  // One compare-and-swap and one create-only receipt, prepared under Git's ref locks.
  const transaction = ['start', 'update ' + main + ' ' + p.target + ' ' + p.base,
    'create ' + ref + ' ' + blob, 'prepare', 'commit', ''].join('\n');
  try {
    cfg.git(['update-ref', '--no-deref', '--stdin'], transaction);
  } catch (error) {
    if (!applied()) throw error;
  }
}

try {
  const [mode, ...args] = process.argv.slice(2);
  const cfg = configuration(args);
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  if (mode === 'witness') witness(cfg, input);
  else delivery(mode, cfg, input);
} catch (error) {
  failure(error);
}
