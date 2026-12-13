import fs from 'node:fs';
import path from 'node:path';
import { check, configuration, digest, failure, sha256, snapshot, text } from './common.mjs';

try {
  const args = process.argv.slice(2);
  const cfg = configuration(args.slice(0, -2));
  const [base, target] = args.slice(-2);
  const tree = cfg.verify(base, target);
  const inputHash = snapshot(cfg.git, tree);
  const a = JSON.parse(fs.readFileSync(0, 'utf8'));
  const e = a?.evidence;
  check(e?.tool === 'stopbar' && e.version === 1 && text(e.toolVersion) && e.outcome === 'PASS'
    && e.decision === 'ALLOW' && e.scope?.build === 'PASS' && e.scope.fullTests === 'PASS'
    && a.consistent === true && a.log?.chain?.ok === true && a.log.chain.status === 'ok'
    && a.gates?.commitAllowedNow === true && a.gates.build === true && a.gates.fullTests === true
    && sha256(e.evidenceDigest) && e.evidenceDigest === a.log.sha256
    && e.operationId === 'stopbar:' + e.evidenceDigest + ':' + inputHash, 'STOPBAR_EVIDENCE_REQUIRED');
  check(e.inputHash === inputHash && e.scope.countedSnapshot === inputHash && e.scope.head === target
    && a.repository?.workingTreeSnapshot === inputHash && a.repository.snapshot === inputHash
    && a.repository.head === target && a.repository.headTree === tree, 'TARGET_MISMATCH');
  check(cfg.head() === base, 'STALE_BASE');
  const record = JSON.stringify({ version: 1, ...cfg.binding, base, target, tree, inputHash,
    toolVersion: e.toolVersion, operationId: e.operationId, evidenceDigest: e.evidenceDigest });
  const review = digest(record);
  const file = path.join(cfg.reviewDir, review + '.json');
  try {
    fs.writeFileSync(file, record, { flag: 'wx' });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
    check(fs.readFileSync(file, 'utf8') === record, 'REVIEW_MISMATCH');
  }
  console.log(JSON.stringify({ base, target, tree, review }));
} catch (error) {
  failure(error);
}
