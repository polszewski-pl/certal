// Run from the checkout being attested. argv[2] is a local Stopbar CLI path fixed in the manifest.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';

const input = JSON.parse(fs.readFileSync(0,'utf8'));
const {attemptId, verifyId, stage, phase, applicability, binding, ops} = input;
const report = execFileSync(process.execPath,[process.argv[2],'attest','--format','json'],{
  encoding:'utf8', windowsHide:true, stdio:['ignore','pipe','ignore'], maxBuffer:4*1024*1024,
});
const a=JSON.parse(report);
const e=a.evidence;
const op=ops.length===1 ? ops[0] : null;
const accepted = input.resultVersion===1 && phase==='main' && applicability==='REQUIRED'
  && op?.objectId==='checkout' && op.field==='snapshot' && !op.externalEffect && !op.effect
  && typeof op.value==='string' && /^[a-f0-9]{64}$/.test(op.value)
  && e?.version===1 && e.tool==='stopbar' && e.decision==='ALLOW' && e.outcome==='PASS'
  && e.scope?.build==='PASS' && e.scope.fullTests==='PASS'
  && e.inputHash===op.value && e.scope.countedSnapshot===op.value && a.repository?.workingTreeSnapshot===op.value
  && a.consistent===true && a.log?.chain?.ok===true && a.gates?.commitAllowedNow===true
  && /^[a-f0-9]{64}$/.test(e.evidenceDigest) && e.evidenceDigest===a.log.sha256;
process.stdout.write(JSON.stringify({
  version:1, attemptId, verifyId, stage, phase, applicability,
  sha:binding.inputSnapshotHash,scopeHash:binding.scopeHash,diffHash:binding.diffHash,
  verdict:accepted?'PASS':'FAIL',evidenceDigest:createHash('sha256').update(report).digest('hex'),
}));
