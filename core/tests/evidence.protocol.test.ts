import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { test } from 'node:test';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway } from '../mcp/server.ts';
import { replayFromStore } from '../runtime/store.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-evidence-'));
process.env.CERTAL_HOME = home;
const program = `
const i=JSON.parse(require('node:fs').readFileSync(0,'utf8'));
console.log(JSON.stringify({version:1, sha:i.binding.inputSnapshotHash, scopeHash:i.binding.scopeHash,
diffHash:i.binding.diffHash, attemptId:i.attemptId, verifyId:i.verifyId, stage:i.stage,
phase:i.phase, applicability:i.applicability, verdict:'PASS', evidenceDigest:'b'.repeat(64)}))`;

test('MCP records the witness receipt and exposes versioned evidence after restart', async () => {
  const cwd = fs.mkdtempSync(path.join(home,'project-'));
  fs.writeFileSync(path.join(cwd,'certal.json'), JSON.stringify({
    version:1, profile:'custom', policy:{enforceAutonomyLadder:false,requiredWitnessStages:['L0']},
    scopes:[{id:'repo',classId:'file',paths:['src/**','docs/**']}],
    tools:{save:{reversibility:'REVERSIBLE',supportsCas:false}},
    witness:{L0:{command:[process.execPath,'-e',program],resultMode:'json-v1',whenPathsMatch:['src/**'],budgetCpuMs:12000,requireNearMiss:false}}
  }));
  const open = () => CertalHost.open({cwd,serveOperator:false,watch:false});
  const host=await open();
  let batchId: string;
  try {
    const gate=new McpGateway(host);
    const {attemptId}=await gate.leaseAcquire('client',{scopeId:'repo'});
    const p=await gate.proposeBatch('client',{attemptId,toolId:'save',ops:[{objectId:'docs/readme',field:'sha256',value:'a'.repeat(64)}]});
    assert.equal(p.decision,'ALLOW',p.reason);
    const r=await gate.finalizeBatch('client',{attemptId});
    assert.ok(r.batchId);
    batchId=r.batchId;
    const store=host.runtime.getStore();
    assert.ok(store.readLogFrom(0).some(({entry})=>entry.opId.includes(`NOT_APPLICABLE:${'b'.repeat(64)}`)));
    assert.equal(replayFromStore(store,undefined,{fromGenesis:true,audit:true}).stateHash,host.runtime.getStateHash());
  } finally {host.close();}
  const restarted=await open();
  try {
    const r=await new McpGateway(restarted).call('client','certal_status',{batchId}) as {evidence:Record<string,string|number>};
    assert.equal(r.evidence.version,1);
    assert.equal(r.evidence.operationId,batchId);
    assert.equal(r.evidence.outcome,'NONE');
    assert.equal(typeof r.evidence.inputHash,'string');
    assert.equal(typeof r.evidence.evidenceDigest,'string');
  } finally {restarted.close();}
});
