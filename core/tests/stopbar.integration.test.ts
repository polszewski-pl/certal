import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

const example = path.resolve(import.meta.dirname, '../../tools/stopbar-witness.mjs');
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-report-'));
const input = {
  resultVersion: 1, attemptId: 'attempt', verifyId: 'verify', stage: 'L0', phase: 'main', applicability: 'REQUIRED',
  binding: {inputSnapshotHash:'a',scopeHash:'b',diffHash:'c'},
  ops:[{objectId:'checkout',field:'snapshot',value:'c'.repeat(64)}],
};
function check(change:Record<string,unknown>) {
  const cmd=path.join(dir,'source.mjs');
  const log = {sha256:'f'.repeat(64),chain:{ok:true}};
  const evidence = {version:1,tool:'stopbar',toolVersion:'1.4.0',operationId:'op',decision:'ALLOW',outcome:'PASS',
    inputHash:input.ops[0]?.value,scope:{build:'PASS',fullTests:'PASS',countedSnapshot:input.ops[0]?.value},evidenceDigest:log.sha256,...change};
  const source={consistent:true,log,gates:{commitAllowedNow:true},repository:{workingTreeSnapshot:input.ops[0]?.value},evidence};
  fs.writeFileSync(cmd,`console.log(JSON.stringify(${JSON.stringify(source)}))`);
  const result=spawnSync(process.execPath,[example,cmd],{cwd:dir,input:JSON.stringify(input),encoding:'utf8'});
  assert.equal(result.status,0,result.stderr);
  return JSON.parse(result.stdout);
}
test('Stopbar witness binds both passing gates to the proposed snapshot',()=>{
  const ok=check({});
  assert.equal(ok.verdict,'PASS');
  assert.equal(ok.sha,input.binding.inputSnapshotHash);
  assert.equal(ok.verifyId,input.verifyId);
  assert.equal(check({decision:'BLOCK'}).verdict,'FAIL');
  assert.equal(check({outcome:'UNKNOWN'}).verdict,'FAIL');
  assert.equal(check({inputHash:'d'.repeat(64)}).verdict,'FAIL');
  assert.equal(check({version:2}).verdict,'FAIL');
});
