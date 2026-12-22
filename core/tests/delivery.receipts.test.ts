import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { setTimeout as delay } from 'node:timers/promises';
import { CertalHost } from '../mcp/host.ts';
import { McpGateway } from '../mcp/server.ts';

const home = fs.mkdtempSync(path.join(os.tmpdir(), 'certal-receipts-'));
process.env.CERTAL_HOME = home;
const command = (phase: string) => [process.execPath, 'receiver.mjs', phase];
const receiver = `
import fs from 'node:fs';
const phase = process.argv[2];
const {payload, effectKey} = JSON.parse(fs.readFileSync(0,'utf8'));
fs.appendFileSync('events', phase + ':' + effectKey + ':' + payload.memo?.length + '\\n');
if (phase !== 'check') {
  if (effectKey === 'refuse') process.exitCode = 2;
  if (effectKey === 'timeout' || (phase === 'deliver' && effectKey === 'eventual')) process.exitCode = 1;
}
`;

async function scenario(keys: string[], size = 8, timing?: 'before-restart' | 'after-restart', prepare: (host: CertalHost) => void = () => {}) {
  const cwd = fs.mkdtempSync(path.join(home,'project-'));
  fs.writeFileSync(path.join(cwd,'receiver.mjs'), receiver);
  fs.writeFileSync(path.join(cwd,'certal.json'), JSON.stringify({
    version:1,profile:'custom',
    policy:{enforceAutonomyLadder:false,requiredWitnessStages:['L0']},
    scopes:[{id:'items',classId:'item',paths:['items/**']}],
    tools:{save:{reversibility:'REVERSIBLE',supportsCas:false,preflightCommand:command('check'),deliverCommand:command('deliver'),reconcileCommand:command('lookup')}},
    witness:{L0:{builtin:'accept',budgetCpuMs:1000,requireNearMiss:false}},
  }));
  // Keep the receiver, clock clamp and SQLite queue real. Only the time source
  // changes. Advance to the persisted deadline, independent of process startup.
  let now = Date.now(), active: CertalHost | undefined;
  const clock = () => {
    if (timing === 'before-restart' && active) {
      const due = active.runtime.getStore().nextActionAt?.();
      if (due != null && due > now) now = due;
    }
    return now;
  };
  const open = () => CertalHost.open({cwd,serveOperator:false,watch:false,...(timing ? {clock} : {})});
  const host = await open();
  active = host;
  const gate = new McpGateway(host);
  const lease = await gate.leaseAcquire('client',{scopeId:'items'});
  assert.ok(lease.attemptId,lease.reason);
  const {attemptId}=lease;
  const proposal = await gate.proposeBatch('client',{attemptId,toolId:'save',ops:keys.map((key,i)=>({
    objectId:`items/${i}`,field:'name',value:'new',effect:{key,payload:{memo:'x'.repeat(size)}}
  }))});
  assert.equal(proposal.decision,'ALLOW',proposal.reason);
  prepare(host);
  const reply = await gate.finalizeBatch('client',{attemptId});
  const status = async (api=gate) => await api.call('client','certal_status',{batchId:reply.batchId}) as {deliveryStatus?:string; taskStatus:string; effects?:{status:string}[]};
  const settled = async (api=gate) => {
    for(let i=0;i<200;i++){
      const s=await status(api);
      if(s.deliveryStatus !== 'PENDING') return s;
      await delay(25);
    }
    throw Error('did not settle');
  };
  const restart = async () => {
    active = undefined;
    return await open();
  };
  const advance = (due:number) => { now = due; };
  return {host,open,restart,advance,reply,status,settled,events:()=>fs.readFileSync(path.join(cwd,'events'),'utf8').trim().split('\n')};
}

test('finalization distinguishes a refusal from completed delivery and keeps it across restart',async()=>{
  const s=await scenario(['refuse']);
  try {
    assert.equal(s.reply.decision,'ALLOW');
    assert.equal(s.reply.nextLegalAction,'stop_and_ask_operator');
    assert.equal((await s.status()).deliveryStatus,'FAILED');
  } finally {s.host.close();}
  const restarted=await s.open();
  try {assert.equal((await s.status(new McpGateway(restarted))).effects?.[0]?.status,'DELIVERY_FAILED');}
  finally {restarted.close();}
});
test('a finalized mixed batch reports each outcome instead of done',async()=>{
  const s=await scenario(['ok','refuse']);
  try {
    assert.notEqual(s.reply.nextLegalAction,'done');
    assert.equal((await s.status()).effects?.length,2);
  } finally {s.host.close();}
});
test('an unresolved delivery never returns done and exposes terminal task status',async()=>{
  const s=await scenario(['timeout']);
  try {
    assert.notEqual(s.reply.nextLegalAction,'done');
    const status=await s.settled();
    assert.equal(status.taskStatus,'HALTED');
    assert.equal(status.deliveryStatus,'FAILED');
    assert.equal(s.events().filter(x=>x.startsWith('deliver')).length,1);
  } finally {s.host.close();}
});
test('the effects after a delayed one go out in order without another request',async()=>{
  const s=await scenario(['eventual','next','last']);
  try {
    assert.equal((await s.settled()).deliveryStatus,'APPLIED');
    assert.deepEqual(s.events(),['check:eventual:8','deliver:eventual:8','lookup:eventual:8','check:next:8','deliver:next:8','check:last:8','deliver:last:8']);
  } finally {s.host.close();}
});

test('a human event that overtakes a delivery step in the queue does not strand the effect',async()=>{
  let edits=0;
  const s=await scenario(['one','two'],8,undefined,({runtime})=>{
    const dispatch=runtime.dispatch.bind(runtime);
    runtime.dispatch=(envelope,serverTime)=>{
      const result=dispatch(envelope,serverTime);
      if(envelope.event.kind==='EffectTransition'){
        edits+=1;
        void dispatch({opId:`human-${edits}`,nowMs:envelope.nowMs+edits,auth:{origin:{kind:'Human',actorId:'operator'},roles:['operator'],authMethod:'session'},
          event:{kind:'HumanEdit',scopeId:'elsewhere',classId:'item',objectId:`o-${edits}`,field:'name',value:1}});
      }
      return result;
    };
  });
  try {
    assert.equal((await s.settled()).deliveryStatus,'APPLIED');
    assert.equal(edits,4);
  } finally {s.host.close();}
});

test('a halt during a batch holds the next effect until the reset',async()=>{
  let halted=false;
  const s=await scenario(['one','two'],8,undefined,(host)=>{
    const {runtime}=host, dispatch=runtime.dispatch.bind(runtime);
    runtime.dispatch=async(envelope,serverTime)=>{
      const result=await dispatch(envelope,serverTime);
      if(envelope.event.kind==='EffectTransition' && envelope.event.outcome==='APPLIED' && !halted){
        halted=true;
        assert.equal((await host.operatorCommand('halt',{scopeId:'items',reason:'stop'})).ok,true);
      }
      return result;
    };
  });
  try {
    assert.deepEqual(s.events(),['check:one:8','deliver:one:8']);
    assert.equal((await s.status()).taskStatus,'HALTED');
    assert.equal((await s.host.operatorCommand('reset',{scopeId:'items',reason:'go on'})).ok,true);
    assert.deepEqual(s.events(),['check:one:8','deliver:one:8','check:two:8','deliver:two:8']);
    assert.equal((await s.status()).deliveryStatus,'APPLIED');
  } finally {s.host.close();}
});

test('a delayed lookup resumes after restart without another request or delivery',async()=>{
  const s=await scenario(['eventual'],8,'after-restart');
  let due: number;
  try {
    assert.equal(s.reply.nextLegalAction,'certal_status');
    assert.equal(s.events().length,2);
    const deadline=s.host.runtime.getStore().nextActionAt?.();
    assert.ok(deadline != null);
    due=deadline;
    assert.equal(due-s.host.runtime.getNowMs(),100);
  } finally {s.host.close();}
  const restarted=await s.restart();
  try {
    const gate=new McpGateway(restarted);
    assert.equal((await s.status(gate)).deliveryStatus,'PENDING');
    assert.equal(restarted.runtime.getStore().nextActionAt?.(),due);
    s.advance(due);
    const status=await s.settled(gate);
    assert.equal(status.deliveryStatus,'APPLIED');
    assert.deepEqual(s.events(),['check:eventual:8','deliver:eventual:8','lookup:eventual:8']);
  } finally {restarted.close();}
});

test('a delayed lookup due before the reply completes exactly once across restart',async()=>{
  const s=await scenario(['eventual'],8,'before-restart');
  try {
    assert.equal(s.reply.nextLegalAction,'done');
    assert.equal((await s.status()).deliveryStatus,'APPLIED');
    assert.deepEqual(s.events(),['check:eventual:8','deliver:eventual:8','lookup:eventual:8']);
  } finally {s.host.close();}
  const restarted=await s.restart();
  try {
    assert.equal((await s.status(new McpGateway(restarted))).deliveryStatus,'APPLIED');
    assert.deepEqual(s.events(),['check:eventual:8','deliver:eventual:8','lookup:eventual:8']);
  } finally {restarted.close();}
});

test('preflight, delivery and lookup see the same data after offload',async()=>{
  const s=await scenario(['eventual'],65000);
  try {
    const status=await s.settled();
    assert.deepEqual(s.events(),['check:eventual:65000','deliver:eventual:65000','lookup:eventual:65000']);
    assert.equal(status.deliveryStatus,'APPLIED');
  } finally {s.host.close();}
});
