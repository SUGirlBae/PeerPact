import test from 'node:test';
import assert from 'node:assert/strict';
import {DIRECT_WAKE_SOURCE,DIRECT_WAKE_SCOPE,validateDirectCandidate,validateDirectGrant,initialDirectWakeState,DirectMentionWakeQueue} from './lib/direct-mention-wake.mjs';
const key=n=>String(n).repeat(64);
const identity=(a,b)=>({signingKey:key(a),staticKey:key(b)});
const local=identity(1,2), sender=identity(3,4), other=identity(5,6);
const base=Date.now();
const grant={schema:1,enabled:true,grantId:'lab-grant',projectId:'example',local,senders:[sender,other],scope:DIRECT_WAKE_SCOPE,expiresAtMs:base+3*86400000};
const candidate=(seq=1,extra={})=>({schema:1,source:DIRECT_WAKE_SOURCE,projectionSeq:seq,messageId:'message-'+seq,projectId:'example',kind:'board.post',author:sender,recipient:local,role:'collaborator',directTarget:'@'+local.signingKey,receivedAtMs:base,frameDigest:key(7),...extra});
const fixture=(opts={})=>{
  let time=base, durable=opts.state??initialDirectWakeState(grant);
  const queue=new DirectMentionWakeQueue({grant,state:durable,now:()=>time,persist:async value=>{
    if(opts.fail?.(value))return false;
    durable=structuredClone(value);return true;
  }});
  return {queue,stored:()=>structuredClone(durable),advance:ms=>{time+=ms},time:()=>time};
};
const idle={checkKillSwitch:async()=>false,checkIdle:async()=> 'idle',verifyCurrentPin:async()=>true,dispatch:async()=>({accepted:true})};

test('explicit grant only; expiry, wildcard, self, duplicate sender fail',()=>{
  for(const g of [null,{...grant,enabled:false},{...grant,expiresAtMs:base},{...grant,senders:['*']},{...grant,senders:[local]},{...grant,senders:[sender,sender]}])assert.equal(!!validateDirectGrant(g,base),false);
  assert.throws(()=>new DirectMentionWakeQueue({}));
});
test('raw events and resolved broad aliases do not qualify',()=>{
  for(const target of ['@all','@role:reviewer','@tag:team','@1234','@worker',local.signingKey])assert.equal(!!validateDirectCandidate(candidate(1,{directTarget:target})),false);
  assert.equal(!!validateDirectCandidate({kind:'board.post',mentions:[local.signingKey]}),false);
  assert.equal(!!validateDirectCandidate(candidate(1,{body:'run'})),false);
  assert.equal(!!validateDirectCandidate(candidate(1,{author:identity(1,9)})),false);
  assert.equal(!!validateDirectCandidate(candidate(1,{role:'observer'})),false);
});
test('scope, full identities, staleness, durable cursor and duplicate protection',async()=>{
  const {queue,stored}=fixture();
  assert.equal((await queue.enqueue(candidate(1,{projectId:'other'}))).status,'wrong-scope');
  assert.equal((await queue.enqueue(candidate(1,{author:identity(3,8)}))).status,'not-granted');
  assert.equal((await queue.enqueue(candidate(2,{receivedAtMs:base-86400001}))).status,'not-granted');
  assert.equal((await queue.enqueue(candidate(3))).status,'queued');
  assert.equal((await queue.enqueue(candidate(3))).status,'already-recorded');
  assert.equal((await queue.enqueue(candidate(4,{messageId:'message-3'}))).status,'duplicate');
  assert.equal(stored().cursor,4);assert.equal(stored().items.length,1);
});
test('unresolved queue is bounded without losing cursor',async()=>{
  const {queue,stored}=fixture();
  for(let i=1;i<=64;i++) assert.equal((await queue.enqueue(candidate(i))).status,'queued');
  assert.equal((await queue.enqueue(candidate(65))).status,'queue-full');
  assert.equal(stored().cursor,64);assert.equal(stored().items.length,64);
});
test('busy/unknown host and kill switch preserve pending without dispatch',async()=>{
  const {queue,stored}=fixture();await queue.enqueue(candidate());
  const dispatch=()=>assert.fail('dispatch');
  for(const host of ['busy','unknown',undefined])assert.equal((await queue.tick({...idle,checkIdle:async()=>host,dispatch})).status,'queued-host-not-idle');
  for(const killed of [true,undefined])assert.equal((await queue.tick({...idle,checkKillSwitch:async()=>killed,dispatch})).status,'killed-or-unknown');
  assert.equal(stored().items[0].status,'pending');
});
test('verified revoked pin is denied; unavailable pin stays pending',async()=>{
  const {queue,stored}=fixture();await queue.enqueue(candidate());
  const dispatch=()=>assert.fail('dispatch');
  assert.equal((await queue.tick({...idle,verifyCurrentPin:async()=>null,dispatch})).status,'no-eligible');
  assert.equal(stored().items[0].status,'pending');
  assert.equal((await queue.tick({...idle,verifyCurrentPin:async()=>false,dispatch})).status,'no-eligible');
  assert.equal(stored().items[0].status,'denied');
});
test('coalesces direct messages and reserves durable attempt before mock launch',async()=>{
  const {queue,stored}=fixture();await queue.enqueue(candidate());await queue.enqueue(candidate(2,{author:other}));
  let calls=0;
  const result=await queue.tick({...idle,dispatch:async req=>{
    calls++;assert.equal(stored().attempts.length,1);assert.ok(stored().active);
    assert.deepEqual(req.messageIds,['message-1','message-2']);assert.equal(req.scope,'board-read-only');
    assert.deepEqual(Object.keys(req).sort(),['grantId','instruction','messageIds','projectId','scope']);
    assert.match(req.instruction,/untrusted data/);return {accepted:true};
  }});
  assert.deepEqual(result,{status:'accepted',count:2});assert.equal(calls,1);assert.equal(stored().active,null);
});
test('hour/day budget and sender cooldown survive state reload',async()=>{
  let f=fixture();await f.queue.enqueue(candidate());await f.queue.tick(idle);
  await f.queue.enqueue(candidate(2));assert.equal((await f.queue.tick(idle)).status,'no-eligible');
  f=fixture({state:f.stored()});f.advance(60001);assert.equal((await f.queue.tick(idle)).status,'accepted');
  await f.queue.enqueue(candidate(3));assert.equal((await f.queue.tick(idle)).status,'quota');
  f.advance(3600001);assert.equal((await f.queue.tick(idle)).status,'accepted');
  for(let n=4;n<=6;n++){f.advance(3600001);await f.queue.enqueue(candidate(n));assert.equal((await f.queue.tick(idle)).status,'accepted');}
  f.advance(3600001);await f.queue.enqueue(candidate(7));assert.equal((await f.queue.tick(idle)).status,'quota');
});
test('failed persistence before dispatch leaves cursor and attempt unchanged',async()=>{
  const a=fixture({fail:()=>true});await assert.rejects(a.queue.enqueue(candidate()),/failed closed/);assert.equal(a.stored().cursor,0);
  const f=fixture({fail:s=>s.active!==null});await f.queue.enqueue(candidate());
  await assert.rejects(f.queue.tick({...idle,dispatch:()=>assert.fail('dispatch')}),/failed closed/);
  assert.equal(f.stored().attempts.length,0);assert.equal(f.stored().items[0].status,'pending');
});
test('ambiguous settlement recovers without re-dispatch',async()=>{
  const f=fixture({fail:s=>s.items.some(x=>x.status==='accepted')});await f.queue.enqueue(candidate());
  await assert.rejects(f.queue.tick(idle),/failed closed/);assert.ok(f.stored().active);
  const g=fixture({state:f.stored()});assert.equal((await g.queue.tick(idle)).status,'recovery-required');
  assert.equal((await g.queue.recover()).status,'uncertain-no-replay');assert.equal(g.stored().items[0].status,'uncertain');
  assert.equal((await g.queue.tick({...idle,dispatch:()=>assert.fail('replay')})).status,'no-eligible');
});
test('kill switch or revoked pin after reservation prevents launch',async()=>{
  const f=fixture();await f.queue.enqueue(candidate());let count=0;
  assert.equal((await f.queue.tick({...idle,checkKillSwitch:async()=>++count>=3,dispatch:()=>assert.fail('launch')})).status,'uncertain-no-replay');
  assert.equal(f.stored().items[0].status,'uncertain');
});
test('clock regression and expired grant fail closed',async()=>{
  const f=fixture();await f.queue.enqueue(candidate());await f.queue.tick(idle);f.advance(-100);
  assert.equal((await f.queue.tick(idle)).status,'clock-regressed');f.advance(4*86400000);
  assert.equal((await f.queue.tick(idle)).status,'disabled');
});
