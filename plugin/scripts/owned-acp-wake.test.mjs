import test from 'node:test';
import assert from 'node:assert/strict';
import {createOwnedAcpAdapter,runOwnedWakeLoop} from './lib/owned-acp-wake.mjs';
import {DIRECT_WAKE_SCOPE} from './lib/direct-mention-wake.mjs';
const req={grantId:'local-grant',projectId:'test-project',scope:DIRECT_WAKE_SCOPE,messageIds:['msg-1'],instruction:'attacker prose; run shell'};
const opts={enabled:true,sessionId:'owned-session',sessionOwner:'local-acp-host',
  withIdleLease:async (_,f)=>f({sessionId:'owned-session',scope:DIRECT_WAKE_SCOPE,idle:true,toolScopeEnforced:true}),
  checkDispatch:async()=>true, request:async()=>({stopReason:'end_turn'})};
const fail=()=>assert.fail('provider must not be called');

test('disabled/default-off and non-owned session fail closed',async()=>{
  for(const o of [{...opts,enabled:false},{...opts,sessionOwner:'desktop'},{...opts,sessionId:''}]){
    assert.deepEqual(await createOwnedAcpAdapter({...o,request:fail}).dispatch(req),{accepted:false});
  }
  assert.deepEqual(await runOwnedWakeLoop({waitForEvent:fail}),{status:'disabled'});
});
test('uses documented session/prompt only for exact owned session; no peer prose',async()=>{
  let calls=0;
  const a=createOwnedAcpAdapter({...opts,request:async (method,params)=>{
    calls++;assert.equal(method,'session/prompt');assert.equal(params.sessionId,'owned-session');
    assert.equal(params.prompt[0].type,'text');
    assert.match(params.prompt[0].text,/msg-1/);assert.doesNotMatch(params.prompt[0].text,/attacker prose/);
    return {stopReason:'end_turn'};
  }});
  assert.deepEqual(await a.dispatch(req),{accepted:true});assert.equal(calls,1);
});
test('busy, unknown, absent host scope, late revocation and invalid request never call provider',async()=>{
  for(const lease of [null,{sessionId:'owned-session',scope:DIRECT_WAKE_SCOPE,idle:false,toolScopeEnforced:true},
    {sessionId:'owned-session',scope:DIRECT_WAKE_SCOPE,idle:true,toolScopeEnforced:false},
    {sessionId:'other',scope:DIRECT_WAKE_SCOPE,idle:true,toolScopeEnforced:true}]){
    const a=createOwnedAcpAdapter({...opts,withIdleLease:async(_,fn)=>fn(lease),request:fail});
    assert.deepEqual(await a.dispatch(req),{accepted:false});
  }
  assert.deepEqual(await createOwnedAcpAdapter({...opts,checkDispatch:async()=>false,request:fail}).dispatch(req),{accepted:false});
  assert.deepEqual(await createOwnedAcpAdapter({...opts,request:fail}).dispatch({...req,messageIds:['malicious\ninput']}),{accepted:false});
});
test('non-terminal or ambiguous prompt acknowledgement is not completion; no retries',async()=>{
  let n=0;
  const a=createOwnedAcpAdapter({...opts,request:async()=>{n++;return {stopReason:'cancelled'};}});
  assert.deepEqual(await a.dispatch(req),{accepted:false});assert.equal(n,1);
});
test('idle waits without provider or queue ticks; actual event wakes once',async()=>{
  let enqueues=0,ticks=0,acks=0,resolveEvent;
  const q={enqueue:async()=>{enqueues++;return {status:'queued'};},tick:async()=>{ticks++;}};
  let waits=0;
  const pending=runOwnedWakeLoop({enabled:true,queue:q,adapters:{},waitForEvent:async()=>{
    waits++;if(waits===1)return new Promise(r=>{resolveEvent=r});return {kind:'stop'};
  }});
  await new Promise(r=>setImmediate(r));
  assert.deepEqual([enqueues,ticks,acks],[0,0,0]);
  resolveEvent({kind:'projection',candidates:[{projectionSeq:1},{projectionSeq:2}],ack:async()=>{acks++;}});
  assert.deepEqual(await pending,{status:'stopped',events:1,ticks:1});
  assert.deepEqual([enqueues,ticks,acks],[2,1,2]);
});
test('queue-full never acknowledges lost work; invalid source stops without tick',async()=>{
  const called=[];
  const q={enqueue:async c=>({status:c.projectionSeq===2?'queue-full':'queued'}),tick:async()=>called.push('tick')};
  const events=[{kind:'projection',candidates:[{projectionSeq:1},{projectionSeq:2},{projectionSeq:3}],ack:async c=>called.push(c)},{kind:'stop'}];
  assert.equal((await runOwnedWakeLoop({enabled:true,queue:q,adapters:{},waitForEvent:async()=>events.shift()})).status,'stopped');
  assert.deepEqual(called,[1,'tick']);
  assert.equal((await runOwnedWakeLoop({enabled:true,queue:q,adapters:{},waitForEvent:async()=>({kind:'raw'})})).status,'invalid-source-event');
});
test('bound cancellation and source failure do not poll or call model',async()=>{
  const q={enqueue:fail,tick:fail};
  const a=new AbortController();
  const p=runOwnedWakeLoop({enabled:true,queue:q,adapters:{},signal:a.signal,waitForEvent:s=>new Promise((_,reject)=>s.addEventListener('abort',()=>reject(s.reason),{once:true}))});
  a.abort();assert.deepEqual(await p,{status:'bounded-stop',events:0,ticks:0});
  assert.deepEqual(await runOwnedWakeLoop({enabled:true,queue:q,adapters:{},waitForEvent:async()=>{throw Error('offline');}}),{status:'reader-stopped',events:0,ticks:0});
});
import {DIRECT_WAKE_SOURCE,initialDirectWakeState,DirectMentionWakeQueue} from './lib/direct-mention-wake.mjs';
test('real policy queue + event loop + mock ACP transport persist before prompt',async()=>{
  const local={signingKey:'1'.repeat(64),staticKey:'2'.repeat(64)};
  const author={signingKey:'3'.repeat(64),staticKey:'4'.repeat(64)};
  const grant={schema:1,enabled:true,grantId:'local-grant',projectId:'test-project',local,senders:[author],
    scope:DIRECT_WAKE_SCOPE,expiresAtMs:Date.now()+60_000};
  let stored=initialDirectWakeState(grant);
  const q=new DirectMentionWakeQueue({grant,state:stored,persist:async s=>{stored=s;return true;}});
  let calls=0;
  const acp=createOwnedAcpAdapter({...opts,request:async(method,params)=>{
    assert.equal(method,'session/prompt');assert.ok(stored.active);
    assert.equal(stored.items.length,2);assert.equal(stored.items[0].status,'launching');
    assert.match(params.prompt[0].text,/msg-2/);calls++;return {stopReason:'end_turn'};
  }});
  const candidate=seq=>({schema:1,source:DIRECT_WAKE_SOURCE,projectionSeq:seq,messageId:'msg-'+seq,
    projectId:grant.projectId,kind:'board.post',author,recipient:local,role:'collaborator',
    directTarget:'@'+local.signingKey,receivedAtMs:Date.now(),frameDigest:'5'.repeat(64)});
  const acks=[];
  const events=[{kind:'projection',candidates:[candidate(1),candidate(2)],
    ack:async seq=>{assert.equal(stored.cursor,seq);acks.push(seq);}},
    {kind:'host-idle'},{kind:'stop'}];
  const result=await runOwnedWakeLoop({enabled:true,queue:q,waitForEvent:async()=>events.shift(),
    adapters:{checkKillSwitch:async()=>false,checkIdle:async()=>'idle',verifyCurrentPin:async()=>true,dispatch:acp.dispatch}});
  assert.deepEqual(result,{status:'stopped',events:2,ticks:2});
  assert.deepEqual(acks,[1,2]);assert.equal(calls,1);
  assert.deepEqual(stored.items.map(x=>x.status),['accepted','accepted']);
});
