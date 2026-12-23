import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer} from 'node:http';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createLocalWakeClient,openOwnedAcpSession,runSingleOwnedWake} from './lib/owned-acp-single-wake.mjs';
import {mockLauncher} from './fixtures/owned-acp-mock-launcher.mjs';
const local={signingKey:'1'.repeat(64),staticKey:'2'.repeat(64)},author={signingKey:'3'.repeat(64),staticKey:'4'.repeat(64)};
const grant=()=>({schema:1,enabled:true,grantId:'g1',projectId:'p1',sessionId:'owned-test-session',local,senders:[author],scope:'board-read-only',expiresAtMs:Date.now()+60000});
const candidate=(seq=1)=>({schema:1,source:'authenticated-committed-board-v1',projectionSeq:seq,messageId:'m'+seq,projectId:'p1',kind:'board.post',author,recipient:local,role:'collaborator',directTarget:'@'+local.signingKey,receivedAtMs:Date.now(),frameDigest:'5'.repeat(64)});
async function fixture(mode='ok',opts={}){
  const calls=[],states=['pending','pending'];let checks=0;
  const server=createServer(async(req,res)=>{
    const route=new URL(req.url,'http://127.0.0.1').pathname.split('/').at(-1);
    const send=(code,data)=>{res.writeHead(code,{'Content-Type':'application/json'});res.end(JSON.stringify({ok:code===200,data}));};
    if(req.headers.authorization!=='Bearer synthetic-test-token'){send(401,null);return;}
    let body=null;
    if(req.method==='POST'){let b='';for await(const chunk of req)b+=chunk;body=JSON.parse(b);}
    calls.push([route,body]);
    if(route==='next'){if(opts.empty)return send(200,[]);return send(200,states.flatMap((s,i)=>s==='pending'?[{...candidate(i+1),...(opts.conversationId?{conversationId:opts.conversationId}:{})}]:[]));}
    if(route==='claim'){if(states[body.projectionSeq-1]!=='pending'||states.includes('reserved'))return send(403,null);states[body.projectionSeq-1]='reserved';return send(200,{claimNonce:'a'.repeat(32)});}
    if(route==='check'){checks++;if(opts.revokeAt&&checks>=opts.revokeAt)return send(403,null);return send(200,null);}
    if(route==='settle'){if(opts.settleFail)return send(503,null);states[body.projectionSeq-1]=body.status;return send(200,null);}
    send(404,null);
  });
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const origin='http://127.0.0.1:'+server.address().port;
  const cwd=await mkdtemp(path.join(tmpdir(),'owned-wake-test-'));
  const control=createLocalWakeClient({origin,controlToken:opts.wrongToken?'wrong':'synthetic-test-token'});
  const session=await openOwnedAcpSession({enabled:true,cwd,provider:opts.provider,...mockLauncher(mode)});
  return {calls,states,session,control,run:(extra={})=>runSingleOwnedWake({enabled:true,control,session,grant:grant(),waitMs:0,turnMs:2000,...extra}),
    close:async()=>{await session.close();await new Promise(r=>server.close(r));await rm(cwd,{recursive:true,force:true});}};
}

test('default off and unverified host fail before launching; non-loopback rejected',async()=>{
  let launches=0;const launchOwned=()=>{launches++;throw Error('must not launch');};
  await assert.rejects(openOwnedAcpSession({enabled:false,launchOwned,verifyEffectiveScope:async()=>true,cwd:'/tmp'}));
  await assert.rejects(openOwnedAcpSession({enabled:true,launchOwned,verifyEffectiveScope:async()=>false,cwd:'/tmp'}));
  assert.equal(launches,0);
  for(const u of ['https://127.0.0.1:1234','http://localhost:1234','http://example.com:1234','http://127.0.0.1:1234/path'])assert.throws(()=>createLocalWakeClient({origin:u,controlToken:'x'}));
});
test('actual ACP child receives one opaque notice and settles exactly one of two',async()=>{
  const f=await fixture();try{
    const r=await f.run();assert.equal(r.status,'accepted');
    assert.deepEqual(f.states,['accepted','pending']);assert.deepEqual(f.calls.map(c=>c[0]),['next','claim','check','check','settle']);
    assert.equal(f.calls.at(-1)[1].status,'accepted');
  }finally{await f.close();}
});
test('busy lease, no event, invalid session, wrong local control token remain passive',async()=>{
  const idle=await fixture('ok',{empty:true});try{
    const a=idle.run(),b=idle.run();assert.equal((await b).status,'busy-or-closed');assert.equal((await a).status,'idle');
    assert.deepEqual(idle.calls.map(x=>x[0]),['next']);
    assert.equal((await idle.run({grant:{...grant(),sessionId:'other'}})).status,'disabled-or-unverified');
  }finally{await idle.close();}
  const denied=await fixture('ok',{wrongToken:true});try{assert.equal((await denied.run()).status,'held');assert.deepEqual(denied.states,['pending','pending']);}finally{await denied.close();}
});
test('post-claim revoke before prompt settles denied, no launch',async()=>{
  const f=await fixture('ok',{revokeAt:1});try{assert.equal((await f.run()).status,'denied');assert.deepEqual(f.states,['denied','pending']);assert.deepEqual(f.calls.map(x=>x[0]),['next','claim','check','settle']);}finally{await f.close();}
});
test('permission request and unexpected tool notification terminate; no retry',async()=>{
  for(const mode of ['permission','tool']){
    const f=await fixture(mode);try{assert.equal((await f.run()).status,'uncertain');assert.deepEqual(f.states,['uncertain','pending']);assert.equal((await f.run()).status,'busy-or-closed');assert.equal(f.calls.filter(x=>x[0]==='claim').length,1);}finally{await f.close();}
  }
});
test('active revoke or timeout cancels; pending second never launched',async()=>{
  for(const [opts,turnMs] of [[{revokeAt:2},2000],[{},150]]){
    const f=await fixture('hang',opts);try{assert.equal((await f.run({turnMs})).status,'uncertain');assert.deepEqual(f.states,['uncertain','pending']);assert.equal((await f.run()).status,'busy-or-closed');}finally{await f.close();}
  }
});
test('lost settlement response leaves reservation and closes child',async()=>{
  const f=await fixture('ok',{settleFail:true});try{
    assert.equal((await f.run()).status,'receipt-uncertain');assert.deepEqual(f.states,['reserved','pending']);
    assert.equal((await f.run()).status,'busy-or-closed');assert.equal(f.calls.filter(x=>x[0]==='settle').length,1);
  }finally{await f.close();}
});

test('managed grant only wakes the exact conversation in the owned provider session',async()=>{
  const conv='conv-v1-'+'a'.repeat(32),other='conv-v1-'+'b'.repeat(32);
  const f=await fixture('managed',{provider:'codex',conversationId:conv});
  try{
    assert.equal((await f.run()).status,'invalid-projection');
    assert.equal((await f.run({grant:{...grant(),conversation:{conversationId:conv,provider:'antigravity'}}})).status,'disabled-or-unverified');
    assert.equal((await f.run({grant:{...grant(),conversation:{conversationId:other,provider:'codex'}}})).status,'invalid-projection');
    assert.deepEqual(f.states,['pending','pending']);
    assert.equal((await f.run({grant:{...grant(),conversation:{conversationId:conv,provider:'codex'}}})).status,'accepted');
    assert.deepEqual(f.states,['accepted','pending']);
  }finally{await f.close();}
});
