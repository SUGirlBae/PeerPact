import test from 'node:test';
import assert from 'node:assert/strict';
import {nodeIdFor,grantBytes,updateBytes,initialRouteState,transitionRoute,resolveInternalRoute,parseRelayPath} from './policy.mjs';
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const keys=async()=>{const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
  return {key:hex(await crypto.subtle.exportKey('raw',pair.publicKey)),sign:async data=>hex(await crypto.subtle.sign('Ed25519',pair.privateKey,data))};};
const operator=await keys(), node=await keys(), second=await keys();
const now=Date.now(), audience='operator-lab',project='example';
const identity=async k=>({audience,nodeId:await nodeIdFor(k.key),nodeKey:k.key,project});
const make=async(k=node,{seq=1,epoch=1,origin='https://relay-one.example.org',nonce=String(seq).padStart(32,'0'),time=now}={})=>{
  const common={schema:1,...await identity(k),origin,epoch,sequence:seq,nonce};
  const grant={...common,notBeforeMs:time-1000,expiresAtMs:time+900000,signature:''};
  const update={...common,issuedAtMs:time,expiresAtMs:time+600000,signature:''};
  grant.signature=await operator.sign(grantBytes(grant));update.signature=await k.sign(updateBytes(update));
  return {grant,update};
};
const transition=(state,pair,time=now)=>transitionRoute({state,...pair,operatorKey:operator.key,now:time});
test('stable full-key-derived paths and independent node route rotations',async()=>{
  const a=initialRouteState(await identity(node)), b=initialRouteState(await identity(second));
  assert.notEqual(a.nodeId,b.nodeId);assert.equal(a.nodeId.length,64);
  assert.deepEqual(parseRelayPath('/n/'+a.nodeId+'/v1/relay/ws'),{nodeId:a.nodeId,relayPath:'/v1/relay/ws'});
  const x=await transition(a,await make());assert.equal(x.status,'accepted');
  const y=await transition(b,await make(second,{origin:'https://relay-two.example.org'}));assert.equal(y.status,'accepted');
  const later=now+31000;
  const rotation=await transition(x.state,await make(node,{seq:2,origin:'https://relay-three.example.org',time:later}),later);
  assert.equal(rotation.status,'accepted');assert.equal(rotation.state.nodeId,a.nodeId);
  assert.equal(resolveInternalRoute(rotation.state,{nodeId:a.nodeId,now:later}),'https://relay-three.example.org');
  assert.equal(resolveInternalRoute(y.state,{nodeId:b.nodeId,now:later}),'https://relay-two.example.org');
});
test('reject forged admission, altered origin, wrong identity and scope',async()=>{
  const state=initialRouteState(await identity(node)), p=await make();
  assert.equal((await transition(state,{...p,grant:{...p.grant,signature:p.update.signature}})).status,'signature');
  const forged={...p,update:{...p.update,origin:'https://arbitrary.example.org'}};
  forged.update.signature=await node.sign(updateBytes(forged.update));
  assert.equal((await transition(state,forged)).status,'scope');
  assert.equal((await transition(state,await make(second))).status,'scope');
  assert.equal((await transition({...state,project:'unrelated'},p)).status,'scope');
  assert.equal((await transition({...state,audience:'other'},p)).status,'scope');
});
test('monotonic replay, epoch, grant sequence and rate constraints',async()=>{
  const p=await make(), s=(await transition(initialRouteState(await identity(node)),p)).state;
  assert.equal((await transition(s,p)).status,'replay');
  assert.equal((await transition(s,await make(node,{seq:2}))).status,'rate');
  const later=now+31000;
  const next=await make(node,{seq:2,epoch:2,time:later});
  const x=await transition(s,next,later);assert.equal(x.status,'accepted');
  const older=await make(node,{seq:3,epoch:1,time:later+31000});
  assert.equal((await transition(x.state,older,later+31000)).status,'replay');
  const altered={...p.update,sequence:3,issuedAtMs:later,expiresAtMs:later+10000};
  altered.signature=await node.sign(updateBytes(altered));
  assert.equal((await transition(x.state,{grant:p.grant,update:altered},later+31000)).status,'scope');
});
test('expired, revoked, unsafe origin and malformed paths fail closed',async()=>{
  const state=initialRouteState(await identity(node)), p=await make();
  const s=(await transition(state,p)).state;
  assert.equal(resolveInternalRoute(s,{nodeId:s.nodeId,now:now+600001}),null);
  assert.equal(resolveInternalRoute({...s,revoked:true},{nodeId:s.nodeId,now}),null);
  assert.equal((await transition({...s,revoked:true},p)).status,'disabled');
  assert.equal((await transition(state,p,now+900001)).status,'expired');
  for(const origin of ['http://relay.example.org','https://127.0.0.1','https://127.0.0.1.nip.io/path','https://relay.local','https://relay.example.org:8443','https://relay.example.org/','https://user@relay.example.org'])
    assert.equal((await transition(state,await make(node,{origin}))).status,'invalid');
  for(const path of ['/n/123/v1/relay/ws','/n/'+state.nodeId+'/admin','/n/'+state.nodeId+'/v1/relay/ws/','/n/'+state.nodeId+'/../health'])
    assert.equal(parseRelayPath(path),null);
});
