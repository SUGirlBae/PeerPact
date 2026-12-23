import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {nodeIdFor,grantBytes,updateBytes} from './policy.mjs';
import {RouteRegistry,rendezvous} from './worker.mjs';
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const keys=async()=>{const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);return {
  key:hex(await crypto.subtle.exportKey('raw',pair.publicKey)),
  sign:async data=>hex(await crypto.subtle.sign('Ed25519',pair.privateKey,data))};};
const operator=await keys(), a=await keys(), b=await keys(), stranger=await keys();
const audience='mock-operator',project='mock-project';
const row=async(k,origins)=>({nodeId:await nodeIdFor(k.key),nodeKey:k.key,project,origins});
const A=await row(a,['https://relay-a.example.org','https://relay-a-next.example.org']);
const B=await row(b,['https://relay-b.example.org']);
const controlToken='mock-only-not-a-real-control-token';
const fixture=()=>{
  const dbs=new Map(), objects=new Map(), env={ROUTE_AUDIENCE:audience,ROUTE_OPERATOR_KEY:operator.key,ROUTE_CONTROL_TOKEN:controlToken,ROUTE_ROSTER:JSON.stringify([A,B])};
  env.ROUTES={idFromName:id=>id,get:id=>{
    if(!dbs.has(id)){
      const db=new DatabaseSync(':memory:');const storage={sql:{exec:(q,...params)=>q.startsWith('SELECT')?db.prepare(q).all(...params):(db.prepare(q).run(...params),[])},
        transactionSync:fn=>{db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result;}catch(err){db.exec('ROLLBACK');throw err;}}};
      dbs.set(id,storage);
    }
    if(!objects.has(id))objects.set(id,new RouteRegistry({storage:dbs.get(id)},env));
    return {fetch:request=>objects.get(id).fetch(request)};
  }};
  return {env,dbs,objects};
};
const mockOrigin='https://worker.example.org';
const request=(path,init)=>new Request(mockOrigin+path,init);
const control=(id,body,op='route',auth=controlToken)=>request('/control/v1/node/'+id+'/'+op,{method:'POST',headers:{authorization:'Bearer '+auth,'content-type':'application/json'},body:body===undefined?undefined:JSON.stringify(body)});
const path=(r,suffix)=>'/n/'+r.nodeId+suffix;
const signed=async(k,r,{sequence=1,origin=r.origins[0],now=Date.now(),epoch=1}={})=>{
  const common={schema:1,audience,nodeId:r.nodeId,nodeKey:r.nodeKey,project:r.project,origin,epoch,sequence,nonce:String(sequence).padStart(32,'0')};
  const grant={...common,notBeforeMs:now-1000,expiresAtMs:now+900000,signature:''};
  const update={...common,issuedAtMs:now,expiresAtMs:now+600000,signature:''};
  grant.signature=await operator.sign(grantBytes(grant));update.signature=await k.sign(updateBytes(update));return {grant,update};
};
const noFetch=()=>assert.fail('unexpected upstream');
const routeFetch=async(url,opts)=>new Response(JSON.stringify({origin:new URL(url).origin,path:new URL(url).pathname,method:opts.method,body:opts.body===undefined?null:await new Response(opts.body).text()}),{headers:{'content-type':'application/json'}});
test('two independent aliases, signed registry updates and actual SQLite state across object restart',async()=>{
  const f=fixture();
  assert.equal((await rendezvous(control(A.nodeId,await signed(a,A)),f.env,noFetch)).status,200);
  assert.equal((await rendezvous(control(B.nodeId,await signed(b,B)),f.env,noFetch)).status,200);
  for(const r of [A,B]){
    const response=await rendezvous(request(path(r,'/health')),f.env,routeFetch);
    assert.equal((await response.json()).origin,r.origins[0]);
  }
  f.objects.clear(); // durable SQLite stays, object memory disappears
  assert.equal((await (await rendezvous(request(path(A,'/health')),f.env,routeFetch)).json()).origin,A.origins[0]);
  // Elapse rotation interval in controlled SQLite lab fixture only.
  const state=JSON.parse([...f.dbs.get(A.nodeId).sql.exec('SELECT state FROM route WHERE slot = 1')][0].state);
  state.updatedAtMs-=31000;
  f.dbs.get(A.nodeId).sql.exec('UPDATE route SET state=? WHERE slot=1',JSON.stringify(state));
  assert.equal((await rendezvous(control(A.nodeId,await signed(a,A,{sequence:2,origin:A.origins[1]})),f.env,noFetch)).status,200);
  assert.equal((await (await rendezvous(request(path(A,'/health')),f.env,routeFetch)).json()).origin,A.origins[1]);
  assert.equal((await (await rendezvous(request(path(B,'/health')),f.env,routeFetch)).json()).origin,B.origins[0]);
});
test('unknown paths/identities and unauthorized control never create DO or hit upstream',async()=>{
  const f=fixture();
  assert.equal((await rendezvous(control(A.nodeId,await signed(a,A), 'route','wrong'),f.env,noFetch)).status,403);
  assert.equal((await rendezvous(request('/n/'+await nodeIdFor(stranger.key)+'/health'),f.env,noFetch)).status,404);
  assert.equal((await rendezvous(request(path(A,'/admin')),f.env,noFetch)).status,404);assert.equal(f.dbs.size,0);
});
test('exact operator approved origins, roster/project and signature enforced',async()=>{
  const f=fixture();
  assert.equal((await rendezvous(control(A.nodeId,await signed(a,A,{origin:'https://unapproved.example.org'})),f.env,noFetch)).status,403);
  const pair=await signed(a,A);pair.update.signature='0'.repeat(128);
  assert.equal((await rendezvous(control(A.nodeId,pair),f.env,noFetch)).status,409);
  assert.equal((await rendezvous(control(A.nodeId,await signed(a,A)),f.env,noFetch)).status,200);
  const post=(project_id,key)=>request(path(A,'/v1/relay/register'),{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({project_id,pubkey_hex:key,peer:'abc',sig_hex:'mock-sig'})});
  assert.equal((await rendezvous(post('other-project',a.key),f.env,noFetch)).status,403);
  assert.equal((await rendezvous(post(project,stranger.key),f.env,noFetch)).status,403);
  const body=JSON.stringify({project_id:project,pubkey_hex:b.key,peer:'abc',sig_hex:'mock-sig'});
  const response=await rendezvous(post(project,b.key),f.env,async(url,opts)=>{
    assert.equal(url,A.origins[0]+'/v1/relay/register');assert.equal(await new Response(opts.body).text(),body);
    return new Response('upstream refused unsigned proof',{status:403});
  });
  assert.equal(response.status,403);
  const drain=await rendezvous(request(path(A,'/v1/relay/drain')+'?project_id='+project+'&peer=abc',{headers:{'x-peerpact-pubkey':b.key}}),f.env,routeFetch);
  assert.equal(drain.status,200);
  assert.equal((await rendezvous(request(path(A,'/v1/relay/drain')+'?project_id='+project+'&project_id=other',{headers:{'x-peerpact-pubkey':b.key}}),f.env,noFetch)).status,403);
  assert.equal((await rendezvous(request(path(A,'/v1/relay/ws'),{headers:{upgrade:'websocket'}}),f.env,noFetch)).status,503);
});
test('simultaneous admission CAS accepts exactly one, replay and tombstone revoke survive restart',async()=>{
  const f=fixture(), p=await signed(a,A), q=await signed(a,A,{origin:A.origins[1]});
  const outcomes=await Promise.all([rendezvous(control(A.nodeId,p),f.env,noFetch),rendezvous(control(A.nodeId,q),f.env,noFetch)]);
  assert.deepEqual(outcomes.map(x=>x.status).sort(),[200,409]);
  assert.equal((await rendezvous(control(A.nodeId,p),f.env,noFetch)).status,409);
  assert.equal((await rendezvous(control(A.nodeId,undefined,'revoke'),f.env,noFetch)).status,200);
  f.objects.clear();
  assert.equal((await rendezvous(request(path(A,'/health')),f.env,noFetch)).status,503);
  assert.equal((await rendezvous(control(A.nodeId,await signed(a,A,{sequence:2})),f.env,noFetch)).status,409);
});
test('expired or newly disallowed origin cannot resolve',async()=>{
  const f=fixture();await rendezvous(control(A.nodeId,await signed(a,A)),f.env,noFetch);
  f.env.ROUTE_ROSTER=JSON.stringify([{...A,origins:[A.origins[1]]},B]);
  assert.equal((await rendezvous(request(path(A,'/health')),f.env,noFetch)).status,503);
  const state=JSON.parse([...f.dbs.get(A.nodeId).sql.exec('SELECT state FROM route WHERE slot = 1')][0].state);
  state.expiresAtMs=Date.now()-1;f.dbs.get(A.nodeId).sql.exec('UPDATE route SET state=? WHERE slot=1',JSON.stringify(state));
  f.env.ROUTE_ROSTER=JSON.stringify([A,B]);
  assert.equal((await rendezvous(request(path(A,'/health')),f.env,noFetch)).status,503);
});
test('50 synthetic enrolled nodes with bounded configuration shards; unknown node still not instantiated',async()=>{
  const f=fixture(), rows=[A,B];
  for(let i=0;i<48;i++){const k=await keys();rows.push(await row(k,['https://relay-'+i+'.example.org']));}
  f.env.ROUTE_ROSTER=JSON.stringify(rows.slice(0,15));
  for(let i=1;i<=3;i++)f.env['ROUTE_ROSTER_'+i]=JSON.stringify(rows.slice(i*15,(i+1)*15));
  assert.equal((await rendezvous(control(A.nodeId,await signed(a,A)),f.env,noFetch)).status,200);
  assert.equal((await rendezvous(request(path(rows[49],'/health')),f.env,noFetch)).status,503);
  assert.equal(f.dbs.size,2);
  assert.equal((await rendezvous(request('/n/'+await nodeIdFor(stranger.key)+'/health'),f.env,noFetch)).status,404);
  assert.equal(f.dbs.size,2);
});
