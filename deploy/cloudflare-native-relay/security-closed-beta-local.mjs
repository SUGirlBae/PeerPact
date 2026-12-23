// Actual local workerd closed-beta authorization + durable request quota.
// All keys and data are synthetic; no network, no account or model calls.
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {mkdtemp,rm,readFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import os from 'node:os';
import assert from 'node:assert/strict';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
import {quotaNext,NODE_MINUTE,NODE_DAY} from './closed-beta-policy.mjs';
const require=createRequire(process.env.PEERPACT_TEST_TOOLS?resolve(process.env.PEERPACT_TEST_TOOLS,'package.json'):import.meta.url);
const {Miniflare,convertV4MiniflareOptions}=await import(pathToFileURL(require.resolve('miniflare')).href);
const {WebSocket}=require('ws');
const {blake3}=await import(pathToFileURL(require.resolve('@noble/hashes/blake3.js')).href);
const hex=b=>Buffer.from(b).toString('hex'),rnd=n=>hex(crypto.getRandomValues(new Uint8Array(n)));
const digest=async token=>hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+token)));
async function keys(project,expiry=Date.now()+3600000){
 const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']),pk=new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey)),nodeKey=hex(pk),credential=rnd(32);
 return {nodeId:await nodeIdFor(nodeKey),nodeKey,project,fp:hex(blake3(pk).slice(0,4)),credential,credentialHash:await digest(credential),grantId:rnd(16),expiresAtMs:expiry,sign:async s=>hex(await crypto.subtle.sign('Ed25519',pair.privateKey,new TextEncoder().encode(s)))};
}
const A=await keys('p'),B=await keys('p'),C=await keys('other'),D=await keys('p'),X=await keys('p',Date.now()-1000),unknown=await keys('p');
const publicRow=({nodeId,nodeKey,project,credentialHash,grantId,expiresAtMs})=>({nodeId,nodeKey,project,credentialHash,grantId,expiresAtMs});
const rows=[A,B,C,D,X],root=import.meta.dirname,base='https://worker.example.org';
const dir=await mkdtemp(resolve(os.tmpdir(),'closed-beta-local-'));
const bindings={NATIVE_RELAY_CLOSED_BETA:'1',NATIVE_RELAY_ENABLE_WS:'1',NATIVE_RELAY_ROSTER:JSON.stringify(rows.map(publicRow))};
execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',resolve(dir,'key.pem'),'-out',resolve(dir,'cert.pem')],{stdio:'ignore'});
const ca=await readFile(resolve(dir,'cert.pem'),'utf8'),privateKey=await readFile(resolve(dir,'key.pem'),'utf8');
const opts={https:true,httpsCert:ca,httpsKey:privateKey,cf:false,telemetry:{enabled:false},resourcePersistencePath:dir,workers:[{name:'closed-beta',modulesRoot:root,modules:[
 {type:'ESModule',path:resolve(root,'worker.mjs')},{type:'ESModule',path:resolve(root,'closed-beta-policy.mjs')},{type:'ESModule',path:resolve(root,'grant-lifecycle.mjs')},{type:'ESModule',path:resolve(root,'generated/peerpact_relay_core.js')},{type:'CompiledWasm',path:resolve(root,'generated/peerpact_relay_core_bg.wasm')}
],compatibilityDate:'2026-12-01',durableObjects:{PROJECTS:{className:'ProjectRelay',useSQLite:true}},bindings,outboundService:async()=>assert.fail('unexpected outbound')}]};
let mf,count=0;const sockets=[];
const req=(alias,path,{method='GET',headers={},body,credential=alias.credential}={})=>{
 assert.ok(++count<100);
 return mf.dispatchFetch(base+'/n/'+alias.nodeId+path,{method,headers:{authorization:'Bearer '+credential,...headers},body});
};
const check=async(r,status,label)=>{const raw=await r.text();assert.equal(r.status,status,label+': '+raw.slice(0,200));return raw;};
async function register(k,alias=k,credential=alias.credential){
 const ts=Date.now(),sig=await k.sign('peerpact-relay-register-v1:'+k.project+':'+k.fp+':'+ts);
 return req(alias,'/v1/relay/register',{credential,method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({project_id:k.project,peer:k.fp,pubkey_hex:k.nodeKey,ts_ms:ts,sig_hex:sig})});
}
async function submit(from,to,wm,alias=from,credential=alias.credential){
 const ts=Date.now(),ciphertext='aa',hash=hex(blake3(Buffer.from(ciphertext,'hex')));
 const sig=await from.sign('peerpact-relay-submit-v1:'+from.project+':'+from.fp+':'+to.fp+':'+wm+':'+hash);
 return req(alias,'/v1/relay/submit',{credential,method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({project_id:from.project,from:from.fp,to:to.fp,watermark:wm,ciphertext,pubkey_hex:from.nodeKey,ts_ms:ts,sig_hex:sig})});
}
async function drain(k,alias=k,credential=alias.credential){
 const t=Date.now(),sig=await k.sign('peerpact-relay-drain-v1:'+k.project+':'+k.fp+':'+t);
 return req(alias,'/v1/relay/drain?project_id='+k.project+'&peer='+k.fp,{credential,headers:{'x-peerpact-pubkey':k.nodeKey,'x-peerpact-ts':String(t),'x-peerpact-sig':sig}});
}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function socketProof(k){
 const t=Date.now(),sig=await k.sign('peerpact-relay-ws-v1:'+k.project+':'+k.fp+':'+t);
 return new URLSearchParams({project_id:k.project,peer:k.fp,pubkey:k.nodeKey,ts:String(t),sig});
}
async function open(k,params){
 const endpoint=new URL(await mf.ready);endpoint.protocol='wss:';endpoint.pathname='/n/'+k.nodeId+'/v1/relay/ws';endpoint.search=String(params);
 const ws=new WebSocket(endpoint,{ca,headers:{authorization:'Bearer '+k.credential}});ws.queue=[];ws.on('message',v=>ws.queue.push(v.toString()));sockets.push(ws);
 await new Promise((ok,bad)=>{ws.once('open',ok);ws.once('error',bad);});return ws;
}
const next=async ws=>{for(let i=0;i<40;i++){if(ws.queue.length)return ws.queue.shift();await delay(100);}throw Error('missing push');};
const closed=async ws=>{for(let i=0;i<40;i++){if(ws.readyState>=2){if(ws.readyState===2)ws.terminate();return;}await delay(100);}throw Error('revoked old socket remains open');};
try{
 // Exact minute/day quota planner, corruption and rollback refusal,
 // no real waiting or daily flood.
 const now=86400000+60000,old={minute:Math.floor(now/60000),minute_calls:NODE_MINUTE-1,day:1,day_calls:NODE_DAY-1};
 const full=quotaNext(old,now,NODE_MINUTE,NODE_DAY);assert.equal(full.minute_calls,NODE_MINUTE);assert.equal(full.day_calls,NODE_DAY);
 assert.equal(quotaNext(full,now,NODE_MINUTE,NODE_DAY),null);
 assert.equal(quotaNext(full,now+60000,NODE_MINUTE,NODE_DAY),null,'day cap survives minute reset');
 assert.equal(quotaNext(full,now-60000,NODE_MINUTE,NODE_DAY),null,'clock rollback denied');
 assert.deepEqual(quotaNext(full,2*86400000,NODE_MINUTE,NODE_DAY),{minute:2880,minute_calls:1,day:2,day_calls:1});
 assert.equal(quotaNext({...old,day_calls:-1},now,NODE_MINUTE,NODE_DAY),null);
 mf=new Miniflare(convertV4MiniflareOptions(opts));
 await check(await req(A,'/health',{credential:''}),401,'no anonymous health');
 await check(await req(unknown,'/health'),401,'unknown alias uniform refusal');
 await check(await req(B,'/health',{credential:A.credential}),401,'different node token refused');
 await check(await req(A,'/health'),200,'own grant health');
 await check(await register(X),401,'expired grant');
 await check(await register(A),200,'A');await check(await register(B),200,'B');await check(await register(C),200,'C');
 await check(await register(B,A),403,'signed B proof using A credential refused');
 await check(await submit(B,A,1,A),403,'B signed submit under A grant refused');
 await check(await drain(B,A),403,'B signed drain under A grant refused');
 await check(await submit(A,C,1),403,'cross project recipient');
 const ws=await open(B,await socketProof(B));
 await check(await submit(A,B,1),200,'A own alias submit to B');assert.equal(JSON.parse(await next(ws)).delivery_seq,1);
 ws.send('{"ack_watermark":1}');await delay(100);
 assert.equal(JSON.parse(await check(await drain(B),200,'B own drain after socket ACK')).count,0);
 // Distinct grant rotation changes capability generation. Existing socket
 // closes via configuration update; old credential no longer authenticates.
 const oldCredential=B.credential;B.credential=rnd(32);B.credentialHash=await digest(B.credential);B.grantId=rnd(16);
 const closing=closed(ws);bindings.NATIVE_RELAY_ROSTER=JSON.stringify(rows.map(publicRow));
 await mf.setOptions(convertV4MiniflareOptions(opts));await closing;
 await check(await req(B,'/health',{credential:oldCredential}),401,'rotated old bearer refused');
 await check(await req(B,'/health'),200,'new grant accepted');
 const replacement=await open(B,await socketProof(B));
 const revoke=closed(replacement);bindings.NATIVE_RELAY_ROSTER=JSON.stringify(rows.filter(v=>v!==B).map(publicRow));
 await mf.setOptions(convertV4MiniflareOptions(opts));await revoke;
 await check(await req(B,'/health'),401,'revoked own grant refused');
 await check(await submit(A,B,2),403,'revoked recipient refused');
 // One node's durable minute cap is independent of other admitted nodes.
 let hit=false,when=0;
 for(let i=0;i<35;i++){
   const r=await req(D,'/health');if(r.status===429){hit=true;when=Math.floor(Date.now()/60000);break;}assert.equal(r.status,200);
 }
 assert.equal(hit,true,'node minute cap');
 await check(await req(C,'/health'),200,'other project unaffected');
 await mf.dispose();mf=new Miniflare(convertV4MiniflareOptions(opts));
 if(Math.floor(Date.now()/60000)===when)await check(await req(D,'/health'),429,'durable rate cap across restart');
 else throw Error('test crossed minute boundary; no durable cap assertion possible');
 console.log('PASS closed beta explicit scoped credentials, expiry, alias/signature mismatch, project isolation, WS delivery/ACK, credential rotation and socket revocation, durable quota cap and day/window rollback planner; requests',count);
}finally{for(const ws of sockets)try{ws.terminate();}catch{}if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});}
