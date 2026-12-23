// Actual workerd/SQLite + Rust-WASM protocol adversarial tests. No network.
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {mkdtemp,rm,readFile} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import os from 'node:os';
import assert from 'node:assert/strict';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
const require=createRequire(process.env.PEERPACT_TEST_TOOLS?resolve(process.env.PEERPACT_TEST_TOOLS,'package.json'):import.meta.url);
const {Miniflare,convertV4MiniflareOptions}=await import(pathToFileURL(require.resolve('miniflare')).href);
const {WebSocket}=require('ws');
const {blake3}=await import(pathToFileURL(require.resolve('@noble/hashes/blake3.js')).href);
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const keys=async(project)=>{const p=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']),pk=new Uint8Array(await crypto.subtle.exportKey('raw',p.publicKey)),key=hex(pk);
 return {nodeId:await nodeIdFor(key),nodeKey:key,project,fp:hex(blake3(pk).slice(0,4)),sign:async s=>hex(await crypto.subtle.sign('Ed25519',p.privateKey,new TextEncoder().encode(s)))};};
const A=await keys('p'),B=await keys('p'),C=await keys('other'),D=await keys('p');
const ext=await keys('p');
const roster=[A,B,C,D];
const publicRows=roster.map(({nodeId,nodeKey,project})=>({nodeId,nodeKey,project}));
const token=hex(crypto.getRandomValues(new Uint8Array(32))),root=import.meta.dirname,base='https://worker.example.org';
const dir=await mkdtemp(resolve(os.tmpdir(),'native-relay-security-'));
const bindings={NATIVE_RELAY_TOKEN:token,NATIVE_RELAY_ROSTER:JSON.stringify(publicRows),NATIVE_RELAY_ENABLE_WS:'1'};
execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',resolve(dir,'key.pem'),'-out',resolve(dir,'cert.pem')],{stdio:'ignore'});
const ca=await readFile(resolve(dir,'cert.pem'),'utf8'),privateKey=await readFile(resolve(dir,'key.pem'),'utf8');
const opts={https:true,httpsCert:ca,httpsKey:privateKey,cf:false,telemetry:{enabled:false},resourcePersistencePath:dir,workers:[{name:'native-relay-sec',modulesRoot:root,modules:[
  {type:'ESModule',path:resolve(root,'worker.mjs')},{type:'ESModule',path:resolve(root,'closed-beta-policy.mjs')},{type:'ESModule',path:resolve(root,'grant-lifecycle.mjs')},{type:'ESModule',path:resolve(root,'generated/peerpact_relay_core.js')},{type:'CompiledWasm',path:resolve(root,'generated/peerpact_relay_core_bg.wasm')}
],compatibilityDate:'2026-12-01',durableObjects:{PROJECTS:{className:'ProjectRelay',useSQLite:true}},bindings,outboundService:async()=>assert.fail('unexpected outbound')} ]};
let mf;
let count=0;
const req=(alias,path,{method='GET',headers={},body,credential=token}={})=>{
  count++;assert.ok(count<110,'bounded test calls');
  return mf.dispatchFetch(base+'/n/'+alias.nodeId+path,{method,headers:{authorization:'Bearer '+credential,...headers},body});
};
async function check(r,status,label){const raw=await r.text();assert.equal(r.status,status,label+': '+raw.slice(0,250));return raw;}
async function register(k,alias=k,project=k.project,peer=k.fp){
  const ts=Date.now(),sig=await k.sign('peerpact-relay-register-v1:'+project+':'+peer+':'+ts);
  return req(alias,'/v1/relay/register',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({project_id:project,peer,pubkey_hex:k.nodeKey,ts_ms:ts,sig_hex:sig})});
}
async function submit(from,to,wm,ciphertext='aa',alias=to){
  const ts=Date.now(),hash=hex(blake3(Uint8Array.from(ciphertext.match(/../g),x=>parseInt(x,16))));
  const sig=await from.sign('peerpact-relay-submit-v1:'+from.project+':'+from.fp+':'+to.fp+':'+wm+':'+hash);
  const body=JSON.stringify({project_id:from.project,from:from.fp,to:to.fp,watermark:'__wm__',ciphertext,pubkey_hex:from.nodeKey,ts_ms:ts,sig_hex:sig}).replace('"__wm__"',wm);
  return req(alias,'/v1/relay/submit',{method:'POST',headers:{'content-type':'application/json'},body});
}
async function signed(k,action,w){
  const t=Date.now(),sig=await k.sign('peerpact-relay-'+action+'-v1:'+k.project+':'+k.fp+':'+t+(w===undefined?'':':'+w));
  return {'x-peerpact-pubkey':k.nodeKey,'x-peerpact-ts':String(t),'x-peerpact-sig':sig};
}
async function drain(k,alias=k){return req(alias,'/v1/relay/drain?project_id='+k.project+'&peer='+k.fp,{headers:await signed(k,'drain')});}
async function ack(k,w){
 const body=JSON.stringify({project_id:k.project,peer:k.fp,watermark:'__wm__'}).replace('"__wm__"',w);
 return req(k,'/v1/relay/ack',{method:'POST',headers:{'content-type':'application/json',...await signed(k,'ack',w)},body});
}

const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function socketProof(k,t=Date.now()){
 const sig=await k.sign('peerpact-relay-ws-v1:'+k.project+':'+k.fp+':'+t);
 return new URLSearchParams({project_id:k.project,peer:k.fp,pubkey:k.nodeKey,ts:String(t),sig});
}
const open=(alias,params,credential=token)=>req(alias,'/v1/relay/ws?'+params,{headers:{upgrade:'websocket'},credential});
// A close control frame transitions the actual client to CLOSING. workerd
// can defer TCP close-handshake completion; do not count a still-OPEN socket
// as revoked. Terminate the test client only after the server close arrives.
const closed=async(ws,label)=>{for(let i=0;i<40;i++){if(ws.readyState>=2){if(ws.readyState===2)ws.terminate();return;}await delay(100);}throw Error('server did not initiate close: '+label);};
const next=async ws=>{for(let i=0;i<40;i++){if(ws.queue.length)return ws.queue.shift();await delay(100);}throw Error('missing push');};
let sockets=[];
async function accept(alias,params){
 const endpoint=new URL(await mf.ready);endpoint.protocol='wss:';endpoint.pathname='/n/'+alias.nodeId+'/v1/relay/ws';endpoint.search=String(params);
 const ws=new WebSocket(endpoint,{ca,headers:{authorization:'Bearer '+token}});ws.queue=[];ws.on('message',v=>ws.queue.push(v.toString()));sockets.push(ws);
 await new Promise((resolve,reject)=>{ws.once('open',resolve);ws.once('error',reject);});
 return ws;
}
try{
 mf=new Miniflare(convertV4MiniflareOptions(opts));
 await check(await register(A),200,'A register');await check(await register(B),200,'B register');
 const params=await socketProof(B);
 await check(await open(B,params,'bad'),401,'invalid bearer');
 await check(await open(A,params),403,'wrong alias');
 await check(await open(C,params),403,'wrong project');
 await check(await open(B,await socketProof(B,Date.now()-301000)),403,'expired signature');
 const tampered=new URLSearchParams(params);tampered.set('sig','0'.repeat(128));
 await check(await open(B,tampered),403,'forged signature');
 const duplicated=new URLSearchParams(params);duplicated.append('peer',B.fp);
 await check(await open(B,duplicated),403,'duplicate field');
 await check(await open(D,await socketProof(D)),403,'unregistered peer');
 const first=await accept(B,params);
 const got=next(first);
 await check(await submit(A,B,'1'),200,'WS committed frame');
 assert.equal(JSON.parse(await got).delivery_seq,1);
 // A replay cannot replace the live socket.
 await check(await open(B,params),409,'signed socket replay denied');
 // A newer valid handshake supersedes and closes the old socket, replays
 // the unacked frame from SQLite, and rejects future ACKs.
 await delay(3);
 const superseded=closed(first,'supersession'),newParams=await socketProof(B);
 const second=await accept(B,newParams);await superseded;
 const replayed=JSON.parse(await next(second));assert.equal(replayed.delivery_seq,1);
 second.send('{"ack_watermark":1}');
 await delay(100);
 let drained=JSON.parse(await check(await drain(B),200,'WS ACK durable'));
 assert.equal(drained.count,0);
 const invalid=closed(second,'future ACK');second.send('{"ack_watermark":18446744073709551615}');await invalid;
 await delay(3);const third=await accept(B,await socketProof(B));
 const invalid2=closed(third,'unknown ACK field');third.send('{"ack_watermark":0,"extra":true}');await invalid2;
 await delay(3);const fourth=await accept(B,await socketProof(B));
 // An operator's membership update is applied by the runtime configuration,
 // not by any anonymous API. Miniflare reload can close existing sockets;
 // either way the removed key may not reconnect or receive new ciphertext.
 const revoked=closed(fourth,'roster update');
 bindings.NATIVE_RELAY_ROSTER=JSON.stringify(publicRows.filter(r=>r.nodeId!==B.nodeId));
 await mf.setOptions(convertV4MiniflareOptions(opts));
 await revoked;
 await check(await open(B,await socketProof(B)),404,'revoked identity denied');
 await check(await submit(A,B,'2','aa',A),403,'revoked recipient denied via admitted alias');
 console.log('PASS actual hibernatable WS full-key scope, bearer, stale/forged/duplicate proofs, replay/supersession, exact ACK bound, strict ACK JSON, durable ACK and operator roster revocation; requests',count);
}finally{for(const s of sockets)try{s.close();}catch{}if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});}
