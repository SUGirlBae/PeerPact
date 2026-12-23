// Actual workerd/SQLite + Rust-WASM protocol adversarial tests. No network.
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import assert from 'node:assert/strict';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
const require=createRequire(process.env.PEERPACT_TEST_TOOLS?resolve(process.env.PEERPACT_TEST_TOOLS,'package.json'):import.meta.url);
const {Miniflare,convertV4MiniflareOptions}=await import(pathToFileURL(require.resolve('miniflare')).href);
const {blake3}=await import(pathToFileURL(require.resolve('@noble/hashes/blake3.js')).href);
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const keys=async(project)=>{const p=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']),pk=new Uint8Array(await crypto.subtle.exportKey('raw',p.publicKey)),key=hex(pk);
 return {nodeId:await nodeIdFor(key),nodeKey:key,project,fp:hex(blake3(pk).slice(0,4)),sign:async s=>hex(await crypto.subtle.sign('Ed25519',p.privateKey,new TextEncoder().encode(s)))};};
const A=await keys('p'),B=await keys('p'),C=await keys('other'),D=await keys('p');
const ext=await keys('p');
const roster=[A,B,C,D];
for(let i=0;i<46;i++)roster.push(await keys('synthetic-'+i));
const publicRows=roster.map(({nodeId,nodeKey,project})=>({nodeId,nodeKey,project}));
const token=hex(crypto.getRandomValues(new Uint8Array(32))),root=import.meta.dirname,base='https://worker.example.org';
const dir=await mkdtemp(resolve(os.tmpdir(),'native-relay-security-'));
const bindings={NATIVE_RELAY_TOKEN:token,NATIVE_RELAY_ROSTER:JSON.stringify(publicRows.slice(0,15))};
for(let i=1;i<=3;i++)bindings['NATIVE_RELAY_ROSTER_'+i]=JSON.stringify(publicRows.slice(i*15,(i+1)*15));
const opts={cf:false,telemetry:{enabled:false},resourcePersistencePath:dir,workers:[{name:'native-relay-sec',modulesRoot:root,modules:[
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
try{
  mf=new Miniflare(convertV4MiniflareOptions(opts));
  await check(await register(A),200,'A register');await check(await register(B),200,'B register');await check(await register(C),200,'C register');await check(await register(D),200,'D register');
  await check(await register(ext,A),403,'unadmitted key');await check(await register(A,A,'other'),403,'wrong project');await check(await register(A,A,'p',B.fp),403,'forged fingerprint');
  await check(await req(ext,'/health'),404,'unknown alias');await check(await req(A,'/v1/relay/drain',{credential:'bad'}),401,'wrong bearer');
  await check(await drain(A,C),403,'cross project alias');
  const first=await check(await submit(A,B,'1'),200,'submit');assert.equal(JSON.parse(first).delivery_seq,1);
  await check(await submit(A,B,'1'),409,'replay');
  for(let i=0;i<2;i++){const drained=JSON.parse(await check(await drain(B),200,'non-destructive drain'));assert.equal(drained.count,1);assert.equal(drained.frames[0].ciphertext,'aa');}
  await check(await ack(B,'2'),400,'future ack');await check(await ack(B,'1'),200,'ack');assert.equal(JSON.parse(await check(await drain(B),200,'empty drain')).count,0);
  // Fill mailbox with 64 frames, then verify refusal does not consume sender watermark.
  for(let w=2;w<=65;w++)await check(await submit(A,B,String(w)),200,'queue fill');
  await check(await submit(A,B,'66'),429,'queue full');await check(await ack(B,'65'),200,'free capacity');
  await check(await submit(A,B,'66'),200,'same watermark accepted after capacity freed');
  // Exact large wire values survive JS/SQLite, and monotonic sender mark
  // is shared across distinct node aliases within one project.
  const high='18446744073709551614';
  const out=await check(await submit(A,D,high),200,'large uint64');
  assert.ok(out.includes('"watermark":'+high));
  const replay=await check(await submit(A,B,'67'),409,'global sender watermark');
  assert.ok(replay.includes('"last_watermark":'+high));
  await mf.dispose();mf=new Miniflare(convertV4MiniflareOptions(opts));
  const persists=await check(await drain(D),200,'restart durable frame');assert.ok(persists.includes('"watermark":'+high));
  await check(await ack(D,'1'),200,'post restart ack');
  // One project cannot use another project's recipient.
  await check(await submit(C,B,'1','aa',C),403,'cross project recipient denied');
  const large='ab'.repeat(120*1024);
  for(let i=1;i<=4;i++)await check(await submit(D,A,String(i),large),200,'byte quota fill');
  const smaller='cd'.repeat(40*1024);
  await check(await submit(D,A,'5',smaller),429,'mailbox byte quota');
  await check(await ack(A,'1'),200,'byte capacity freed');
  await check(await submit(D,A,'5',smaller),200,'same watermark after byte capacity freed');
  console.log('PASS native workerd full-key/project/50-shard roster, bearer, forged identity, replay, ACK, queue/quota retry, exact u64, cross-alias sender watermark and durable restart; local calls',count);
}finally{if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});}
