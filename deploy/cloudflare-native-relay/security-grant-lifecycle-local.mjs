// Actual local workerd SQLite lifecycle tests. All files/keys synthetic.
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {mkdtemp,rm,readFile,readdir,stat} from 'node:fs/promises';
import {execFileSync} from 'node:child_process';
import os from 'node:os';
import assert from 'node:assert/strict';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
const require=createRequire(process.env.PEERPACT_TEST_TOOLS?resolve(process.env.PEERPACT_TEST_TOOLS,'package.json'):import.meta.url);
const {Miniflare,convertV4MiniflareOptions}=await import(pathToFileURL(require.resolve('miniflare')).href);
const {WebSocket}=require('ws');
const {blake3}=await import(pathToFileURL(require.resolve('@noble/hashes/blake3.js')).href);
const hex=b=>Buffer.from(b).toString('hex'),rnd=n=>hex(crypto.getRandomValues(new Uint8Array(n))),audience=rnd(32);
const digest=async token=>hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+token)));
async function keys(project,expires=Date.now()+3600000,until=Date.now()+2*86400000){
 const pair=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']),pk=new Uint8Array(await crypto.subtle.exportKey('raw',pair.publicKey)),nodeKey=hex(pk),credential=rnd(32);
 return {nodeId:await nodeIdFor(nodeKey),nodeKey,project,fp:hex(blake3(pk).slice(0,4)),credential,credentialHash:await digest(credential),grantId:rnd(16),expiresAtMs:expires,membershipEpoch:1,renewableUntilMs:until,revoked:false,sign:async s=>hex(await crypto.subtle.sign('Ed25519',pair.privateKey,new TextEncoder().encode(s)))};
}
const A=await keys('p'),B=await keys('p'),C=await keys('other',Date.now()-1000),D=await keys('other',Date.now()-2000,Date.now()-1000);
const E=await keys('p',Date.now()+15000);
const row=({nodeId,nodeKey,project,credentialHash,grantId,expiresAtMs,membershipEpoch,renewableUntilMs,revoked})=>({nodeId,nodeKey,project,credentialHash,grantId,expiresAtMs,membershipEpoch,renewableUntilMs,revoked});
const members=[A,B,C,D,E],root=import.meta.dirname,base='https://worker.example.org',dir=await mkdtemp(resolve(os.tmpdir(),'native-relay-lifecycle-'));
const extendedLease=process.env.PEERPACT_TEST_EXTENDED_LEASE==='1';
const bindings={NATIVE_RELAY_CLOSED_BETA:'1',NATIVE_RELAY_ENABLE_WS:'1',NATIVE_RELAY_LIFECYCLE:'1',...(extendedLease?{NATIVE_RELAY_WS_LEASE_MS:'3600000'}:{}),NATIVE_RELAY_LIFECYCLE_AUDIENCE:audience,NATIVE_RELAY_ROSTER:JSON.stringify(members.map(row))};
execFileSync('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-days','1','-subj','/CN=localhost','-addext','subjectAltName=DNS:localhost,IP:127.0.0.1','-keyout',resolve(dir,'key.pem'),'-out',resolve(dir,'cert.pem')],{stdio:'ignore'});
const ca=await readFile(resolve(dir,'cert.pem'),'utf8'),privateKey=await readFile(resolve(dir,'key.pem'),'utf8');
const opts={https:true,httpsCert:ca,httpsKey:privateKey,cf:false,telemetry:{enabled:false},resourcePersistencePath:dir,workers:[{name:'lifecycle-test',modulesRoot:root,modules:[
 {type:'ESModule',path:resolve(root,'worker.mjs')},{type:'ESModule',path:resolve(root,'closed-beta-policy.mjs')},{type:'ESModule',path:resolve(root,'grant-lifecycle.mjs')},{type:'ESModule',path:resolve(root,'generated/peerpact_relay_core.js')},{type:'CompiledWasm',path:resolve(root,'generated/peerpact_relay_core_bg.wasm')}
],compatibilityDate:'2026-12-01',durableObjects:{PROJECTS:{className:'ProjectRelay',useSQLite:true}},bindings,outboundService:async()=>assert.fail('unexpected outbound')}]};
let mf,count=0;const sockets=[];
const req=(alias,path,{method='GET',body,credential=alias.credential,headers={}}={})=>{
 assert.ok(++count<100);
 return mf.dispatchFetch(base+'/n/'+alias.nodeId+path,{method,headers:{authorization:'Bearer '+credential,...(body?{'content-type':'application/json'}:{}),...headers},body:body?JSON.stringify(body):undefined});
};
const check=async(r,status,label)=>{const raw=await r.text();assert.equal(r.status,status,label+': '+raw.slice(0,180));return JSON.parse(raw);};
const post=(alias,action,body,credential=alias.credential)=>req(alias,'/v1/relay/renew-'+action,{method:'POST',body,credential});
async function proof(k,action,epoch,serial,nonce,nextDigest,altAudience=audience){
 const ts=Date.now(),values=['peerpact-native-renew-'+action+'-v1',altAudience,k.nodeId,k.project,k.fp,epoch,serial,ts];
 if(action==='rotate')values.push(nonce,nextDigest);
 return {audience:altAudience,node_id:k.nodeId,project_id:k.project,peer:k.fp,epoch,serial,ts_ms:ts,pubkey_hex:k.nodeKey,sig_hex:await k.sign(JSON.stringify(values)),...(action==='rotate'?{nonce,next_digest:nextDigest}:{})};
}
async function register(k,credential=k.credential){
 const ts=Date.now(),sig=await k.sign('peerpact-relay-register-v1:'+k.project+':'+k.fp+':'+ts);
 return req(k,'/v1/relay/register',{method:'POST',credential,body:{project_id:k.project,peer:k.fp,pubkey_hex:k.nodeKey,ts_ms:ts,sig_hex:sig}});
}
async function submit(from,to,watermark){
 const cipher='aa',hash=hex(blake3(Buffer.from(cipher,'hex'))),ts=Date.now();
 return req(from,'/v1/relay/submit',{method:'POST',body:{project_id:from.project,from:from.fp,to:to.fp,watermark,ciphertext:cipher,pubkey_hex:from.nodeKey,ts_ms:ts,sig_hex:await from.sign('peerpact-relay-submit-v1:'+from.project+':'+from.fp+':'+to.fp+':'+watermark+':'+hash)}});
}
async function open(k){
 const ts=Date.now(),sig=await k.sign('peerpact-relay-ws-v1:'+k.project+':'+k.fp+':'+ts),u=new URL(await mf.ready);
 u.protocol='wss:';u.pathname='/n/'+k.nodeId+'/v1/relay/ws';u.search=new URLSearchParams({project_id:k.project,peer:k.fp,pubkey:k.nodeKey,ts:String(ts),sig});
 const ws=new WebSocket(u,{ca,headers:{authorization:'Bearer '+k.credential}});ws.queue=[];ws.on('message',v=>ws.queue.push(v.toString()));sockets.push(ws);
 await new Promise((ok,bad)=>{ws.once('open',ok);ws.once('error',bad);});return ws;
}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
const closed=async ws=>{for(let i=0;i<40;i++){if(ws.readyState>=2){if(ws.readyState===2)ws.terminate();return;}await delay(100);}throw Error('stale socket remained open');};
const next=async ws=>{for(let i=0;i<40;i++){if(ws.queue.length)return JSON.parse(ws.queue.shift());await delay(100);}throw Error('missing push');};
const reconfigure=async()=>{bindings.NATIVE_RELAY_ROSTER=JSON.stringify(members.map(row));await mf.setOptions(convertV4MiniflareOptions(opts));};
try{
 mf=new Miniflare(convertV4MiniflareOptions(opts));
 await check(await register(A),200,'A register');await check(await register(B),200,'B register');
 await check(await register(E),200,'short grant E register');
 const expiring=await open(E);
 // Even explicit 60-minute renewable lease stays below the hard access grant
 // deadline; an inactive socket closes from the exact DO alarm, no request.
 await delay(Math.max(0,E.expiresAtMs-Date.now()-200));
 await closed(expiring);
 await check(await req(E,'/health'),401,'hard short access deadline despite extended lease');
 const initial=await open(A),old=A.credential;
 await check(await post(A,'challenge',await proof(A,'challenge',1,0,undefined,undefined,rnd(32))),403,'wrong audience');
 await check(await post(A,'challenge',await proof(B,'challenge',1,0)),403,'wrong node proof');
 await check(await post(A,'challenge',await proof(A,'challenge',1,0),B.credential),401,'wrong bearer');
 const c0=await check(await post(A,'challenge',await proof(A,'challenge',1,0)),200,'issue challenge');
 const c1=await check(await post(A,'challenge',await proof(A,'challenge',1,0)),200,'same outstanding challenge');
 assert.equal(c0.challenge,c1.challenge);assert.equal(c0.challenge_until,c1.challenge_until);
 const n1=rnd(32),n2=rnd(32),r1=await proof(A,'rotate',1,0,c0.challenge,await digest(n1)),r2=await proof(A,'rotate',1,0,c0.challenge,await digest(n2));
 await check(await post(A,'rotate',{...r1,next_digest:rnd(32)}),403,'tamper digest refused');
 await check(await post(A,'rotate',await proof(A,'rotate',1,0,rnd(32),await digest(n1))),409,'wrong challenge refused');
 const closing=closed(initial);
 // Simulate concurrent rotate calls; one wins, other cannot use old token
 // except the exact winning signed request's idempotency record.
 const responses=await Promise.all([post(A,'rotate',r1),post(A,'rotate',r2)]);
 assert.deepEqual(responses.map(x=>x.status).sort(),[200,409]);
 const winner=responses[0].status===200?0:1,winning=winner===0?r1:r2,losing=winner===0?r2:r1;
 const newToken=winner===0?n1:n2;
 const first=JSON.parse(await responses[winner].text());await responses[1-winner].text();
 assert.equal(first.serial,1);assert.equal(first.retry,false);assert.ok(first.expires<=first.renewable_until);await closing;
 await check(await req(A,'/health',{credential:old}),401,'old token cannot access data');
 await check(await post(A,'challenge',await proof(A,'challenge',1,1),old),401,'old cannot create challenge');
 await check(await post(A,'rotate',losing,old),409,'old only exact winning retry');
 // Restart actual workerd+SQLite before retry; then lost-response recovery
 // works with either old or already-pending new credential.
 await mf.dispose();mf=new Miniflare(convertV4MiniflareOptions(opts));
 const retryOld=await check(await post(A,'rotate',winning,old),200,'exact old-token retry after restart');
 const retryPending=await check(await post(A,'rotate',winning,newToken),200,'exact pending-token retry after restart');
 for(const r of [retryOld,retryPending]){assert.equal(r.serial,first.serial);assert.equal(r.expires,first.expires);assert.equal(r.retry,true);}
 A.credential=newToken;await check(await req(A,'/health'),200,'new credential reauth');
 const reauth=await open(A);await check(await submit(B,A,1),200,'new generation receives frames');assert.equal((await next(reauth)).delivery_seq,1);reauth.send('{"ack_watermark":1}');
 // Revocation tombstone cannot be undone by stale operator config, even
 // during lost-response grace; explicit newer epoch required.
 const revoked=closed(reauth);A.revoked=true;await reconfigure();
 // An operator applies the new roster and wakes this project through its
 // still-admitted authenticated node. The DO sweeps before any admission denial.
 await check(await req(B,'/health'),200,'operator policy wake after tombstone');await revoked;
 await check(await req(A,'/health'),401,'revoked current');
 await check(await post(A,'rotate',winning,old),401,'revoked exact retry denied');
 A.revoked=false;await reconfigure();await check(await req(A,'/health'),401,'stale same epoch cannot reopen');
 A.membershipEpoch=2;A.credential=rnd(32);A.credentialHash=await digest(A.credential);A.grantId=rnd(16);A.expiresAtMs=Date.now()+3600000;await reconfigure();
 await check(await req(A,'/health',{credential:newToken}),401,'old epoch token refused');
 await check(await req(A,'/health'),200,'explicit operator higher epoch admission');
 // Expired short access credential can renew within durable approved
 // horizon with possession and signed proof; expired membership cannot.
 await check(await req(C,'/health'),401,'expired access rejected');
 const cc=await check(await post(C,'challenge',await proof(C,'challenge',1,0)),200,'renewable offline access');
 const nextC=rnd(32);await check(await post(C,'rotate',await proof(C,'rotate',1,0,cc.challenge,await digest(nextC))),200,'rotate expired access within horizon');
 C.credential=nextC;await check(await req(C,'/health'),200,'new access after offline expiry');
 await check(await post(D,'challenge',await proof(D,'challenge',1,0)),401,'expired membership horizon cannot renew');
 // An accidental operator switch back to the static beta config must not
 // re-admit the original bootstrap digest on the same durable mailbox.
 const lifeRows=bindings.NATIVE_RELAY_ROSTER;
 delete bindings.NATIVE_RELAY_LIFECYCLE;delete bindings.NATIVE_RELAY_LIFECYCLE_AUDIENCE;
 bindings.NATIVE_RELAY_ROSTER=JSON.stringify(members.filter(k=>k!==D&&k!==C&&k!==E).map(k=>{const {membershipEpoch,renewableUntilMs,revoked,...staticRow}=row(k);return staticRow;}));
 await mf.setOptions(convertV4MiniflareOptions(opts));
 await check(await req(B,'/health'),503,'lifecycle-to-static downgrade refused on same DO');
 bindings.NATIVE_RELAY_LIFECYCLE='1';bindings.NATIVE_RELAY_LIFECYCLE_AUDIENCE=audience;bindings.NATIVE_RELAY_ROSTER=lifeRows;
 await mf.setOptions(convertV4MiniflareOptions(opts));await check(await req(B,'/health'),200,'restored lifecycle continues');
 await mf.dispose();mf=null;
 let sqliteFiles=0;
 async function inspectFiles(path){
   for(const e of await readdir(path,{withFileTypes:true})){
     const full=resolve(path,e.name);
     if(e.isDirectory())await inspectFiles(full);
     else if(e.isFile()&&/(sqlite|\.db)(?:-wal|-shm)?$/.test(e.name)){
       const st=await stat(full);assert.ok(st.size<10*1024*1024,'bounded fixture inspection');
       const raw=await readFile(full);sqliteFiles++;
       for(const secret of [old,newToken,n1,n2,B.credential,C.credential,D.credential,A.credential])assert.ok(!raw.includes(Buffer.from(secret)),'plaintext synthetic credential persisted');
     }
   }
 }
 await inspectFiles(dir);assert.ok(sqliteFiles>0,'actual SQLite files inspected');
 console.log('PASS actual lifecycle with '+(extendedLease?'explicit renewable 60min lease':'default renewable 15min lease')+': hard short access expiry alarm, signed one-time challenge, concurrent CAS, lost-response restart idempotency, old credential denial, new WSS reauth, operator wake tombstone revocation and stale epoch refusal, bounded expired-access renewal; requests',count);
}finally{for(const ws of sockets)try{ws.terminate();}catch{}if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});}
