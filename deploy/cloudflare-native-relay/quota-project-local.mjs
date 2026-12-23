// Local workerd project aggregate quota: multiple independent grants cannot
// evade the shared project window; another project retains its own budget.
import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
import {resolve} from 'node:path';
import {mkdtemp,rm} from 'node:fs/promises';
import os from 'node:os';
import assert from 'node:assert/strict';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
import {NODE_MINUTE,PROJECT_MINUTE} from './closed-beta-policy.mjs';
const require=createRequire(process.env.PEERPACT_TEST_TOOLS?resolve(process.env.PEERPACT_TEST_TOOLS,'package.json'):import.meta.url);
const {Miniflare,convertV4MiniflareOptions}=await import(pathToFileURL(require.resolve('miniflare')).href);
const hex=b=>Buffer.from(b).toString('hex'),rnd=n=>hex(crypto.getRandomValues(new Uint8Array(n)));
const row=async(project)=>{
 const nodeKey=hex(await crypto.subtle.exportKey('raw',(await crypto.subtle.generateKey('Ed25519',true,['sign','verify'])).publicKey)),credential=rnd(32);
 return {credential,grant:{nodeId:await nodeIdFor(nodeKey),nodeKey,project,credentialHash:hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+credential))),grantId:rnd(16),expiresAtMs:Date.now()+3600000}};
};
const team=await Promise.all(Array.from({length:PROJECT_MINUTE/NODE_MINUTE+1},()=>row('alpha'))),other=await row('beta'),rows=[...team,other].map(x=>x.grant),root=import.meta.dirname;
const dir=await mkdtemp(resolve(os.tmpdir(),'closed-beta-project-quota-'));
const opts={cf:false,telemetry:{enabled:false},resourcePersistencePath:dir,workers:[{name:'project-quota-test',modulesRoot:root,modules:[
 {type:'ESModule',path:resolve(root,'worker.mjs')},{type:'ESModule',path:resolve(root,'closed-beta-policy.mjs')},{type:'ESModule',path:resolve(root,'grant-lifecycle.mjs')},{type:'ESModule',path:resolve(root,'generated/peerpact_relay_core.js')},{type:'CompiledWasm',path:resolve(root,'generated/peerpact_relay_core_bg.wasm')}
],compatibilityDate:'2026-12-01',durableObjects:{PROJECTS:{className:'ProjectRelay',useSQLite:true}},bindings:{NATIVE_RELAY_CLOSED_BETA:'1',NATIVE_RELAY_ENABLE_WS:'1',NATIVE_RELAY_ROSTER:JSON.stringify(rows.slice(0,6)),NATIVE_RELAY_ROSTER_1:JSON.stringify(rows.slice(6))},outboundService:async()=>assert.fail('unexpected outbound')}]};
let mf;
try{
 mf=new Miniflare(convertV4MiniflareOptions(opts));
 // Avoid a minute boundary during bounded local tests, not remote polling.
 const remaining=60000-Date.now()%60000;if(remaining<12000)await new Promise(r=>setTimeout(r,remaining+100));
 const minute=Math.floor(Date.now()/60000);
 const call=n=>mf.dispatchFetch('https://local.test/n/'+n.grant.nodeId+'/health',{headers:{authorization:'Bearer '+n.credential}});
 let accepted=0;
 for(const n of team.slice(0,-1))for(let i=0;i<NODE_MINUTE;i++){const r=await call(n);assert.equal(r.status,200);await r.text();accepted++;}
 assert.equal(accepted,PROJECT_MINUTE);assert.equal(Math.floor(Date.now()/60000),minute,'bounded test must remain within one minute');
 const blocked=await call(team.at(-1));assert.equal(blocked.status,429,'unused node cannot bypass aggregate project cap');
 const isolated=await call(other);assert.equal(isolated.status,200,'other authorized project unaffected');
 await mf.dispose();mf=new Miniflare(convertV4MiniflareOptions(opts));
 assert.equal(Math.floor(Date.now()/60000),minute,'same quota window after restart');
 assert.equal((await call(team.at(-1))).status,429,'aggregate cap durable across runtime restart');
 console.log('PASS aggregate project quota '+accepted+' authenticated local calls, 11th distinct node denied, other project independent and cap persists across workerd restart.');
}finally{if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});}
