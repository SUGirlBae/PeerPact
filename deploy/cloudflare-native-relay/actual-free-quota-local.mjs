import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
// An explicitly selected isolated tool directory may supply pinned Miniflare.
const toolRoot=process.env.PEERPACT_TEST_TOOLS;
const require=createRequire(toolRoot?resolve(toolRoot,'package.json'):import.meta.url);
const {Miniflare,convertV4MiniflareOptions}=await import(pathToFileURL(require.resolve('miniflare')).href);
const {WebSocketServer}=require('ws');
import {resolve} from 'node:path';
import {mkdtemp,rm,writeFile,readFile,mkdir} from 'node:fs/promises';
import os from 'node:os';
import assert from 'node:assert/strict';
import {spawn,execFile} from 'node:child_process';
import {promisify} from 'node:util';
import http from 'node:http';
import net from 'node:net';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
const exec=promisify(execFile);
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const project='local-native-do-board';
const relayToken=hex(crypto.getRandomValues(new Uint8Array(32)));
  const beta=process.env.PEERPACT_TEST_CLOSED_BETA==='1';
const dir=await mkdtemp(resolve(os.tmpdir(),'peerpact-registry-board-'));
const target=resolve(process.env.PEERPACT_TEST_BIN_DIR??resolve(import.meta.dirname,'../../target/debug'));
const binary=resolve(target,'peerpact-node');
const env={...Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PEERPACT_'))),NO_PROXY:'127.0.0.1,localhost',no_proxy:'127.0.0.1,localhost',PEERPACT_COLDSTART:'off',PEERPACT_PEER_BIND:'127.0.0.1',PEERPACT_LOG_LEVEL:'warn'};
const port=()=>new Promise((resolve,reject)=>{const s=net.createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const children=[];let mf, proxy,wss;const sockets=new Set();
process.once('SIGTERM',()=>{for(const child of children)child.kill();process.exit(143);});
process.once('SIGINT',()=>{for(const child of children)child.kill();process.exit(130);});
const cli=async(node,args,{allowFailure=false}={})=>{
  try{const out=await exec(binary,['--data-dir',node.dir,'--mcp-port',String(node.mcp),'--peer-port',String(node.peer),'--metrics-port',String(node.metrics),'--tunnel-ingress-port',String(node.ingress),'--json',...args],{env,timeout:70000,maxBuffer:1<<20});return JSON.parse(out.stdout);}
  catch(e){if(allowFailure)return null;throw Error('node CLI failed: '+args[0]+' '+args[1]+' '+String(e.stdout??'').slice(0,400)+' stderr '+String(e.stderr??'').slice(0,300));}
};
const health=async port=>{for(let i=0;i<50;i++){try{if((await fetch('http://127.0.0.1:'+port+'/health',{signal:AbortSignal.timeout(500)})).ok)return;}catch{}await sleep(100);}throw Error('local health timeout');};
function start(bin,args,extra){const child=spawn(bin,args,{env:{...env,...extra},stdio:'ignore'});children.push(child);return child;}
try{
  const nodes=[];
  for(let i=0;i<2;i++){
    const node={dir:resolve(dir,'node'+i),mcp:await port(),peer:await port(),metrics:await port(),ingress:await port()};await mkdir(node.dir,{mode:0o700});
    const init=await cli(node,['init','--name','node-'+i]);node.key=init.identity.signing_key;node.fp=init.device_fp;node.id=await nodeIdFor(node.key);node.credential=beta?hex(crypto.getRandomValues(new Uint8Array(32))):relayToken;
    // Explicit test-fixture project row, no real node state involved.
    await exec('python3',['-c','import sqlite3,sys,time;c=sqlite3.connect(sys.argv[1]);c.execute("INSERT OR IGNORE INTO projects(project_id,name,last_seq,created_at,updated_at) VALUES(?,?,0,?,?)",(sys.argv[2],sys.argv[2],int(time.time()*1000),int(time.time()*1000)));c.commit();c.close()',resolve(node.dir,'replica.db'),project]);
    nodes.push(node);
  }
  const rows=await Promise.all(nodes.map(async n=>({nodeId:n.id,nodeKey:n.key,project,...(beta?{credentialHash:hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+n.credential))),grantId:hex(crypto.getRandomValues(new Uint8Array(16))),expiresAtMs:Date.now()+3600000}:{})})));
  const root=import.meta.dirname;
  const counts={};let relaySubmits=0,relayDrains=0,relayAcks=0,upgrades=0,pushed=0,wsAcks=0,drainAttempts=0,httpAttempts=0,upgradeAttempts=0;
  wss=new WebSocketServer({noServer:true});
  const options={cf:false,telemetry:{enabled:false},resourcePersistencePath:resolve(dir,'registry'),workers:[{name:'local-native-relay',modulesRoot:root,
    modules:[
      {type:'ESModule',path:resolve(root,'worker.mjs')},{type:'ESModule',path:resolve(root,'closed-beta-policy.mjs')},{type:'ESModule',path:resolve(root,'grant-lifecycle.mjs')},
      {type:'ESModule',path:resolve(root,'generated/peerpact_relay_core.js')},
      {type:'CompiledWasm',path:resolve(root,'generated/peerpact_relay_core_bg.wasm')},
    ],
    compatibilityDate:'2026-12-01',durableObjects:{PROJECTS:{className:'ProjectRelay',useSQLite:true}},
    bindings:{...(beta?{NATIVE_RELAY_CLOSED_BETA:'1'}:{NATIVE_RELAY_TOKEN:relayToken}),NATIVE_RELAY_ROSTER:JSON.stringify(rows),NATIVE_RELAY_ENABLE_WS:'1'},
    outboundService:async()=>assert.fail('native relay must never contact an upstream')
  }]};
  mf=new Miniflare(convertV4MiniflareOptions(options));
  const virtual='https://worker.example.org';
  const known=(n,path)=>virtual+'/n/'+n.id+path;
  assert.equal((await mf.dispatchFetch(known(nodes[0],'/health'),{headers:{authorization:'Bearer '+nodes[0].credential}})).status,200);
  assert.equal((await mf.dispatchFetch(virtual+'/n/'+'0'.repeat(64)+'/health')).status,beta?401:404);
  assert.equal((await mf.dispatchFetch(known(nodes[0],'/v1/relay/drain')+'?project_id='+project+'&peer='+nodes[0].fp)).status,401);
  const rejected=await mf.dispatchFetch(known(nodes[0],'/v1/relay/register'),{method:'POST',headers:{authorization:'Bearer '+nodes[0].credential,'content-type':'application/json'},body:'{}'});
  assert.equal(rejected.status,400);
  console.log('native DO admission, bearer, malformed signed request denial PASS');
  // Test-only loopback HTTP bridge dispatches HTTPS into actual workerd.
  // No TLS claim: production Worker ingress is HTTPS, lab uses this adapter
  // solely to run Rust clients without modifying machine trust.
  let quotaBlock=false,quotaAttempts=0,blockedCiphertext=null,quotaRecovered=0;
  proxy=http.createServer(async(req,res)=>{
    httpAttempts++;if(req.url.includes('/v1/relay/drain'))drainAttempts++;
    try{
      const chunks=[];for await(const c of req)chunks.push(c);
      if(quotaBlock&&req.url==='/n/'+nodes[0].id+'/v1/relay/submit'){
        const body=JSON.parse(Buffer.concat(chunks));quotaAttempts++;
        if(blockedCiphertext===null)blockedCiphertext=body.ciphertext;
        assert.equal(body.ciphertext,blockedCiphertext,'retry stays byte-identical under quota');
        res.writeHead(429,{'content-type':'application/json'});res.end(JSON.stringify({ok:false,error:'relay quota'}));return;
      }
      const headers={...req.headers};delete headers.host;delete headers['content-length'];delete headers.connection;
      const r=await mf.dispatchFetch(virtual+req.url,{method:req.method,headers,body:req.method==='POST'?Buffer.concat(chunks):undefined});
      const label=req.url.split('?')[0].split('/').at(-1)+':'+r.status;counts[label]=(counts[label]??0)+1;
      if(r.status===200){if(req.url.includes('/v1/relay/submit')){relaySubmits++;if(blockedCiphertext&&JSON.parse(Buffer.concat(chunks)).ciphertext===blockedCiphertext)quotaRecovered++;}if(req.url.includes('/v1/relay/drain'))relayDrains++;if(req.url.includes('/v1/relay/ack'))relayAcks++;}
      res.writeHead(r.status,Object.fromEntries(r.headers));res.end(Buffer.from(await r.arrayBuffer()));
    }catch{res.writeHead(502);res.end();}
  });
  proxy.on('upgrade',async(req,socket,head)=>{
    upgradeAttempts++;
    try{
      const r=await mf.dispatchFetch(virtual+req.url,{headers:{authorization:req.headers.authorization??'',upgrade:'websocket'}});
      if(r.status!==101||!r.webSocket){socket.end('HTTP/1.1 '+r.status+' Refused\r\nConnection: close\r\n\r\n');return;}
      upgrades++;
      const edge=r.webSocket;edge.accept();
      wss.handleUpgrade(req,socket,head,client=>{
        sockets.add(client);
        edge.addEventListener('message',e=>{pushed++;if(client.readyState===1)client.send(e.data);});
        edge.addEventListener('close',()=>{try{client.close();}catch{}});
        client.on('message',data=>{wsAcks++;try{edge.send(data.toString());}catch{client.close();}});
        client.on('close',()=>{sockets.delete(client);try{edge.close();}catch{}});
        client.on('error',()=>{try{edge.close();}catch{}});
      });
    }catch{socket.destroy();}
  });
  await new Promise(r=>proxy.listen(0,'127.0.0.1',r));
  const base='http://127.0.0.1:'+proxy.address().port;
  for(const n of nodes){
    n.url=base+'/n/'+n.id;
    n.args=['--data-dir',n.dir,'--mcp-port',String(n.mcp),'--peer-port',String(n.peer),'--metrics-port',String(n.metrics),'--tunnel-ingress-port',String(n.ingress),'serve'];
    n.child=start(binary,n.args,{PEERPACT_RELAY_URL:n.url,PEERPACT_RELAY_TOKEN:n.credential,PEERPACT_RELAY_WS_ONLY:'1',PEERPACT_RELAY_PROJECT_ID:project,PEERPACT_PROBE_INTERVAL_S:'1'});
    await health(n.metrics);
  }
  const [a,b]=nodes;
  const opener=await cli(a,['auth','bound-open','--project-id',project,'--relay-url',a.url]);
  const openFile=resolve(dir,'open.json');await writeFile(openFile,opener.data.content,{mode:0o600});
  const reply=await cli(b,['auth','bound-reply','--project-id',project,'--in',openFile,'--role','collaborator','--relay-url',b.url]);
  const replyFile=resolve(dir,'reply.json');await writeFile(replyFile,reply.data.content,{mode:0o600});
  const imported=await cli(a,['auth','bound-import','--project-id',project,'--in',replyFile,'--role','collaborator']);
  assert.equal(imported.data.session_established,true);
  for(let i=0;i<40&&upgrades<2;i++)await sleep(250);assert.equal(upgrades,2,'both actual nodes use WS');
  const report=async(n,remote)=>{
    const r=await cli(n,['peers','--project-id',project]);
    return r.data.peers.find(p=>p.fingerprint===remote.fp);
  };
  const unknownA=await report(a,b),unknownB=await report(b,a);
  assert.equal(unknownA.presence_state,'unknown','card pairing is not remote presence');
  assert.equal(unknownB.presence_state,'unknown','healthy local WSS is not remote presence');
  assert.equal(unknownA.online,false);assert.equal(unknownB.online,false);
  // Existing 1-second probe interval used to produce repeated all-pair
  // requests. Adaptive hosted checks are jittered, and at most one durable
  // automatic proof per node; real authenticated exchange proves both ends.
  let proofA,proofB;
  for(let i=0;i<70;i++){proofA=await report(a,b);proofB=await report(b,a);if(proofA.presence_state==='recent'&&proofB.presence_state==='recent')break;await sleep(400);}
  assert.equal(proofA.presence_state,'recent');assert.equal(proofB.presence_state,'recent');
  assert.ok(proofA.last_verified_at_ms>0&&proofB.last_verified_at_ms>0);
  const proofRows=async(n)=>JSON.parse((await exec('python3',['-c','import sqlite3,sys,json;c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True);print(json.dumps([c.execute("SELECT COUNT(*) FROM local_device WHERE k = ?",("adaptive-probe.global.v1",)).fetchone()[0],c.execute("SELECT COUNT(*) FROM local_device WHERE k LIKE ?",("probe.last.%",)).fetchone()[0]]))',resolve(n.dir,'replica.db')])).stdout);
  const proofCount=(await proofRows(a))[0]+(await proofRows(b))[0];
  assert.ok(proofCount>=1&&proofCount<=2,'actual durable per-node proof budget');
  assert.ok((await proofRows(a))[1]<=1&&(await proofRows(b))[1]<=1);
  const idleHttp=httpAttempts,idleUpgrades=upgradeAttempts;
  await sleep(25000);
  assert.equal(httpAttempts,idleHttp,'no repeated all-pin HTTP proofs with healthy authenticated recent peers');
  assert.equal(upgradeAttempts,idleUpgrades,'no idle reconnect');
  assert.equal((await proofRows(a))[0]+(await proofRows(b))[0],proofCount);
  console.log('adaptive actual proof count',proofCount,'25s healthy idle zero HTTP/new upgrades, counters',counts);
  const beforeManual=proofA.last_verified_at_ms;
  assert.equal((await cli(a,['probe','--project-id',project,'--to',b.fp,'--timeout-ms','12000'])).ok,true,'manual exact proof unaffected');
  assert.ok((await report(a,b)).last_verified_at_ms>=beforeManual);
  const marker='capacity-quota-'+hex(crypto.getRandomValues(new Uint8Array(6)));
  quotaBlock=true;
  const sent=await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',marker]);assert.equal(sent.ok,true);
  assert.equal(sent.data.local_persisted,true);assert.equal(sent.data.remote_delivery_verified,false);
  assert.ok(quotaAttempts>0&&blockedCiphertext,'real Board send proceeds despite hourly automatic proof budget');
  assert.match(JSON.stringify(sent.data.recent_delivery_evidence),/rate_limited/,'explicit quota status on deferred Board evidence');
  const pending=await exec('python3',['-c','import sqlite3,sys;c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True); print(c.execute("SELECT COUNT(*) FROM outbox WHERE project_id=? AND peer_fp=? AND acked_at IS NULL",(sys.argv[2],sys.argv[3])).fetchone()[0])',resolve(a.dir,'replica.db'),project,b.fp]);
  assert.ok(Number(pending.stdout.trim())>=1,'quota backpressure does not drop durable queued frame');
  quotaBlock=false;
  let received;
  for(let i=0;i<40;i++){const r=await cli(b,['message','--project-id',project,'read','--limit','50']);received=r.data.messages.filter(m=>JSON.stringify(m).includes(marker));if(received.length)break;await sleep(600);}
  assert.equal(received.length,1,'recipient durable Board exactly one');
  assert.ok(quotaRecovered>0,'same sealed ciphertext delivered after rate-limit recovery');
  console.log('synthetic relay 429 -> explicit rate_limited deferred Board + durable same-ciphertext retry PASS, attempts',quotaAttempts);
  assert.ok(relaySubmits>0&&pushed>0&&wsAcks>0,'actual WS push and ack observed');
  const response='reply-'+marker;
  const sentBack=await cli(b,['message','--project-id',project,'send','--to',a.fp,'--text',response]);assert.equal(sentBack.ok,true);
  let returned;
  for(let i=0;i<15;i++){const r=await cli(a,['message','--project-id',project,'read','--limit','50']);returned=r.data.messages.filter(m=>JSON.stringify(m).includes(response));if(returned.length)break;await sleep(600);}
  assert.equal(returned.length,1,'return Board exactly one');
  const dbRows=async(n,m)=>JSON.parse((await exec('python3',['-c','import sqlite3,sys,json; c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True); print(json.dumps(c.execute("SELECT msg_id FROM messages WHERE project_id=? AND body_json LIKE ?",(sys.argv[2],"%"+sys.argv[3]+"%")).fetchall()));c.close()',resolve(n.dir,'replica.db'),project,m])).stdout);
  const dbA=await dbRows(a,marker),dbB=await dbRows(b,marker);
  // Response includes marker as suffix, so compare exact first message ID by
  // original recipient Board result before reply.
  const inboundId=received[0].msg_id;
  assert.ok(typeof inboundId==='string'&&inboundId.length>0);
  assert.equal(dbA.filter(x=>x[0]===inboundId).length,1);assert.equal(dbB.filter(x=>x[0]===inboundId).length,1);
  // Send while B is stopped, then restart actual workerd and B. The
  // ciphertext mailbox must persist, with one durable recipient copy.
  b.child.kill();await new Promise(r=>{if(b.child.exitCode!==null||b.child.signalCode!==null)r();else b.child.once('exit',r);});
  const offline='offline-'+marker;
  const before=relaySubmits;
  const queued=await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',offline]);assert.equal(queued.ok,true);
  for(let i=0;i<12&&relaySubmits===before;i++)await sleep(300);
  assert.ok(relaySubmits>before,'offline message committed via native DO');
  for(const s of sockets)s.terminate();await mf.dispose();mf=new Miniflare(convertV4MiniflareOptions(options));
  b.child=start(binary,b.args,{PEERPACT_RELAY_URL:b.url,PEERPACT_RELAY_TOKEN:b.credential,PEERPACT_RELAY_WS_ONLY:'1',PEERPACT_RELAY_PROJECT_ID:project,PEERPACT_PROBE_INTERVAL_S:'1'});await health(b.metrics);
  let offlineRows;
  for(let i=0;i<15;i++){offlineRows=await dbRows(b,offline);if(offlineRows.length)break;await sleep(600);}
  assert.equal(offlineRows.length,1);
  assert.equal((await dbRows(b,marker)).filter(x=>x[0]===inboundId).length,1);
  assert.equal((await dbRows(a,offline)).filter(x=>x[0]===offlineRows[0][0]).length,1);
  const recovered=await report(b,a);
  assert.equal(recovered.presence_state,'recent','authenticated offline delivery after reconnect refreshes verified presence');
  assert.ok(recovered.last_verified_at_ms>0);
  assert.equal(drainAttempts,0,'WS-only client never attempts relay drain, even after restart');
  console.log('PASS actual 2-node v2 Board via native project DO & Rust WASM proof; exact IDs; offline mailbox persists across workerd/B restart; submits/drains/http-acks/upgrades/push/ws-acks',relaySubmits,relayDrains,relayAcks,upgrades,pushed,wsAcks,'all HTTP attempts',httpAttempts,'all upgrades',upgradeAttempts);
}finally{
  for(const c of children.reverse()){c.kill();await new Promise(r=>{if(c.exitCode!==null||c.signalCode!==null)r();else c.once('exit',r);});}
  for(const s of sockets)s.terminate();if(wss)wss.close();if(proxy)await new Promise(r=>proxy.close(r));if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});
}
