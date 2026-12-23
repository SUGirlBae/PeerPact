import {createRequire} from 'node:module';
import {pathToFileURL} from 'node:url';
// An explicitly selected isolated tool directory may supply pinned Miniflare.
const toolRoot=process.env.PEERPACT_TEST_TOOLS;
const require=createRequire(toolRoot?resolve(toolRoot,'package.json'):import.meta.url);
const {Miniflare,convertV4MiniflareOptions}=await import(pathToFileURL(require.resolve('miniflare')).href);
import {resolve} from 'node:path';
import {mkdtemp,rm,writeFile,readFile,mkdir} from 'node:fs/promises';
import os from 'node:os';
import assert from 'node:assert/strict';
import {spawn,execFile} from 'node:child_process';
import {promisify} from 'node:util';
import https from 'node:https';
import net from 'node:net';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
const exec=promisify(execFile);
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const project='local-three-route-lab';
const relayToken=hex(crypto.getRandomValues(new Uint8Array(32)));
const dir=await mkdtemp(resolve(os.tmpdir(),'peerpact-registry-board-'));
const target=resolve(process.env.PEERPACT_TEST_BIN_DIR??resolve(import.meta.dirname,'../../target/debug'));
const binary=resolve(target,'peerpact-node');
const env={...Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PEERPACT_'))),NO_PROXY:'127.0.0.1,localhost',no_proxy:'127.0.0.1,localhost',PEERPACT_COLDSTART:'off',PEERPACT_PEER_BIND:'127.0.0.1',PEERPACT_LOG_LEVEL:'warn'};
const port=()=>new Promise((resolve,reject)=>{const s=net.createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const children=[];let mf, proxy, tcpProxy, selfProxy; const sockets=new Set(); let selfSubmits=0,selfMatched=0,selfCommitted=0;const submitStatus={hosted:{},self:{}};let watermarkConflictsWithLast=0,watermarkRecovered=0,watermarkInvalid=0;const watermarkPending=new Set(),conflictStages={};let labStage='initial';const selfRegistered=new Set();let directFrames=0,armDrop=false, dropped=0, droppedCiphertext=null, matchedRelay=0, armedMarker=null;
process.once('SIGTERM',()=>{for(const child of children)child.kill();process.exit(143);});
process.once('SIGINT',()=>{for(const child of children)child.kill();process.exit(130);});
const cli=async(node,args,{allowFailure=false}={})=>{
  try{const out=await exec(binary,['--data-dir',node.dir,'--mcp-port',String(node.mcp),'--peer-port',String(node.peer),'--metrics-port',String(node.metrics),'--tunnel-ingress-port',String(node.ingress),'--json',...args],{env,timeout:70000,maxBuffer:1<<20});return JSON.parse(out.stdout);}
  catch(e){if(allowFailure)return null;throw Error('node CLI failed: '+args[0]+' '+args[1]+' '+String(e.stdout??'').slice(0,400)+' stderr '+String(e.stderr??'').slice(0,300));}
};
const health=async port=>{for(let i=0;i<50;i++){try{if((await fetch('http://127.0.0.1:'+port+'/health',{signal:AbortSignal.timeout(500)})).ok)return;}catch{}await sleep(100);}throw Error('local health timeout');};
function start(bin,args,extra){const child=spawn(bin,args,{env:{...env,...extra},stdio:'ignore'});children.push(child);return child;}
try{
  // Fresh lab-only CA and leaf; trust is scoped to these two child processes.
  // Neither disables TLS checking nor installs a root into host trust.
  const caKey=resolve(dir,'ca.key'),caCert=resolve(dir,'ca.pem'),leafKey=resolve(dir,'leaf.key'),leafCsr=resolve(dir,'leaf.csr'),leafCert=resolve(dir,'leaf.pem'),ext=resolve(dir,'leaf.ext');
  await exec('openssl',['req','-x509','-newkey','rsa:2048','-nodes','-keyout',caKey,'-out',caCert,'-days','1','-subj','/CN=PeerPact Synthetic Lab CA','-addext','basicConstraints=critical,CA:TRUE','-addext','keyUsage=critical,keyCertSign,cRLSign']);
  await exec('openssl',['req','-newkey','rsa:2048','-nodes','-keyout',leafKey,'-out',leafCsr,'-subj','/CN=127.0.0.1']);
  await writeFile(ext,'subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n',{mode:0o600});
  await exec('openssl',['x509','-req','-in',leafCsr,'-CA',caCert,'-CAkey',caKey,'-CAcreateserial','-out',leafCert,'-days','1','-extfile',ext]);
  env.SSL_CERT_FILE=caCert;
  const nodes=[];
  for(let i=0;i<2;i++){
    const node={dir:resolve(dir,'node'+i),mcp:await port(),peer:await port(),metrics:await port(),ingress:await port()};await mkdir(node.dir,{mode:0o700});
    const init=await cli(node,['init','--name','node-'+i]);node.key=init.identity.signing_key;node.fp=init.device_fp;node.id=await nodeIdFor(node.key);
    // Explicit test-fixture project row, no real node state involved.
    await exec('python3',['-c','import sqlite3,sys,time;c=sqlite3.connect(sys.argv[1]);c.execute("INSERT OR IGNORE INTO projects(project_id,name,last_seq,created_at,updated_at) VALUES(?,?,0,?,?)",(sys.argv[2],sys.argv[2],int(time.time()*1000),int(time.time()*1000)));c.commit();c.close()',resolve(node.dir,'replica.db'),project]);
    nodes.push(node);
  }
  const rows=nodes.map(n=>({nodeId:n.id,nodeKey:n.key,project}));
  const root=import.meta.dirname;
  let relaySubmits=0,relayDrains=0,relayAcks=0;
  const options={cf:false,telemetry:{enabled:false},resourcePersistencePath:resolve(dir,'registry'),workers:[{name:'local-native-relay',modulesRoot:root,
    modules:[
      {type:'ESModule',path:resolve(root,'worker.mjs')},{type:'ESModule',path:resolve(root,'closed-beta-policy.mjs')},{type:'ESModule',path:resolve(root,'grant-lifecycle.mjs')},
      {type:'ESModule',path:resolve(root,'generated/peerpact_relay_core.js')},
      {type:'CompiledWasm',path:resolve(root,'generated/peerpact_relay_core_bg.wasm')},
    ],
    compatibilityDate:'2026-12-01',durableObjects:{PROJECTS:{className:'ProjectRelay',useSQLite:true}},
    bindings:{NATIVE_RELAY_TOKEN:relayToken,NATIVE_RELAY_ROSTER:JSON.stringify(rows)},
    outboundService:async()=>assert.fail('native relay must never contact an upstream')
  }]};
  mf=new Miniflare(convertV4MiniflareOptions(options));
  const virtual='https://worker.example.org';
  const known=(n,path)=>virtual+'/n/'+n.id+path;
  assert.equal((await mf.dispatchFetch(known(nodes[0],'/health'))).status,200);
  assert.equal((await mf.dispatchFetch(virtual+'/n/'+'0'.repeat(64)+'/health')).status,404);
  assert.equal((await mf.dispatchFetch(known(nodes[0],'/v1/relay/drain')+'?project_id='+project+'&peer='+nodes[0].fp)).status,401);
  const rejected=await mf.dispatchFetch(known(nodes[0],'/v1/relay/register'),{method:'POST',headers:{authorization:'Bearer '+relayToken,'content-type':'application/json'},body:'{}'});
  assert.equal(rejected.status,400);
  console.log('native DO admission, bearer, malformed signed request denial PASS');
  // Actual locally trusted HTTPS bridge into workerd. CA scoped to synthetic child processes.
  // Count only status and typed resync/retry outcomes. No ciphertext,
  // identifiers, bearer, headers, or raw error response are logged.
  const noteSubmit=async(authority,r,chunks)=>{
    submitStatus[authority][r.status]=(submitStatus[authority][r.status]??0)+1;
    const request=JSON.parse(Buffer.concat(chunks));
    const digest=hex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(request.ciphertext)));
    const key=authority+':'+request.from+':'+digest;
    if(r.status===409){
      const error=await r.clone().json().catch(()=>null);
      if(Number.isSafeInteger(error?.last_watermark)&&error.last_watermark>=request.watermark){
        watermarkConflictsWithLast++;watermarkPending.add(key);const stageKey=authority+':'+labStage;conflictStages[stageKey]=(conflictStages[stageKey]??0)+1;
      } else watermarkInvalid++;
    } else if(r.ok&&watermarkPending.delete(key)){watermarkRecovered++;}
  };
  proxy=https.createServer({key:await readFile(leafKey),cert:await readFile(leafCert)},async(req,res)=>{
    try{
      const chunks=[];for await(const c of req)chunks.push(c);
      const headers={...req.headers};delete headers.host;delete headers['content-length'];delete headers.connection;
      const r=await mf.dispatchFetch(virtual+req.url,{method:req.method,headers,body:req.method==='POST'?Buffer.concat(chunks):undefined});
      if(req.url.includes('/v1/relay/submit')){
        await noteSubmit('hosted',r,chunks);
      }
      if(r.status===200){if(req.url.includes('/v1/relay/submit')){relaySubmits++;const body=JSON.parse(Buffer.concat(chunks));const sender=nodes.find(n=>n.fp===body.from);assert.ok(sender);assert.equal(req.url,'/n/'+sender.id+'/v1/relay/submit','each success uses its authenticated own alias');if(droppedCiphertext&&body.ciphertext===droppedCiphertext){assert.equal(req.url,'/n/'+nodes[0].id+'/v1/relay/submit','sender uses its own hosted alias');matchedRelay++;}}if(req.url.includes('/v1/relay/drain'))relayDrains++;if(req.url.includes('/v1/relay/ack'))relayAcks++;}
      res.writeHead(r.status,Object.fromEntries(r.headers));res.end(Buffer.from(await r.arrayBuffer()));
    }catch{res.writeHead(502);res.end();}
  });
  proxy.on('upgrade',(_req,socket)=>socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n'));
  await new Promise(r=>proxy.listen(0,'127.0.0.1',r));
  const base='https://127.0.0.1:'+proxy.address().port;
  // An independent real Rust self-hosted relay router, loopback only, with a
  // second TLS endpoint from the synthetic CA. No fake mailbox or signing.
  const selfPort=await port();
  start(resolve(target,'examples/isolated_route_lab_relay'),[String(selfPort)],{});
  await health(selfPort);
  selfProxy=https.createServer({key:await readFile(leafKey),cert:await readFile(leafCert)},async(req,res)=>{
    try{
      const chunks=[];for await(const c of req)chunks.push(c);
      const headers={...req.headers};delete headers.host;delete headers['content-length'];delete headers.connection;
      assert.ok(!headers.authorization,'hosted bearer never sent to independent self-host relay');
      const r=await fetch('http://127.0.0.1:'+selfPort+req.url,{method:req.method,headers,body:req.method==='POST'?Buffer.concat(chunks):undefined});
      if(r.ok&&req.url.includes('/v1/relay/register'))selfRegistered.add(JSON.parse(Buffer.concat(chunks)).peer);
      if(req.url.includes('/v1/relay/submit')){
        await noteSubmit('self',r,chunks);
        const body=JSON.parse(Buffer.concat(chunks));
        if(r.ok)selfSubmits++;
        if(droppedCiphertext&&body.ciphertext===droppedCiphertext){
          selfMatched++;if(r.ok)selfCommitted++;
          // Deliberately lose the self-host relay response after its real
          // commit. The alternate must get exactly the same ciphertext.
          await r.arrayBuffer();res.writeHead(503);res.end();return;
        }
      }
      res.writeHead(r.status,Object.fromEntries(r.headers));res.end(Buffer.from(await r.arrayBuffer()));
    }catch{res.writeHead(502);res.end();}
  });
  selfProxy.on('upgrade',(_req,socket)=>socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n'));
  await new Promise(r=>selfProxy.listen(0,'127.0.0.1',r));
  const selfUrl='https://127.0.0.1:'+selfProxy.address().port;
  for(const n of nodes){
    n.url=base+'/n/'+n.id;
    n.args=['--data-dir',n.dir,'--mcp-port',String(n.mcp),'--peer-port',String(n.peer),'--metrics-port',String(n.metrics),'--tunnel-ingress-port',String(n.ingress),'serve'];
    n.child=start(binary,n.args,{PEERPACT_RELAY_URL:n.url,PEERPACT_RELAY_TOKEN:relayToken,PEERPACT_RELAY_POLL_ONLY:'1',PEERPACT_SIGNED_ROUTE_SET:'1',PEERPACT_SIGNED_ROUTE_DISPATCH:'1',PEERPACT_RELAY_PROJECT_ID:project});
    await health(n.metrics);
  }
  const [a,b]=nodes;
  // TCP proxy sends the encrypted frame to B, but deliberately loses B's
  // acknowledgement once the test arms it. All sockets are local and synthetic.
  tcpProxy=net.createServer(client=>{
    sockets.add(client); client.once('close',()=>sockets.delete(client));
    if(armDrop&&dropped){client.destroy();return;}
    const upstream=net.connect(b.peer,'127.0.0.1');sockets.add(upstream);
    upstream.once('close',()=>sockets.delete(upstream));
    client.on('error',()=>upstream.destroy());upstream.on('error',()=>client.destroy());
    client.on('close',()=>upstream.destroy());upstream.on('close',()=>client.destroy());
    let pending=Buffer.alloc(0), lastFrame=null;
    client.on('data',chunk=>{
      pending=Buffer.concat([pending,chunk]);
      while(pending.length>=4&&pending.length>=4+pending.readUInt32BE(0)){
        const length=pending.readUInt32BE(0);directFrames++;lastFrame=pending.subarray(4,4+length).toString('hex');pending=pending.subarray(4+length);
      }
      upstream.write(chunk);
    });
    upstream.on('data',async chunk=>{
      if(armDrop&&!dropped&&armedMarker&&lastFrame){
        const out=await exec('python3',['-c','import sqlite3,sys; c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True); print(c.execute("SELECT COUNT(*) FROM messages WHERE project_id=? AND body_json LIKE ?",(sys.argv[2],"%"+sys.argv[3]+"%")).fetchone()[0])',resolve(b.dir,'replica.db'),project,armedMarker]);
        if(out.stdout.trim()==='1'){dropped++;droppedCiphertext=lastFrame;client.destroy();upstream.destroy();return;}
      }
      client.write(chunk);
    });
  });
  await new Promise(r=>tcpProxy.listen(0,'127.0.0.1',r));
  const endpoint='127.0.0.1:'+tcpProxy.address().port;
  const opener=await cli(a,['auth','bound-open','--project-id',project,'--relay-url',selfUrl,'--endpoint','127.0.0.1:'+a.peer]);
  const openFile=resolve(dir,'open.json');await writeFile(openFile,opener.data.content,{mode:0o600});
  const reply=await cli(b,['auth','bound-reply','--project-id',project,'--in',openFile,'--role','collaborator','--relay-url',selfUrl,'--endpoint',endpoint]);
  const replyFile=resolve(dir,'reply.json');await writeFile(replyFile,reply.data.content,{mode:0o600});
  const imported=await cli(a,['auth','bound-import','--project-id',project,'--in',replyFile,'--role','collaborator']);
  assert.equal(imported.data.session_established,true);
  // Both negotiated route declarations are committed before interrupting
  // the ordinary direct/relay delivery path. No AI profiles are configured.
  const routeScope=async (n,remote)=>JSON.parse((await exec('python3',['-c','import sqlite3,sys,json; c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True); rows=c.execute("SELECT v FROM local_device WHERE k=?",("route-set.v1."+sys.argv[2].encode().hex()+":"+sys.argv[3],)).fetchall(); print(json.dumps([json.loads(r[0])["claims"] for r in rows]))',resolve(n.dir,'replica.db'),project,remote.key])).stdout);
  let scopeA=[],scopeB=[];
  for(let i=0;i<40;i++){scopeA=await routeScope(a,b);scopeB=await routeScope(b,a);if(scopeA.length===1&&scopeB.length===1)break;await sleep(300);}
  assert.equal(scopeA.length,1,'initiator received model-independent signed declaration');
  assert.equal(scopeB.length,1,'responder received model-independent signed declaration');
  assert.equal(scopeA[0].signing_key,b.key);assert.equal(scopeB[0].signing_key,a.key);
  assert.deepEqual(scopeA[0].routes,[{kind:'direct',endpoint},{kind:'self_hosted',url:selfUrl},{kind:'hosted',url:b.url}]);
  assert.deepEqual(scopeB[0].routes,[{kind:'direct',endpoint:'127.0.0.1:'+a.peer},{kind:'self_hosted',url:selfUrl},{kind:'hosted',url:a.url}]);
  console.log('actual model-independent Probe/ProbeAck signed route exchange persisted, no manual route form');
  // Test only: mutate the synthetic SQLite declaration so its signature no
  // longer validates. Existing bound-card approvals stay intact. Transport
  // must reach the peer through those exact routes, then a fresh signed Probe
  // must replace the invalid declaration with a higher sequence.
  labStage='scope-refresh';
  const storedKey='route-set.v1.'+Buffer.from(project).toString('hex')+':'+b.key;
  await exec('python3',['-c','import sqlite3,sys,json;c=sqlite3.connect(sys.argv[1]);v=json.loads(c.execute("SELECT v FROM local_device WHERE k=?",(sys.argv[2],)).fetchone()[0]);v["claims"]["expires_ms"]=0;c.execute("UPDATE local_device SET v=? WHERE k=?",(json.dumps(v),sys.argv[2]));c.commit()',resolve(a.dir,'replica.db'),storedKey]);
  const beforeRefresh=scopeA[0].sequence;
  assert.equal((await cli(a,['probe','--project-id',project,'--to',b.fp,'--timeout-ms','12000'])).ok,true);
  scopeA=await routeScope(a,b);
  assert.ok(scopeA[0].sequence>beforeRefresh&&scopeA[0].expires_ms>Date.now(),'fresh signed capability replaced malformed declaration');
  // Explicit route withdrawal: deliberately delete only the local consent KV
  // in this synthetic DB, *without clearing existing live direct transport*.
  // A legacy global cache would still send TCP. Scoped dispatch must not.
  labStage='direct-withdrawn';
  const approvedEndpointKey='peer_endpoint.'+b.fp;
  await exec('python3',['-c','import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);r=c.execute("DELETE FROM local_device WHERE k=?",(sys.argv[2],));assert r.rowcount==1;c.commit()',resolve(a.dir,'replica.db'),approvedEndpointKey]);
  for(let i=0;i<30&&selfRegistered.size<2;i++)await sleep(300);
  assert.equal(selfRegistered.size,2,'both nodes registered at actual independently hosted relay');
  const noDirectBefore=directFrames,withdrawRelayBefore=relaySubmits,selfBefore=selfSubmits;
  const withdrawalMarker='withdrawal-'+hex(crypto.getRandomValues(new Uint8Array(6)));
  assert.equal((await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',withdrawalMarker])).ok,true);
  let withdrawalRows=[];
  for(let i=0;i<25;i++){
    const got=await cli(b,['message','--project-id',project,'read','--limit','50']);
    withdrawalRows=got.data.messages.filter(m=>JSON.stringify(m).includes(withdrawalMarker));
    if(withdrawalRows.length)break;await sleep(300);
  }
  assert.equal(withdrawalRows.length,1);assert.equal(directFrames,noDirectBefore,'withdrawn card route never uses old cached TCP');
  assert.ok(selfSubmits>selfBefore,'approved independent self-host relay used');assert.equal(relaySubmits,withdrawRelayBefore,'hosted alternate unnecessary');
  // Restore the prior *identical* explicit synthetic consent for the next
  // independent ACK-loss case; never alter any host or product config.
  await exec('python3',['-c','import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute("INSERT INTO local_device(k,v) VALUES(?,?)",(sys.argv[2],sys.argv[3]));c.commit()',resolve(a.dir,'replica.db'),approvedEndpointKey,endpoint]);
  console.log('scope refresh + durable route withdrawal PASS (no direct cache fallback)');
  labStage='direct-and-selfhost-receipt-loss';
  await sleep(1000);armDrop=true; const relayBefore=relaySubmits;
  const marker='registry-local-'+hex(crypto.getRandomValues(new Uint8Array(6)));armedMarker=marker;
  const sent=await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',marker]);assert.equal(sent.ok,true);
  let received;
  for(let i=0;i<15;i++){const r=await cli(b,['message','--project-id',project,'read','--limit','50']);received=r.data.messages.filter(m=>JSON.stringify(m).includes(marker));if(received.length)break;await sleep(600);}
  assert.equal(received.length,1,'recipient durable Board exactly one');
  assert.equal(dropped,1,'one direct ACK intentionally lost');
  for(let i=0;i<25&&matchedRelay===0;i++)await sleep(300);
  assert.ok(selfMatched>0&&selfCommitted>0,'independent self-host relay committed same ciphertext before lost reply');assert.ok(relaySubmits>relayBefore&&matchedRelay>0,'byte-identical sealed frame retried through explicitly configured hosted relay');
  console.log('direct ACK loss and relay fallback observed');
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
  // Withdraw only the original self-host route in A's synthetic replica;
  // direct remains failed and the configured hosted service alone is eligible.
  labStage='selfhost-withdrawn';
  const approvedRelayKey='peer_relay.'+b.fp;
  await exec('python3',['-c','import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);r=c.execute("DELETE FROM local_device WHERE k=?",(sys.argv[2],));assert r.rowcount==1;c.commit()',resolve(a.dir,'replica.db'),approvedRelayKey]);
  const disabledSelfBefore=selfSubmits,hostedBefore=relaySubmits;
  const selfDisabled='self-disabled-'+hex(crypto.getRandomValues(new Uint8Array(6)));
  assert.equal((await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',selfDisabled])).ok,true);
  let selfDisabledRows=[];
  for(let i=0;i<25;i++){selfDisabledRows=await dbRows(b,selfDisabled);if(selfDisabledRows.length)break;await sleep(300);}
  assert.equal(selfDisabledRows.length,1);assert.equal(selfSubmits,disabledSelfBefore);assert.ok(relaySubmits>hostedBefore);
  await exec('python3',['-c','import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute("INSERT INTO local_device(k,v) VALUES(?,?)",(sys.argv[2],sys.argv[3]));c.commit()',resolve(a.dir,'replica.db'),approvedRelayKey,selfUrl]);
  // Remove the developer/default hosted service from only A's process config,
  // keeping the explicit bound self-host card route. No second card required.
  labStage='hosted-disabled-sender-restart';
  a.child.kill();await new Promise(r=>{if(a.child.exitCode!==null||a.child.signalCode!==null)r();else a.child.once('exit',r);});
  a.child=start(binary,a.args,{PEERPACT_RELAY_POLL_ONLY:'1',PEERPACT_SIGNED_ROUTE_SET:'1',PEERPACT_SIGNED_ROUTE_DISPATCH:'1'});await health(a.metrics);
  const noHostedBefore=relaySubmits,onlySelfBefore=selfSubmits;
  const hostedDisabled='hosted-disabled-'+hex(crypto.getRandomValues(new Uint8Array(6)));
  assert.equal((await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',hostedDisabled])).ok,true);
  let hostedDisabledRows=[];
  for(let i=0;i<25;i++){hostedDisabledRows=await dbRows(b,hostedDisabled);if(hostedDisabledRows.length)break;await sleep(300);}
  assert.equal(hostedDisabledRows.length,1);assert.ok(selfSubmits>onlySelfBefore);assert.equal(relaySubmits,noHostedBefore);
  console.log('independently withdraw direct / self-host / hosted PASS; exact byte failover across all three');
  // Restore exact test configuration for the independent offline hosted case.
  labStage='hosted-restored-sender-restart-offline';
  a.child.kill();await new Promise(r=>{if(a.child.exitCode!==null||a.child.signalCode!==null)r();else a.child.once('exit',r);});
  a.child=start(binary,a.args,{PEERPACT_RELAY_URL:a.url,PEERPACT_RELAY_TOKEN:relayToken,PEERPACT_RELAY_POLL_ONLY:'1',PEERPACT_SIGNED_ROUTE_SET:'1',PEERPACT_SIGNED_ROUTE_DISPATCH:'1',PEERPACT_RELAY_PROJECT_ID:project});await health(a.metrics);
  // Withdraw the test self-host route again so the offline message reaches the
  // native hosted Durable Object and tests its restart persistence separately.
  await exec('python3',['-c','import sqlite3,sys;c=sqlite3.connect(sys.argv[1]);c.execute("DELETE FROM local_device WHERE k=?",(sys.argv[2],));c.commit()',resolve(a.dir,'replica.db'),approvedRelayKey]);
  // Send while B is stopped, then restart actual workerd and B. The
  // ciphertext mailbox must persist, with one durable recipient copy.
  b.child.kill();await new Promise(r=>{if(b.child.exitCode!==null||b.child.signalCode!==null)r();else b.child.once('exit',r);});
  const offline='offline-'+marker;
  const before=relaySubmits;
  const queued=await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',offline]);assert.equal(queued.ok,true);
  for(let i=0;i<12&&relaySubmits===before;i++)await sleep(300);
  assert.ok(relaySubmits>before,'offline message committed via native DO');
  await mf.dispose();mf=new Miniflare(convertV4MiniflareOptions(options));
  b.child=start(binary,b.args,{PEERPACT_RELAY_URL:b.url,PEERPACT_RELAY_TOKEN:relayToken,PEERPACT_RELAY_POLL_ONLY:'1',PEERPACT_SIGNED_ROUTE_SET:'1',PEERPACT_SIGNED_ROUTE_DISPATCH:'1',PEERPACT_RELAY_PROJECT_ID:project});await health(b.metrics);
  let offlineRows;
  for(let i=0;i<15;i++){offlineRows=await dbRows(b,offline);if(offlineRows.length)break;await sleep(600);}
  assert.equal(offlineRows.length,1);
  assert.equal((await dbRows(b,marker)).filter(x=>x[0]===inboundId).length,1);
  assert.equal((await dbRows(a,offline)).filter(x=>x[0]===offlineRows[0][0]).length,1);
  assert.equal(watermarkInvalid,0,'all replay conflicts returned a typed advancing watermark');
  assert.equal(watermarkPending.size,0,'every typed conflict resolved without losing sealed message');
  console.log('bounded submit status counts',submitStatus,'typed advance conflicts',watermarkConflictsWithLast,'same-ciphertext recovered',watermarkRecovered,'invalid conflicts',watermarkInvalid,'unresolved typed',watermarkPending.size,'stages',conflictStages);
  console.log('PASS actual 2-node v2 Board via native project DO & Rust WASM proof; exact IDs; offline mailbox persists across workerd/B restart; submits/drains/acks',relaySubmits,relayDrains,relayAcks);
}finally{
  for(const s of sockets)s.destroy();if(tcpProxy)await new Promise(r=>tcpProxy.close(r));
  for(const c of children.reverse()){c.kill();await new Promise(r=>{if(c.exitCode!==null||c.signalCode!==null)r();else c.once('exit',r);});}
  if(selfProxy)await new Promise(r=>selfProxy.close(r));if(proxy)await new Promise(r=>proxy.close(r));if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});
}
