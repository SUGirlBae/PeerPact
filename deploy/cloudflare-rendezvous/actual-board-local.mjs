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
import http from 'node:http';
import net from 'node:net';
import {nodeIdFor,grantBytes} from './policy.mjs';
const exec=promisify(execFile);
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const project='local-registry-board', audience='local-registry-operator', fixtureOrigin='https://relay.example.org';
const ctl=hex(crypto.getRandomValues(new Uint8Array(32)));
const operator=await crypto.subtle.generateKey('Ed25519',true,['sign','verify']);
const operatorKey=hex(await crypto.subtle.exportKey('raw',operator.publicKey));
const dir=await mkdtemp(resolve(os.tmpdir(),'peerpact-registry-board-'));
const target=resolve(process.env.PEERPACT_TEST_BIN_DIR??resolve(import.meta.dirname,'../../target/debug'));
const binary=resolve(target,'peerpact-node'), relayBin=resolve(target,'peerpact-relay');
const env={...Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PEERPACT_'))),NO_PROXY:'127.0.0.1,localhost',no_proxy:'127.0.0.1,localhost',PEERPACT_COLDSTART:'off',PEERPACT_PEER_BIND:'127.0.0.1',PEERPACT_LOG_LEVEL:'warn'};
const port=()=>new Promise((resolve,reject)=>{const s=net.createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const children=[];let mf, proxy;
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
    const init=await cli(node,['init','--name','node-'+i]);node.key=init.identity.signing_key;node.fp=init.device_fp;node.id=await nodeIdFor(node.key);
    // Explicit test-fixture project row, no real node state involved.
    await exec('python3',['-c','import sqlite3,sys,time;c=sqlite3.connect(sys.argv[1]);c.execute("INSERT OR IGNORE INTO projects(project_id,name,last_seq,created_at,updated_at) VALUES(?,?,0,?,?)",(sys.argv[2],sys.argv[2],int(time.time()*1000),int(time.time()*1000)));c.commit();c.close()',resolve(node.dir,'replica.db'),project]);
    const now=Date.now(),grant={schema:1,audience,nodeId:node.id,nodeKey:node.key,project,origin:fixtureOrigin,epoch:1,sequence:1,nonce:hex(crypto.getRandomValues(new Uint8Array(16))),notBeforeMs:now-1000,expiresAtMs:now+900000,signature:''};
    grant.signature=hex(await crypto.subtle.sign('Ed25519',operator.privateKey,grantBytes(grant)));
    const grantFile=resolve(node.dir,'operator-grant.json');await writeFile(grantFile,JSON.stringify(grant),{mode:0o600});
    const args=['auth','route-sign','--grant',grantFile,'--operator-key',operatorKey,'--audience',audience,'--project-id',project,'--origin',fixtureOrigin,'--ttl-secs','600'];
    assert.equal(await cli(node,args,{allowFailure:true}),null,'must require explicit consent');
    node.pair=await cli(node,[...args,'--confirm']);assert.equal(node.pair.update.nodeKey,node.key);assert.equal(node.pair.update.nodeId,node.id);
    nodes.push(node);
  }
  console.log('actual local node route-sign 2/2, explicit consent refusal PASS');
  const relayPort=await port();const relayDir=resolve(dir,'relay');await mkdir(relayDir,{mode:0o700});
  start(relayBin,['serve','--port',String(relayPort)],{PEERPACT_RELAY_STATE_DIR:relayDir});await health(relayPort);
  const rows=nodes.map(n=>({nodeId:n.id,nodeKey:n.key,project,origins:[fixtureOrigin]}));
  const root=resolve(import.meta.dirname,'..');
  let relaySubmits=0,relayDrains=0,relayAcks=0;
  const options={cf:false,telemetry:{enabled:false},resourcePersistencePath:resolve(dir,'registry'),workers:[{name:'local-board-lab',modulesRoot:root,
    modules:['cloudflare-rendezvous/worker.mjs','cloudflare-rendezvous/policy.mjs','cloudflare-relay/worker.mjs'].map(path=>({type:'ESModule',path:resolve(root,path)})),
    compatibilityDate:'2026-12-01',durableObjects:{ROUTES:{className:'RouteRegistry',useSQLite:true}},
    bindings:{ROUTE_AUDIENCE:audience,ROUTE_OPERATOR_KEY:operatorKey,ROUTE_CONTROL_TOKEN:ctl,ROUTE_ROSTER:JSON.stringify(rows)},
    outboundService:async req=>{
      const u=new URL(req.url);assert.equal(u.origin,fixtureOrigin);
      if(u.pathname==='/v1/relay/submit')relaySubmits++;if(u.pathname==='/v1/relay/drain')relayDrains++;if(u.pathname==='/v1/relay/ack')relayAcks++;
      const headers=Object.fromEntries(req.headers);delete headers.host;delete headers['content-length'];
      const body=req.method==='POST'?Buffer.from(await req.arrayBuffer()):null;
      return new Promise((resolve,reject)=>{
        const c=http.request({hostname:'127.0.0.1',port:relayPort,path:u.pathname+u.search,method:req.method,headers,timeout:5000},r=>{
          const chunks=[];r.on('data',b=>chunks.push(b));r.on('end',()=>resolve(new Response(Buffer.concat(chunks),{status:r.statusCode,headers:r.headers})));
        });c.on('error',reject);c.on('timeout',()=>c.destroy());c.end(body??undefined);
      });
    }
  }]};
  mf=new Miniflare(convertV4MiniflareOptions(options));
  const virtual='https://worker.example.org';
  for(const n of nodes){
    const r=await mf.dispatchFetch(virtual+'/control/v1/node/'+n.id+'/route',{method:'POST',headers:{authorization:'Bearer '+ctl,'content-type':'application/json'},body:JSON.stringify(n.pair)});
    assert.equal(r.status,200);await r.text();
  }
  // Test-only loopback HTTP bridge dispatches HTTPS into actual workerd.
  // No TLS claim: production Worker ingress is HTTPS, lab uses this adapter
  // solely to run Rust clients without modifying machine trust.
  proxy=http.createServer(async(req,res)=>{
    try{
      const chunks=[];for await(const c of req)chunks.push(c);
      const headers={...req.headers};delete headers.host;delete headers['content-length'];delete headers.connection;
      const r=await mf.dispatchFetch(virtual+req.url,{method:req.method,headers,body:req.method==='POST'?Buffer.concat(chunks):undefined});
      res.writeHead(r.status,Object.fromEntries(r.headers));res.end(Buffer.from(await r.arrayBuffer()));
    }catch{res.writeHead(502);res.end();}
  });
  proxy.on('upgrade',(_req,socket)=>socket.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n'));
  await new Promise(r=>proxy.listen(0,'127.0.0.1',r));
  const base='http://127.0.0.1:'+proxy.address().port;
  for(const n of nodes){
    n.url=base+'/n/'+n.id;
    n.args=['--data-dir',n.dir,'--mcp-port',String(n.mcp),'--peer-port',String(n.peer),'--metrics-port',String(n.metrics),'--tunnel-ingress-port',String(n.ingress),'serve'];
    n.child=start(binary,n.args,{PEERPACT_RELAY_URL:n.url,PEERPACT_RELAY_POLL_ONLY:'1'});
    await health(n.metrics);
  }
  const [a,b]=nodes;
  const opener=await cli(a,['auth','bound-open','--project-id',project,'--relay-url',a.url]);
  const openFile=resolve(dir,'open.json');await writeFile(openFile,opener.data.content,{mode:0o600});
  const reply=await cli(b,['auth','bound-reply','--project-id',project,'--in',openFile,'--role','collaborator','--relay-url',b.url]);
  const replyFile=resolve(dir,'reply.json');await writeFile(replyFile,reply.data.content,{mode:0o600});
  const imported=await cli(a,['auth','bound-import','--project-id',project,'--in',replyFile,'--role','collaborator']);
  assert.equal(imported.data.session_established,true);
  const marker='registry-local-'+hex(crypto.getRandomValues(new Uint8Array(6)));
  const sent=await cli(a,['message','--project-id',project,'send','--to',b.fp,'--text',marker]);assert.equal(sent.ok,true);
  let received;
  for(let i=0;i<15;i++){const r=await cli(b,['message','--project-id',project,'read','--limit','50']);received=r.data.messages.filter(m=>JSON.stringify(m).includes(marker));if(received.length)break;await sleep(600);}
  assert.equal(received.length,1,'recipient durable Board exactly one');
  assert.ok(relaySubmits>0&&relayDrains>0&&relayAcks>0,'actual relay via registry protocol observed');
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
  b.child.kill();await new Promise(r=>{if(b.child.exitCode!==null||b.child.signalCode!==null)r();else b.child.once('exit',r);});
  b.child=start(binary,b.args,{PEERPACT_RELAY_URL:b.url,PEERPACT_RELAY_POLL_ONLY:'1'});await health(b.metrics);
  assert.equal((await dbRows(b,marker)).filter(x=>x[0]===inboundId).length,1);
  console.log('PASS actual 2-node v2 Board via real local workerd registry & Rust relay; exact matched durable message ID after recipient restart; submits/drains/acks',relaySubmits,relayDrains,relayAcks);
}finally{
  for(const c of children.reverse()){c.kill();await new Promise(r=>{if(c.exitCode!==null||c.signalCode!==null)r();else c.once('exit',r);});}
  if(proxy)await new Promise(r=>proxy.close(r));if(mf)await mf.dispose();await rm(dir,{recursive:true,force:true});
}
