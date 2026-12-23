// Explicitly invoked bounded public synthetic lab preparation / test.
// Does not log in, deploy, delete Cloudflare resources, or change real nodes.
import {resolve,basename} from 'node:path';
import {mkdir,readFile,writeFile,stat} from 'node:fs/promises';
import assert from 'node:assert/strict';
import {spawn,execFile} from 'node:child_process';
import {promisify} from 'node:util';
import net from 'node:net';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
const exec=promisify(execFile);
const mode=process.argv[2],arg=process.argv[3];
if(!['prepare','test'].includes(mode)||!arg||!basename(arg).startsWith('peerpact-native-public-lab-'))throw Error('use prepare/test with dedicated peerpact-native-public-lab-* directory');
const dir=resolve(arg),binary=resolve(process.env.PEERPACT_TEST_BIN_DIR??resolve(import.meta.dirname,'../../target/debug'),'peerpact-node');
const control=resolve(dir,'lab-control.json');
const useWss=process.env.PEERPACT_PUBLIC_TEST_WSS==='1';
const hex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
const env={...Object.fromEntries(Object.entries(process.env).filter(([k])=>!k.startsWith('PEERPACT_'))),NO_PROXY:'127.0.0.1,localhost',no_proxy:'127.0.0.1,localhost',PEERPACT_COLDSTART:'off',PEERPACT_PEER_BIND:'127.0.0.1',PEERPACT_LOG_LEVEL:'warn'};
const port=()=>new Promise((resolve,reject)=>{const s=net.createServer();s.on('error',reject);s.listen(0,'127.0.0.1',()=>{const p=s.address().port;s.close(()=>resolve(p));});});
const cli=async(n,args)=>{
  const out=await exec(binary,['--data-dir',n.dir,'--mcp-port',String(n.mcp),'--peer-port',String(n.peer),'--metrics-port',String(n.metrics),'--tunnel-ingress-port',String(n.ingress),'--json',...args],{env,timeout:20000,maxBuffer:1<<20});
  return JSON.parse(out.stdout);
};
async function newPorts(n){for(const field of ['mcp','peer','metrics','ingress'])n[field]=await port();}
if(mode==='prepare'){
  // mkdir without recursive fails if directory already exists.
  await mkdir(dir,{mode:0o700});
  const project='native-public-lab-'+hex(crypto.getRandomValues(new Uint8Array(10))),relayToken=hex(crypto.getRandomValues(new Uint8Array(32))),nodes=[];
  for(let i=0;i<2;i++){
    const n={dir:resolve(dir,'node'+i)};await mkdir(n.dir,{mode:0o700});await newPorts(n);
    const init=await cli(n,['init','--name','synthetic-'+i]);
    n.key=init.identity.signing_key;n.fp=init.device_fp;n.id=await nodeIdFor(n.key);
    await exec('python3',['-c','import sqlite3,sys,time;c=sqlite3.connect(sys.argv[1]);c.execute("INSERT OR IGNORE INTO projects(project_id,name,last_seq,created_at,updated_at) VALUES(?,?,0,?,?)",(sys.argv[2],sys.argv[2],int(time.time()*1000),int(time.time()*1000)));c.commit();c.close()',resolve(n.dir,'replica.db'),project]);
    nodes.push(n);
  }
  await writeFile(control,JSON.stringify({schema:1,project,relayToken,nodes,transport:useWss?'wss':'http'}),{flag:'wx',mode:0o600});
  await writeFile(resolve(dir,'cloudflare-secret-bindings.json'),JSON.stringify({NATIVE_RELAY_TOKEN:relayToken,NATIVE_RELAY_ROSTER:JSON.stringify(nodes.map(n=>({nodeId:n.id,nodeKey:n.key,project}))),...(useWss?{NATIVE_RELAY_ENABLE_WS:'1'}:{})}),{flag:'wx',mode:0o600});
  console.log('Prepared two new synthetic local identities and private binding file. No deployment or model calls.');
}else{
  const data=JSON.parse(await readFile(control,'utf8'));
  assert.equal(data.schema,1);assert.equal(data.transport??'http',useWss?'wss':'http');assert.ok(data.project.startsWith('native-public-lab-'));assert.equal(data.nodes.length,2);
  const base=process.env.PEERPACT_PUBLIC_TEST_BASE,parsed=new URL(base);
  assert.equal(parsed.origin,base);assert.equal(parsed.protocol,'https:');
  assert.match(parsed.hostname,/^peerpact-native-relay-lab-[a-z0-9-]+\.[a-z0-9-]+\.workers\.dev$/);
  // No arbitrary remote peer/address; only the exactly selected dedicated
  // Workers lab and the isolated local directories created by prepare.
  for(let i=0;i<2;i++){assert.equal(data.nodes[i].dir,resolve(dir,'node'+i));assert.ok((await stat(data.nodes[i].dir)).isDirectory());await newPorts(data.nodes[i]);}
  const children=[],sleep=ms=>new Promise(r=>setTimeout(r,ms));let expired=false;
  const timer=setTimeout(()=>{expired=true;for(const c of children)c.kill();},90000);
  const stop=async c=>{if(c.exitCode!==null||c.signalCode!==null)return;c.kill();await new Promise(r=>c.once('exit',r));};
  process.once('SIGTERM',()=>{for(const c of children)c.kill();process.exit(143);});
  process.once('SIGINT',()=>{for(const c of children)c.kill();process.exit(130);});
  const start=async n=>{
    if(expired)throw Error('90-second lab deadline');
    n.url=base+'/n/'+n.id;
    n.child=spawn(binary,['--data-dir',n.dir,'--mcp-port',String(n.mcp),'--peer-port',String(n.peer),'--metrics-port',String(n.metrics),'--tunnel-ingress-port',String(n.ingress),'serve'],{env:{...env,PEERPACT_RELAY_URL:n.url,PEERPACT_RELAY_TOKEN:data.relayToken,...(useWss?{PEERPACT_RELAY_WS_ONLY:'1',PEERPACT_RELAY_PROJECT_ID:data.project}:{PEERPACT_RELAY_POLL_ONLY:'1'})},stdio:'ignore'});
    children.push(n.child);
    for(let i=0;i<50;i++){try{if((await fetch('http://127.0.0.1:'+n.metrics+'/health',{signal:AbortSignal.timeout(500)})).ok)return;}catch{}await sleep(100);}
    throw Error('node health timeout');
  };
  const db=async(n,marker)=>JSON.parse((await exec('python3',['-c','import sqlite3,sys,json;c=sqlite3.connect("file:"+sys.argv[1]+"?mode=ro",uri=True);print(json.dumps(c.execute("SELECT msg_id FROM messages WHERE project_id=? AND body_json LIKE ?",(sys.argv[2],"%"+sys.argv[3]+"%")).fetchall()));c.close()',resolve(n.dir,'replica.db'),data.project,marker])).stdout);
  const waitBoard=async(n,marker)=>{for(let i=0;i<40&&!expired;i++){const rows=await db(n,marker);if(rows.length)return rows;await sleep(500);}throw Error('no recipient Board receipt');};
  try{
    const [a,b]=data.nodes;await start(a);await start(b);
    const opener=await cli(a,['auth','bound-open','--project-id',data.project,'--relay-url',a.url]);
    const op=resolve(dir,'opening.json');await writeFile(op,opener.data.content,{mode:0o600});
    const reply=await cli(b,['auth','bound-reply','--project-id',data.project,'--in',op,'--role','collaborator','--relay-url',b.url]);
    const rp=resolve(dir,'reply.json');await writeFile(rp,reply.data.content,{mode:0o600});
    const paired=await cli(a,['auth','bound-import','--project-id',data.project,'--in',rp,'--role','collaborator']);assert.equal(paired.data.session_established,true);
    const marker='public-board-'+hex(crypto.getRandomValues(new Uint8Array(8)));
    const send=await cli(a,['message','--project-id',data.project,'send','--to',b.fp,'--text',marker]);assert.equal(send.ok,true);
    const received=await waitBoard(b,marker);assert.equal(received.length,1);assert.deepEqual(await db(a,marker),received);
    const response='public-reply-'+hex(crypto.getRandomValues(new Uint8Array(8)));
    const back=await cli(b,['message','--project-id',data.project,'send','--to',a.fp,'--text',response]);assert.equal(back.ok,true);
    const returned=await waitBoard(a,response);assert.equal(returned.length,1);assert.deepEqual(await db(b,response),returned);
    await stop(b.child);
    const offline='public-offline-'+hex(crypto.getRandomValues(new Uint8Array(8)));
    const queued=await cli(a,['message','--project-id',data.project,'send','--to',b.fp,'--text',offline]);assert.equal(queued.ok,true);
    await sleep(4000);await start(b);
    const recovered=await waitBoard(b,offline);assert.equal(recovered.length,1);assert.deepEqual(await db(a,offline),recovered);
    assert.deepEqual(await db(b,marker),received);
    console.log('PASS synthetic actual public Board both directions exact durable IDs, offline marker recovered once after restart; selected receiver',useWss?'wss-only':'http-only');
  }finally{clearTimeout(timer);for(const c of children.reverse())await stop(c);}
}
