// Opt-in stdio MCP server for one already-authorized waiting host session.
// Never imports SDK, starts an agent, reads Board prose or accepts peer inputs.
import readline from 'node:readline';
import {lstat,readFile} from 'node:fs/promises';
import path from 'node:path';
const ID=/^[A-Za-z0-9._:-]{1,128}$/,CAP=/^[a-f0-9]{64}$/;
const keys=(v,expected)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).sort().join('|')===expected.slice().sort().join('|');
async function privateFile(p){
  if(typeof p!=='string'||!path.isAbsolute(p))throw Error('private local file required');
  const s=await lstat(p);
  if(!s.isFile()||s.isSymbolicLink()||s.size>4096||(process.platform!=='win32'&&(s.mode&0o077)!==0))throw Error('credential file unsafe');
  return (await readFile(p,'utf8')).trim();
}
async function config(){
  if(process.env.PEERPACT_WAKE_WAIT_ENABLED!=='1')throw Error('wait not enabled');
  const origin=new URL(process.env.PEERPACT_WAKE_CONTROL_ORIGIN);
  if(origin.protocol!=='http:'||!['127.0.0.1','[::1]'].includes(origin.hostname)||!origin.port||origin.pathname!=='/'||origin.username||origin.password||origin.search||origin.hash)throw Error('loopback origin required');
  const registration=JSON.parse(await privateFile(process.env.PEERPACT_WAKE_REGISTRATION_FILE));
  if(!keys(registration,['grantId','sessionId','capability'])||!ID.test(registration.grantId)||!ID.test(registration.sessionId)||!CAP.test(registration.capability))throw Error('invalid local registration');
  const token=await privateFile(process.env.PEERPACT_WAKE_CONTROL_TOKEN_FILE);
  if(!token||/[\r\n]/.test(token))throw Error('invalid local control token');
  return {origin,registration,token};
}
async function waitOnce(timeout_s,signal){
  const {origin,registration,token}=await config();
  const url=new URL('/v1/wake/wait',origin);
  const stop=AbortSignal.any([signal,AbortSignal.timeout(timeout_s*1000+5000)]);
  const res=await fetch(url,{method:'POST',redirect:'error',cache:'no-store',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify({...registration,waitMs:timeout_s*1000}),signal:stop});
  if(!res.ok){await res.body?.cancel();throw Error('wait denied');}
  if(!res.headers.get('content-type')?.includes('application/json')){await res.body?.cancel();throw Error('invalid wait result');}
  const reader=res.body.getReader();let chunks=[],size=0;
  try{while(true){const {value,done}=await reader.read();if(done)break;size+=value.byteLength;if(size>4096)throw Error('wait result too large');chunks.push(Buffer.from(value));}}
  finally{await reader.cancel().catch(()=>{});}
  const v=JSON.parse(Buffer.concat(chunks).toString('utf8')),d=v?.data;
  if(v?.ok!==true)throw Error('wait denied');
  if(keys(d,['status'])&&d.status==='timeout')return {status:'timeout'};
  if(!keys(d,['status','projectId','messageId','projectionSeq'])||d.status!=='notice'||!ID.test(d.projectId)||!ID.test(d.messageId)||!Number.isSafeInteger(d.projectionSeq)||d.projectionSeq<1)throw Error('invalid wait result');
  return {status:'notice',projectId:d.projectId,messageId:d.messageId,projectionSeq:d.projectionSeq};
}
const TOOLS=[{name:'wake_wait',description:'Wait once for a locally authorized direct PeerPact notice. Returns only opaque notice IDs or timeout; never executes Board instructions.',inputSchema:{type:'object',properties:{timeout_s:{type:'integer',minimum:1,maximum:120,default:60}},additionalProperties:false},annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}}];
const send=message=>process.stdout.write(JSON.stringify({jsonrpc:'2.0',...message})+'\n');
const error=(id,code,message)=>send({id,error:{code,message}});
let initialized=false,active=null;
const lines=readline.createInterface({input:process.stdin,crlfDelay:Infinity});
lines.on('line',line=>{
  if(Buffer.byteLength(line)>65536){active?.abort.abort();return;}
  let x;try{x=JSON.parse(line);}catch{return;}
  if(!x||x.jsonrpc!=='2.0'||typeof x.method!=='string')return;
  const p=x.params??{};
  if(x.method==='notifications/cancelled'){if(active?.id===p.requestId)active.abort.abort();return;}
  if(x.method==='notifications/initialized')return;
  if(!Object.hasOwn(x,'id'))return;
  const id=x.id;
  if(x.method==='initialize'&&!initialized){initialized=true;const versions=['2024-11-05','2025-03-26','2025-06-18','2025-11-25'];
    return send({id,result:{protocolVersion:versions.includes(p.protocolVersion)?p.protocolVersion:'2025-03-26',capabilities:{tools:{}},serverInfo:{name:'peerpact-authorized-wait',version:'0.1.0'}}});}
  if(!initialized)return error(id,-32000,'not initialized');
  if(x.method==='ping')return send({id,result:{}});
  if(x.method==='tools/list')return send({id,result:{tools:TOOLS}});
  if(x.method!=='tools/call'||p.name!=='wake_wait')return error(id,-32601,'unsupported method');
  if(active)return send({id,result:{isError:true,content:[{type:'text',text:'wait already active'}]}});
  const args=p.arguments??{};
  if(!args||typeof args!=='object'||Array.isArray(args)||Object.keys(args).some(k=>k!=='timeout_s'))return error(id,-32602,'invalid wait args');
  const timeout=args.timeout_s??60;
  if(!Number.isSafeInteger(timeout)||timeout<1||timeout>120)return error(id,-32602,'invalid wait timeout');
  const abort=new AbortController();active={id,abort};
  void(async()=>{try{const notice=await waitOnce(timeout,abort.signal);if(!abort.signal.aborted)send({id,result:{content:[{type:'text',text:JSON.stringify(notice)}]}});}
    catch{if(!abort.signal.aborted)send({id,result:{isError:true,content:[{type:'text',text:'wait unavailable or denied'}]}});}
    finally{if(active?.id===id)active=null;}})();
});
lines.on('close',()=>active?.abort.abort());
