// Explicitly admitted, HTTP-only rendezvous lab. The Durable Object is private
// control-plane state; it never receives a relay frame or opens a socket.
import {initialRouteState,nodeIdFor,parseRelayPath,resolveInternalRoute,transitionRoute} from './policy.mjs';
import {proxyRelay} from '../cloudflare-relay/worker.mjs';
const CONTROL=/^\/control\/v1\/node\/([0-9a-f]{64})\/(route|revoke)$/;
const methods=new Map([['/health','GET'],['/v1/relay/register','POST'],['/v1/relay/submit','POST'],['/v1/relay/drain','GET'],['/v1/relay/ack','POST'],['/v1/relay/ws','GET']]);
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const exact=(v,fields)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===fields.length&&fields.every(k=>Object.hasOwn(v,k));
const json=(status,body)=>new Response(JSON.stringify(body),{status,headers:{'content-type':'application/json','cache-control':'no-store'}});
const deny=(status,error)=>json(status,{ok:false,error});
const publicHttps=v=>{try{
  const u=new URL(v);return typeof v==='string'&&u.origin===v&&u.protocol==='https:'&&!u.port&&!u.username&&!u.password&&
    /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(u.hostname)&&!/^\d+(?:\.\d+){3}$/.test(u.hostname)&&
    !/\.(?:localhost|local|localdomain|internal|lan|home\.arpa|onion|invalid|test|example)$/.test(u.hostname);
}catch{return false;}};
let rosterCache=null;
async function roster(env){
  if(!token(env?.ROUTE_AUDIENCE)||!hex(env?.ROUTE_OPERATOR_KEY))return null;
  // Cloudflare's per-variable limit is 5 KB. A bounded number of immutable
  // operator-provided shards covers 50 ordinary nodes without a public index.
  const parts=[env.ROUTE_ROSTER,...Array.from({length:16},(_,i)=>env['ROUTE_ROSTER_'+(i+1)])].filter(v=>v!==undefined);
  if(parts.length<1||parts.some(v=>typeof v!=='string'||new TextEncoder().encode(v).length>5000))return null;
  const cacheKey=JSON.stringify([env.ROUTE_AUDIENCE,env.ROUTE_OPERATOR_KEY,parts]);
  if(rosterCache?.key===cacheKey)return rosterCache.result;
  const result=await validateRosterParts(parts);
  rosterCache={key:cacheKey,result};
  return result;
}
async function validateRosterParts(parts){
  let rows=[];try{for(const part of parts){const value=JSON.parse(part);if(!Array.isArray(value))return null;rows.push(...value);}}catch{return null;}
  if(rows.length<1||rows.length>50)return null;
  const out=new Map();
  for(const row of rows){
    if(!exact(row,['nodeId','nodeKey','project','origins'])||!hex(row.nodeId)||!hex(row.nodeKey)||!token(row.project)||
        !Array.isArray(row.origins)||row.origins.length<1||row.origins.length>8||!row.origins.every(publicHttps)||
        out.has(row.nodeId)||await nodeIdFor(row.nodeKey)!==row.nodeId)return null;
    out.set(row.nodeId,row);
  }
  return out;
}
async function controlAuthorized(request,env){
  const secret=env?.ROUTE_CONTROL_TOKEN, actual=request.headers.get('authorization')??'';
  if(typeof secret!=='string'||secret.length<32||secret.length>512||actual.length>520||!actual.startsWith('Bearer '))return false;
  const encoder=new TextEncoder();
  const [a,b]=await Promise.all([crypto.subtle.digest('SHA-256',encoder.encode(actual.slice(7))),crypto.subtle.digest('SHA-256',encoder.encode(secret))]);
  let different=0;const aa=new Uint8Array(a),bb=new Uint8Array(b);
  for(let i=0;i<aa.length;i++)different|=aa[i]^bb[i];
  return different===0;
}
async function boundedBytes(request,limit){
  const size=request.headers.get('content-length');
  if(size!==null&&(!/^\d+$/.test(size)||Number(size)>limit))throw Error('size');
  const reader=request.body?.getReader();if(!reader)return new Uint8Array();
  const chunks=[];let total=0;
  try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>limit){await reader.cancel();throw Error('size');}chunks.push(value);}}
  finally{reader.releaseLock();}
  const out=new Uint8Array(total);let off=0;for(const part of chunks){out.set(part,off);off+=part.length;}
  return out;
}
async function readJson(request,limit){
  if(!/^application\/json(?:\s*;.*)?$/i.test(request.headers.get('content-type')??'')||
     !['','identity'].includes(request.headers.get('content-encoding')??''))throw Error('format');
  const bytes=await boundedBytes(request,limit);
  return {bytes,value:JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes))};
}
function identity(row,env){return {audience:env.ROUTE_AUDIENCE,nodeId:row.nodeId,nodeKey:row.nodeKey,project:row.project};}
function sameIdentity(state,expected){return state.audience===expected.audience&&state.nodeId===expected.nodeId&&state.nodeKey===expected.nodeKey&&state.project===expected.project;}
function internalRequest(op,payload){
  return new Request('https://registry.invalid/'+op,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(payload)});
}
export class RouteRegistry {
  constructor(ctx,env){this.ctx=ctx;this.env=env;
    ctx.storage.sql.exec('CREATE TABLE IF NOT EXISTS route (slot INTEGER PRIMARY KEY CHECK(slot=1), state TEXT NOT NULL)');
  }
  load(){const rows=[...this.ctx.storage.sql.exec('SELECT state FROM route WHERE slot = 1')];return rows.length?JSON.parse(rows[0].state):null;}
  save(state){this.ctx.storage.sql.exec('INSERT INTO route(slot,state) VALUES(1,?) ON CONFLICT(slot) DO UPDATE SET state=excluded.state',JSON.stringify(state));}
  async fetch(request){
    try{
      if(request.method!=='POST')return deny(405,'method');
      const op=new URL(request.url).pathname;
      if(!['/resolve','/update','/revoke'].includes(op))return deny(404,'not found');
      const {value:v}=await readJson(request,16384);
      const rows=await roster(this.env);const row=rows?.get(v.nodeId);
      if(!row)return deny(404,'not admitted');
      const expected=identity(row,this.env);
      const current=this.load();if(current&&!sameIdentity(current,expected))return deny(409,'identity changed');
      if(op==='/resolve'){
        const upstream=current&&resolveInternalRoute(current,{nodeId:row.nodeId,now:Date.now()});
        if(!upstream||!row.origins.includes(upstream))return deny(503,'route unavailable');
        return json(200,{upstream,expiresAtMs:current.expiresAtMs,project:row.project});
      }
      if(op==='/revoke'){
        // No generic public reactivation; preserve high-watermark tombstone.
        this.ctx.storage.transactionSync(()=>{
          const latest=this.load()??initialRouteState(expected);
          if(!sameIdentity(latest,expected))throw Error('identity');
          this.save({...latest,revoked:true});
        });
        return json(200,{ok:true,revoked:true});
      }
      if(!row.origins.includes(v.update?.origin))return deny(403,'origin not admitted');
      const snapshot=current??initialRouteState(expected);
      const result=await transitionRoute({state:snapshot,grant:v.grant,update:v.update,operatorKey:this.env.ROUTE_OPERATOR_KEY,now:Date.now()});
      if(result.status!=='accepted')return deny(result.status==='rate'?429:409,result.status);
      // Signature awaits can interleave. Compare exact durable snapshot under
      // one synchronous SQLite transaction; reject stale writes, no blind retry.
      const committed=this.ctx.storage.transactionSync(()=>{
        const latest=this.load();
        if(JSON.stringify(latest)!==JSON.stringify(current))return false;
        if(result.state.expiresAtMs<=Date.now())return false;
        this.save(result.state);return true;
      });
      return committed?json(200,{ok:true,sequence:result.state.sequence,expiresAtMs:result.state.expiresAtMs}):deny(409,'route raced');
    }catch{return deny(503,'registry unavailable');}
  }
}
export async function rendezvous(request,env,upstreamFetch=fetch){
  const url=new URL(request.url);if(url.protocol!=='https:')return deny(400,'HTTPS required');
  const control=url.pathname.match(CONTROL), path=parseRelayPath(url.pathname);
  if(!control&&!path)return deny(404,'not found');
  if(control&&(!await controlAuthorized(request,env)||request.method!=='POST'||url.search))return deny(403,'control denied');
  const rows=await roster(env);if(!rows||!env.ROUTES)return deny(503,'registry unavailable');
  const nodeId=control?control[1]:path.nodeId,row=rows.get(nodeId);
  if(!row)return deny(404,'not admitted'); // no arbitrary DO creation
  if(!control){
    if(methods.get(path.relayPath)!==request.method)return deny(405,'method');
    if(path.relayPath==='/v1/relay/ws')return deny(503,'use authenticated HTTP drain'); // finite lease-safe lab
    if(request.headers.has('upgrade')||url.search.length>4096)return deny(400,'invalid request');
  }
  try{
    const stub=env.ROUTES.get(env.ROUTES.idFromName(nodeId));
    if(control){
      if(control[2]==='revoke'){if((await boundedBytes(request,1)).length!==0)return deny(400,'body not allowed');
        return await stub.fetch(internalRequest('revoke',{nodeId}));}
      const {value}=await readJson(request,8192);
      if(!exact(value,['grant','update'])||value.update?.nodeId!==nodeId||value.grant?.nodeId!==nodeId)return deny(400,'invalid update');
      return await stub.fetch(internalRequest('update',{nodeId,...value}));
    }
    // Limit requests to the explicitly enrolled project and sender full key.
    // Upstream MUST still verify actual signatures and its bearer policy.
    const authorized=key=>[...rows.values()].some(r=>r.project===row.project&&r.nodeKey===key);
    let body;
    if(path.relayPath==='/health'){if(url.search)return deny(400,'invalid query');}
    else if(request.method==='POST'){
      if(url.search)return deny(400,'invalid query');
      const data=await readJson(request,256*1024);body=data.bytes;
      const key=path.relayPath==='/v1/relay/ack'?request.headers.get('x-peerpact-pubkey'):data.value?.pubkey_hex;
      if(data.value?.project_id!==row.project||!authorized(key))return deny(403,'project or peer denied');
    }else{
      if(url.searchParams.getAll('project_id').length!==1||url.searchParams.get('project_id')!==row.project||
         !authorized(request.headers.get('x-peerpact-pubkey')))return deny(403,'project or peer denied');
    }
    const status=await stub.fetch(internalRequest('resolve',{nodeId}));
    if(!status.ok)return deny(503,'route unavailable');
    const admitted=await status.json();
    if(admitted.project!==row.project||admitted.expiresAtMs<=Date.now()||!row.origins.includes(admitted.upstream)||admitted.upstream===url.origin)return deny(503,'route unavailable');
    const rewritten=new Request(url.origin+path.relayPath+url.search,{method:request.method,headers:request.headers,body});
    const remaining=admitted.expiresAtMs-Date.now();
    if(remaining<=0)return deny(503,'route unavailable');
    return await proxyRelay(rewritten,{RELAY_UPSTREAM:admitted.upstream},(target,options)=>
      upstreamFetch(target,{...options,signal:AbortSignal.timeout(Math.min(15000,remaining))}));
  }catch{return deny(400,'request unavailable');}
}
export default {fetch(request,env){return rendezvous(request,env);}};
