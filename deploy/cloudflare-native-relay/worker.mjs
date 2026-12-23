// Native project-scoped relay. SQLite state is ciphertext only; no origin
// fetch, no arbitrary route registration, no hosted model/provider.
import wasm from './generated/peerpact_relay_core_bg.wasm';
import {initSync,inspect_wire,advances,next_sequence,ack_sequence,render_wire,public_fingerprint} from './generated/peerpact_relay_core.js';
initSync({module:wasm});
const methods=new Map([['/health','GET'],['/v1/relay/register','POST'],['/v1/relay/submit','POST'],['/v1/relay/drain','GET'],['/v1/relay/ack','POST'],['/v1/relay/ws','GET']]);
const pathRE=/^\/n\/([0-9a-f]{64})(\/(?:health|v1\/relay\/(?:register|submit|drain|ack|ws)))$/;
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const json=(s,b)=>new Response(JSON.stringify(b),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
const deny=(s,e)=>json(s,{ok:false,error:e});
const wire=(s,b)=>new Response(render_wire(JSON.stringify(b)),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
const pad=v=>v.padStart(20,'0');
const decimal=v=>v.replace(/^0+(?=\d)/,'');
const MAX_FRAMES=64,MAX_MAILBOX_BYTES=512*1024,MAX_PROJECT_BYTES=8*1024*1024;
let cache=null;
async function roster(env){
  const shards=[env.NATIVE_RELAY_ROSTER,...Array.from({length:16},(_,i)=>env['NATIVE_RELAY_ROSTER_'+(i+1)])].filter(v=>v!==undefined);
  if(!shards.length||shards.some(x=>typeof x!=='string'||new TextEncoder().encode(x).length>5000))return null;
  const key=JSON.stringify(shards);if(cache?.key===key)return cache.rows;
  let all=[];try{for(const shard of shards){const value=JSON.parse(shard);if(!Array.isArray(value))return null;all.push(...value);}}catch{return null;}
  if(!all.length||all.length>50)return null;
  const rows=new Map(),scopeFp=new Set();
  for(const v of all){
    if(!exact(v,['nodeId','nodeKey','project'])||!hex(v.nodeId)||!hex(v.nodeKey)||!token(v.project)||rows.has(v.nodeId))return null;
    const expected=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-node-route-v1:'+v.nodeKey))),n=>n.toString(16).padStart(2,'0')).join('');
    const fp=public_fingerprint(v.nodeKey),p=v.project+':'+fp;
    if(!fp||expected!==v.nodeId||scopeFp.has(p))return null;
    scopeFp.add(p);rows.set(v.nodeId,{...v,fp});
  }
  cache={key,rows};return rows;
}
async function bearer(request,env){
  const secret=env.NATIVE_RELAY_TOKEN,actual=request.headers.get('authorization')??'';
  if(typeof secret!=='string'||secret.length<32||secret.length>512||actual.length>520||!actual.startsWith('Bearer '))return false;
  const e=new TextEncoder();const [a,b]=await Promise.all([crypto.subtle.digest('SHA-256',e.encode(actual.slice(7))),crypto.subtle.digest('SHA-256',e.encode(secret))]);
  const x=new Uint8Array(a),y=new Uint8Array(b);let diff=0;for(let i=0;i<x.length;i++)diff|=x[i]^y[i];return diff===0;
}
async function limitedBody(request,limit=256*1024){
  if(!/^application\/json(?:\s*;.*)?$/i.test(request.headers.get('content-type')??'')||!['','identity'].includes(request.headers.get('content-encoding')??''))throw Error('body');
  const n=request.headers.get('content-length');if(n!==null&&(!/^\d+$/.test(n)||Number(n)>limit))throw Error('size');
  const reader=request.body?.getReader();if(!reader)throw Error('body');
  const arr=[];let total=0;try{while(true){const {done,value}=await reader.read();if(done)break;total+=value.length;if(total>limit){await reader.cancel();throw Error('size');}arr.push(value);}}finally{reader.releaseLock();}
  const data=new Uint8Array(total);let at=0;for(const a of arr){data.set(a,at);at+=a.length;}return new TextDecoder('utf-8',{fatal:true}).decode(data);
}
export class ProjectRelay {
  constructor(ctx,env){this.ctx=ctx;this.env=env;
    const sql=ctx.storage.sql;
    sql.exec('CREATE TABLE IF NOT EXISTS meta (slot INTEGER PRIMARY KEY CHECK(slot=1), project TEXT NOT NULL)');
    sql.exec('CREATE TABLE IF NOT EXISTS mailbox (peer TEXT PRIMARY KEY, pubkey TEXT NOT NULL, sender_wm TEXT NOT NULL, next_seq TEXT NOT NULL, acked TEXT NOT NULL, queued INTEGER NOT NULL, bytes INTEGER NOT NULL)');
    sql.exec('CREATE TABLE IF NOT EXISTS frame (recipient TEXT NOT NULL, delivery_seq TEXT NOT NULL, sender TEXT NOT NULL, watermark TEXT NOT NULL, ciphertext TEXT NOT NULL, ciphertext_hash TEXT NOT NULL, ciphertext_len INTEGER NOT NULL, PRIMARY KEY(recipient,delivery_seq))');
  }
  one(q,...params){return [...this.ctx.storage.sql.exec(q,...params)][0]??null;}
  run(q,...params){this.ctx.storage.sql.exec(q,...params);}
  mailbox(peer){return this.one('SELECT * FROM mailbox WHERE peer=?',peer);}
  async fetch(request){
    try{
      const rows=await roster(this.env),alias=request.headers.get('x-peerpact-native-alias'),row=rows?.get(alias);
      if(!row)return deny(404,'not admitted');
      const project=row.project,url=new URL(request.url),path=url.pathname;
      if(methods.get(path)!==request.method)return deny(405,'method');
      if(path==='/health')return json(200,{status:'ok',role:'relay'});
      if(path==='/v1/relay/ws')return deny(503,'HTTP-only lab; use signed drain');
      if(!await bearer(request,this.env))return deny(401,'relay bearer required');
      let body='',peer='';
      const action=path.split('/').at(-1);
      if(request.method==='POST'){if(url.search)return deny(400,'query');body=await limitedBody(request);}
      else{
        if(url.searchParams.getAll('project_id').length!==1||url.searchParams.get('project_id')!==project||url.searchParams.getAll('peer').length!==1)return deny(403,'project mismatch');
        peer=url.searchParams.get('peer');
      }
      const proof=JSON.parse(inspect_wire(action,body,project,peer,request.headers.get('x-peerpact-pubkey')??'',request.headers.get('x-peerpact-ts')??'',request.headers.get('x-peerpact-sig')??'',String(Date.now())));
      if(!proof.ok)return deny(proof.status,proof.error);
      const allowed=(fp,key)=>[...rows.values()].some(v=>v.project===project&&v.fp===fp&&(key===undefined||v.nodeKey===key));
      if(!allowed(proof.peer,proof.key)||action==='submit'&&!allowed(proof.to))return deny(403,'peer not admitted');
      return this.ctx.storage.transactionSync(()=>{
        const meta=this.one('SELECT project FROM meta WHERE slot=1');
        if(meta&&meta.project!==project)return deny(403,'scope conflict');
        if(!meta)this.run('INSERT INTO meta(slot,project) VALUES(1,?)',project);
        const m=this.mailbox(proof.peer);
        if(action==='register'){
          if(m&&m.pubkey!==proof.key)return deny(403,'peer public key mismatch');
          if(!m)this.run('INSERT INTO mailbox(peer,pubkey,sender_wm,next_seq,acked,queued,bytes) VALUES(?,?,?,?,?,0,0)',proof.peer,proof.key,pad('0'),pad('0'),pad('0'));
          return wire(200,{ok:true,project_id:project,peer:proof.peer,last_watermark:m?decimal(m.sender_wm):'0'});
        }
        if(!m||m.pubkey!==proof.key)return deny(403,'peer not registered or public key mismatch');
        if(action==='submit'){
          if(!advances(decimal(m.sender_wm),proof.watermark))return wire(409,{ok:false,error:'replay',last_watermark:decimal(m.sender_wm)});
          const target=this.mailbox(proof.to);if(!target)return deny(404,'unknown mailbox');
          const total=this.one('SELECT COALESCE(SUM(bytes),0) AS total FROM mailbox').total;
          if(target.queued>=MAX_FRAMES||target.bytes+proof.ciphertext_len>MAX_MAILBOX_BYTES||total+proof.ciphertext_len>MAX_PROJECT_BYTES)return deny(429,'mailbox capacity');
          const next=next_sequence(decimal(target.next_seq));if(!next)return deny(429,'sequence exhausted');
          this.run('INSERT INTO frame(recipient,delivery_seq,sender,watermark,ciphertext,ciphertext_hash,ciphertext_len) VALUES(?,?,?,?,?,?,?)',proof.to,pad(next),proof.peer,pad(proof.watermark),proof.ciphertext,proof.ciphertext_hash,proof.ciphertext_len);
          this.run('UPDATE mailbox SET next_seq=?,queued=queued+1,bytes=bytes+? WHERE peer=?',pad(next),proof.ciphertext_len,proof.to);
          this.run('UPDATE mailbox SET sender_wm=? WHERE peer=?',pad(proof.watermark),proof.peer);
          return wire(200,{ok:true,watermark:proof.watermark,delivery_seq:next,ciphertext_len:proof.ciphertext_len,ciphertext_hash:proof.ciphertext_hash});
        }
        if(action==='drain'){
          const frames=[...this.ctx.storage.sql.exec('SELECT delivery_seq,sender,watermark,ciphertext,ciphertext_hash,ciphertext_len FROM frame WHERE recipient=? AND delivery_seq>? ORDER BY delivery_seq',proof.peer,m.acked)].map(f=>({project_id:project,peer:f.sender,watermark:decimal(f.watermark),delivery_seq:decimal(f.delivery_seq),ciphertext:f.ciphertext,ciphertext_hash:f.ciphertext_hash,ciphertext_len:f.ciphertext_len}));
          return wire(200,{ok:true,project_id:project,count:frames.length,frames});
        }
        if(action==='ack'){
          const next=ack_sequence(decimal(m.acked),decimal(m.next_seq),proof.watermark);if(!next)return deny(400,'future acknowledgement');
          if(pad(next)!==m.acked){
            const cut=this.one('SELECT COUNT(*) AS count,COALESCE(SUM(ciphertext_len),0) AS bytes FROM frame WHERE recipient=? AND delivery_seq<=?',proof.peer,pad(next));
            this.run('DELETE FROM frame WHERE recipient=? AND delivery_seq<=?',proof.peer,pad(next));
            this.run('UPDATE mailbox SET acked=?,queued=queued-?,bytes=bytes-? WHERE peer=?',pad(next),cut.count,cut.bytes,proof.peer);
          }
          return wire(200,{ok:true,project_id:project,peer:proof.peer,delivered_watermark:next});
        }
        return deny(404,'not found');
      });
    }catch{return deny(503,'relay unavailable');}
  }
}
export default {async fetch(request,env){
  const url=new URL(request.url),m=url.pathname.match(pathRE);
  if(url.protocol!=='https:'||!m)return deny(404,'not found');
  const rows=await roster(env);if(!rows)return deny(503,'relay unavailable');
  const row=rows.get(m[1]),path=m[2];
  if(!row)return deny(404,'not admitted');
  if(methods.get(path)!==request.method)return deny(405,'method');
  if(path!=='/health'&&!await bearer(request,env))return deny(401,'relay bearer required');
  if(path==='/v1/relay/ws')return deny(503,'HTTP-only lab; use signed drain');
  if(request.headers.has('upgrade')||url.search.length>4096)return deny(400,'invalid request');
  if(path==='/health'&&url.search)return deny(400,'invalid query');
  try{
    const headers=new Headers(request.headers);headers.delete('x-peerpact-native-alias');headers.set('x-peerpact-native-alias',row.nodeId);
    const stub=env.PROJECTS.get(env.PROJECTS.idFromName(row.project));
    const internal=new Request('https://relay.internal'+path+url.search,{method:request.method,headers,body:request.method==='POST'?request.body:undefined});
    return await stub.fetch(internal);
  }catch{return deny(503,'relay unavailable');}
}};
