// Native project-scoped relay. SQLite state is ciphertext only; no origin
// fetch, no arbitrary route registration, no hosted model/provider.
import wasm from './generated/peerpact_relay_core_bg.wasm';
import {initSync,inspect_wire,advances,next_sequence,ack_sequence,render_wire,public_fingerprint,inspect_ws_ack,inspect_renewal} from './generated/peerpact_relay_core.js';
import {MAX_GRANT_MS,NODE_MINUTE,NODE_DAY,PROJECT_MINUTE,PROJECT_DAY,quotaNext,wsLeaseMs} from './closed-beta-policy.mjs';
import {GrantLifecycle,lifecycle,validLifecycleRow} from './grant-lifecycle.mjs';
initSync({module:wasm});
const methods=new Map([['/health','GET'],['/v1/relay/register','POST'],['/v1/relay/submit','POST'],['/v1/relay/drain','GET'],['/v1/relay/ack','POST'],['/v1/relay/ws','GET'],['/v1/relay/renew-challenge','POST'],['/v1/relay/renew-rotate','POST']]);
const pathRE=/^\/n\/([0-9a-f]{64})(\/(?:health|v1\/relay\/(?:register|submit|drain|ack|ws|renew-challenge|renew-rotate)))$/;
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const exact=(v,k)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===k.length&&k.every(x=>Object.hasOwn(v,x));
const json=(s,b)=>new Response(JSON.stringify(b),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
const deny=(s,e)=>json(s,{ok:false,error:e});
const wire=(s,b)=>new Response(render_wire(JSON.stringify(b)),{status:s,headers:{'content-type':'application/json','cache-control':'no-store'}});
const pad=v=>v.padStart(20,'0');
const decimal=v=>v.replace(/^0+(?=\d)/,'');
const MAX_FRAMES=64,MAX_MAILBOX_BYTES=512*1024,MAX_PROJECT_BYTES=8*1024*1024;
const closedBeta=env=>env.NATIVE_RELAY_CLOSED_BETA==='1';
const leaseMs=env=>wsLeaseMs(env.NATIVE_RELAY_WS_LEASE_MS,closedBeta(env)&&lifecycle(env));
const live=(env,row)=>!!row&&(!closedBeta(env)||(lifecycle(env)?!row.revoked&&row.renewableUntilMs>Date.now():row.expiresAtMs>Date.now()));
const generationFor=(env,row,legacy)=>closedBeta(env)?row?row.grantId+':'+row.credentialHash:null:legacy;
const toHex=b=>Array.from(new Uint8Array(b),n=>n.toString(16).padStart(2,'0')).join('');
async function credentialDigest(raw){
  return toHex(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+raw)));
}
function equalDigest(a,b){
  if(!hex(a)||!hex(b))return false;
  let diff=0;for(let i=0;i<64;i++)diff|=a.charCodeAt(i)^b.charCodeAt(i);return diff===0;
}
let cache=null;
const wsEnabled=env=>env.NATIVE_RELAY_ENABLE_WS==='1';
async function bearerGeneration(env){
  if(closedBeta(env))return null;
  const secret=env.NATIVE_RELAY_TOKEN;
  if(typeof secret!=='string'||secret.length<32||secret.length>512)return null;
  return Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-ws-lease-v1:'+secret))),n=>n.toString(16).padStart(2,'0')).join('');
}
function closeSocket(ws,code=1008){try{ws.close(code,'session closed');}catch{}}
function wsArgs(url){
  const keys=['project_id','peer','pubkey','ts','sig'];
  if([...url.searchParams.keys()].length!==keys.length||keys.some(k=>url.searchParams.getAll(k).length!==1))return null;
  return Object.fromEntries(keys.map(k=>[k,url.searchParams.get(k)]));
}
async function roster(env){
  const shards=[env.NATIVE_RELAY_ROSTER,...Array.from({length:16},(_,i)=>env['NATIVE_RELAY_ROSTER_'+(i+1)])].filter(v=>v!==undefined);
  if(!shards.length||shards.some(x=>typeof x!=='string'||new TextEncoder().encode(x).length>5000))return null;
  const beta=closedBeta(env),renew=lifecycle(env),audience=env.NATIVE_RELAY_LIFECYCLE_AUDIENCE;
  if(renew&&(!beta||!hex(audience)))return null;
  const key=JSON.stringify([beta,renew,audience,shards]);if(cache?.key===key)return cache.rows;
  let all=[];try{for(const shard of shards){const value=JSON.parse(shard);if(!Array.isArray(value))return null;all.push(...value);}}catch{return null;}
  if(!all.length||all.length>50)return null;
  const rows=new Map(),scopeFp=new Set(),credentials=new Set(),grants=new Set(),projects=new Set();
  for(const v of all){
    if(!exact(v,renew?['nodeId','nodeKey','project','credentialHash','grantId','expiresAtMs','membershipEpoch','renewableUntilMs','revoked']:beta?['nodeId','nodeKey','project','credentialHash','grantId','expiresAtMs']:['nodeId','nodeKey','project'])||!hex(v.nodeId)||!hex(v.nodeKey)||!token(v.project)||rows.has(v.nodeId))return null;
    if(beta){
      if(!hex(v.credentialHash)||typeof v.grantId!=='string'||!/^[0-9a-f]{32}$/.test(v.grantId)||!Number.isSafeInteger(v.expiresAtMs)||v.expiresAtMs<=0||v.expiresAtMs>Date.now()+MAX_GRANT_MS||credentials.has(v.credentialHash)||grants.has(v.grantId))return null;
      if(renew&&!validLifecycleRow(v,Date.now()))return null;
      credentials.add(v.credentialHash);grants.add(v.grantId);projects.add(v.project);
      // Closed beta is deliberately limited to two operator-approved projects.
      if(projects.size>2)return null;
    }
    const expected=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-node-route-v1:'+v.nodeKey))),n=>n.toString(16).padStart(2,'0')).join('');
    const fp=public_fingerprint(v.nodeKey),p=v.project+':'+fp;
    if(!fp||expected!==v.nodeId||scopeFp.has(p))return null;
    scopeFp.add(p);rows.set(v.nodeId,{...v,fp,...(renew?{lifecycleAudience:audience}:{})});
  }
  if(beta){const dayBudget=Math.floor(PROJECT_DAY/projects.size);for(const row of rows.values())row.dayBudget=dayBudget;}
  cache={key,rows};return rows;
}
async function bearer(request,env,row){
  if(closedBeta(env)){
    const actual=request.headers.get('authorization')??'';
    if(!live(env,row)||!/^Bearer [0-9a-f]{64}$/.test(actual))return false;
    return equalDigest(await credentialDigest(actual.slice(7)),row.credentialHash);
  }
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
    if(lifecycle(env))this.grants=new GrantLifecycle(ctx.storage);
    else if([...sql.exec("SELECT name FROM sqlite_master WHERE type='table' AND name='membership'")].length){
      // A static-beta configuration rollback must not re-enable bootstrap
      // credentials after a lifecycle rotation or durable revocation.
      this.lifecycleDowngraded=[...sql.exec('SELECT alias FROM membership LIMIT 1')].length>0;
    }
    sql.exec('CREATE TABLE IF NOT EXISTS meta (slot INTEGER PRIMARY KEY CHECK(slot=1), project TEXT NOT NULL)');
    sql.exec('CREATE TABLE IF NOT EXISTS mailbox (peer TEXT PRIMARY KEY, pubkey TEXT NOT NULL, sender_wm TEXT NOT NULL, next_seq TEXT NOT NULL, acked TEXT NOT NULL, queued INTEGER NOT NULL, bytes INTEGER NOT NULL)');
    sql.exec('CREATE TABLE IF NOT EXISTS quota (subject TEXT PRIMARY KEY, minute INTEGER NOT NULL, minute_calls INTEGER NOT NULL, day INTEGER NOT NULL, day_calls INTEGER NOT NULL)');
    sql.exec('CREATE TABLE IF NOT EXISTS ws_session (peer TEXT PRIMARY KEY, signed_at TEXT NOT NULL)');
    sql.exec('CREATE TABLE IF NOT EXISTS frame (recipient TEXT NOT NULL, delivery_seq TEXT NOT NULL, sender TEXT NOT NULL, watermark TEXT NOT NULL, ciphertext TEXT NOT NULL, ciphertext_hash TEXT NOT NULL, ciphertext_len INTEGER NOT NULL, PRIMARY KEY(recipient,delivery_seq))');
  }
  one(q,...params){return [...this.ctx.storage.sql.exec(q,...params)][0]??null;}
  run(q,...params){this.ctx.storage.sql.exec(q,...params);}
  mailbox(peer){return this.one('SELECT * FROM mailbox WHERE peer=?',peer);}
  admitted(row){
    if(!live(this.env,row))return false;
    return !this.grants||this.grants.active(row,this.grants.sync(row));
  }
  grantGeneration(row,legacy){
    return this.grants?this.grants.generation(row,this.grants.get(row.nodeId)):generationFor(this.env,row,legacy);
  }
  async credential(request,row,mode='regular'){
    if(!this.grants)return await bearer(request,this.env,row)?'':null;
    const raw=request.headers.get('authorization')??'';
    if(!/^Bearer [0-9a-f]{64}$/.test(raw))return null;
    const digest=await credentialDigest(raw.slice(7));
    return this.grants.authorized(row,digest,mode)?digest:null;
  }
  reserve(row){
    if(!closedBeta(this.env))return true;
    if(!live(this.env,row))return false;
    const now=Date.now(),day=Math.floor(now/86400000);
    return this.ctx.storage.transactionSync(()=>{
      const subjects=[[row.nodeId,NODE_MINUTE,NODE_DAY],['*',PROJECT_MINUTE,row.dayBudget]],next=[];
      for(const [subject,minuteMax,dayMax] of subjects){
        const old=this.one('SELECT minute,minute_calls,day,day_calls FROM quota WHERE subject=?',subject);
        const n=quotaNext(old,now,minuteMax,dayMax);if(!n)return false;
        next.push([subject,n.minute,n.minute_calls,n.day,n.day_calls]);
      }
      // Prune expired historical subjects only once per observed day rollover;
      // current active grants and all current-day totals remain unchanged.
      const aggregate=this.one("SELECT day FROM quota WHERE subject='*'");
      if(aggregate&&aggregate.day<day)this.run("DELETE FROM quota WHERE day<?",day);
      for(const args of next)this.run('INSERT INTO quota(subject,minute,minute_calls,day,day_calls) VALUES(?,?,?,?,?) ON CONFLICT(subject) DO UPDATE SET minute=excluded.minute,minute_calls=excluded.minute_calls,day=excluded.day,day_calls=excluded.day_calls',...args);
      return true;
    });
  }
  frames(project,peer,after){
    return [...this.ctx.storage.sql.exec('SELECT delivery_seq,sender,watermark,ciphertext,ciphertext_hash,ciphertext_len FROM frame WHERE recipient=? AND delivery_seq>? ORDER BY delivery_seq',peer,after)].map(f=>({project_id:project,peer:f.sender,watermark:decimal(f.watermark),delivery_seq:decimal(f.delivery_seq),ciphertext:f.ciphertext,ciphertext_hash:f.ciphertext_hash,ciphertext_len:f.ciphertext_len}));
  }
  ack(peer,m,offered){
    const next=ack_sequence(decimal(m.acked),decimal(m.next_seq),offered);
    if(!next)return null;
    if(pad(next)!==m.acked){
      const cut=this.one('SELECT COUNT(*) AS count,COALESCE(SUM(ciphertext_len),0) AS bytes FROM frame WHERE recipient=? AND delivery_seq<=?',peer,pad(next));
      this.run('DELETE FROM frame WHERE recipient=? AND delivery_seq<=?',peer,pad(next));
      this.run('UPDATE mailbox SET acked=?,queued=queued-?,bytes=bytes-? WHERE peer=?',pad(next),cut.count,cut.bytes,peer);
    }
    return next;
  }
  async policy(){
    const [rows,generation]=await Promise.all([roster(this.env),bearerGeneration(this.env)]);
    return {rows,generation};
  }
  async observePolicy(rows){
    const generation=await bearerGeneration(this.env),lease=leaseMs(this.env);
    // An operator's new roster/tombstone/lease is applied before any early
    // admission denial. Existing idle sockets with revoked credentials or a
    // newly shortened lease are swept on the first observed DO request.
    if(this.observedRows!==rows||this.observedGeneration!==generation||this.observedLease!==lease){
      await this.sweep({rows,generation});
      this.observedRows=rows;this.observedGeneration=generation;this.observedLease=lease;
    }
  }
  attachment(ws,policy){
    let a;try{a=ws.deserializeAttachment();}catch{return null;}
    if(this.lifecycleDowngraded||!wsEnabled(this.env)||!a||!policy.rows||a.expires<=Date.now())return null;
    if(a.openedAt!==undefined&&(!Number.isSafeInteger(a.openedAt)||a.openedAt<0||a.openedAt>Date.now()||a.expires>a.openedAt+leaseMs(this.env)))return null;
    const row=policy.rows.get(a.alias),m=this.mailbox(a.peer),session=this.one('SELECT signed_at FROM ws_session WHERE peer=?',a.peer);
    if(this.grants&&row)this.grants.sync(row);
    if(!this.admitted(row)||!this.grantGeneration(row,policy.generation)||a.generation!==this.grantGeneration(row,policy.generation)||row.project!==a.project||row.fp!==a.peer||row.nodeKey!==a.key||!m||m.pubkey!==a.key||!session||session.signed_at!==a.signedAt)return null;
    return a;
  }
  async sweep(policy){
    let deadline=null;
    for(const ws of this.ctx.getWebSockets()){
      const a=this.attachment(ws,policy);
      if(!a){closeSocket(ws);continue;}
      if(deadline===null||a.expires<deadline)deadline=a.expires;
    }
    // One deadline alarm per project; no timer or periodic idle work.
    const armed=await this.ctx.storage.getAlarm();
    if(deadline===null){if(armed!==null)await this.ctx.storage.deleteAlarm();}
    else if(armed!==deadline)await this.ctx.storage.setAlarm(deadline);
  }
  push(ws,policy){
    const a=this.attachment(ws,policy);if(!a){closeSocket(ws);return;}
    try{
      for(const frame of this.frames(a.project,a.peer,pad(a.pushed))){
        ws.send(render_wire(JSON.stringify(frame)));
        a.pushed=frame.delivery_seq;
        ws.serializeAttachment(a);
      }
    }catch{closeSocket(ws,1011);}
  }
  async openWs(request,row,url,digest){
    if(!wsEnabled(this.env))return deny(503,'HTTP-only relay; use signed drain');
    if(request.headers.get('upgrade')?.toLowerCase()!=='websocket')return deny(400,'upgrade required');
    if(this.grants?!this.grants.authorized(row,digest):!await bearer(request,this.env,row))return deny(401,'relay bearer required');
    const args=wsArgs(url);
    if(!args||args.project_id!==row.project||args.peer!==row.fp||args.pubkey!==row.nodeKey)return deny(403,'scope refused');
    const proof=JSON.parse(inspect_wire('ws','',row.project,row.fp,args.pubkey,args.ts,args.sig,String(Date.now())));
    if(!proof.ok)return deny(proof.status,proof.error);
    if(proof.key!==row.nodeKey)return deny(403,'peer not admitted');
    const policy=await this.policy(),generation=this.grantGeneration(row,policy.generation);if(!policy.rows||!generation)return deny(503,'relay unavailable');
    const status=this.ctx.storage.transactionSync(()=>{
      if(this.grants&&!this.grants.authorized(row,digest))return 403;
      const m=this.mailbox(row.fp),meta=this.one('SELECT project FROM meta WHERE slot=1');
      if(!m||m.pubkey!==row.nodeKey||meta?.project!==row.project)return 403;
      const old=this.one('SELECT signed_at FROM ws_session WHERE peer=?',row.fp);
      if(old&&!advances(decimal(old.signed_at),proof.timestamp))return 409;
      this.run('INSERT INTO ws_session(peer,signed_at) VALUES(?,?) ON CONFLICT(peer) DO UPDATE SET signed_at=excluded.signed_at',row.fp,pad(proof.timestamp));
      return 200;
    });
    if(status!==200)return deny(status,status===409?'replayed socket proof':'peer not registered');
    // Hibernation API only: one socket per admitted full identity, rotated by
    // a fresh signed handshake. Attachments survive isolate eviction.
    const [client,server]=Object.values(new WebSocketPair());
    this.ctx.acceptWebSocket(server,[row.nodeId]);
    const openedAt=Date.now();
    server.serializeAttachment({alias:row.nodeId,project:row.project,peer:row.fp,key:row.nodeKey,generation,signedAt:pad(proof.timestamp),openedAt,expires:Math.min(openedAt+leaseMs(this.env),this.grants?this.grants.get(row.nodeId).expires:closedBeta(this.env)?row.expiresAtMs:Infinity),pushed:'0'});
    await this.sweep(policy);
    await this.ctx.storage.sync();
    this.push(server,policy);
    return new Response(null,{status:101,webSocket:client});
  }
  async webSocketMessage(ws,message){
    try{
      const policy=await this.policy(),a=this.attachment(ws,policy);
      if(!a||typeof message!=='string'||message.length>128){closeSocket(ws);return;}
      if(!this.reserve(policy.rows.get(a.alias))){closeSocket(ws);return;}
      const offered=inspect_ws_ack(message);
      // ACKs are cumulative, but cannot acknowledge a frame not yet pushed to
      // this authenticated socket. Numeric values are exact decimal strings.
      if(!offered||advances(a.pushed,offered)){closeSocket(ws);return;}
      const ok=this.ctx.storage.transactionSync(()=>{
        const m=this.mailbox(a.peer);return m&&m.pubkey===a.key&&this.ack(a.peer,m,offered)!==null;
      });
      if(!ok)closeSocket(ws);
    }catch{closeSocket(ws,1011);}
  }
  async alarm(){await this.sweep(await this.policy());}
  webSocketClose(){} // Compatibility date enables automatic close response.
  webSocketError(ws){closeSocket(ws,1011);}
  async fetch(request){
    try{
      const rows=await roster(this.env);
      await this.observePolicy(rows);
      if(this.lifecycleDowngraded)return deny(503,'lifecycle downgrade refused');
      const alias=request.headers.get('x-peerpact-native-alias'),row=rows?.get(alias);
      if(this.grants&&row)this.grants.sync(row);
      if(!this.admitted(row))return deny(closedBeta(this.env)?401:404,'not admitted');
      const project=row.project,url=new URL(request.url),path=url.pathname;
      if(methods.get(path)!==request.method)return deny(405,'method');
      if(path==='/health'&&!closedBeta(this.env))return json(200,{status:'ok',role:'relay'});
      const renewalAction=path==='/v1/relay/renew-challenge'?'challenge':path==='/v1/relay/renew-rotate'?'rotate':null;
      if(renewalAction&&!this.grants)return deny(404,'not found');
      const digest=await this.credential(request,row,renewalAction??'regular');
      if(digest===null)return deny(401,'relay bearer required');
      if(!this.reserve(row))return deny(429,'relay quota');
      if(renewalAction){
        if(url.search)return deny(400,'invalid renewal query');
        const body=await limitedBody(request,4096),audience=this.env.NATIVE_RELAY_LIFECYCLE_AUDIENCE;
        const proof=JSON.parse(inspect_renewal(renewalAction,body,audience,row.nodeId,row.project,row.fp,row.nodeKey,String(Date.now())));
        if(!proof.ok)return deny(proof.status,proof.error);
        const result=renewalAction==='challenge'?this.grants.challenge(row,digest,proof):this.grants.rotate(row,digest,proof);
        if(result.status!==200)return deny(result.status,'renewal refused');
        if(renewalAction==='rotate'&&!result.retry){await this.ctx.storage.sync();await this.sweep(await this.policy());}
        return json(200,{ok:true,audience,...result});
      }
      if(path==='/health')return json(200,{status:'ok',role:'relay'});
      if(path==='/v1/relay/ws')return await this.openWs(request,row,url,digest);
      let body='',peer='';
      const action=path.split('/').at(-1);
      if(request.method==='POST'){if(url.search)return deny(400,'query');body=await limitedBody(request);}
      else{
        if(url.searchParams.getAll('project_id').length!==1||url.searchParams.get('project_id')!==project||url.searchParams.getAll('peer').length!==1)return deny(403,'project mismatch');
        peer=url.searchParams.get('peer');
      }
      const proof=JSON.parse(inspect_wire(action,body,project,peer,request.headers.get('x-peerpact-pubkey')??'',request.headers.get('x-peerpact-ts')??'',request.headers.get('x-peerpact-sig')??'',String(Date.now())));
      if(!proof.ok)return deny(proof.status,proof.error);
      const allowed=(fp,key)=>[...rows.values()].some(v=>this.admitted(v)&&v.project===project&&v.fp===fp&&(key===undefined||v.nodeKey===key));
      if(closedBeta(this.env)&&(proof.peer!==row.fp||proof.key!==row.nodeKey))return deny(403,'sender grant mismatch');
      if(!allowed(proof.peer,proof.key)||action==='submit'&&!allowed(proof.to))return deny(403,'peer not admitted');
      const result=this.ctx.storage.transactionSync(()=>{
        if(this.grants&&!this.grants.authorized(row,digest))return deny(401,'relay bearer required');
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
          const frames=this.frames(project,proof.peer,m.acked);
          return wire(200,{ok:true,project_id:project,count:frames.length,frames});
        }
        if(action==='ack'){
          const next=this.ack(proof.peer,m,proof.watermark);if(!next)return deny(400,'future acknowledgement');
          return wire(200,{ok:true,project_id:project,peer:proof.peer,delivered_watermark:next});
        }
        return deny(404,'not found');
      });
      // Publish only after the ciphertext+sequence atomic commit is durable.
      if(wsEnabled(this.env)&&action==='submit'&&result.status===200){
        await this.ctx.storage.sync();
        const policy=await this.policy();
        const target=[...policy.rows?.values()??[]].find(v=>this.admitted(v)&&v.project===project&&v.fp===proof.to);
        if(target)for(const ws of this.ctx.getWebSockets(target.nodeId))this.push(ws,policy);
        await this.sweep(policy);
      }
      return result;
    }catch{return deny(503,'relay unavailable');}
  }
}
export default {async fetch(request,env){
  const url=new URL(request.url),m=url.pathname.match(pathRE);
  if(url.protocol!=='https:'||!m)return deny(404,'not found');
  const rows=await roster(env);if(!rows)return deny(503,'relay unavailable');
  const row=rows.get(m[1]),path=m[2];
  if(closedBeta(env)){
    if(lifecycle(env)){
      // Versioned local prototype: dynamic credential digest is DO-owned.
      // Edge checks known alias and bounded syntax, DO verifies capability.
      if(!row||!/^Bearer [0-9a-f]{64}$/.test(request.headers.get('authorization')??''))return deny(401,'relay authorization required');
    }else if(!live(env,row)||!await bearer(request,env,row))return deny(401,'relay authorization required');
  }else{
    if(!row)return deny(404,'not admitted');
    if(path!=='/health'&&!await bearer(request,env,row))return deny(401,'relay bearer required');
  }
  if(methods.get(path)!==request.method)return deny(405,'method');
  if(path==='/v1/relay/ws'&&!wsEnabled(env))return deny(503,'HTTP-only lab; use signed drain');
  if(url.search.length>4096||(path!=='/v1/relay/ws'&&request.headers.has('upgrade')))return deny(400,'invalid request');
  if(path==='/health'&&url.search)return deny(400,'invalid query');
  try{
    const headers=new Headers(request.headers);headers.delete('x-peerpact-native-alias');headers.set('x-peerpact-native-alias',row.nodeId);
    const stub=env.PROJECTS.get(env.PROJECTS.idFromName(row.project));
    const internal=new Request('https://relay.internal'+path+url.search,{method:request.method,headers,body:request.method==='POST'?request.body:undefined});
    return await stub.fetch(internal);
  }catch{return deny(503,'relay unavailable');}
}};
