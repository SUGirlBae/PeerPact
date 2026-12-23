// Incremental closed-beta lifecycle state. Operator-authorized roster is
// the only membership source. No external signup/admin/account API here.
export const MAX_RENEWABLE_MS=90*86400000,ACCESS_MS=86400000,CHALLENGE_MS=120000,RETRY_MS=120000,MIN_ROTATION_MS=60000;
export const lifecycle=env=>env.NATIVE_RELAY_LIFECYCLE==='1';
const hex=v=>typeof v==='string'&&/^[0-9a-f]{64}$/.test(v);
const same=(a,b)=>{
 if(!hex(a)||!hex(b))return false;
 let x=0;for(let i=0;i<64;i++)x|=a.charCodeAt(i)^b.charCodeAt(i);return x===0;
};
const nonce=()=>Array.from(crypto.getRandomValues(new Uint8Array(32)),x=>x.toString(16).padStart(2,'0')).join('');
export function validLifecycleRow(row,now){
 return Number.isSafeInteger(row.membershipEpoch)&&row.membershipEpoch>0&&row.membershipEpoch<=0xffffffff&&
  Number.isSafeInteger(row.renewableUntilMs)&&row.renewableUntilMs>=row.expiresAtMs&&row.renewableUntilMs<=now+MAX_RENEWABLE_MS&&typeof row.revoked==='boolean';
}
export class GrantLifecycle {
 constructor(storage){
  this.storage=storage;this.sql=storage.sql;
  this.sql.exec('CREATE TABLE IF NOT EXISTS membership (alias TEXT PRIMARY KEY, project TEXT NOT NULL, pubkey TEXT NOT NULL, audience TEXT NOT NULL, epoch INTEGER NOT NULL, bootstrap_grant TEXT NOT NULL, bootstrap_digest TEXT NOT NULL, bootstrap_expiry INTEGER NOT NULL, renewable_until INTEGER NOT NULL, revoked INTEGER NOT NULL, serial INTEGER NOT NULL, credential_digest TEXT NOT NULL, expires INTEGER NOT NULL, challenge TEXT, challenge_issued INTEGER, challenge_until INTEGER, prior_digest TEXT, retry_until INTEGER, retry_request TEXT, rotated_at INTEGER)');
 }
 one(q,...args){return [...this.sql.exec(q,...args)][0]??null;}
 get(alias){return this.one('SELECT * FROM membership WHERE alias=?',alias);}
 run(q,...args){this.sql.exec(q,...args);}
 matches(row,m){
  return !!m&&m.project===row.project&&m.pubkey===row.nodeKey&&m.audience===row.lifecycleAudience&&m.epoch===row.membershipEpoch&&m.bootstrap_grant===row.grantId&&m.bootstrap_digest===row.credentialHash&&m.bootstrap_expiry===row.expiresAtMs&&m.renewable_until===row.renewableUntilMs;
 }
 sync(row){
  if(!row)return null;
  return this.storage.transactionSync(()=>{
   const old=this.get(row.nodeId);
   if(old&&(old.project!==row.project||old.pubkey!==row.nodeKey||old.epoch>row.membershipEpoch))return null;
   if(!old||old.epoch<row.membershipEpoch){
    if(old&&!row.revoked&&(row.grantId===old.bootstrap_grant||same(row.credentialHash,old.bootstrap_digest)||same(row.credentialHash,old.credential_digest)||same(row.credentialHash,old.prior_digest)))return null;
    // Explicit higher operator epoch is a new admission or tombstone.
    // No node-issued operation can change epoch or renewal horizon.
    this.run('INSERT INTO membership(alias,project,pubkey,audience,epoch,bootstrap_grant,bootstrap_digest,bootstrap_expiry,renewable_until,revoked,serial,credential_digest,expires) VALUES(?,?,?,?,?,?,?,?,?,?,0,?,?) ON CONFLICT(alias) DO UPDATE SET audience=excluded.audience,epoch=excluded.epoch,bootstrap_grant=excluded.bootstrap_grant,bootstrap_digest=excluded.bootstrap_digest,bootstrap_expiry=excluded.bootstrap_expiry,renewable_until=excluded.renewable_until,revoked=excluded.revoked,serial=0,credential_digest=excluded.credential_digest,expires=excluded.expires,challenge=NULL,challenge_issued=NULL,challenge_until=NULL,prior_digest=NULL,retry_until=NULL,retry_request=NULL,rotated_at=NULL',
     row.nodeId,row.project,row.nodeKey,row.lifecycleAudience,row.membershipEpoch,row.grantId,row.credentialHash,row.expiresAtMs,row.renewableUntilMs,row.revoked?1:0,row.credentialHash,row.expiresAtMs);
    return this.get(row.nodeId);
   }
   if(!this.matches(row,old))return null; // changed fields at same epoch refused
   if(row.revoked&&!old.revoked){
    // Tombstone wins even without epoch advance; stale nonrevoked config
    // can never reenable this epoch. Explicit higher epoch required.
    this.run('UPDATE membership SET revoked=1,challenge=NULL,challenge_issued=NULL,challenge_until=NULL,prior_digest=NULL,retry_until=NULL,retry_request=NULL WHERE alias=?',row.nodeId);
    return this.get(row.nodeId);
   }
   return old;
  });
 }
 active(row,m,now=Date.now()){
  return this.matches(row,m)&&!row.revoked&&!m.revoked&&m.renewable_until>now;
 }
 authorized(row,digest,mode='regular',now=Date.now()){
  const m=this.get(row.nodeId);
  if(!this.active(row,m,now))return null;
  if(same(digest,m.credential_digest)&&(mode!=='regular'||m.expires>now))return m;
  if(mode==='rotate'&&m.rotated_at!==null&&now>=m.rotated_at&&m.retry_until>now&&same(digest,m.prior_digest))return m;
  return null;
 }
 generation(row,m){
  return this.active(row,m)&&m.expires>Date.now()?m.epoch+':'+m.serial+':'+m.credential_digest:null;
 }
 challenge(row,digest,proof,now=Date.now()){
  return this.storage.transactionSync(()=>{
   const m=this.authorized(row,digest,'challenge',now);
   if(!m)return {status:401};
   if(proof.epoch!==m.epoch||proof.serial!==m.serial||(m.rotated_at!==null&&now<m.rotated_at)||(m.challenge_issued!==null&&now<m.challenge_issued))return {status:409};
   if(m.challenge&&m.challenge_until>now)return {status:200,challenge:m.challenge,challenge_until:m.challenge_until,epoch:m.epoch,serial:m.serial,expires:m.expires,renewable_until:m.renewable_until};
   const value=nonce(),until=Math.min(now+CHALLENGE_MS,m.renewable_until);
   this.run('UPDATE membership SET challenge=?,challenge_issued=?,challenge_until=? WHERE alias=?',value,now,until,row.nodeId);
   return {status:200,challenge:value,challenge_until:until,epoch:m.epoch,serial:m.serial,expires:m.expires,renewable_until:m.renewable_until};
  });
 }
 rotate(row,digest,proof,now=Date.now()){
  return this.storage.transactionSync(()=>{
   const m=this.authorized(row,digest,'rotate',now);
   if(!m)return {status:401};
   // Exact lost-response retry only, via current pending or prior token.
   // No old token can start a new challenge, access data or change scope.
   if(proof.epoch===m.epoch&&proof.serial+1===m.serial&&m.rotated_at!==null&&now>=m.rotated_at&&m.retry_until>now&&proof.request_id===m.retry_request&&same(proof.next_digest,m.credential_digest)){
    return {status:200,epoch:m.epoch,serial:m.serial,expires:m.expires,renewable_until:m.renewable_until,retry:true};
   }
   if(!same(digest,m.credential_digest)||proof.epoch!==m.epoch||proof.serial!==m.serial||m.serial>=0xffffffff||!m.challenge||m.challenge_issued===null||now<m.challenge_issued||m.challenge_until<=now||proof.nonce!==m.challenge||same(proof.next_digest,m.credential_digest)||same(proof.next_digest,m.bootstrap_digest)||same(proof.next_digest,m.prior_digest))return {status:409};
   if(!hex(proof.next_digest)||!hex(proof.request_id))return {status:400};
   if(m.rotated_at!==null&&(now<m.rotated_at||now-m.rotated_at<MIN_ROTATION_MS))return {status:429};
   if(this.one('SELECT alias FROM membership WHERE alias<>? AND (credential_digest=? OR prior_digest=? OR bootstrap_digest=?) LIMIT 1',row.nodeId,proof.next_digest,proof.next_digest,proof.next_digest))return {status:409};
   const expires=Math.min(now+ACCESS_MS,m.renewable_until),retryUntil=Math.min(now+RETRY_MS,m.renewable_until);
   this.run('UPDATE membership SET serial=serial+1,credential_digest=?,expires=?,challenge=NULL,challenge_issued=NULL,challenge_until=NULL,prior_digest=?,retry_until=?,retry_request=?,rotated_at=? WHERE alias=?',proof.next_digest,expires,m.credential_digest,retryUntil,proof.request_id,now,row.nodeId);
   return {status:200,epoch:m.epoch,serial:m.serial+1,expires,renewable_until:m.renewable_until,retry:false};
  });
 }
}
