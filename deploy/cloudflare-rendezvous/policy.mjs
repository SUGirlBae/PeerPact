// Offline policy prototype only. No Worker handlers, network/storage/issuance.
// Trust boundary: operator signs admission only after verifying actual upstream
// ownership and project/node authorization. A node signature alone is not enough.
const encoder=new TextEncoder();
const hex=(v,n)=>typeof v==='string'&&new RegExp('^[0-9a-f]{'+n+'}$').test(v);
const bytes=h=>Uint8Array.from(h.match(/../g),x=>parseInt(x,16));
const toHex=b=>Array.from(new Uint8Array(b),x=>x.toString(16).padStart(2,'0')).join('');
const positive=v=>Number.isSafeInteger(v)&&v>0;
const token=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const exact=(v,fields)=>v&&typeof v==='object'&&!Array.isArray(v)&&Object.keys(v).length===fields.length&&fields.every(k=>Object.hasOwn(v,k));
const GRANT_FIELDS=['schema','audience','nodeId','nodeKey','project','origin','epoch','sequence','nonce','notBeforeMs','expiresAtMs','signature'];
const UPDATE_FIELDS=['schema','audience','nodeId','nodeKey','project','origin','epoch','sequence','nonce','issuedAtMs','expiresAtMs','signature'];
const maxLease=15*60*1000;
const minRotationInterval=30*1000;

export async function nodeIdFor(signingKey){
  if(!hex(signingKey,64))throw Error('Invalid signing key');
  return toHex(await crypto.subtle.digest('SHA-256',encoder.encode('peerpact-node-route-v1:'+signingKey)));
}
function originValid(v){
  if(typeof v!=='string'||v.length>512)return false;
  try{
    const u=new URL(v);
    return u.origin===v&&u.protocol==='https:'&&!u.username&&!u.password&&!u.port&&
      /^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(u.hostname)&&!/^\d+(?:\.\d+){3}$/.test(u.hostname)&&
      !/\.(?:localhost|local|localdomain|internal|lan|home\.arpa|onion|invalid|test|example)$/.test(u.hostname);
  }catch{return false;}
}
export function grantBytes(g){
  return encoder.encode(JSON.stringify(['peerpact-route-admission-v1',g.schema,g.audience,g.nodeId,g.nodeKey,g.project,g.origin,g.epoch,g.sequence,g.nonce,g.notBeforeMs,g.expiresAtMs]));
}
export function updateBytes(u){
  return encoder.encode(JSON.stringify(['peerpact-route-update-v1',u.schema,u.audience,u.nodeId,u.nodeKey,u.project,u.origin,u.epoch,u.sequence,u.nonce,u.issuedAtMs,u.expiresAtMs]));
}
async function verified(key,signature,data){
  if(!hex(key,64)||!hex(signature,128))return false;
  try{const publicKey=await crypto.subtle.importKey('raw',bytes(key),'Ed25519',false,['verify']);
    return await crypto.subtle.verify('Ed25519',publicKey,bytes(signature),data);
  }catch{return false;}
}
function validRecord(v){
  return typeof v==='object'&&v!==null&&v.schema===1&&token(v.audience)&&hex(v.nodeId,64)&&hex(v.nodeKey,64)
    &&token(v.project)&&originValid(v.origin)&&positive(v.epoch)&&hex(v.nonce,32)&&positive(v.expiresAtMs)&&hex(v.signature,128);
}
export function initialRouteState({audience,nodeId,nodeKey,project}){
  if(!token(audience)||!hex(nodeId,64)||!hex(nodeKey,64)||!token(project))throw Error('Invalid route identity');
  return {schema:1,audience,nodeId,nodeKey,project,epoch:0,sequence:0,nonce:null,upstream:null,expiresAtMs:0,updatedAtMs:0,revoked:false};
}
function stateValid(s){
  return exact(s,['schema','audience','nodeId','nodeKey','project','epoch','sequence','nonce','upstream','expiresAtMs','updatedAtMs','revoked'])&&s.schema===1&&token(s.audience)&&hex(s.nodeId,64)&&hex(s.nodeKey,64)&&token(s.project)&&
    Number.isSafeInteger(s.epoch)&&s.epoch>=0&&Number.isSafeInteger(s.sequence)&&s.sequence>=0&&typeof s.revoked==='boolean'&&
    (s.sequence===0?s.epoch===0&&s.nonce===null&&s.upstream===null&&s.expiresAtMs===0&&s.updatedAtMs===0:
      positive(s.epoch)&&hex(s.nonce,32)&&originValid(s.upstream)&&positive(s.expiresAtMs)&&positive(s.updatedAtMs));
}
function same(v,s){return v.audience===s.audience&&v.nodeId===s.nodeId&&v.nodeKey===s.nodeKey&&v.project===s.project;}
const reject=status=>({status});
// Caller must use a per-node strongly-consistent transaction/CAS, re-read
// operator revocation and current policy atomically, and never expose state as
// a public origin lookup. This function has no side effect.
export async function transitionRoute({state,grant,update,operatorKey,now}){
  if(!positive(now)||!stateValid(state)||state.revoked)return reject('disabled');
  if(!exact(grant,GRANT_FIELDS)||!exact(update,UPDATE_FIELDS)||!validRecord(grant)||!validRecord(update)||
      !positive(grant.sequence)||!positive(grant.notBeforeMs)||!positive(update.issuedAtMs)||!positive(update.sequence))return reject('invalid');
  if(!same(grant,state)||!same(update,state)||grant.origin!==update.origin||grant.epoch!==update.epoch||grant.sequence!==update.sequence||grant.nonce!==update.nonce||
      await nodeIdFor(state.nodeKey)!==state.nodeId)return reject('scope');
  if(grant.notBeforeMs>now||grant.expiresAtMs<=now||grant.expiresAtMs-grant.notBeforeMs>24*60*60*1000||
      update.issuedAtMs>now||now-update.issuedAtMs>60*1000||update.expiresAtMs<=now||
      update.expiresAtMs>grant.expiresAtMs||update.expiresAtMs-update.issuedAtMs>maxLease||
      update.issuedAtMs<grant.notBeforeMs)return reject('expired');
  if(update.epoch<state.epoch||update.sequence<=state.sequence||update.nonce===state.nonce)return reject('replay');
  if(state.updatedAtMs>now||state.updatedAtMs&&now-state.updatedAtMs<minRotationInterval)return reject('rate');
  if(!await verified(operatorKey,grant.signature,grantBytes(grant))||!await verified(state.nodeKey,update.signature,updateBytes(update)))return reject('signature');
  return {status:'accepted',state:{...state,epoch:update.epoch,sequence:update.sequence,nonce:update.nonce,upstream:update.origin,expiresAtMs:update.expiresAtMs,updatedAtMs:now}};
}
// Trusted internal projection for a single path. Never accepts arbitrary URL
// or returns an upstream to an unauthenticated caller. Revocation DB state is
// mandatory and must retain sequence tombstones indefinitely.
export function resolveInternalRoute(state,{nodeId,now}){
  if(!stateValid(state)||state.revoked||state.nodeId!==nodeId||!positive(now)||state.updatedAtMs>now||state.expiresAtMs<=now)return null;
  return state.upstream;
}
export function parseRelayPath(path){
  const m=typeof path==='string'&&path.match(/^\/n\/([0-9a-f]{64})(\/(?:health|v1\/relay\/(?:register|submit|drain|ack|ws)))$/);
  return m?{nodeId:m[1],relayPath:m[2]}:null;
}
