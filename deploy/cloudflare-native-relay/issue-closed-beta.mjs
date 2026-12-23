// Explicit offline operator issuance. No account calls, deployment, signup,
// private node signing keys or raw arbitrary command execution.
import {resolve} from 'node:path';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
import {MAX_GRANT_MS} from './closed-beta-policy.mjs';
import {MAX_RENEWABLE_MS,validLifecycleRow} from './grant-lifecycle.mjs';
const h=n=>Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString('hex');
const digest=async raw=>Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+raw))).toString('hex');
const project=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const hex=(v,n)=>typeof v==='string'&&new RegExp('^[0-9a-f]{'+n+'}$').test(v);
const [mode,dirArg,...args]=process.argv.slice(2),life=mode?.endsWith('-lifecycle');
if(!['issue','assemble','issue-lifecycle','assemble-lifecycle','revoke-lifecycle'].includes(mode)||!dirArg||args.at(-1)!=='--confirm')throw Error('explicit --confirm required; issue <new-dir> <project> <public-key> <access-days> --confirm | issue-lifecycle <new-dir> <project> <public-key> <access-days> <renewable-days> <epoch> --confirm | assemble <new-dir> <grant-json>... --confirm | assemble-lifecycle <new-dir> <audience-64hex> <grant-json>... --confirm | revoke-lifecycle <new-dir> <grant-json> --confirm');
const dir=resolve(dirArg);
const write=(name,value)=>writeFile(resolve(dir,name),value,{flag:'wx',mode:0o600});
async function valid(v,renew){
 if(!v||Object.keys(v).length!==(renew?9:6)||!hex(v.nodeId,64)||!hex(v.nodeKey,64)||!project(v.project)||!hex(v.credentialHash,64)||!hex(v.grantId,32)||!Number.isSafeInteger(v.expiresAtMs)||v.expiresAtMs<=0||v.expiresAtMs>Date.now()+MAX_GRANT_MS||await nodeIdFor(v.nodeKey)!==v.nodeId)return false;
 return renew?validLifecycleRow(v,Date.now()):v.expiresAtMs>Date.now();
}
if(mode.startsWith('issue')){
 const [pid,nodeKey,daysArg,renewDaysArg,epochArg]=args.slice(0,-1),days=Number(daysArg);
 if(args.length!==(life?6:4)||!project(pid)||!hex(nodeKey,64)||!Number.isSafeInteger(days)||days<1||days*86400000>MAX_GRANT_MS)throw Error('invalid project, public key or access lifetime');
 const renewal=life?Number(renewDaysArg):null,epoch=life?Number(epochArg):null;
 if(life&&(!Number.isSafeInteger(renewal)||renewal<days||renewal*86400000>MAX_RENEWABLE_MS||!Number.isSafeInteger(epoch)||epoch<1||epoch>0xffffffff))throw Error('invalid renewal horizon or operator epoch');
 await crypto.subtle.importKey('raw',Buffer.from(nodeKey,'hex'),{name:'Ed25519'},false,['verify']);
 const credential=h(32),now=Date.now(),grant={nodeId:await nodeIdFor(nodeKey),nodeKey,project:pid,credentialHash:await digest(credential),grantId:h(16),expiresAtMs:now+days*86400000,...(life?{membershipEpoch:epoch,renewableUntilMs:now+renewal*86400000,revoked:false}:{})};
 await mkdir(dir,{mode:0o700});
 await write('node-credential.txt',credential);
 await write('operator-grant.json',JSON.stringify(grant,null,2));
 console.log('Issued one offline grant; distribute node-credential.txt only to the intended identity via encrypted transfer. Never commit it. No deployment.');
}else if(mode==='revoke-lifecycle'){
 if(args.length!==2)throw Error('one exact operator grant required');
 const v=JSON.parse(await readFile(args[0],'utf8'));
 if(!await valid(v,true))throw Error('invalid operator grant');
 await mkdir(dir,{mode:0o700});await write('operator-grant.json',JSON.stringify({...v,revoked:true},null,2));
 console.log('Created durable-epoch tombstone metadata. Assemble full operator roster including this tombstone; no deployment or credential.');
}else{
 const supplied=args.slice(0,-1),audience=life?supplied.shift():null,paths=supplied;
 if(life&&!hex(audience,64))throw Error('explicit 64-hex relay audience required');
 if(paths.length<1||paths.length>50)throw Error('1–50 grants required');
 const rows=[],aliases=new Set(),hashes=new Set(),ids=new Set(),projects=new Set();
 for(const path of paths){
   const v=JSON.parse(await readFile(path,'utf8'));
   if(!await valid(v,life)||aliases.has(v.nodeId)||hashes.has(v.credentialHash)||ids.has(v.grantId))throw Error('invalid, expired, duplicate or malformed public grant');
   rows.push(v);aliases.add(v.nodeId);hashes.add(v.credentialHash);ids.add(v.grantId);projects.add(v.project);
 }
 if(projects.size>2)throw Error('closed beta supports at most 2 projects');
 const config={NATIVE_RELAY_CLOSED_BETA:'1',NATIVE_RELAY_ENABLE_WS:'1',...(life?{NATIVE_RELAY_LIFECYCLE:'1',NATIVE_RELAY_LIFECYCLE_AUDIENCE:audience}:{})};
 let shard=[],i=0;
 const flush=()=>{config[i===0?'NATIVE_RELAY_ROSTER':'NATIVE_RELAY_ROSTER_'+i]=JSON.stringify(shard);i++;shard=[];};
 for(const row of rows){
   const next=[...shard,row];
   if(Buffer.byteLength(JSON.stringify(next))>4900){flush();shard=[row];}else shard=next;
 }
 if(shard.length)flush();
 // Every shard, including empty ones; stale secret shards must not silently
 // re-admit removed entries. Lifecycle revocations retain tombstone row.
 if(i>17)throw Error('roster exceeds bounded binding shards');
 for(let j=i;j<=16;j++)config[j===0?'NATIVE_RELAY_ROSTER':'NATIVE_RELAY_ROSTER_'+j]='[]';
 await mkdir(dir,{mode:0o700});await write('operator-bindings.json',JSON.stringify(config));
 console.log('Assembled '+rows.length+' distinct grants for '+projects.size+' project(s). No plaintext bearer, account call or deployment.');
}
