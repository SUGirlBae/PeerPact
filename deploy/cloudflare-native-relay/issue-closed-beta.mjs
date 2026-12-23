// Explicit offline operator issuance. No account calls, deployment, signup,
// private node signing keys or raw arbitrary command execution.
import {resolve} from 'node:path';
import {mkdir,readFile,writeFile} from 'node:fs/promises';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
import {MAX_GRANT_MS} from './closed-beta-policy.mjs';
const h=n=>Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString('hex');
const digest=async raw=>Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+raw))).toString('hex');
const project=v=>typeof v==='string'&&/^[A-Za-z0-9_.:-]{1,128}$/.test(v);
const hex=(v,n)=>typeof v==='string'&&new RegExp('^[0-9a-f]{'+n+'}$').test(v);
const [mode,dirArg,...args]=process.argv.slice(2);
if(!['issue','assemble'].includes(mode)||!dirArg||args.at(-1)!=='--confirm')throw Error('explicit --confirm required; issue <new-dir> <project> <public-key> <days> --confirm | assemble <new-dir> <public-grant-json>... --confirm');
const dir=resolve(dirArg);
const write=(name,value)=>writeFile(resolve(dir,name),value,{flag:'wx',mode:0o600});
if(mode==='issue'){
  const [pid,nodeKey,daysArg]=args.slice(0,-1),days=Number(daysArg);
  if(args.length!==4||!project(pid)||!hex(nodeKey,64)||!Number.isSafeInteger(days)||days<1||days*86400000>MAX_GRANT_MS)throw Error('invalid project, public key or lifetime');
  await crypto.subtle.importKey('raw',Buffer.from(nodeKey,'hex'),{name:'Ed25519'},false,['verify']);
  const credential=h(32),grant={nodeId:await nodeIdFor(nodeKey),nodeKey,project:pid,credentialHash:await digest(credential),grantId:h(16),expiresAtMs:Date.now()+days*86400000};
  await mkdir(dir,{mode:0o700});
  await write('node-credential.txt',credential);
  await write('operator-grant.json',JSON.stringify(grant,null,2));
  console.log('Issued one offline grant; distribute node-credential.txt only to the intended identity via encrypted transfer. Never commit it. No deployment.');
}else{
  const paths=args.slice(0,-1);
  if(paths.length<1||paths.length>50)throw Error('1–50 grants required');
  const rows=[],aliases=new Set(),hashes=new Set(),ids=new Set(),projects=new Set();
  for(const path of paths){
    const v=JSON.parse(await readFile(path,'utf8'));
    if(!v||Object.keys(v).length!==6||!hex(v.nodeId,64)||!hex(v.nodeKey,64)||!project(v.project)||!hex(v.credentialHash,64)||!hex(v.grantId,32)||!Number.isSafeInteger(v.expiresAtMs)||v.expiresAtMs<=Date.now()||v.expiresAtMs>Date.now()+MAX_GRANT_MS||await nodeIdFor(v.nodeKey)!==v.nodeId||aliases.has(v.nodeId)||hashes.has(v.credentialHash)||ids.has(v.grantId))throw Error('invalid, expired, duplicate or malformed public grant');
    rows.push(v);aliases.add(v.nodeId);hashes.add(v.credentialHash);ids.add(v.grantId);projects.add(v.project);
  }
  if(projects.size>2)throw Error('closed beta supports at most 2 projects');
  const config={NATIVE_RELAY_CLOSED_BETA:'1',NATIVE_RELAY_ENABLE_WS:'1'};
  let shard=[];
  for(const row of rows){
    const next=[...shard,row];
    if(Buffer.byteLength(JSON.stringify(next))>4900){
      const i=Object.keys(config).length-2;config[i===0?'NATIVE_RELAY_ROSTER':'NATIVE_RELAY_ROSTER_'+i]=JSON.stringify(shard);shard=[row];
    }else shard=next;
  }
  if(shard.length){const i=Object.keys(config).length-2;config[i===0?'NATIVE_RELAY_ROSTER':'NATIVE_RELAY_ROSTER_'+i]=JSON.stringify(shard);}
  // Send every shard, including empty ones; stale secret shards must not
  // silently re-admit revoked or removed entries on repeated bulk uploads.
  for(let i=0;i<=16;i++){const k=i===0?'NATIVE_RELAY_ROSTER':'NATIVE_RELAY_ROSTER_'+i;if(!(k in config))config[k]='[]';}
  await mkdir(dir,{mode:0o700});await write('operator-bindings.json',JSON.stringify(config));
  console.log('Assembled '+rows.length+' distinct grants for '+projects.size+' project(s). No plaintext bearer, account call or deployment.');
}
