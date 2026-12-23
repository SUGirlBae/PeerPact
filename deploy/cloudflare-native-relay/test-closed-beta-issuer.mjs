// Test offline operator grant issuance and complete 50-entry roster assembly.
// Synthetic fixtures only, no deployed account, no bearer output.
import {resolve} from 'node:path';
import {mkdtemp,rm,readFile,writeFile,stat} from 'node:fs/promises';
import os from 'node:os';
import {execFileSync} from 'node:child_process';
import assert from 'node:assert/strict';
import {nodeIdFor} from '../cloudflare-rendezvous/policy.mjs';
const dir=await mkdtemp(resolve(os.tmpdir(),'closed-beta-issuer-'));
const tool=resolve(import.meta.dirname,'issue-closed-beta.mjs');
const h=n=>Buffer.from(crypto.getRandomValues(new Uint8Array(n))).toString('hex');
const key=async()=>Buffer.from(await crypto.subtle.exportKey('raw',(await crypto.subtle.generateKey('Ed25519',true,['sign','verify'])).publicKey)).toString('hex');
const run=(...args)=>execFileSync(process.execPath,[tool,...args],{stdio:'pipe'}).toString();
try{
 const pub=await key(),one=resolve(dir,'one'),other=resolve(dir,'other');
 assert.throws(()=>run('issue',one,'p',pub,'7'));
 run('issue',one,'p',pub,'7','--confirm');
 const privateToken=await readFile(resolve(one,'node-credential.txt'),'utf8'),grant=JSON.parse(await readFile(resolve(one,'operator-grant.json'),'utf8'));
 assert.match(privateToken,/^[0-9a-f]{64}$/);
 assert.equal((await stat(resolve(one,'node-credential.txt'))).mode&0o777,0o600);
 assert.equal(grant.credentialHash,Buffer.from(await crypto.subtle.digest('SHA-256',new TextEncoder().encode('peerpact-native-node-bearer-v1:'+privateToken))).toString('hex'));
 assert.equal(grant.nodeId,await nodeIdFor(pub));
 assert.throws(()=>run('issue',one,'p',pub,'7','--confirm'),'no overwrite');
 assert.throws(()=>run('issue',other,'p',pub,'31','--confirm'),'lifetime bound');
 run('issue',other,'other',await key(),'7','--confirm');
 const paths=[resolve(one,'operator-grant.json'),resolve(other,'operator-grant.json')];
 for(let i=0;i<48;i++){
  const nodeKey=await key(),path=resolve(dir,'grant-'+i+'.json');
  await writeFile(path,JSON.stringify({nodeId:await nodeIdFor(nodeKey),nodeKey,project:i%2?'p':'other',credentialHash:h(32),grantId:h(16),expiresAtMs:Date.now()+86400000}),{mode:0o600});
  paths.push(path);
 }
 assert.throws(()=>run('assemble',resolve(dir,'bad'),paths[0],paths[0],'--confirm'),'duplicate node refused');
 run('assemble',resolve(dir,'assembled'),...paths,'--confirm');
 const serialized=await readFile(resolve(dir,'assembled/operator-bindings.json'),'utf8'),config=JSON.parse(serialized);
 assert.ok(!serialized.includes(privateToken));assert.equal(config.NATIVE_RELAY_CLOSED_BETA,'1');
 const shards=Object.entries(config).filter(([k])=>k.startsWith('NATIVE_RELAY_ROSTER'));
 assert.equal(shards.length,17);assert.equal(shards.flatMap(([,v])=>JSON.parse(v)).length,50);
 assert.ok(shards.every(([,v])=>Buffer.byteLength(v)<5000));
 assert.ok(shards.some(([,v])=>v==='[]'),'unused shards explicitly emptied');
 console.log('PASS explicit offline grant issuance, secure file mode, no overwrite, bounded lifetime, duplicate rejection, 50 grant bulk roster and stale-shard clearing');
}finally{await rm(dir,{recursive:true,force:true});}
