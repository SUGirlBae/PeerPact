/** Independent offline candidate release-gate control, never a publish operation. */
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
const [src,out]=process.argv.slice(2);
if (!src||!out) throw Error('usage: node release-prepublish-control.mjs EXACT_CHECKOUT UNUSED_OUTPUT');
const git=(dir,...args)=>execFileSync('git',['-C',dir,...args],{encoding:'utf8',stdio:['ignore','pipe','pipe'],env:{PATH:process.env.PATH,HOME:dir,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null'}}).trim();
const SHA='eeb99f21b6096bf98f00ba4cb87204c045728168';
const TREE='ad44ec872d4c95d4e77125928632dd081dc88412';
assert.equal(git(src,'rev-parse','HEAD'),SHA);assert.equal(git(src,'rev-parse','HEAD^{tree}'),TREE);
assert.equal(git(src,'status','--porcelain'),'');
const lib=path.join(src,'plugin/scripts/lib/release-trust.mjs');
const {verifyReleaseTrust}=await import(pathToFileURL(lib));
const digest=b=>createHash('sha256').update(b).digest('hex');
const root=fs.mkdtempSync(path.join(os.tmpdir(),'shiro-publish-control-'));
const repo='offline-fixture/PeerPact',tag='v0.0.1';
const names=['peerpact-darwin-arm64.tar.gz','peerpact-darwin-x86_64.tar.gz','peerpact-linux-aarch64.tar.gz','peerpact-linux-x86_64.tar.gz','peerpact-plugin.tar.gz','peerpact-windows-x86_64.zip','get.sh','get.ps1'];
const all=[...names,'SHA256SUMS','SHA256SUMS.sig'].sort();
const keys=generateKeyPairSync('ed25519');const other=generateKeyPairSync('ed25519');
const pub=keys.publicKey.export({type:'spki',format:'pem'}).toString();
const otherPub=other.publicKey.export({type:'spki',format:'pem'}).toString();
const result={scope:'offline independent candidate guard, fixture-only keys and test-local refs; no workflow change, signing or release',source_sha:SHA,source_tree:TREE,release_trust_sha256:digest(fs.readFileSync(lib)),node:process.version,cases:[]};
function check(label,fn){try{fn();result.cases.push({label,pass:true})}catch(e){result.cases.push({label,pass:false,error:e.code??e.name})}}
function signSums(sumsText,{r=repo,t=tag,key=keys.privateKey}={}){
 const e={schemaVersion:1,repo:r,tag:t,sha256sumsSha256:digest(sumsText),signature:''};
 const msg=`peerpact-release-v1\nrepo=${r}\ntag=${t}\nsha256sums=${e.sha256sumsSha256}\n${sumsText}`;
 e.signature=sign(null,Buffer.from(msg),key).toString('base64');return JSON.stringify(e);
}
function fixture(dir){
 fs.mkdirSync(dir);
 for(const n of names)fs.writeFileSync(path.join(dir,n),Buffer.from('synthetic artifact '+n+'\n'));
 const sums=names.map(n=>digest(fs.readFileSync(path.join(dir,n)))+'  '+n).join('\n')+'\n';
 fs.writeFileSync(path.join(dir,'SHA256SUMS'),sums);fs.writeFileSync(path.join(dir,'SHA256SUMS.sig'),signSums(sums));
}
function finalAssets(dir,publicKeyPem=pub){
 const entries=fs.readdirSync(dir).sort();assert.deepEqual(entries,all,'exact final package files');
 for(const n of entries){const stat=fs.lstatSync(path.join(dir,n));assert(stat.isFile()&&!stat.isSymbolicLink(),'regular file');}
 const sumsText=fs.readFileSync(path.join(dir,'SHA256SUMS'),'utf8'),sigText=fs.readFileSync(path.join(dir,'SHA256SUMS.sig'),'utf8');
 // Verify exact allowlist through the existing consumer trust module, using a disposable
 // fixture public key only. A production workflow would pin its compiled-in public key.
 assert.equal(sumsText.trimEnd().split(/\r?\n/).length,names.length,'eight signed entries');
 for(const n of names) assert.equal(verifyReleaseTrust({assetName:n,asset:fs.readFileSync(path.join(dir,n)),repo,tag,sumsText,sigText,publicKeyPem,env:{}}).ok,true);
 return names.length;
}
function negative(label,mutate,predicate){
 const d=path.join(root,'case-'+result.cases.length);fixture(d);mutate(d);
 check(label,()=>assert.throws(()=>finalAssets(d),predicate));
}
const reSign=(d,transform,opts={})=>{const p=path.join(d,'SHA256SUMS'),s=transform(fs.readFileSync(p,'utf8'));fs.writeFileSync(p,s);fs.writeFileSync(path.join(d,'SHA256SUMS.sig'),signSums(s,opts))};
try{
 const d=path.join(root,'positive');fixture(d);
 check('all_8_final_assets_verify',()=>assert.equal(finalAssets(d),8));
 check('different_trust_root_refuses',()=>assert.throws(()=>finalAssets(d,otherPub),{code:'release_signature_invalid'}));
 negative('unsigned_or_corrupt_signature_refused',d=>fs.writeFileSync(path.join(d,'SHA256SUMS.sig'),'nonempty'),{code:'invalid_release_signature'});
 negative('valid_signature_wrong_repo_refused',d=>reSign(d,s=>s,{r:'other/fixture'}),{code:'release_repo_mismatch'});
 negative('valid_signature_wrong_tag_refused',d=>reSign(d,s=>s,{t:'v0.0.2'}),{code:'release_tag_mismatch'});
 negative('manifest_changed_refused',d=>fs.appendFileSync(path.join(d,'SHA256SUMS'),'\n'),/eight signed entries|Signed SHA256SUMS digest/);
 negative('asset_bytes_changed_refused',d=>fs.appendFileSync(path.join(d,names[0]),'changed'),{code:'asset_sha256_mismatch'});
 negative('manifest_resigned_by_other_fixture_key_refused',d=>reSign(d,s=>s,{key:other.privateKey}),{code:'release_signature_invalid'});
 negative('unexpected_file_refused',d=>fs.writeFileSync(path.join(d,'unexpected.txt'),'x'),/exact final package files/);
 negative('missing_file_refused',d=>fs.unlinkSync(path.join(d,names[0])),/exact final package files/);
 negative('symlink_refused',d=>{const p=path.join(d,names[0]);fs.unlinkSync(p);fs.symlinkSync(path.join(d,names[1]),p)},/regular file/);
 negative('signed_duplicate_manifest_refused',d=>reSign(d,s=>s.split('\n').map((l,i,a)=>i===1?a[0]:l).join('\n')),{code:'invalid_sha256sums'});
 negative('signed_disallowed_manifest_refused',d=>reSign(d,s=>s.replace(names[0],'unapproved.zip')),{code:'invalid_sha256sums'});
 const local=path.join(root,'local-git');fs.mkdirSync(local);git(local,'init','-q');git(local,'config','user.name','Synthetic fixture');git(local,'config','user.email','fixture@example.invalid');git(local,'config','commit.gpgsign','false');git(local,'config','tag.gpgsign','false');
 fs.writeFileSync(path.join(local,'content'),'first');git(local,'add','content');git(local,'commit','-qm','first');const first=git(local,'rev-parse','HEAD');
 git(local,'tag','test-local-light',first);git(local,'tag','-a','test-local-annotated','-m','fixture',first);
 fs.writeFileSync(path.join(local,'content'),'second');git(local,'add','content');git(local,'commit','-qm','second');const second=git(local,'rev-parse','HEAD');assert.notEqual(first,second);
 function pin(ref,wanted){assert.match(wanted,/^[a-f0-9]{40}$/);assert.equal(git(local,'rev-parse',ref+'^{commit}'),wanted,'tag no longer resolves to candidate');return wanted}
 check('lightweight_ref_exact_candidate',()=>assert.equal(pin('refs/tags/test-local-light',first),first));
 check('annotated_ref_peeled_commit',()=>assert.equal(pin('refs/tags/test-local-annotated',first),first));
 git(local,'update-ref','refs/tags/test-local-light',second);
 check('moved_ref_rejected',()=>assert.throws(()=>pin('refs/tags/test-local-light',first),/tag no longer resolves/));
 git(local,'checkout','--detach','-q',first);
 check('immutable_checkout_unchanged_after_ref_move',()=>assert.equal(git(local,'rev-parse','HEAD'),first));
 check('short_candidate_rejected',()=>assert.throws(()=>pin('refs/tags/test-local-annotated',first.slice(0,8))));
 check('missing_ref_rejected',()=>assert.throws(()=>pin('refs/tags/test-local-missing',first)));
}finally{fs.rmSync(root,{recursive:true,force:true});result.cleanup=!fs.existsSync(root);}
result.checkout_unchanged=git(src,'rev-parse','HEAD')===SHA&&git(src,'status','--porcelain')==='';
result.pass=result.cleanup&&result.checkout_unchanged&&result.cases.every(x=>x.pass);
fs.writeFileSync(out,JSON.stringify(result,null,2)+'\n',{flag:'wx'});console.log(JSON.stringify(result,null,2));process.exitCode=result.pass?0:1;
