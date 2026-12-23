// Opt-in Rust integration fixture. Receives synthetic loopback test token from
// stdin, never passes it to child; no real credential or model interaction.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import path from 'node:path';
import {createLocalWakeClient,openOwnedAcpSession,runSingleOwnedWake} from '../lib/owned-acp-single-wake.mjs';
import {mockLauncher} from './owned-acp-mock-launcher.mjs';
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const cwd=await mkdtemp(path.join(tmpdir(),'peerpact-owned-wake-fixture-'));
let session;
try{
  const control=createLocalWakeClient({origin:input.origin,controlToken:input.token});
  session=await openOwnedAcpSession({enabled:true,cwd,...mockLauncher()});
  assert.equal(session.sessionId,input.grant.sessionId);
  const answer=await runSingleOwnedWake({enabled:true,control,grant:input.grant,session,waitMs:0,turnMs:3000});
  assert.equal(answer.status,'accepted');assert.equal(answer.projectionSeq,input.projectionSeq);
  console.log('actual-board-owned-acp-child:one-call');
}finally{await session?.close();await rm(cwd,{recursive:true,force:true});}
