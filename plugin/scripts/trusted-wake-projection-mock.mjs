// Opt-in test bridge: input is actual Rust encrypted two-node Board projection.
// Never a production reader. Mock transport, no provider or external tools.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import {DirectMentionWakeQueue,initialDirectWakeState,DIRECT_WAKE_SCOPE} from './lib/direct-mention-wake.mjs';
import {createOwnedAcpAdapter,runOwnedWakeLoop} from './lib/owned-acp-wake.mjs';
const {grant,candidate,reserved}=JSON.parse(fs.readFileSync(0,'utf8'));
assert.equal(reserved,true);
const {sessionId,...policyGrant}=grant;
assert.equal(sessionId,"owned-session");
let state=initialDirectWakeState(policyGrant),calls=0;
const queue=new DirectMentionWakeQueue({grant:policyGrant,state,persist:async s=>{state=s;return true;}});
const adapter=createOwnedAcpAdapter({enabled:true,sessionId:grant.sessionId,sessionOwner:'local-acp-host',
  withIdleLease:async(_,fn)=>fn({sessionId:grant.sessionId,scope:DIRECT_WAKE_SCOPE,idle:true,toolScopeEnforced:true}),
  checkDispatch:async()=>reserved===true,request:async(method,params)=>{
    assert.equal(method,'session/prompt');
    assert.match(params.prompt[0].text,new RegExp(candidate.messageId));
    assert.doesNotMatch(params.prompt[0].text,/private untrusted prose/);
    calls++;return {stopReason:'end_turn'};
  }});
const events=[{kind:'projection',candidates:[candidate,candidate],ack:async()=>{}},{kind:'stop'}];
await runOwnedWakeLoop({enabled:true,queue,waitForEvent:async()=>events.shift(),
  adapters:{checkKillSwitch:async()=>false,checkIdle:async()=>'idle',verifyCurrentPin:async()=>true,dispatch:adapter.dispatch}});
assert.equal(calls,1);
assert.equal(state.items.length,1);
assert.equal(state.items[0].status,'accepted');
console.log('trusted-board-mock:one-call');
