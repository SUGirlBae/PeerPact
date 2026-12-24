import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import vm from 'node:vm';
import { createNodeClient } from '../sidecars/peer_ui/lib/node_client.mjs';
import { createPeerUiHandler } from '../sidecars/peer_ui/lib/handler.mjs';

test('m1_static_no_polling_no_token_no_html_sinks_in_peer_ui_assets', () => {
 const app=readFileSync(join(process.cwd(),'plugin/sidecars/peer_ui/app.js'),'utf8');
 for(const word of ['POLL_MS','pollTimer','schedulePoll','control.token','innerHTML','outerHTML','insertAdjacentHTML','document.write','srcdoc','eval(','new Function(']) assert.equal(app.includes(word),false,word);
});
test('m1_events_routes_no_store_ack_4mib_cap_and_bare_envelope', async () => {
 const dir=mkdtempSync(join(tmpdir(),'m1-events-')); let server; let large; let bare;
 try {
  writeFileSync(join(dir,'control.token'),'test-control-token-0123456789abcdef');
  server=http.createServer((req,res)=>{res.writeHead(200,{'content-type':'application/json'});res.end(req.url.includes('/events/')?'{"event":null,"events":[],"dropped_events":0}':'{"data":{}}');}); await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const client=createNodeClient({port:server.address().port,dataDir:dir,env:{}}); assert.equal((await client.fetchEventsNext({since:0,timeout:1})).ok,true); assert.equal((await client.fetchEventsPending({since:0})).ok,true); assert.equal((await client.fetchDeck()).error,'invalid_json');
  const handler=createPeerUiHandler({nodeClient:{createUiEventsTicket:async()=>({status:200,body:{ok:true,data:{ws_url:'ws://127.0.0.1:8787/ui/events/ws'}}})}}); const response=await handler.dispatch({method:'POST',url:'/api/actions/events-subscribe',body:'{}'}); assert.equal(response.status,200);assert.equal(response.headers['cache-control'],'no-store');assert.equal(JSON.stringify(response.body).includes('test-control-token-0123456789abcdef'),false);assert.equal((await handler.dispatch({method:'POST',url:'/api/events/ack'})).status,404);
  large=http.createServer((_q,r)=>{r.writeHead(200,{'content-type':'application/json'});r.end(`{"ok":true,"pad":"${'x'.repeat(4*1024*1024+1024)}"}`);}); await new Promise(r=>large.listen(0,'127.0.0.1',r)); const lc=createNodeClient({port:large.address().port,dataDir:dir,env:{}}); const oversized=await lc.fetchDeck();assert.equal(oversized.status,502);assert.equal(oversized.error,'response_too_large');
 } finally { for(const s of [server,large,bare]) if(s?.listening){s.closeAllConnections?.();await new Promise(r=>s.close(r));}rmSync(dir,{recursive:true,force:true}); }
});
const appCode=readFileSync(join(process.cwd(),'plugin/sidecars/peer_ui/app.js'),'utf8');
test('m1_controller_idle_coalescing_and_ack_after_apply', async()=>{
 const sandbox={globalThis:null,URLSearchParams,AbortController,setTimeout,clearTimeout,Math,JSON,Set,Map,Number,String,Boolean,Object,Array,RegExp,Date};sandbox.globalThis=sandbox;vm.runInNewContext(appCode,sandbox);
 const timers=[];const setTimeoutFn=(fn,ms)=>{const t={fn,ms,cleared:false};timers.push(t);return t};const clearTimeoutFn=t=>{if(t)t.cleared=true};let ws,refresh=0,applyResolve;const apply=new Promise(r=>applyResolve=r);
 class Socket{constructor(url){this.url=url;this.readyState=0;this.sent=[];ws=this}send(x){this.sent.push(JSON.parse(x))}close(){this.readyState=3;this.onclose?.()}}
 const ctl=sandbox.__PEER_UI_LOGIC__.createEventController({apiPost:async()=>({ok:true,body:{ok:true,data:{ws_url:'ws://127.0.0.1:8787/ui/events/ws',auth_mode:'cookie'}}}),apiGet:async()=>new Promise(()=>{}),refreshDeck:async()=>{refresh++;return{event_head_seq:0,projection_epoch:1,origin_device_fp:'fp'}},refreshActivePanel:()=>apply,getProjectId:()=>'',WebSocketCtor:Socket,setTimeoutFn,clearTimeoutFn});
 ctl.start();await new Promise(r=>setImmediate(r));assert.ok(ws);ws.readyState=1;ws.onopen();for(let i=1;i<=5;i++)ws.onmessage({data:JSON.stringify({type:'invalidate',replay:true,event:{ui_event_seq:i,origin_device_fp:'fp'}})});const coalesce=timers.find(t=>t.ms===75&&!t.cleared);await coalesce.fn();await new Promise(r=>setImmediate(r));assert.equal(refresh,1);assert.equal(ws.sent.some(x=>x.type==='ack'),false);applyResolve();await new Promise(r=>setImmediate(r));assert.ok(ws.sent.some(x=>x.type==='ack'&&x.ui_event_seq===5));ctl.stop();
});
test('m1_controller_hotspot_yield_cancels_and_start_is_idempotent',async()=>{
 const sandbox={globalThis:null,URLSearchParams,AbortController,setTimeout,clearTimeout,Math,JSON,Set,Map,Number,String,Boolean,Object,Array,RegExp,Date};sandbox.globalThis=sandbox;vm.runInNewContext(appCode,sandbox);const timers=[];const st=(fn,ms)=>{const x={fn,ms,cleared:false};timers.push(x);return x};const ct=x=>{if(x)x.cleared=true};let calls=0;const c=sandbox.__PEER_UI_LOGIC__.createEventController({apiGet:async()=>{calls++;return{ok:true,body:{ok:true,event:null}}},refreshDeck:async()=>{},setTimeoutFn:st,clearTimeoutFn:ct});c.start();await new Promise(r=>setImmediate(r));const y=timers.find(x=>x.ms===50);assert.ok(y);c.stop();assert.equal(y.cleared,true);assert.ok(calls>0);
});

test('m1_controller_resync_cursor_reset_in_flight_project_switch_dedup_and_stale_ws',async()=>{
 const flush=()=>new Promise(r=>setImmediate(r));
 const sandbox={globalThis:null,URLSearchParams,AbortController,setTimeout,clearTimeout,Math,JSON,Set,Map,Number,String,Boolean,Object,Array,RegExp,Date};sandbox.globalThis=sandbox;vm.runInNewContext(appCode,sandbox);
 const timers=[];const st=(fn,ms)=>{const t={fn,ms,cleared:false};timers.push(t);return t};const ct=t=>{if(t)t.cleared=true};const sockets=[];const deckQueue=[];let deckCalls=0;let project='a';
 class Socket{constructor(url){this.url=url;this.readyState=0;this.sent=[];this.closed=false;sockets.push(this)}send(x){this.sent.push(JSON.parse(x))}close(){this.closed=true;this.readyState=3;this.onclose?.()}}
 const c=sandbox.__PEER_UI_LOGIC__.createEventController({apiPost:async()=>({ok:true,body:{ok:true,data:{ws_url:'ws://127.0.0.1:8787/ui/events/ws',auth_mode:'cookie'}}}),apiGet:async()=>new Promise(()=>{}),refreshDeck:()=>{deckCalls++;return new Promise(r=>deckQueue.push(r))},refreshActivePanel:async()=>{},getProjectId:()=>project,WebSocketCtor:Socket,setTimeoutFn:st,clearTimeoutFn:ct});
 c.start();await flush();assert.equal(sockets.length,1);const ws=sockets[0];ws.readyState=1;ws.onopen();ws.onmessage({data:JSON.stringify({type:'synchronized',event_head_seq:50,projection_epoch:1,origin_device_fp:'same',ui_dropped_events:5})});
 ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:50,origin_device_fp:'same'}})});timers.filter(t=>t.ms===75&&!t.cleared).at(-1).fn();await flush();assert.equal(deckCalls,1);
 ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:51,origin_device_fp:'same'}})});timers.filter(t=>t.ms===75&&!t.cleared).at(-1).fn();ws.onmessage({data:JSON.stringify({type:'snapshot-required'})});await flush();assert.equal(deckCalls,1);
 deckQueue.shift()({event_head_seq:51,projection_epoch:1,origin_device_fp:'same',ui_dropped_events:5});await flush();await flush();assert.equal(deckCalls,2);deckQueue.shift()({event_head_seq:2,projection_epoch:1,origin_device_fp:'same',ui_dropped_events:0});await flush();await flush();assert.equal(c.getState().cursorSeq,2);assert.ok(ws.sent.some(f=>f.type==='resubscribe'&&f.since_seq===2));assert.equal(ws.sent.some(f=>f.type==='ack'&&f.ui_event_seq===51),false);
 const before=timers.length;ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:1,origin_device_fp:'same'}})});assert.equal(timers.length,before+1);ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:1,origin_device_fp:'same'}})});assert.equal(timers.length,before+1);timers.at(-1).fn();await flush();assert.equal(deckCalls,3);deckQueue.shift()({event_head_seq:2,projection_epoch:1,origin_device_fp:'same',ui_dropped_events:0});await flush();
 project='b';c.onProjectChanged();assert.equal(ws.closed,true);assert.equal(c.getState().projectGeneration,1);await flush();assert.equal(deckCalls,4);deckQueue.shift()({event_head_seq:2,projection_epoch:1,origin_device_fp:'same',ui_dropped_events:0});await flush();await flush();assert.equal(sockets.length,2);assert.equal(c.getState().mode,'ws');const count=deckCalls;ws.onmessage({data:JSON.stringify({type:'snapshot-required'})});ws.onclose();await flush();assert.equal(deckCalls,count);c.stop();
 const pending=[];const c2=sandbox.__PEER_UI_LOGIC__.createEventController({apiPost:()=>new Promise(r=>pending.push(r)),apiGet:async()=>new Promise(()=>{}),refreshDeck:async()=>({event_head_seq:0,projection_epoch:1,origin_device_fp:'fp'}),WebSocketCtor:Socket,setTimeoutFn:st,clearTimeoutFn:ct});c2.start();await flush();c2.onProjectChanged();await flush();await flush();assert.equal(pending.length,2);pending[1]({ok:true,body:{ok:true,data:{ws_url:'ws://127.0.0.1:8787/ui/events/ws'}}});await flush();assert.equal(c2.getState().mode,'ws');pending[0]({ok:false});await flush();assert.equal(c2.getState().mode,'ws');c2.stop();
});
test('m1_controller_ws_validation_fallback_backoff_and_visibility_lifecycle',async()=>{
 const flush=()=>new Promise(r=>setImmediate(r));const sandbox={globalThis:null,URLSearchParams,AbortController,setTimeout,clearTimeout,Math,JSON,Set,Map,Number,String,Boolean,Object,Array,RegExp,Date};sandbox.globalThis=sandbox;vm.runInNewContext(appCode,sandbox);
 const timers=[];const st=(fn,ms)=>{const t={fn,ms,cleared:false};timers.push(t);return t};const ct=t=>{if(t)t.cleared=true};let sockets=0;
 class Socket{constructor(url){sockets++;this.url=url;this.readyState=0}close(){this.readyState=3;this.onclose?.()}}
 for(const bad of ['ws://evil.example/ui/events/ws','ws://127.0.0.1:8787/ui/events/ws?ticket=abc']){let polls=0;const start=timers.length;const c=sandbox.__PEER_UI_LOGIC__.createEventController({apiPost:async()=>({ok:true,body:{ok:true,data:{ws_url:bad}}}),apiGet:async()=>{polls++;throw new Error('offline')},WebSocketCtor:Socket,setTimeoutFn:st,clearTimeoutFn:ct,randomFn:()=>0.5});c.start();await flush();assert.equal(sockets,0);assert.equal(c.getState().mode,'poll');assert.equal(polls,1);const timer=timers.slice(start).find(t=>t.ms>=15000&&t.ms<=30000);assert.ok(timer);assert.equal(timer.ms,22500);c.stop();}
 let polls=0,aborted=0,deckCalls=0;const statuses=[];const doc={hidden:false,addEventListener(_n,fn){this.fn=fn},removeEventListener(){}};const c=sandbox.__PEER_UI_LOGIC__.createEventController({apiPost:async()=>({ok:false}),apiGet:async(_url,{signal}={})=>{polls++;return new Promise((_resolve,reject)=>signal?.addEventListener('abort',()=>{aborted++;const e=new Error('aborted');e.name='AbortError';reject(e)},{once:true}))},refreshDeck:async()=>{deckCalls++;if(deckCalls===2)throw new Error('offline');return{event_head_seq:0,projection_epoch:1,origin_device_fp:'fp'}},setLiveStatus:(...args)=>statuses.push(args),WebSocketCtor:Socket,documentRef:doc,setTimeoutFn:st,clearTimeoutFn:ct});
 c.start();await flush();assert.equal(polls,1);doc.hidden=true;doc.fn();await flush();assert.equal(aborted,1);assert.equal(polls,1);doc.hidden=false;doc.fn();await flush();await flush();assert.equal(deckCalls,1);assert.equal(polls,2);c.onProjectChanged();await flush();await flush();assert.equal(deckCalls,2);assert.ok(statuses.some(x=>x[0]==='stale'&&x[1]==='Offline'));c.stop();
});

test('m1_controller_ticket_hello_and_epoch_origin_resync',async()=>{
 const flush=()=>new Promise(r=>setImmediate(r));
 const sandbox={globalThis:null,URLSearchParams,AbortController,setTimeout,clearTimeout,Math,JSON,Set,Map,Number,String,Boolean,Object,Array,RegExp,Date};sandbox.globalThis=sandbox;vm.runInNewContext(appCode,sandbox);
 const timers=[];const st=(fn,ms)=>{const t={fn,ms,cleared:false};timers.push(t);return t};const ct=t=>{if(t)t.cleared=true};const sockets=[];let deckCalls=0;let deckReply={event_head_seq:0,projection_epoch:1,origin_device_fp:'fp1',ui_dropped_events:0};
 class Socket{constructor(u){this.url=u;this.readyState=0;this.sent=[];sockets.push(this)}send(x){this.sent.push(JSON.parse(x))}close(){this.readyState=3;this.onclose?.()}}
 const c=sandbox.__PEER_UI_LOGIC__.createEventController({apiPost:async()=>({ok:true,body:{ok:true,data:{ws_url:'ws://127.0.0.1:8787/ui/events/ws',auth_mode:'ticket',ticket:'tok-999'}}}),apiGet:async()=>new Promise(()=>{}),refreshDeck:async()=>{deckCalls++;return deckReply},refreshActivePanel:async()=>{},getProjectId:()=>'p1',WebSocketCtor:Socket,setTimeoutFn:st,clearTimeoutFn:ct});
 c.start();await flush();assert.equal(sockets.length,1);const ws=sockets[0];assert.equal(ws.url,'ws://127.0.0.1:8787/ui/events/ws');assert.equal(ws.url.includes('tok-999'),false);
 ws.readyState=1;ws.onopen();assert.equal(ws.sent[0].type,'hello');assert.equal(ws.sent[0].ticket,'tok-999');assert.equal(ws.sent[0].protocol_version,1);
 ws.onmessage({data:JSON.stringify({type:'synchronized',event_head_seq:1,projection_epoch:1,origin_device_fp:'fp1',ui_dropped_events:0})});
 ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:1,projection_epoch:1,origin_device_fp:'fp1'}})});
 timers.filter(t=>t.ms===75&&!t.cleared).at(-1).fn();await flush();await flush();assert.equal(deckCalls,1);
 deckReply={event_head_seq:0,projection_epoch:2,origin_device_fp:'fp1',ui_dropped_events:0};
 ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:2,projection_epoch:2,origin_device_fp:'fp1'}})});await flush();await flush();
 assert.equal(deckCalls,2);assert.ok(ws.sent.some(f=>f.type==='resubscribe'&&f.projection_epoch===2&&f.since_seq===0));
 const before=timers.length;ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:1,projection_epoch:2,origin_device_fp:'fp1'}})});assert.equal(timers.length,before+1);
 deckReply={event_head_seq:0,projection_epoch:2,origin_device_fp:'fp2',ui_dropped_events:0};
 ws.onmessage({data:JSON.stringify({type:'invalidate',event:{ui_event_seq:3,projection_epoch:2,origin_device_fp:'fp2'}})});await flush();await flush();
 assert.equal(deckCalls,3);assert.equal(c.getState().originDeviceFp,'fp2');assert.ok(ws.sent.filter(f=>f.type==='resubscribe').length>=2);c.stop();
});

test('board WS handshake timeout falls back to project-scoped long poll; no idle deck timer', async()=>{
 const flush=()=>new Promise(r=>setImmediate(r));const sandbox={globalThis:null,URLSearchParams,AbortController,setTimeout,clearTimeout,Math,JSON,Set,Map,Number,String,Boolean,Object,Array,RegExp,Date};sandbox.globalThis=sandbox;vm.runInNewContext(appCode,sandbox);
 const timers=[];const st=(fn,ms)=>{const t={fn,ms,cleared:false};timers.push(t);return t};const ct=t=>{if(t)t.cleared=true};
 let ws,polls=0,decks=0;
 class Socket{constructor(){ws=this;this.readyState=0}send(){}close(){this.readyState=3;this.onclose?.()}}
 const c=sandbox.__PEER_UI_LOGIC__.createEventController({apiPost:async()=>({ok:true,body:{data:{ws_url:'ws://127.0.0.1:8787/ui/events/ws'}}}),apiGet:async url=>{polls++;assert.match(url,/project_id=project-two/);return new Promise(()=>{})},refreshDeck:async()=>{decks++;return{event_head_seq:0}},getProjectId:()=> 'project-two',shouldReconcile:()=>true,WebSocketCtor:Socket,setTimeoutFn:st,clearTimeoutFn:ct});
 c.start();await flush();ws.readyState=1;ws.onopen();const timeout=timers.find(t=>t.ms===5000&&!t.cleared);assert.ok(timeout);timeout.fn();await flush();assert.equal(polls,1);assert.equal(decks,0);assert.equal(c.getState().mode,'poll');c.stop();
});

test('m1_c_ui_invitation_vs_membership_hints_and_delivery_states', () => {
 const html = readFileSync(join(process.cwd(), 'plugin/sidecars/peer_ui/index.html'), 'utf8');
 assert.match(html, /id="transport-mode"/);
 assert.match(html, /id="conversation-pool-card"/);
 assert.match(html, /href="#open-in-browser"/);
 assert.match(html, /Refresh Local Conversation Catalog/);
 assert.match(html, /Invitation lifetime/);
 assert.match(html, /established peer membership does not expire with it/);
 assert.match(html, /Local revocation removes trust only on this node; authorized project-wide ejection requires a signed project-authority revocation record/);

 const sandbox = { globalThis: null, URLSearchParams, AbortController, setTimeout, clearTimeout, Math, JSON, Set, Map, Number, String, Boolean, Object, Array, RegExp, Date };
 sandbox.globalThis = sandbox;
 vm.runInNewContext(readFileSync(join(process.cwd(), 'plugin/sidecars/peer_ui/app.js'), 'utf8'), sandbox);
 const logic = sandbox.__PEER_UI_LOGIC__;
 assert.equal(logic.formatDeliveryState('queued'), 'queued');
 assert.equal(logic.formatDeliveryState('relay_acked'), 'relay acked');
 assert.equal(logic.formatDeliveryState('recipient_persisted'), 'recipient persisted');
 assert.equal(logic.formatDeliveryState('replied'), 'replied');
 assert.equal(logic.deliveryStateClass('queued'), 'warning');
 assert.equal(logic.deliveryStateClass('relay_acked'), 'warning');
 assert.equal(logic.deliveryStateClass('recipient_persisted'), 'ok');
 assert.equal(logic.deliveryStateClass('replied'), 'ok');

 const revokedPill = logic.memberPills({ is_self: false, trust_state: 'revoked', channels: [] }).find(p => p.kind === 'trust');
 assert.match(revokedPill.title, /Locally revoked trust.*distinct from authorized project-wide ejection/);
 const ejectedPill = logic.memberPills({ is_self: false, trust_state: 'ejected', channels: [] }).find(p => p.kind === 'trust');
 assert.match(ejectedPill.title, /Authorized project-wide ejection/);
});
