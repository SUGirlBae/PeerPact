// Real local daemons + actual PeerUI HTTP server/client and DOM frontends.
// Set PEERPACT_E2E_NODE_BIN to a built v2-capable peerpact-node.
import test from 'node:test';
import assert from 'node:assert/strict';
import {allocatePorts, startNode, startPeerUiHttpServer, evalPeerUiFrontend} from './lib/harness.mjs';

test('real bound v2 manual PeerUI exchange and bidirectional Board', {timeout:90000}, async t => {
  const ports=await allocatePorts(8);
  const envFor=offset=>({PEERPACT_COLDSTART:'off',PEERPACT_UPDATE_OFFLINE:'1',PEERPACT_PEER_BIND:'127.0.0.1',PEERPACT_PORT_TUNNEL_INGRESS:String(ports[offset+3])});
  const open=await startNode({skipInit:true,mcpPort:ports[0],peerPort:ports[1],metricsPort:ports[2],env:envFor(0)});
  t.after(()=>open.stop());
  const responder=await startNode({skipInit:true,mcpPort:ports[4],peerPort:ports[5],metricsPort:ports[6],env:envFor(4)});
  t.after(()=>responder.stop());
  const os=await startPeerUiHttpServer(open),rs=await startPeerUiHttpServer(responder);
  t.after(()=>Promise.all([os.close(),rs.close()]));
  const a=await evalPeerUiFrontend(os.baseUrl),b=await evalPeerUiFrontend(rs.baseUrl);
  t.after(()=>{a.dispose();b.dispose();});
  const project='bound-ui-local-lab';
  for (const [ui,node] of [[a,open],[b,responder]]) {
    await ui.click('#tabbtn-connect');
    assert.equal(ui.getById('bound-auth-controls').classList.contains('hidden'),false,'requires a v2-capable daemon');
    ui.setValue('#bound-project',project);
    ui.setValue('#bound-endpoint',`127.0.0.1:${node.peerPort}`);
  }
  await a.submit('#bound-open-form');
  assert.match(a.getById('bound-auth-result').textContent,/Invitation created/);
  const invitation=a.getById('bound-auth-output').value;
  const openerCard=JSON.parse(invitation).card;
  assert.equal(openerCard.fingerprint,open.deviceFp);
  b.setValue('#bound-opening-input',invitation);
  assert.match(b.getById('bound-opening-preview').textContent,new RegExp(openerCard.signing_key));
  b.setValue('#bound-reply-role','collaborator');
  b.getById('bound-opening-confirm').checked=true;
  await b.submit('#bound-reply-form');
  assert.match(b.getById('bound-auth-result').textContent,/Inviter pinned locally/);
  const reply=b.getById('bound-auth-output').value;
  const replyCard=JSON.parse(reply);
  assert.equal(replyCard.responder.fingerprint,responder.deviceFp);
  assert.deepEqual(replyCard.opening,JSON.parse(invitation));
  a.setValue('#bound-reply-input',reply);
  assert.match(a.getById('bound-reply-preview').textContent,new RegExp(replyCard.responder.signing_key));
  a.setValue('#bound-import-role','collaborator');
  a.getById('bound-reply-confirm').checked=true;
  await a.submit('#bound-import-form');
  assert.match(a.getById('bound-auth-result').textContent,/session established and pinned.*Online delivery not verified/);
  // Retry exact same signed reply and role must be idempotent, not reset keys.
  a.getById('bound-reply-confirm').checked=true;
  await a.submit('#bound-import-form');
  assert.match(a.getById('bound-auth-result').textContent,/session established and pinned/);
  a.setValue('#bound-import-role','owner');
  a.getById('bound-reply-confirm').checked=true;
  await a.submit('#bound-import-form');
  assert.match(a.getById('bound-auth-result').textContent,/Pairing refused/);
  // Existing legacy import cannot silently replace a v2 session.
  const legacy=await os.nodeClient.authImport({content:JSON.stringify(replyCard.responder),project_id:project,role:'collaborator',accept_pair:false});
  assert.equal(legacy.ok,false);
  for (const ui of [a,b]) {
    ui.setValue('#project-filter',project);
    await ui.click('#tabbtn-board');
    await ui.waitForUi(()=>ui.getById('board-project').value===project);
  }
  b.setValue('#board-to',open.deviceFp);
  b.setValue('#board-text','bound-ui-responder-to-inviter');
  await b.submit('#board-form');
  await a.waitForUi(()=>a.getById('board-list').textContent.includes('bound-ui-responder-to-inviter'),{timeoutMs:15000});
  a.setValue('#board-to',responder.deviceFp);
  a.setValue('#board-text','bound-ui-inviter-to-responder');
  await a.submit('#board-form');
  await b.waitForUi(()=>b.getById('board-list').textContent.includes('bound-ui-inviter-to-responder'),{timeoutMs:15000});
  assert.deepEqual(a.getErrors(),[]);assert.deepEqual(b.getErrors(),[]);
});
